import crypto from 'node:crypto';
import { readDb, updateDb } from './localDb.js';
import { getDbPool } from './db/pool.js';

const MAX_FAILED_LOGIN_ATTEMPTS = 5;
const LOCKOUT_WINDOW_MS = 15 * 60 * 1000;
const ARGON2_CONFIG = {
  parallelism: 1,
  tagLength: 32,
  memory: 64 * 1024,
  passes: 3
};

function isPostgresMode() {
  return String(process.env.DB_MODE || 'file').trim().toLowerCase() === 'postgres';
}

function normalizeEmail(email) {
  return String(email || '').trim().toLowerCase();
}

function toDbUser(user) {
  return {
    id: user.id,
    role: user.role,
    status: user.status || 'approved',
    username: user.username || null,
    name: user.name,
    email: user.email,
    phone: user.phone || null,
    city: user.city || null,
    aadhaar_json: user.aadhaar ? JSON.stringify(user.aadhaar) : null,
    password_hash: user.passwordHash,
    password_salt: user.passwordSalt || null,
    password_nonce: user.passwordNonce || null,
    password_algorithm: user.passwordAlgorithm || null,
    failed_login_count: Number(user.failedLoginCount || 0),
    locked_until_ms: user.lockedUntil || null,
    created_at: user.createdAt,
    approved_at: user.approvedAt || null
  };
}

function fromDbRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    role: row.role,
    status: row.status || 'approved',
    username: row.username || null,
    name: row.name,
    email: row.email,
    phone: row.phone,
    city: row.city,
    aadhaar: row.aadhaar_json || null,
    passwordHash: row.password_hash,
    passwordSalt: row.password_salt,
    passwordNonce: row.password_nonce,
    passwordAlgorithm: row.password_algorithm,
    failedLoginCount: Number(row.failed_login_count || 0),
    lockedUntil: row.locked_until_ms ? Number(row.locked_until_ms) : null,
    createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : row.created_at,
    approvedAt: row.approved_at instanceof Date ? row.approved_at.toISOString() : row.approved_at
  };
}

export function isEmailInUse(email) {
  const normalizedEmail = normalizeEmail(email);
  if (!normalizedEmail) return false;
  if (isPostgresMode()) {
    throw new Error('isEmailInUse is async in postgres mode. Use isEmailInUseAsync');
  }
  const db = readDb();
  return Boolean(db.users[normalizedEmail]);
}

export async function isEmailInUseAsync(email) {
  const normalizedEmail = normalizeEmail(email);
  if (!normalizedEmail) return false;
  if (!isPostgresMode()) {
    const db = readDb();
    return Boolean(db.users[normalizedEmail]);
  }
  const pool = await getDbPool();
  const result = await pool.query('SELECT 1 FROM users_auth WHERE email = $1 LIMIT 1', [normalizedEmail]);
  return result.rowCount > 0;
}

function publicUser(user) {
  return {
    id: user.id,
    role: user.role,
    status: user.status || 'approved',
    username: user.username || null,
    name: user.name,
    email: user.email,
    phone: user.phone,
    city: user.city || null,
    aadhaar: user.aadhaar || null,
    createdAt: user.createdAt,
    approvedAt: user.approvedAt || null
  };
}

async function hashPassword(password, salt = crypto.randomBytes(16)) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 64, (error, derivedKey) => {
      if (error) {
        reject(error);
        return;
      }
      resolve({
        hash: derivedKey.toString('base64'),
        salt: salt.toString('base64')
      });
    });
  });
}

function argon2Hash(password, nonce) {
  return new Promise((resolve, reject) => {
    crypto.argon2('argon2id', {
      message: Buffer.from(password),
      nonce,
      ...ARGON2_CONFIG
    }, (error, derivedKey) => {
      if (error) {
        reject(error);
        return;
      }
      resolve(derivedKey.toString('base64'));
    });
  });
}

async function createArgon2PasswordRecord(password) {
  const nonce = crypto.randomBytes(16);
  const hash = await argon2Hash(password, nonce);
  return {
    algorithm: 'argon2id-v1',
    hash,
    nonce: nonce.toString('base64')
  };
}

async function verifyPasswordRecord(user, password) {
  if (user.passwordAlgorithm === 'argon2id-v1' && user.passwordNonce && user.passwordHash) {
    const hash = await argon2Hash(password, Buffer.from(user.passwordNonce, 'base64'));
    return {
      ok: hash === user.passwordHash,
      shouldUpgrade: false
    };
  }

  if (user.passwordHash && user.passwordSalt) {
    const { hash } = await hashPassword(password, Buffer.from(user.passwordSalt, 'base64'));
    return {
      ok: hash === user.passwordHash,
      shouldUpgrade: hash === user.passwordHash
    };
  }

  return {
    ok: false,
    shouldUpgrade: false
  };
}

function getLockStatus(user) {
  const lockTs = Number(user.lockedUntil || 0);
  if (!lockTs || lockTs <= Date.now()) {
    return { locked: false, retryAfterMs: 0 };
  }
  return { locked: true, retryAfterMs: lockTs - Date.now() };
}

async function markLoginFailure(identifier) {
  if (!isPostgresMode()) {
    let lockInfo = { failedLoginCount: 1, lockedUntil: null };
    updateDb((db) => {
      const user = db.users[identifier];
      if (!user) return db;

      const failedLoginCount = Number(user.failedLoginCount || 0) + 1;
      const shouldLock = failedLoginCount >= MAX_FAILED_LOGIN_ATTEMPTS;
      const lockedUntil = shouldLock ? Date.now() + LOCKOUT_WINDOW_MS : null;

      db.users[identifier] = {
        ...user,
        failedLoginCount,
        lockedUntil
      };
      lockInfo = {
        failedLoginCount,
        lockedUntil
      };
      return db;
    });
    return lockInfo;
  }

  const pool = await getDbPool();
  const currentResult = await pool.query(
    'SELECT failed_login_count FROM users_auth WHERE email = $1 LIMIT 1',
    [identifier]
  );
  const current = Number(currentResult.rows[0]?.failed_login_count || 0);
  const failedLoginCount = current + 1;
  const lockedUntil = failedLoginCount >= MAX_FAILED_LOGIN_ATTEMPTS ? (Date.now() + LOCKOUT_WINDOW_MS) : null;
  await pool.query(
    'UPDATE users_auth SET failed_login_count = $2, locked_until_ms = $3 WHERE email = $1',
    [identifier, failedLoginCount, lockedUntil]
  );
  return { failedLoginCount, lockedUntil };
}

async function clearLoginFailures(identifier) {
  if (!isPostgresMode()) {
    updateDb((db) => {
      const user = db.users[identifier];
      if (!user) return db;
      db.users[identifier] = {
        ...user,
        failedLoginCount: 0,
        lockedUntil: null
      };
      return db;
    });
    return;
  }

  const pool = await getDbPool();
  await pool.query(
    'UPDATE users_auth SET failed_login_count = 0, locked_until_ms = NULL WHERE email = $1',
    [identifier]
  );
}

async function upgradeUserPassword(identifier, password) {
  const next = await createArgon2PasswordRecord(password);
  if (!isPostgresMode()) {
    updateDb((db) => {
      const user = db.users[identifier];
      if (!user) return db;
      db.users[identifier] = {
        ...user,
        passwordHash: next.hash,
        passwordNonce: next.nonce,
        passwordAlgorithm: next.algorithm,
        passwordSalt: null
      };
      return db;
    });
    return;
  }

  const pool = await getDbPool();
  await pool.query(
    `UPDATE users_auth
     SET password_hash = $2,
         password_nonce = $3,
         password_algorithm = $4,
         password_salt = NULL
     WHERE email = $1`,
    [identifier, next.hash, next.nonce, next.algorithm]
  );
}

async function insertPgUser(user) {
  const dbUser = toDbUser(user);
  const pool = await getDbPool();
  await pool.query(
    `INSERT INTO users_auth (
      id, role, status, username, name, email, phone, city, aadhaar_json,
      password_hash, password_salt, password_nonce, password_algorithm,
      failed_login_count, locked_until_ms, created_at, approved_at
    ) VALUES (
      $1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb,
      $10, $11, $12, $13, $14, $15, $16::timestamptz, $17::timestamptz
    )`,
    [
      dbUser.id, dbUser.role, dbUser.status, dbUser.username, dbUser.name, dbUser.email,
      dbUser.phone, dbUser.city, dbUser.aadhaar_json,
      dbUser.password_hash, dbUser.password_salt, dbUser.password_nonce, dbUser.password_algorithm,
      dbUser.failed_login_count, dbUser.locked_until_ms, dbUser.created_at, dbUser.approved_at
    ]
  );
}

async function getPgUserByEmail(email) {
  const pool = await getDbPool();
  const result = await pool.query('SELECT * FROM users_auth WHERE email = $1 LIMIT 1', [email]);
  return fromDbRow(result.rows[0] || null);
}

async function getPgAdminByUsername(username) {
  const pool = await getDbPool();
  const result = await pool.query(
    'SELECT * FROM users_auth WHERE role = $1 AND username = $2 LIMIT 1',
    ['admin', username]
  );
  return fromDbRow(result.rows[0] || null);
}

export async function createUser({
  name,
  email,
  phone,
  city,
  password,
  aadhaar = null,
  status = 'pending',
  approvedAt = null
}) {
  const normalizedEmail = normalizeEmail(email);
  if (!normalizedEmail) {
    throw new Error('Email is required');
  }

  if (!isPostgresMode()) {
    const db = readDb();
    if (db.users[normalizedEmail]) {
      throw new Error('Email already in use');
    }
  } else {
    const exists = await isEmailInUseAsync(normalizedEmail);
    if (exists) {
      throw new Error('Email already in use');
    }
  }

  const nextPassword = await createArgon2PasswordRecord(password);
  const now = new Date().toISOString();
  const user = {
    id: crypto.randomBytes(16).toString('hex'),
    role: 'user',
    status: status === 'approved' ? 'approved' : 'pending',
    username: null,
    name: String(name || '').trim(),
    email: normalizedEmail,
    phone: String(phone || '').trim(),
    city: city ? String(city).trim() : null,
    aadhaar: aadhaar && typeof aadhaar === 'object'
      ? {
        masked: aadhaar.masked || null,
        last4: aadhaar.last4 || null,
        verifiedAt: aadhaar.verifiedAt || null,
        provider: aadhaar.provider || null
      }
      : null,
    passwordHash: nextPassword.hash,
    passwordNonce: nextPassword.nonce,
    passwordAlgorithm: nextPassword.algorithm,
    passwordSalt: null,
    failedLoginCount: 0,
    lockedUntil: null,
    createdAt: now,
    approvedAt: status === 'approved' ? (approvedAt || now) : null
  };

  if (!isPostgresMode()) {
    updateDb((currentDb) => {
      currentDb.users[normalizedEmail] = user;
      return currentDb;
    });
  } else {
    await insertPgUser(user);
  }

  return publicUser(user);
}

async function createAdminRecord({ username, password }) {
  const normalizedEmail = `${String(username).toLowerCase()}@local`;
  const nextPassword = await createArgon2PasswordRecord(password);
  const now = new Date().toISOString();

  return {
    id: crypto.randomBytes(16).toString('hex'),
    role: 'admin',
    status: 'approved',
    username,
    name: 'Administrator',
    email: normalizedEmail,
    phone: null,
    city: null,
    aadhaar: null,
    passwordHash: nextPassword.hash,
    passwordNonce: nextPassword.nonce,
    passwordAlgorithm: nextPassword.algorithm,
    passwordSalt: null,
    failedLoginCount: 0,
    lockedUntil: null,
    createdAt: now,
    approvedAt: now
  };
}

export async function ensureDefaultAdmin({
  username = 'Admin',
  password = 'Admin'
} = {}) {
  let existingAdmin = null;
  if (!isPostgresMode()) {
    const db = readDb();
    existingAdmin = Object.values(db.users).find(
      (user) => user?.role === 'admin' && user?.username === username
    ) || null;
    if (existingAdmin) {
      return publicUser(existingAdmin);
    }
  } else {
    existingAdmin = await getPgAdminByUsername(username);
    if (existingAdmin) {
      return publicUser(existingAdmin);
    }
  }

  const admin = await createAdminRecord({ username, password });
  if (!isPostgresMode()) {
    updateDb((currentDb) => {
      currentDb.users[admin.email] = admin;
      return currentDb;
    });
  } else {
    await insertPgUser(admin);
  }

  return publicUser(admin);
}

export async function verifyAdminCredentials({ username, password }) {
  const result = await verifyAdminCredentialsDetailed({ username, password });
  return result.user;
}

export async function verifyAdminCredentialsDetailed({ username, password }) {
  const admin = !isPostgresMode()
    ? (() => {
      const db = readDb();
      return Object.values(db.users).find(
        (user) => user?.role === 'admin' && user?.username === username
      ) || null;
    })()
    : await getPgAdminByUsername(username);

  if (!admin) {
    return { user: null, reason: 'invalid_credentials' };
  }

  const lockStatus = getLockStatus(admin);
  if (lockStatus.locked) {
    return { user: null, reason: 'locked', retryAfterMs: lockStatus.retryAfterMs };
  }

  const passwordResult = await verifyPasswordRecord(admin, password);
  if (!passwordResult.ok) {
    const lockInfo = await markLoginFailure(admin.email);
    return {
      user: null,
      reason: lockInfo.lockedUntil ? 'locked' : 'invalid_credentials',
      retryAfterMs: lockInfo.lockedUntil ? lockInfo.lockedUntil - Date.now() : 0
    };
  }

  await clearLoginFailures(admin.email);
  if (passwordResult.shouldUpgrade) {
    await upgradeUserPassword(admin.email, password);
  }

  return { user: publicUser(admin), reason: null, retryAfterMs: 0 };
}

export async function verifyUserCredentials({ email, password }) {
  const result = await verifyUserCredentialsDetailed({ email, password });
  return result.user;
}

export async function verifyUserCredentialsDetailed({ email, password }) {
  const normalizedEmail = normalizeEmail(email);
  const user = !isPostgresMode()
    ? (() => {
      const db = readDb();
      return db.users[normalizedEmail] || null;
    })()
    : await getPgUserByEmail(normalizedEmail);

  if (!user) {
    return { user: null, reason: 'invalid_credentials' };
  }

  const lockStatus = getLockStatus(user);
  if (lockStatus.locked) {
    return { user: null, reason: 'locked', retryAfterMs: lockStatus.retryAfterMs };
  }

  const passwordResult = await verifyPasswordRecord(user, password);
  if (!passwordResult.ok) {
    const lockInfo = await markLoginFailure(normalizedEmail);
    return {
      user: null,
      reason: lockInfo.lockedUntil ? 'locked' : 'invalid_credentials',
      retryAfterMs: lockInfo.lockedUntil ? lockInfo.lockedUntil - Date.now() : 0
    };
  }

  await clearLoginFailures(normalizedEmail);
  if (passwordResult.shouldUpgrade) {
    await upgradeUserPassword(normalizedEmail, password);
  }

  return { user: publicUser(user), reason: null, retryAfterMs: 0 };
}

export async function listUsers() {
  if (!isPostgresMode()) {
    const db = readDb();
    return Object.values(db.users)
      .filter((user) => user.role === 'user')
      .map(publicUser);
  }

  const pool = await getDbPool();
  const result = await pool.query('SELECT * FROM users_auth WHERE role = $1 ORDER BY created_at DESC', ['user']);
  return result.rows.map((row) => publicUser(fromDbRow(row)));
}

export async function countPendingUsers() {
  if (!isPostgresMode()) {
    const db = readDb();
    return Object.values(db.users).filter(
      (user) => user.role === 'user' && user.status === 'pending'
    ).length;
  }

  const pool = await getDbPool();
  const result = await pool.query(
    'SELECT COUNT(*)::int AS count FROM users_auth WHERE role = $1 AND status = $2',
    ['user', 'pending']
  );
  return Number(result.rows[0]?.count || 0);
}

export async function approveUserById(userId) {
  const now = new Date().toISOString();
  if (!isPostgresMode()) {
    let approved = null;
    updateDb((db) => {
      for (const [email, user] of Object.entries(db.users)) {
        if (user.role === 'user' && user.id === userId) {
          db.users[email] = {
            ...user,
            status: 'approved',
            approvedAt: now
          };
          approved = db.users[email];
          break;
        }
      }
      return db;
    });
    return approved ? publicUser(approved) : null;
  }

  const pool = await getDbPool();
  const result = await pool.query(
    `UPDATE users_auth
     SET status = $2, approved_at = $3::timestamptz
     WHERE id = $1 AND role = 'user'
     RETURNING *`,
    [userId, 'approved', now]
  );
  return result.rowCount ? publicUser(fromDbRow(result.rows[0])) : null;
}

export async function deleteUserById(userId) {
  if (!isPostgresMode()) {
    let deleted = null;
    updateDb((db) => {
      for (const [email, user] of Object.entries(db.users)) {
        if (user.role === 'user' && user.id === userId) {
          deleted = user;
          delete db.users[email];
          break;
        }
      }
      return db;
    });
    return deleted ? publicUser(deleted) : null;
  }

  const pool = await getDbPool();
  const result = await pool.query(
    'DELETE FROM users_auth WHERE id = $1 AND role = $2 RETURNING *',
    [userId, 'user']
  );
  return result.rowCount ? publicUser(fromDbRow(result.rows[0])) : null;
}
