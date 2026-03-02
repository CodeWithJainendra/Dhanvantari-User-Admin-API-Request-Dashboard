import crypto from 'node:crypto';
import { readDb, updateDb } from './localDb.js';

function normalizeEmail(email) {
  return String(email || '').trim().toLowerCase();
}

export function isEmailInUse(email) {
  const normalizedEmail = normalizeEmail(email);
  if (!normalizedEmail) return false;
  const db = readDb();
  return Boolean(db.users[normalizedEmail]);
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

  const db = readDb();
  if (db.users[normalizedEmail]) {
    throw new Error('Email already in use');
  }

  const { hash, salt } = await hashPassword(password);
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
    passwordHash: hash,
    passwordSalt: salt,
    createdAt: now,
    approvedAt: status === 'approved' ? (approvedAt || now) : null
  };

  updateDb((currentDb) => {
    currentDb.users[normalizedEmail] = user;
    return currentDb;
  });

  return publicUser(user);
}

async function createAdminRecord({ username, password }) {
  const normalizedEmail = `${String(username).toLowerCase()}@local`;
  const { hash, salt } = await hashPassword(password);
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
    passwordHash: hash,
    passwordSalt: salt,
    createdAt: now,
    approvedAt: now
  };
}

export async function ensureDefaultAdmin({
  username = 'Admin',
  password = 'Admin'
} = {}) {
  const db = readDb();
  const existingAdmin = Object.values(db.users).find(
    (user) => user?.role === 'admin' && user?.username === username
  );
  if (existingAdmin) {
    return publicUser(existingAdmin);
  }

  const admin = await createAdminRecord({ username, password });
  updateDb((currentDb) => {
    currentDb.users[admin.email] = admin;
    return currentDb;
  });

  return publicUser(admin);
}

export async function verifyAdminCredentials({ username, password }) {
  const db = readDb();
  const admin = Object.values(db.users).find(
    (user) => user?.role === 'admin' && user?.username === username
  );
  if (!admin) {
    return null;
  }

  const { hash } = await hashPassword(password, Buffer.from(admin.passwordSalt, 'base64'));
  if (hash !== admin.passwordHash) {
    return null;
  }

  return publicUser(admin);
}

export async function verifyUserCredentials({ email, password }) {
  const normalizedEmail = normalizeEmail(email);
  const db = readDb();
  const user = db.users[normalizedEmail];
  if (!user) {
    return null;
  }

  const { hash } = await hashPassword(password, Buffer.from(user.passwordSalt, 'base64'));
  if (hash !== user.passwordHash) {
    return null;
  }

  return publicUser(user);
}

export function listUsers() {
  const db = readDb();
  return Object.values(db.users)
    .filter((user) => user.role === 'user')
    .map(publicUser);
}

export function countPendingUsers() {
  const db = readDb();
  return Object.values(db.users).filter(
    (user) => user.role === 'user' && user.status === 'pending'
  ).length;
}

export function approveUserById(userId) {
  let approved = null;
  const now = new Date().toISOString();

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

export function deleteUserById(userId) {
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
