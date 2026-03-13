import crypto from 'node:crypto';
import { readDb, updateDb } from './localDb.js';
import { getDbPool } from './db/pool.js';
import { decryptJsonValue, encryptJsonValue } from './cryptoEnvelope.js';

const AUTH_CODE_TTL_MS = 60 * 1000;
const ACCESS_TOKEN_TTL_MS = 10 * 60 * 1000;
const REFRESH_TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const RETIRED_KEY_GRACE_MS = 24 * 60 * 60 * 1000;
const PAR_TTL_MS = 90 * 1000;
const CLIENT_SECRET_HASH_VERSION = 'argon2id-v1';
const CLIENT_SECRET_ARGON2_CONFIG = {
  parallelism: 1,
  tagLength: 32,
  memory: 64 * 1024,
  passes: 3
};

function isPostgresMode() {
  return String(process.env.DB_MODE || 'file').trim().toLowerCase() === 'postgres';
}

function hashSecret(secret) {
  return crypto.createHash('sha256').update(String(secret || '')).digest('base64url');
}

function argon2HashSecret(secret, nonce) {
  return new Promise((resolve, reject) => {
    crypto.argon2('argon2id', {
      message: Buffer.from(String(secret || ''), 'utf8'),
      nonce,
      ...CLIENT_SECRET_ARGON2_CONFIG
    }, (error, derivedKey) => {
      if (error) {
        reject(error);
        return;
      }
      resolve(derivedKey.toString('base64'));
    });
  });
}

async function createClientSecretHash(secret) {
  const nonce = crypto.randomBytes(16);
  const hash = await argon2HashSecret(secret, nonce);
  return `${CLIENT_SECRET_HASH_VERSION}$${nonce.toString('base64')}$${hash}`;
}

async function verifyClientSecretHash(storedHash, clientSecret) {
  const normalizedStoredHash = String(storedHash || '');
  const normalizedSecret = String(clientSecret || '');
  if (!normalizedStoredHash || !normalizedSecret) {
    return false;
  }

  if (normalizedStoredHash.startsWith(`${CLIENT_SECRET_HASH_VERSION}$`)) {
    const [, nonceB64, expectedHash] = normalizedStoredHash.split('$');
    if (!nonceB64 || !expectedHash) {
      return false;
    }
    const computed = await argon2HashSecret(normalizedSecret, Buffer.from(nonceB64, 'base64'));
    return computed === expectedHash;
  }

  // Backward compatibility for existing SHA-256 client_secret hashes.
  return hashSecret(normalizedSecret) === normalizedStoredHash;
}

function nowIso() {
  return new Date().toISOString();
}

function nowMs() {
  return Date.now();
}

function sanitizeUser(user) {
  return {
    sub: user.sub || user.id,
    id: user.id || user.sub,
    role: user.role || 'user',
    name: user.name || null,
    email: user.email || null,
    status: user.status || 'approved'
  };
}

function encryptSigningKeyForStorage(signingKey) {
  if (!signingKey || typeof signingKey !== 'object') {
    return signingKey;
  }
  if (!signingKey.privateJwk) {
    return signingKey;
  }
  return {
    ...signingKey,
    privateJwk: encryptJsonValue(signingKey.privateJwk, 'oidc-private-jwk')
  };
}

function decryptSigningKeyFromStorage(signingKey) {
  if (!signingKey || typeof signingKey !== 'object') {
    return signingKey;
  }
  if (!signingKey.privateJwk) {
    return signingKey;
  }
  return {
    ...signingKey,
    privateJwk: decryptJsonValue(signingKey.privateJwk, 'oidc-private-jwk')
  };
}

function consentKey(userSub, clientId) {
  return `${String(userSub || '').trim()}:${String(clientId || '').trim()}`;
}

function ensureSigningKeyDefaults(db) {
  if (!Array.isArray(db.oidcSigningKeys)) {
    db.oidcSigningKeys = [];
  }

  if (!db.oidcActiveSigningKid && db.oidcSigningKeys.length > 0) {
    const active = db.oidcSigningKeys.find((key) => key.status === 'active') || db.oidcSigningKeys[0];
    if (active) {
      db.oidcActiveSigningKid = active.kid;
    }
  }
}

function pruneExpiredRecords(db) {
  const now = nowMs();

  for (const [hash, record] of Object.entries(db.oidcAuthCodes || {})) {
    if (!record || record.expiresAt <= now || record.usedAt || record.revokedAt) {
      delete db.oidcAuthCodes[hash];
    }
  }

  for (const [requestUri, record] of Object.entries(db.oidcParRequests || {})) {
    if (!record || record.expiresAt <= now || record.usedAt) {
      delete db.oidcParRequests[requestUri];
    }
  }

  for (const [hash, record] of Object.entries(db.oidcAccessTokens || {})) {
    if (!record || record.expiresAt <= now || record.revokedAt) {
      delete db.oidcAccessTokens[hash];
    }
  }

  for (const [hash, record] of Object.entries(db.oidcRefreshTokens || {})) {
    if (!record || record.expiresAt <= now || record.revokedAt) {
      delete db.oidcRefreshTokens[hash];
    }
  }

  db.oidcSigningKeys = (db.oidcSigningKeys || []).filter((key) => {
    if (!key) return false;
    if (key.status !== 'retired') return true;
    const retireAt = Number(key.retireAt || 0);
    return !retireAt || retireAt > now;
  });
}

export async function upsertOidcClient({
  clientId,
  clientSecret = null,
  redirectUris = [],
  allowedScopes = ['openid', 'profile', 'email'],
  confidential = false
}) {
  const normalizedClientId = String(clientId || '').trim();
  if (!normalizedClientId) {
    throw new Error('clientId is required');
  }

  const record = {
    clientId: normalizedClientId,
    clientSecretHash: clientSecret ? await createClientSecretHash(clientSecret) : null,
    redirectUris: Array.from(new Set(
      redirectUris
        .map((uri) => String(uri || '').trim())
        .filter(Boolean)
    )),
    allowedScopes: Array.from(new Set(
      allowedScopes
        .map((scope) => String(scope || '').trim())
        .filter(Boolean)
    )),
    confidential: Boolean(confidential),
    updatedAt: nowIso()
  };

  if (!isPostgresMode()) {
    updateDb((db) => {
      db.oidcClients[normalizedClientId] = record;
      return db;
    });
  } else {
    const pool = await getDbPool();
    await pool.query(
      `INSERT INTO oidc_clients (client_id, client_secret_hash, redirect_uris, allowed_scopes, confidential, updated_at)
       VALUES ($1, $2, $3::jsonb, $4::jsonb, $5, $6::timestamptz)
       ON CONFLICT (client_id) DO UPDATE
       SET client_secret_hash = EXCLUDED.client_secret_hash,
           redirect_uris = EXCLUDED.redirect_uris,
           allowed_scopes = EXCLUDED.allowed_scopes,
           confidential = EXCLUDED.confidential,
           updated_at = EXCLUDED.updated_at`,
      [
        record.clientId,
        record.clientSecretHash,
        JSON.stringify(record.redirectUris),
        JSON.stringify(record.allowedScopes),
        record.confidential,
        record.updatedAt
      ]
    );
  }

  return {
    clientId: record.clientId,
    redirectUris: record.redirectUris,
    allowedScopes: record.allowedScopes,
    confidential: record.confidential
  };
}

export async function getOidcClient(clientId) {
  const normalizedClientId = String(clientId || '').trim();
  if (!normalizedClientId) return null;

  if (!isPostgresMode()) {
    const db = readDb();
    return db.oidcClients[normalizedClientId] || null;
  }

  const pool = await getDbPool();
  const result = await pool.query('SELECT * FROM oidc_clients WHERE client_id = $1 LIMIT 1', [normalizedClientId]);
  if (!result.rowCount) return null;
  const row = result.rows[0];
  return {
    clientId: row.client_id,
    clientSecretHash: row.client_secret_hash,
    redirectUris: Array.isArray(row.redirect_uris) ? row.redirect_uris : [],
    allowedScopes: Array.isArray(row.allowed_scopes) ? row.allowed_scopes : [],
    confidential: Boolean(row.confidential),
    updatedAt: row.updated_at instanceof Date ? row.updated_at.toISOString() : row.updated_at
  };
}

export async function listOidcClients() {
  if (!isPostgresMode()) {
    const db = readDb();
    return Object.values(db.oidcClients || {}).map((client) => ({
      clientId: client.clientId,
      redirectUris: client.redirectUris || [],
      allowedScopes: client.allowedScopes || [],
      confidential: Boolean(client.confidential),
      updatedAt: client.updatedAt || null
    }));
  }

  const pool = await getDbPool();
  const result = await pool.query('SELECT * FROM oidc_clients ORDER BY updated_at DESC');
  return result.rows.map((row) => ({
    clientId: row.client_id,
    redirectUris: Array.isArray(row.redirect_uris) ? row.redirect_uris : [],
    allowedScopes: Array.isArray(row.allowed_scopes) ? row.allowed_scopes : [],
    confidential: Boolean(row.confidential),
    updatedAt: row.updated_at instanceof Date ? row.updated_at.toISOString() : row.updated_at
  }));
}

export async function rotateOidcClientSecret(clientId, newSecret) {
  const normalizedClientId = String(clientId || '').trim();
  if (!normalizedClientId || !newSecret) {
    throw new Error('clientId and newSecret are required');
  }

  const nextSecretHash = await createClientSecretHash(newSecret);
  if (!isPostgresMode()) {
    let updated = null;
    updateDb((db) => {
      const existing = db.oidcClients[normalizedClientId];
      if (!existing) return db;
      db.oidcClients[normalizedClientId] = {
        ...existing,
        clientSecretHash: nextSecretHash,
        confidential: true,
        updatedAt: nowIso()
      };
      updated = db.oidcClients[normalizedClientId];
      return db;
    });
    return updated
      ? {
        clientId: updated.clientId,
        redirectUris: updated.redirectUris || [],
        allowedScopes: updated.allowedScopes || [],
        confidential: Boolean(updated.confidential),
        updatedAt: updated.updatedAt || null
      }
      : null;
  }

  const pool = await getDbPool();
  const updatedAt = nowIso();
  const result = await pool.query(
    `UPDATE oidc_clients
     SET client_secret_hash = $2,
         confidential = TRUE,
         updated_at = $3::timestamptz
     WHERE client_id = $1
     RETURNING *`,
    [normalizedClientId, nextSecretHash, updatedAt]
  );
  if (!result.rowCount) return null;
  const row = result.rows[0];
  return {
    clientId: row.client_id,
    redirectUris: Array.isArray(row.redirect_uris) ? row.redirect_uris : [],
    allowedScopes: Array.isArray(row.allowed_scopes) ? row.allowed_scopes : [],
    confidential: Boolean(row.confidential),
    updatedAt: row.updated_at instanceof Date ? row.updated_at.toISOString() : row.updated_at
  };
}

export async function deleteOidcClient(clientId) {
  const normalizedClientId = String(clientId || '').trim();
  if (!isPostgresMode()) {
    let deleted = false;
    updateDb((db) => {
      if (db.oidcClients[normalizedClientId]) {
        delete db.oidcClients[normalizedClientId];
        deleted = true;
      }
      return db;
    });
    return deleted;
  }

  const pool = await getDbPool();
  const result = await pool.query('DELETE FROM oidc_clients WHERE client_id = $1', [normalizedClientId]);
  return result.rowCount > 0;
}

export async function verifyClientSecret(client, clientSecret) {
  if (!client?.confidential) {
    return true;
  }
  if (!client.clientSecretHash || !clientSecret) {
    return false;
  }
  return verifyClientSecretHash(client.clientSecretHash, clientSecret);
}

export async function hasOidcConsent({ userSub, clientId, requestedScopes = [] }) {
  if (!isPostgresMode()) {
    const db = readDb();
    const record = db.oidcConsents[consentKey(userSub, clientId)];
    if (!record) return false;
    const existing = new Set(Array.isArray(record.scopes) ? record.scopes : []);
    return requestedScopes.every((scope) => existing.has(scope));
  }

  const pool = await getDbPool();
  const key = consentKey(userSub, clientId);
  const result = await pool.query('SELECT scopes FROM oidc_consents WHERE consent_key = $1 LIMIT 1', [key]);
  if (!result.rowCount) return false;
  const existing = new Set(Array.isArray(result.rows[0].scopes) ? result.rows[0].scopes : []);
  return requestedScopes.every((scope) => existing.has(scope));
}

export async function saveOidcConsent({ userSub, clientId, scopes = [] }) {
  const key = consentKey(userSub, clientId);
  const normalizedScopes = Array.from(new Set(
    scopes.map((scope) => String(scope || '').trim()).filter(Boolean)
  ));
  if (!isPostgresMode()) {
    updateDb((db) => {
      db.oidcConsents[key] = {
        key,
        userSub,
        clientId,
        scopes: normalizedScopes,
        updatedAt: nowIso()
      };
      return db;
    });
    return true;
  }

  const pool = await getDbPool();
  const updatedAt = nowIso();
  await pool.query(
    `INSERT INTO oidc_consents (consent_key, user_sub, client_id, scopes, updated_at)
     VALUES ($1, $2, $3, $4::jsonb, $5::timestamptz)
     ON CONFLICT (consent_key) DO UPDATE
     SET scopes = EXCLUDED.scopes, updated_at = EXCLUDED.updated_at`,
    [key, userSub, clientId, JSON.stringify(normalizedScopes), updatedAt]
  );
  return true;
}

export async function clearOidcConsent({ userSub, clientId = null }) {
  const normalizedUserSub = String(userSub || '').trim();
  const normalizedClientId = clientId ? String(clientId).trim() : null;
  if (!normalizedUserSub) return 0;

  if (!isPostgresMode()) {
    let deletedCount = 0;
    updateDb((db) => {
      const entries = Object.entries(db.oidcConsents || {});
      for (const [key, record] of entries) {
        if (!record || String(record.userSub || '').trim() !== normalizedUserSub) {
          continue;
        }
        if (normalizedClientId && String(record.clientId || '').trim() !== normalizedClientId) {
          continue;
        }
        delete db.oidcConsents[key];
        deletedCount += 1;
      }
      return db;
    });
    return deletedCount;
  }

  const pool = await getDbPool();
  if (normalizedClientId) {
    const result = await pool.query(
      'DELETE FROM oidc_consents WHERE user_sub = $1 AND client_id = $2',
      [normalizedUserSub, normalizedClientId]
    );
    return result.rowCount || 0;
  }

  const result = await pool.query(
    'DELETE FROM oidc_consents WHERE user_sub = $1',
    [normalizedUserSub]
  );
  return result.rowCount || 0;
}

export async function createAuthorizationCode({
  code,
  user,
  clientId,
  redirectUri,
  scope,
  nonce,
  codeChallenge,
  codeChallengeMethod,
  authTime = Math.floor(Date.now() / 1000),
  amr = ['pwd'],
  acr = 'urn:doctorsapp:acr:pwd'
}) {
  const codeHash = hashSecret(code);
  const now = nowMs();
  const record = {
    codeHash,
    user: sanitizeUser(user),
    clientId,
    redirectUri,
    scope,
    nonce: nonce || null,
    codeChallenge,
    codeChallengeMethod,
    authTime,
    amr,
    acr,
    createdAt: now,
    expiresAt: now + AUTH_CODE_TTL_MS,
    usedAt: null,
    revokedAt: null
  };

  if (!isPostgresMode()) {
    updateDb((db) => {
      db.oidcAuthCodes[codeHash] = record;
      return db;
    });
  } else {
    const pool = await getDbPool();
    await pool.query(
      `INSERT INTO oidc_auth_codes (
        code_hash, user_json, client_id, redirect_uri, scope, nonce,
        code_challenge, code_challenge_method, auth_time, amr, acr,
        created_at_ms, expires_at_ms, used_at_ms, revoked_at_ms
      ) VALUES (
        $1, $2::jsonb, $3, $4, $5, $6,
        $7, $8, $9, $10::jsonb, $11,
        $12, $13, NULL, NULL
      )`,
      [
        record.codeHash,
        JSON.stringify(record.user),
        record.clientId,
        record.redirectUri,
        record.scope,
        record.nonce,
        record.codeChallenge,
        record.codeChallengeMethod,
        record.authTime,
        JSON.stringify(record.amr),
        record.acr,
        record.createdAt,
        record.expiresAt
      ]
    );
  }

  return {
    expiresAt: record.expiresAt
  };
}

export async function createPushedAuthorizationRequest({
  clientId,
  params
}) {
  const now = nowMs();
  const requestUri = `urn:ietf:params:oauth:request_uri:${crypto.randomUUID()}`;
  const record = {
    requestUri,
    clientId,
    params,
    createdAt: now,
    expiresAt: now + PAR_TTL_MS,
    usedAt: null
  };
  if (!isPostgresMode()) {
    updateDb((db) => {
      db.oidcParRequests[requestUri] = record;
      return db;
    });
  } else {
    const pool = await getDbPool();
    await pool.query(
      `INSERT INTO oidc_par_requests (
        request_uri, client_id, params_json, created_at_ms, expires_at_ms, used_at_ms
      ) VALUES ($1, $2, $3::jsonb, $4, $5, NULL)`,
      [requestUri, clientId, JSON.stringify(params), record.createdAt, record.expiresAt]
    );
  }
  return {
    requestUri,
    expiresIn: Math.floor(PAR_TTL_MS / 1000)
  };
}

export async function consumePushedAuthorizationRequest({ requestUri, clientId }) {
  if (!isPostgresMode()) {
    let result = null;
    const now = nowMs();
    updateDb((db) => {
      const record = db.oidcParRequests[requestUri];
      if (!record) return db;
      if (record.expiresAt <= now || record.usedAt || record.clientId !== clientId) {
        delete db.oidcParRequests[requestUri];
        return db;
      }
      record.usedAt = now;
      db.oidcParRequests[requestUri] = record;
      result = record;
      return db;
    });
    return result;
  }

  const pool = await getDbPool();
  const now = nowMs();
  const result = await pool.query(
    `UPDATE oidc_par_requests
     SET used_at_ms = $3
     WHERE request_uri = $1
       AND client_id = $2
       AND used_at_ms IS NULL
       AND expires_at_ms > $3
     RETURNING *`,
    [requestUri, clientId, now]
  );
  if (!result.rowCount) return null;
  const row = result.rows[0];
  return {
    requestUri: row.request_uri,
    clientId: row.client_id,
    params: row.params_json || {},
    createdAt: Number(row.created_at_ms),
    expiresAt: Number(row.expires_at_ms),
    usedAt: Number(row.used_at_ms)
  };
}

export async function consumeAuthorizationCode({ code, clientId, redirectUri }) {
  const codeHash = hashSecret(code);
  if (!isPostgresMode()) {
    let consumed = null;
    const now = nowMs();

    updateDb((db) => {
      const record = db.oidcAuthCodes[codeHash];
      if (!record) {
        return db;
      }
      if (record.expiresAt <= now || record.usedAt || record.revokedAt) {
        delete db.oidcAuthCodes[codeHash];
        return db;
      }
      if (record.clientId !== clientId || record.redirectUri !== redirectUri) {
        return db;
      }

      record.usedAt = now;
      db.oidcAuthCodes[codeHash] = record;
      consumed = record;
      return db;
    });
    return consumed;
  }

  const pool = await getDbPool();
  const now = nowMs();
  const result = await pool.query(
    `UPDATE oidc_auth_codes
     SET used_at_ms = $4
     WHERE code_hash = $1
       AND client_id = $2
       AND redirect_uri = $3
       AND used_at_ms IS NULL
       AND revoked_at_ms IS NULL
       AND expires_at_ms > $4
     RETURNING *`,
    [codeHash, clientId, redirectUri, now]
  );
  if (!result.rowCount) return null;
  const row = result.rows[0];
  return {
    codeHash: row.code_hash,
    user: row.user_json,
    clientId: row.client_id,
    redirectUri: row.redirect_uri,
    scope: row.scope,
    nonce: row.nonce,
    codeChallenge: row.code_challenge,
    codeChallengeMethod: row.code_challenge_method,
    authTime: Number(row.auth_time),
    amr: Array.isArray(row.amr) ? row.amr : ['pwd'],
    acr: row.acr,
    createdAt: Number(row.created_at_ms),
    expiresAt: Number(row.expires_at_ms),
    usedAt: Number(row.used_at_ms),
    revokedAt: row.revoked_at_ms ? Number(row.revoked_at_ms) : null
  };
}

export async function createAccessToken({
  token,
  user,
  clientId,
  scope,
  familyId = null,
  cnf = null
}) {
  const tokenHash = hashSecret(token);
  const now = nowMs();
  const record = {
    tokenHash,
    user: {
      ...sanitizeUser(user),
      ...(cnf && typeof cnf === 'object' ? { cnf } : {})
    },
    clientId,
    scope,
    familyId,
    createdAt: now,
    expiresAt: now + ACCESS_TOKEN_TTL_MS,
    revokedAt: null
  };

  if (!isPostgresMode()) {
    updateDb((db) => {
      db.oidcAccessTokens[tokenHash] = record;
      return db;
    });
  } else {
    const pool = await getDbPool();
    await pool.query(
      `INSERT INTO oidc_access_tokens (
        token_hash, user_json, client_id, scope, family_id, created_at_ms, expires_at_ms, revoked_at_ms
      ) VALUES ($1, $2::jsonb, $3, $4, $5, $6, $7, NULL)`,
      [record.tokenHash, JSON.stringify(record.user), record.clientId, record.scope, record.familyId, record.createdAt, record.expiresAt]
    );
  }

  return {
    expiresIn: Math.floor(ACCESS_TOKEN_TTL_MS / 1000),
    expiresAt: record.expiresAt
  };
}

export async function getAccessToken(token) {
  const tokenHash = hashSecret(token);
  if (!isPostgresMode()) {
    const db = readDb();
    const record = db.oidcAccessTokens[tokenHash];
    if (!record) return null;
    if (record.expiresAt <= nowMs() || record.revokedAt) {
      return null;
    }
    return record;
  }

  const pool = await getDbPool();
  const result = await pool.query(
    `SELECT * FROM oidc_access_tokens
     WHERE token_hash = $1
       AND expires_at_ms > $2
       AND revoked_at_ms IS NULL
     LIMIT 1`,
    [tokenHash, nowMs()]
  );
  if (!result.rowCount) return null;
  const row = result.rows[0];
  return {
    tokenHash: row.token_hash,
    user: row.user_json,
    clientId: row.client_id,
    scope: row.scope,
    familyId: row.family_id,
    createdAt: Number(row.created_at_ms),
    expiresAt: Number(row.expires_at_ms),
    revokedAt: row.revoked_at_ms ? Number(row.revoked_at_ms) : null
  };
}

export async function revokeAccessToken(token) {
  const tokenHash = hashSecret(token);
  if (!isPostgresMode()) {
    let revoked = false;
    updateDb((db) => {
      const record = db.oidcAccessTokens[tokenHash];
      if (!record) return db;
      record.revokedAt = nowMs();
      db.oidcAccessTokens[tokenHash] = record;
      revoked = true;
      return db;
    });
    return revoked;
  }

  const pool = await getDbPool();
  const result = await pool.query(
    'UPDATE oidc_access_tokens SET revoked_at_ms = $2 WHERE token_hash = $1 AND revoked_at_ms IS NULL',
    [tokenHash, nowMs()]
  );
  return result.rowCount > 0;
}

async function revokeTokenFamilyPg(pool, familyId) {
  const now = nowMs();
  await pool.query(
    'UPDATE oidc_refresh_tokens SET revoked_at_ms = $2 WHERE family_id = $1 AND revoked_at_ms IS NULL',
    [familyId, now]
  );
  await pool.query(
    'UPDATE oidc_access_tokens SET revoked_at_ms = $2 WHERE family_id = $1 AND revoked_at_ms IS NULL',
    [familyId, now]
  );
}

function revokeTokenFamilyFile(db, familyId) {
  const now = nowMs();
  for (const record of Object.values(db.oidcRefreshTokens || {})) {
    if (record?.familyId === familyId && !record.revokedAt) {
      record.revokedAt = now;
    }
  }
  for (const record of Object.values(db.oidcAccessTokens || {})) {
    if (record?.familyId === familyId && !record.revokedAt) {
      record.revokedAt = now;
    }
  }
}

export async function createRefreshToken({
  token,
  user,
  clientId,
  scope,
  cnf = null,
  familyId = crypto.randomUUID(),
  parentToken = null,
  authTime = Math.floor(Date.now() / 1000),
  amr = ['pwd'],
  acr = 'urn:doctorsapp:acr:pwd'
}) {
  const tokenHash = hashSecret(token);
  const parentTokenHash = parentToken ? hashSecret(parentToken) : null;
  const now = nowMs();
  const record = {
    tokenHash,
    user: {
      ...sanitizeUser(user),
      ...(cnf && typeof cnf === 'object' ? { cnf } : {})
    },
    clientId,
    scope,
    authTime,
    amr,
    acr,
    familyId,
    parentTokenHash,
    usedAt: null,
    rotatedToHash: null,
    compromisedAt: null,
    createdAt: now,
    expiresAt: now + REFRESH_TOKEN_TTL_MS,
    revokedAt: null
  };

  if (!isPostgresMode()) {
    updateDb((db) => {
      db.oidcRefreshTokens[tokenHash] = record;
      return db;
    });
  } else {
    const pool = await getDbPool();
    await pool.query(
      `INSERT INTO oidc_refresh_tokens (
        token_hash, user_json, client_id, scope, auth_time, amr, acr,
        family_id, parent_token_hash, used_at_ms, rotated_to_hash, compromised_at_ms,
        created_at_ms, expires_at_ms, revoked_at_ms
      ) VALUES (
        $1, $2::jsonb, $3, $4, $5, $6::jsonb, $7,
        $8, $9, NULL, NULL, NULL, $10, $11, NULL
      )`,
      [
        record.tokenHash,
        JSON.stringify(record.user),
        record.clientId,
        record.scope,
        record.authTime,
        JSON.stringify(record.amr),
        record.acr,
        record.familyId,
        record.parentTokenHash,
        record.createdAt,
        record.expiresAt
      ]
    );
  }

  return {
    familyId,
    expiresIn: Math.floor(REFRESH_TOKEN_TTL_MS / 1000),
    expiresAt: record.expiresAt
  };
}

export async function getRefreshToken(token) {
  const tokenHash = hashSecret(token);
  if (!isPostgresMode()) {
    const db = readDb();
    const record = db.oidcRefreshTokens[tokenHash];
    if (!record) return null;
    if (record.expiresAt <= nowMs() || record.revokedAt) {
      return null;
    }
    return record;
  }

  const pool = await getDbPool();
  const result = await pool.query(
    `SELECT * FROM oidc_refresh_tokens
     WHERE token_hash = $1
       AND expires_at_ms > $2
       AND revoked_at_ms IS NULL
     LIMIT 1`,
    [tokenHash, nowMs()]
  );
  if (!result.rowCount) return null;
  const row = result.rows[0];
  return {
    tokenHash: row.token_hash,
    user: row.user_json,
    clientId: row.client_id,
    scope: row.scope,
    authTime: Number(row.auth_time),
    amr: Array.isArray(row.amr) ? row.amr : ['pwd'],
    acr: row.acr,
    familyId: row.family_id,
    parentTokenHash: row.parent_token_hash,
    usedAt: row.used_at_ms ? Number(row.used_at_ms) : null,
    rotatedToHash: row.rotated_to_hash,
    compromisedAt: row.compromised_at_ms ? Number(row.compromised_at_ms) : null,
    createdAt: Number(row.created_at_ms),
    expiresAt: Number(row.expires_at_ms),
    revokedAt: row.revoked_at_ms ? Number(row.revoked_at_ms) : null
  };
}

export async function useRefreshToken({ token, clientId, nextToken = null }) {
  const tokenHash = hashSecret(token);
  const nextTokenHash = nextToken ? hashSecret(nextToken) : null;
  const now = nowMs();

  if (!isPostgresMode()) {
    let result = { record: null, reuseDetected: false };
    updateDb((db) => {
      const record = db.oidcRefreshTokens[tokenHash];
      if (!record) return db;

      if (record.clientId !== clientId || record.expiresAt <= now || record.revokedAt) {
        return db;
      }

      if (record.usedAt) {
        result = { record: null, reuseDetected: true };
        revokeTokenFamilyFile(db, record.familyId);
        return db;
      }

      record.usedAt = now;
      record.rotatedToHash = nextTokenHash;
      db.oidcRefreshTokens[tokenHash] = record;
      result = { record, reuseDetected: false };
      return db;
    });
    return result;
  }

  const pool = await getDbPool();
  const select = await pool.query(
    `SELECT * FROM oidc_refresh_tokens
     WHERE token_hash = $1
     LIMIT 1`,
    [tokenHash]
  );
  if (!select.rowCount) {
    return { record: null, reuseDetected: false };
  }
  const row = select.rows[0];

  const invalid = row.client_id !== clientId
    || Number(row.expires_at_ms) <= now
    || row.revoked_at_ms;
  if (invalid) {
    return { record: null, reuseDetected: false };
  }

  if (row.used_at_ms) {
    await revokeTokenFamilyPg(pool, row.family_id);
    return { record: null, reuseDetected: true };
  }

  const updated = await pool.query(
    `UPDATE oidc_refresh_tokens
     SET used_at_ms = $2, rotated_to_hash = $3
     WHERE token_hash = $1
       AND used_at_ms IS NULL
       AND revoked_at_ms IS NULL
     RETURNING *`,
    [tokenHash, now, nextTokenHash]
  );

  if (!updated.rowCount) {
    return { record: null, reuseDetected: true };
  }

  const used = updated.rows[0];
  return {
    record: {
      tokenHash: used.token_hash,
      user: used.user_json,
      clientId: used.client_id,
      scope: used.scope,
      authTime: Number(used.auth_time),
      amr: Array.isArray(used.amr) ? used.amr : ['pwd'],
      acr: used.acr,
      familyId: used.family_id,
      parentTokenHash: used.parent_token_hash,
      usedAt: Number(used.used_at_ms),
      rotatedToHash: used.rotated_to_hash,
      compromisedAt: used.compromised_at_ms ? Number(used.compromised_at_ms) : null,
      createdAt: Number(used.created_at_ms),
      expiresAt: Number(used.expires_at_ms),
      revokedAt: used.revoked_at_ms ? Number(used.revoked_at_ms) : null
    },
    reuseDetected: false
  };
}

export async function revokeRefreshToken(token) {
  const tokenHash = hashSecret(token);
  if (!isPostgresMode()) {
    let revoked = false;
    updateDb((db) => {
      const record = db.oidcRefreshTokens[tokenHash];
      if (!record) return db;
      record.revokedAt = nowMs();
      db.oidcRefreshTokens[tokenHash] = record;
      revoked = true;
      return db;
    });
    return revoked;
  }

  const pool = await getDbPool();
  const result = await pool.query(
    'UPDATE oidc_refresh_tokens SET revoked_at_ms = $2 WHERE token_hash = $1 AND revoked_at_ms IS NULL',
    [tokenHash, nowMs()]
  );
  return result.rowCount > 0;
}

export async function getOidcSigningKey() {
  if (!isPostgresMode()) {
    const db = readDb();
    ensureSigningKeyDefaults(db);
    if (!db.oidcSigningKeys.length || !db.oidcActiveSigningKid) {
      return null;
    }
    const stored = db.oidcSigningKeys.find((key) => key.kid === db.oidcActiveSigningKid) || null;
    return stored ? decryptSigningKeyFromStorage(stored) : null;
  }

  const pool = await getDbPool();
  const metaResult = await pool.query('SELECT active_signing_kid FROM oidc_meta WHERE id = 1');
  const activeKid = metaResult.rows[0]?.active_signing_kid || null;
  if (!activeKid) return null;
  const keyResult = await pool.query('SELECT * FROM oidc_signing_keys WHERE kid = $1 LIMIT 1', [activeKid]);
  if (!keyResult.rowCount) return null;
  const row = keyResult.rows[0];
  return decryptSigningKeyFromStorage({
    kid: row.kid,
    privateJwk: row.private_jwk,
    publicJwk: row.public_jwk,
    status: row.status,
    activatedAt: row.activated_at_ms ? Number(row.activated_at_ms) : null,
    retireAt: row.retire_at_ms ? Number(row.retire_at_ms) : null,
    createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : row.created_at
  });
}

export async function saveOidcSigningKey(signingKey) {
  const storedSigningKey = encryptSigningKeyForStorage(signingKey);
  if (!isPostgresMode()) {
    updateDb((db) => {
      ensureSigningKeyDefaults(db);
      const now = nowMs();
      db.oidcSigningKeys = db.oidcSigningKeys.map((key) => {
        if (key.kid === db.oidcActiveSigningKid) {
          return {
            ...key,
            status: 'retired',
            retireAt: now + RETIRED_KEY_GRACE_MS
          };
        }
        return key;
      });

      const withMeta = {
        ...storedSigningKey,
        status: 'active',
        activatedAt: now,
        retireAt: null
      };
      db.oidcSigningKeys = db.oidcSigningKeys.filter((key) => key.kid !== withMeta.kid);
      db.oidcSigningKeys.push(withMeta);
      db.oidcActiveSigningKid = withMeta.kid;
      return db;
    });
    return;
  }

  const pool = await getDbPool();
  const now = nowMs();
  await pool.query(
    `UPDATE oidc_signing_keys
     SET status = 'retired',
         retire_at_ms = $1
     WHERE kid = (SELECT active_signing_kid FROM oidc_meta WHERE id = 1)`,
    [now + RETIRED_KEY_GRACE_MS]
  );

  await pool.query(
    `INSERT INTO oidc_signing_keys (
      kid, private_jwk, public_jwk, status, activated_at_ms, retire_at_ms, created_at
    ) VALUES ($1, $2::jsonb, $3::jsonb, 'active', $4, NULL, $5::timestamptz)
    ON CONFLICT (kid) DO UPDATE
    SET private_jwk = EXCLUDED.private_jwk,
        public_jwk = EXCLUDED.public_jwk,
        status = EXCLUDED.status,
        activated_at_ms = EXCLUDED.activated_at_ms,
        retire_at_ms = NULL,
        created_at = EXCLUDED.created_at`,
    [storedSigningKey.kid, JSON.stringify(storedSigningKey.privateJwk), JSON.stringify(storedSigningKey.publicJwk), now, storedSigningKey.createdAt]
  );

  await pool.query('UPDATE oidc_meta SET active_signing_kid = $1 WHERE id = 1', [storedSigningKey.kid]);
}

export async function rotateOidcSigningKey(nextSigningKey) {
  await saveOidcSigningKey(nextSigningKey);
}

export async function getJwksKeys() {
  const now = nowMs();
  if (!isPostgresMode()) {
    const db = readDb();
    ensureSigningKeyDefaults(db);
    return (db.oidcSigningKeys || [])
      .filter((key) => {
        if (!key?.publicJwk) return false;
        if (key.status !== 'retired') return true;
        return !key.retireAt || key.retireAt > now;
      })
      .map((key) => key.publicJwk);
  }

  const pool = await getDbPool();
  const result = await pool.query(
    `SELECT public_jwk FROM oidc_signing_keys
     WHERE status <> 'retired' OR retire_at_ms IS NULL OR retire_at_ms > $1`,
    [now]
  );
  return result.rows.map((row) => row.public_jwk);
}

export async function introspectToken(token) {
  const tokenHash = hashSecret(token);
  if (!isPostgresMode()) {
    const db = readDb();

    const access = db.oidcAccessTokens[tokenHash];
    if (access && access.expiresAt > nowMs() && !access.revokedAt) {
      return {
        active: true,
        tokenType: 'access_token',
        sub: access.user.sub,
        client_id: access.clientId,
        scope: access.scope,
        exp: Math.floor(access.expiresAt / 1000),
        ...(access.user?.cnf ? { cnf: access.user.cnf } : {})
      };
    }

    const refresh = db.oidcRefreshTokens[tokenHash];
    if (refresh && refresh.expiresAt > nowMs() && !refresh.revokedAt) {
      return {
        active: true,
        tokenType: 'refresh_token',
        sub: refresh.user.sub,
        client_id: refresh.clientId,
        scope: refresh.scope,
        exp: Math.floor(refresh.expiresAt / 1000),
        ...(refresh.user?.cnf ? { cnf: refresh.user.cnf } : {})
      };
    }

    return { active: false };
  }

  const pool = await getDbPool();
  const now = nowMs();
  const access = await pool.query(
    `SELECT * FROM oidc_access_tokens
     WHERE token_hash = $1 AND expires_at_ms > $2 AND revoked_at_ms IS NULL
     LIMIT 1`,
    [tokenHash, now]
  );
  if (access.rowCount) {
    const row = access.rows[0];
    return {
      active: true,
      tokenType: 'access_token',
      sub: row.user_json?.sub || null,
      client_id: row.client_id,
      scope: row.scope,
      exp: Math.floor(Number(row.expires_at_ms) / 1000),
      ...(row.user_json?.cnf ? { cnf: row.user_json.cnf } : {})
    };
  }

  const refresh = await pool.query(
    `SELECT * FROM oidc_refresh_tokens
     WHERE token_hash = $1 AND expires_at_ms > $2 AND revoked_at_ms IS NULL
     LIMIT 1`,
    [tokenHash, now]
  );
  if (refresh.rowCount) {
    const row = refresh.rows[0];
    return {
      active: true,
      tokenType: 'refresh_token',
      sub: row.user_json?.sub || null,
      client_id: row.client_id,
      scope: row.scope,
      exp: Math.floor(Number(row.expires_at_ms) / 1000),
      ...(row.user_json?.cnf ? { cnf: row.user_json.cnf } : {})
    };
  }

  return { active: false };
}

setInterval(async () => {
  if (!isPostgresMode()) {
    updateDb((db) => {
      pruneExpiredRecords(db);
      return db;
    });
    return;
  }

  const pool = await getDbPool();
  const now = nowMs();
  try {
    await pool.query('DELETE FROM oidc_auth_codes WHERE expires_at_ms <= $1 OR used_at_ms IS NOT NULL OR revoked_at_ms IS NOT NULL', [now]);
    await pool.query('DELETE FROM oidc_par_requests WHERE expires_at_ms <= $1 OR used_at_ms IS NOT NULL', [now]);
    await pool.query('DELETE FROM oidc_access_tokens WHERE expires_at_ms <= $1 OR revoked_at_ms IS NOT NULL', [now]);
    await pool.query('DELETE FROM oidc_refresh_tokens WHERE expires_at_ms <= $1 OR revoked_at_ms IS NOT NULL', [now]);
    await pool.query(
      `DELETE FROM oidc_signing_keys
       WHERE status = 'retired'
         AND retire_at_ms IS NOT NULL
         AND retire_at_ms <= $1`,
      [now]
    );
  } catch {
    // Non-fatal background cleanup.
  }
}, 5 * 60 * 1000).unref();
