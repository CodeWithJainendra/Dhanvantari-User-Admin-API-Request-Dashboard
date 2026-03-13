import crypto from 'node:crypto';
import { readDb, updateDb } from './localDb.js';
import { getDbPool } from './db/pool.js';
import { decryptJsonValue, encryptJsonValue } from './cryptoEnvelope.js';

const SESSION_TTL_MS = 1000 * 60 * 60 * 8;
const MAX_CONCURRENT_SESSIONS_PER_USER = Math.max(1, Number(process.env.MAX_CONCURRENT_SESSIONS_PER_USER || 3));
const SESSION_SENSITIVE_KEYS = ['accessToken', 'refreshToken', 'idTokenClaims'];

function isPostgresMode() {
  return String(process.env.DB_MODE || 'file').trim().toLowerCase() === 'postgres';
}

function createSessionRecord(data, meta = {}) {
  const now = Date.now();
  return {
    ...data,
    authenticatedAt: data?.authenticatedAt || now,
    csrfToken: crypto.randomBytes(24).toString('base64url'),
    createdAt: now,
    updatedAt: now,
    lastSeenAt: now,
    lastIp: meta.ip || null,
    lastUserAgent: meta.userAgent || null,
    expiresAt: now + SESSION_TTL_MS
  };
}

function pruneExpiredSessions(sessions) {
  const now = Date.now();
  for (const [id, record] of Object.entries(sessions)) {
    if (!record || record.expiresAt < now) {
      delete sessions[id];
    }
  }
}

function sessionUserSub(record) {
  return record?.user?.sub ? String(record.user.sub) : null;
}

function sessionSortTs(record) {
  return Number(record?.lastSeenAt || record?.updatedAt || record?.createdAt || 0);
}

function encodeSessionForStorage(record) {
  if (!record || typeof record !== 'object') {
    return record;
  }
  const sensitive = {};
  for (const key of SESSION_SENSITIVE_KEYS) {
    if (record[key] !== undefined) {
      sensitive[key] = record[key];
    }
  }
  if (!Object.keys(sensitive).length) {
    return record;
  }
  return {
    ...record,
    __enc_sensitive: encryptJsonValue(sensitive, 'session-sensitive'),
    ...Object.fromEntries(SESSION_SENSITIVE_KEYS.map((key) => [key, undefined]))
  };
}

function decodeSessionFromStorage(record) {
  if (!record || typeof record !== 'object') {
    return record;
  }
  if (!record.__enc_sensitive) {
    return record;
  }
  const decrypted = decryptJsonValue(record.__enc_sensitive, 'session-sensitive');
  const merged = { ...record, ...(decrypted && typeof decrypted === 'object' ? decrypted : {}) };
  delete merged.__enc_sensitive;
  return merged;
}

async function enforceSessionLimitForUser({ userSub, keepSessionId = null }) {
  if (!userSub || MAX_CONCURRENT_SESSIONS_PER_USER < 1) {
    return;
  }

  if (!isPostgresMode()) {
    const db = readDb();
    const entries = Object.entries(db.sessions || {})
      .filter(([, record]) => sessionUserSub(record) === userSub && !record?.pendingOidc)
      .sort((a, b) => sessionSortTs(b[1]) - sessionSortTs(a[1]));

    const keep = new Set(entries.slice(0, MAX_CONCURRENT_SESSIONS_PER_USER).map(([id]) => id));
    if (keepSessionId) {
      keep.add(keepSessionId);
    }

    const staleIds = entries
      .map(([id]) => id)
      .filter((id) => !keep.has(id));

    if (staleIds.length === 0) {
      return;
    }

    updateDb((nextDb) => {
      for (const staleId of staleIds) {
        delete nextDb.sessions[staleId];
      }
      return nextDb;
    });
    return;
  }

  const pool = await getDbPool();
  const result = await pool.query(
    `SELECT id
     FROM sessions_auth
     WHERE session_json->'user'->>'sub' = $1
       AND COALESCE((session_json->>'pendingOidc')::boolean, false) = false
     ORDER BY COALESCE(
       NULLIF(session_json->>'lastSeenAt', '')::bigint,
       NULLIF(session_json->>'updatedAt', '')::bigint,
       NULLIF(session_json->>'createdAt', '')::bigint,
       0
     ) DESC`,
    [userSub]
  );

  const keep = new Set(result.rows.slice(0, MAX_CONCURRENT_SESSIONS_PER_USER).map((row) => row.id));
  if (keepSessionId) {
    keep.add(keepSessionId);
  }

  const staleIds = result.rows
    .map((row) => row.id)
    .filter((id) => !keep.has(id));

  if (staleIds.length > 0) {
    await pool.query('DELETE FROM sessions_auth WHERE id = ANY($1::text[])', [staleIds]);
  }
}

export async function createSession(data, meta = {}) {
  const id = crypto.randomBytes(32).toString('base64url');
  const record = createSessionRecord(data, meta);
  const persistedRecord = encodeSessionForStorage(record);
  const userSub = sessionUserSub(record);

  if (!isPostgresMode()) {
    updateDb((db) => {
      db.sessions[id] = persistedRecord;
      return db;
    });
    if (userSub && !record.pendingOidc) {
      await enforceSessionLimitForUser({ userSub, keepSessionId: id });
    }
    return { id, csrfToken: record.csrfToken };
  }

  const pool = await getDbPool();
  await pool.query(
    `INSERT INTO sessions_auth (id, session_json, expires_at_ms)
     VALUES ($1, $2::jsonb, $3)`,
    [id, JSON.stringify(persistedRecord), record.expiresAt]
  );
  if (userSub && !record.pendingOidc) {
    await enforceSessionLimitForUser({ userSub, keepSessionId: id });
  }

  return { id, csrfToken: record.csrfToken };
}

export async function getSession(id) {
  if (!id) return null;

  if (!isPostgresMode()) {
    const db = readDb();
    const record = db.sessions[id];
    if (!record) {
      return null;
    }

    if (record.expiresAt < Date.now()) {
      await deleteSession(id);
      return null;
    }

    return decodeSessionFromStorage(record);
  }

  const pool = await getDbPool();
  const result = await pool.query(
    'SELECT session_json, expires_at_ms FROM sessions_auth WHERE id = $1 LIMIT 1',
    [id]
  );
  if (!result.rowCount) {
    return null;
  }
  const record = result.rows[0].session_json || null;
  const expiresAt = Number(result.rows[0].expires_at_ms || 0);
  if (!record || expiresAt < Date.now()) {
    await deleteSession(id);
    return null;
  }
  return decodeSessionFromStorage(record);
}

export async function saveSession(id, session) {
  if (!id || !session) {
    return;
  }

  if (!isPostgresMode()) {
    const persistedSession = encodeSessionForStorage(session);
    updateDb((db) => {
      db.sessions[id] = persistedSession;
      return db;
    });
    return;
  }

  const pool = await getDbPool();
  const persistedSession = encodeSessionForStorage(session);
  await pool.query(
    `UPDATE sessions_auth
     SET session_json = $2::jsonb, expires_at_ms = $3
     WHERE id = $1`,
    [id, JSON.stringify(persistedSession), Number(session.expiresAt || Date.now() + SESSION_TTL_MS)]
  );
}

export async function deleteSession(id) {
  if (!id) return;

  if (!isPostgresMode()) {
    updateDb((db) => {
      delete db.sessions[id];
      return db;
    });
    return;
  }

  const pool = await getDbPool();
  await pool.query('DELETE FROM sessions_auth WHERE id = $1', [id]);
}

export async function touchSession(id, updates = {}) {
  const current = await getSession(id);
  if (!current) {
    return null;
  }

  const next = {
    ...current,
    ...updates,
    updatedAt: Date.now(),
    lastSeenAt: Date.now(),
    expiresAt: Date.now() + SESSION_TTL_MS
  };

  await saveSession(id, next);
  return next;
}

export function sessionMaxAgeMs() {
  return SESSION_TTL_MS;
}

setInterval(async () => {
  if (!isPostgresMode()) {
    updateDb((db) => {
      pruneExpiredSessions(db.sessions);
      return db;
    });
    return;
  }

  try {
    const pool = await getDbPool();
    await pool.query('DELETE FROM sessions_auth WHERE expires_at_ms < $1', [Date.now()]);
  } catch {
    // Non-fatal background cleanup.
  }
}, 1000 * 60 * 5).unref();
