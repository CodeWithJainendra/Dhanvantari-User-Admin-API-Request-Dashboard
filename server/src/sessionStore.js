import crypto from 'node:crypto';
import { readDb, updateDb } from './localDb.js';
import { getDbPool } from './db/pool.js';

const SESSION_TTL_MS = 1000 * 60 * 60 * 8;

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

export async function createSession(data, meta = {}) {
  const id = crypto.randomBytes(32).toString('base64url');
  const record = createSessionRecord(data, meta);

  if (!isPostgresMode()) {
    updateDb((db) => {
      db.sessions[id] = record;
      return db;
    });
    return { id, csrfToken: record.csrfToken };
  }

  const pool = await getDbPool();
  await pool.query(
    `INSERT INTO sessions_auth (id, session_json, expires_at_ms)
     VALUES ($1, $2::jsonb, $3)`,
    [id, JSON.stringify(record), record.expiresAt]
  );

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

    return record;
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
  return record;
}

export async function saveSession(id, session) {
  if (!id || !session) {
    return;
  }

  if (!isPostgresMode()) {
    updateDb((db) => {
      db.sessions[id] = session;
      return db;
    });
    return;
  }

  const pool = await getDbPool();
  await pool.query(
    `UPDATE sessions_auth
     SET session_json = $2::jsonb, expires_at_ms = $3
     WHERE id = $1`,
    [id, JSON.stringify(session), Number(session.expiresAt || Date.now() + SESSION_TTL_MS)]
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
