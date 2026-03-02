import crypto from 'node:crypto';
import { readDb, updateDb } from './localDb.js';

const SESSION_TTL_MS = 1000 * 60 * 60 * 8;

function createSessionRecord(data, meta = {}) {
  const now = Date.now();
  return {
    ...data,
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

  updateDb((db) => {
    db.sessions[id] = record;
    return db;
  });

  return { id, csrfToken: record.csrfToken };
}

export async function getSession(id) {
  if (!id) return null;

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

export async function saveSession(id, session) {
  if (!id || !session) {
    return;
  }

  updateDb((db) => {
    db.sessions[id] = session;
    return db;
  });
}

export async function deleteSession(id) {
  if (!id) return;

  updateDb((db) => {
    delete db.sessions[id];
    return db;
  });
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

setInterval(() => {
  updateDb((db) => {
    pruneExpiredSessions(db.sessions);
    return db;
  });
}, 1000 * 60 * 5).unref();
