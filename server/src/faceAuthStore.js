import crypto from 'node:crypto';
import { readDb, updateDb } from './localDb.js';

function nowIso() {
  return new Date().toISOString();
}

function randomHex(size = 16) {
  return crypto.randomBytes(size).toString('hex');
}

export function createFaceAuthSession({
  signupPayload,
  expiresInMs = 5 * 60 * 1000
}) {
  const sessionId = randomHex(16);
  const webToken = randomHex(20);
  const createdAt = nowIso();
  const expiresAt = new Date(Date.now() + expiresInMs).toISOString();

  const record = {
    sessionId,
    webToken,
    status: 'pending',
    createdAt,
    expiresAt,
    updatedAt: createdAt,
    signupPayload,
    providerTxnId: null,
    result: null,
    exchangeCode: null,
    completedAt: null
  };

  updateDb((db) => {
    db.faceAuthSessions = db.faceAuthSessions || {};
    db.faceAuthSessions[sessionId] = record;
    return db;
  });

  return {
    sessionId,
    webToken,
    createdAt,
    expiresAt
  };
}

export function getFaceAuthSession(sessionId) {
  const db = readDb();
  return db.faceAuthSessions?.[sessionId] || null;
}

export function validateFaceAuthAccess({ sessionId, webToken }) {
  const record = getFaceAuthSession(sessionId);
  if (!record) {
    throw new Error('Face auth session not found');
  }
  if (record.webToken !== webToken) {
    throw new Error('Invalid face auth token');
  }
  if (Date.now() > new Date(record.expiresAt).getTime()) {
    throw new Error('Face auth session expired');
  }
  return record;
}

export function updateFaceAuthFromCallback({
  sessionId,
  providerTxnId = null,
  success,
  aadhaar = null,
  error = null
}) {
  let updated = null;
  updateDb((db) => {
    db.faceAuthSessions = db.faceAuthSessions || {};
    const record = db.faceAuthSessions[sessionId];
    if (!record) return db;

    if (Date.now() > new Date(record.expiresAt).getTime()) {
      record.status = 'expired';
      record.updatedAt = nowIso();
      updated = { ...record };
      return db;
    }

    record.providerTxnId = providerTxnId || record.providerTxnId || null;
    if (success) {
      record.status = 'completed';
      record.result = {
        aadhaar: aadhaar || null,
        verifiedAt: nowIso()
      };
      record.exchangeCode = randomHex(16);
    } else {
      record.status = 'failed';
      record.result = {
        error: error || 'Face authentication failed',
        verifiedAt: null
      };
      record.exchangeCode = null;
    }
    record.updatedAt = nowIso();
    updated = { ...record };
    return db;
  });

  return updated;
}

export function markFaceAuthSessionCompleted(sessionId) {
  updateDb((db) => {
    const record = db.faceAuthSessions?.[sessionId];
    if (!record) return db;
    record.completedAt = nowIso();
    record.updatedAt = nowIso();
    return db;
  });
}

