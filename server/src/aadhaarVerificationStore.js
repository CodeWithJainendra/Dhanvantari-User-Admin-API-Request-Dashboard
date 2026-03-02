import crypto from 'node:crypto';
import { readDb, updateDb } from './localDb.js';

const defaultChallengeTtlMs = 5 * 60 * 1000;
const defaultVerificationTtlMs = 10 * 60 * 1000;

function nowIso() {
  return new Date().toISOString();
}

function hashValue(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function maskAadhaar(aadhaar) {
  const sanitized = String(aadhaar || '').replace(/\D/g, '');
  const last4 = sanitized.slice(-4);
  return {
    masked: `XXXXXXXX${last4}`,
    last4
  };
}

function challengeId() {
  return crypto.randomBytes(16).toString('hex');
}

function verificationToken() {
  return crypto.randomBytes(24).toString('hex');
}

function getChallengeRecord(id) {
  const db = readDb();
  return db.aadhaarOtpChallenges?.[id] || null;
}

export function createOtpChallenge({
  aadhaar,
  provider,
  providerTxnId = null,
  mobileMask = null,
  otp = null,
  challengeTtlMs = defaultChallengeTtlMs,
  maxAttempts = 5
}) {
  const { masked, last4 } = maskAadhaar(aadhaar);
  const id = challengeId();
  const createdAt = nowIso();
  const expiresAt = new Date(Date.now() + challengeTtlMs).toISOString();

  const record = {
    id,
    provider,
    providerTxnId,
    mobileMask,
    aadhaarHash: hashValue(aadhaar),
    aadhaarMasked: masked,
    aadhaarLast4: last4,
    otpHash: otp ? hashValue(otp) : null,
    createdAt,
    expiresAt,
    attemptCount: 0,
    maxAttempts,
    verifiedAt: null,
    verificationToken: null,
    verificationExpiresAt: null,
    consumedAt: null
  };

  updateDb((db) => {
    db.aadhaarOtpChallenges[id] = record;
    return db;
  });

  return {
    challengeId: id,
    expiresAt,
    maskedAadhaar: masked,
    aadhaarLast4: last4,
    mobileMask
  };
}

export function assertChallengeForVerification(id) {
  const record = getChallengeRecord(id);
  if (!record) {
    throw new Error('Invalid Aadhaar OTP challenge');
  }
  if (record.consumedAt) {
    throw new Error('Aadhaar verification already consumed');
  }
  if (record.verifiedAt) {
    throw new Error('Aadhaar OTP already verified');
  }
  if (Date.now() > new Date(record.expiresAt).getTime()) {
    throw new Error('Aadhaar OTP challenge expired');
  }
  if (record.attemptCount >= record.maxAttempts) {
    throw new Error('Too many OTP attempts. Please request a new OTP.');
  }
  return record;
}

export function incrementChallengeAttempt(id) {
  updateDb((db) => {
    const record = db.aadhaarOtpChallenges[id];
    if (!record) return db;
    record.attemptCount += 1;
    return db;
  });
}

export function verifyMockOtp(id, otp) {
  const record = assertChallengeForVerification(id);
  if (!record.otpHash) {
    throw new Error('OTP verification is not available for this challenge');
  }

  const otpHash = hashValue(otp);
  if (otpHash !== record.otpHash) {
    incrementChallengeAttempt(id);
    throw new Error('Invalid OTP');
  }
}

export function markChallengeVerified(id, verificationTtlMs = defaultVerificationTtlMs) {
  const token = verificationToken();
  const verifiedAt = nowIso();
  const verificationExpiresAt = new Date(Date.now() + verificationTtlMs).toISOString();

  let payload = null;
  updateDb((db) => {
    const record = db.aadhaarOtpChallenges[id];
    if (!record) return db;
    record.verifiedAt = verifiedAt;
    record.verificationToken = token;
    record.verificationExpiresAt = verificationExpiresAt;
    record.otpHash = null;
    record.attemptCount = Math.min(record.attemptCount, record.maxAttempts);

    db.aadhaarVerifications[token] = {
      token,
      challengeId: id,
      provider: record.provider,
      aadhaarMasked: record.aadhaarMasked,
      aadhaarLast4: record.aadhaarLast4,
      verifiedAt,
      expiresAt: verificationExpiresAt,
      consumedAt: null
    };

    payload = {
      token,
      verifiedAt,
      expiresAt: verificationExpiresAt,
      aadhaarMasked: record.aadhaarMasked,
      aadhaarLast4: record.aadhaarLast4,
      provider: record.provider
    };

    return db;
  });

  return payload;
}

export function consumeVerificationToken(token) {
  if (!token) {
    throw new Error('Aadhaar verification token is required');
  }

  let verification = null;
  let tokenWasConsumed = false;
  let tokenWasExpired = false;
  updateDb((db) => {
    const record = db.aadhaarVerifications[token];
    if (!record) {
      return db;
    }
    verification = { ...record };
    if (record.consumedAt) {
      tokenWasConsumed = true;
      return db;
    }
    if (Date.now() > new Date(record.expiresAt).getTime()) {
      tokenWasExpired = true;
      return db;
    }

    const consumedAt = nowIso();
    record.consumedAt = consumedAt;
    const challenge = db.aadhaarOtpChallenges[record.challengeId];
    if (challenge) {
      challenge.consumedAt = consumedAt;
    }
    verification = { ...record, consumedAt };
    return db;
  });

  if (!verification) {
    throw new Error('Invalid Aadhaar verification token');
  }
  if (tokenWasConsumed) {
    throw new Error('Aadhaar verification token already used');
  }
  if (tokenWasExpired) {
    throw new Error('Aadhaar verification token expired');
  }

  return verification;
}
