import crypto from 'node:crypto';
import { readDb, updateDb } from './localDb.js';
import { decryptJsonValue, encryptJsonValue } from './cryptoEnvelope.js';

const MFA_KEY_PREFIX = '__admin_mfa__';
const TOTP_STEP_SECONDS = 30;
const TOTP_DIGITS = 6;

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function mfaStorageKey(username) {
  return `${MFA_KEY_PREFIX}:${String(username || '').trim().toLowerCase()}`;
}

function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function base32Decode(input) {
  const normalized = String(input || '').toUpperCase().replace(/=+$/g, '').replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const char of normalized) {
    const idx = BASE32_ALPHABET.indexOf(char);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

function hotp(secretBuffer, counter) {
  const counterBuffer = Buffer.alloc(8);
  counterBuffer.writeBigUInt64BE(BigInt(counter), 0);
  const hmac = crypto.createHmac('sha1', secretBuffer).update(counterBuffer).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = (
    ((hmac[offset] & 0x7f) << 24)
    | ((hmac[offset + 1] & 0xff) << 16)
    | ((hmac[offset + 2] & 0xff) << 8)
    | (hmac[offset + 3] & 0xff)
  ) % (10 ** TOTP_DIGITS);
  return String(code).padStart(TOTP_DIGITS, '0');
}

function verifyTotp(secretBase32, token, window = 1) {
  const secret = base32Decode(secretBase32);
  if (!secret.length) return false;
  const normalizedToken = String(token || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(normalizedToken)) {
    return false;
  }
  const step = Math.floor(Date.now() / 1000 / TOTP_STEP_SECONDS);
  for (let offset = -window; offset <= window; offset += 1) {
    if (hotp(secret, step + offset) === normalizedToken) {
      return true;
    }
  }
  return false;
}

function buildOtpAuthUrl({ accountName, issuer, secretBase32 }) {
  const label = `${issuer}:${accountName}`;
  const params = new URLSearchParams({
    secret: secretBase32,
    issuer,
    algorithm: 'SHA1',
    digits: String(TOTP_DIGITS),
    period: String(TOTP_STEP_SECONDS)
  });
  return `otpauth://totp/${encodeURIComponent(label)}?${params.toString()}`;
}

function readRawMfaConfig(username) {
  const db = readDb();
  return db.settings?.[mfaStorageKey(username)] || null;
}

function decodeStoredConfig(raw) {
  if (!raw) return null;
  const secret = raw.secretEnc ? decryptJsonValue(raw.secretEnc, 'admin-mfa-secret') : null;
  if (!secret || typeof secret !== 'string') {
    return null;
  }
  return {
    secretBase32: secret,
    setupPending: Boolean(raw.setupPending),
    createdAt: raw.createdAt || null,
    enabledAt: raw.enabledAt || null
  };
}

export function getAdminMfaConfig(username) {
  const raw = readRawMfaConfig(username);
  return decodeStoredConfig(raw);
}

export function ensureAdminMfaConfig({ username, accountName, issuer = 'DoctorsApp OAuth' }) {
  const existing = getAdminMfaConfig(username);
  if (existing) {
    return {
      ...existing,
      otpauthUrl: buildOtpAuthUrl({ accountName, issuer, secretBase32: existing.secretBase32 }),
      newlyCreated: false
    };
  }

  const secretBase32 = base32Encode(crypto.randomBytes(20));
  const record = {
    secretEnc: encryptJsonValue(secretBase32, 'admin-mfa-secret'),
    setupPending: true,
    createdAt: new Date().toISOString(),
    enabledAt: null
  };
  updateDb((db) => {
    db.settings = db.settings || {};
    db.settings[mfaStorageKey(username)] = record;
    return db;
  });

  return {
    secretBase32,
    setupPending: true,
    createdAt: record.createdAt,
    enabledAt: null,
    otpauthUrl: buildOtpAuthUrl({ accountName, issuer, secretBase32 }),
    newlyCreated: true
  };
}

export function verifyAndActivateAdminMfa({ username, token }) {
  const config = getAdminMfaConfig(username);
  if (!config) return { ok: false, reason: 'mfa_not_configured' };
  if (!verifyTotp(config.secretBase32, token, 1)) {
    return { ok: false, reason: 'invalid_totp' };
  }

  if (config.setupPending) {
    updateDb((db) => {
      const key = mfaStorageKey(username);
      const existing = db.settings?.[key];
      if (!existing) return db;
      db.settings[key] = {
        ...existing,
        setupPending: false,
        enabledAt: new Date().toISOString()
      };
      return db;
    });
  }

  return { ok: true };
}

