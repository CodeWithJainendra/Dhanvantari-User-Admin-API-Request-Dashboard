import crypto from 'node:crypto';
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';

const ENVELOPE_VERSION = 1;
const ENCRYPTION_AAD_BASE = 'doctorsapp:at-rest:v1';

function loadRawKeysConfig() {
  const direct = String(process.env.APP_ENCRYPTION_KEYS || '').trim();
  if (direct) {
    return direct;
  }

  const filePath = String(process.env.APP_ENCRYPTION_KEYS_FILE || '').trim();
  if (filePath) {
    try {
      const fileRaw = fs.readFileSync(filePath, 'utf8').trim();
      if (fileRaw) {
        return fileRaw;
      }
    } catch {
      // Ignore unreadable file and continue with other providers.
    }
  }

  const command = String(process.env.APP_ENCRYPTION_KEYS_CMD || '').trim();
  if (command) {
    try {
      const result = spawnSync(command, {
        shell: true,
        encoding: 'utf8',
        env: process.env
      });
      if (result.status === 0) {
        const output = String(result.stdout || '').trim();
        if (output) {
          return output;
        }
      }
    } catch {
      // Ignore command failures and continue with fallback.
    }
  }

  return '';
}

function parseKeyEntries() {
  const entries = [];
  const composite = loadRawKeysConfig();
  if (composite) {
    for (const token of composite.split(',')) {
      const item = String(token || '').trim();
      if (!item) continue;
      const separator = item.indexOf(':');
      if (separator <= 0) continue;
      const kid = item.slice(0, separator).trim();
      const keyB64 = item.slice(separator + 1).trim();
      if (!kid || !keyB64) continue;
      try {
        const key = Buffer.from(keyB64, 'base64');
        if (key.length === 32) {
          entries.push({ kid, key });
        }
      } catch {
        // Ignore malformed key entries.
      }
    }
  }

  if (!entries.length) {
    const legacy = String(process.env.APP_ENCRYPTION_KEY || '').trim();
    if (legacy) {
      try {
        const key = Buffer.from(legacy, 'base64');
        if (key.length === 32) {
          entries.push({ kid: 'v1', key });
        }
      } catch {
        // Ignore malformed legacy key.
      }
    }
  }

  return entries;
}

function getKeyring() {
  const parsed = parseKeyEntries();
  const byKid = new Map(parsed.map((item) => [item.kid, item.key]));
  const preferredKid = String(process.env.APP_ACTIVE_ENCRYPTION_KID || '').trim();
  const activeKid = preferredKid && byKid.has(preferredKid)
    ? preferredKid
    : (parsed[0]?.kid || null);
  const activeKey = activeKid ? byKid.get(activeKid) : null;
  return {
    entries: parsed,
    byKid,
    activeKid,
    activeKey
  };
}

function isEnvelope(value) {
  return Boolean(
    value &&
    typeof value === 'object' &&
    Number(value.v) === ENVELOPE_VERSION &&
    typeof value.kid === 'string' &&
    typeof value.iv === 'string' &&
    typeof value.ct === 'string' &&
    typeof value.tag === 'string'
  );
}

export function hasEncryptionKeyring() {
  return getKeyring().entries.length > 0;
}

export function encryptJsonValue(value, purpose = 'generic') {
  const keyring = getKeyring();
  if (!keyring.activeKey || !keyring.activeKid) {
    return value;
  }

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyring.activeKey, iv);
  cipher.setAAD(Buffer.from(`${ENCRYPTION_AAD_BASE}:${purpose}`, 'utf8'));
  const plaintext = Buffer.from(JSON.stringify(value), 'utf8');
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    v: ENVELOPE_VERSION,
    kid: keyring.activeKid,
    iv: iv.toString('base64'),
    ct: ciphertext.toString('base64'),
    tag: tag.toString('base64')
  };
}

export function decryptJsonValue(value, purpose = 'generic') {
  if (!isEnvelope(value)) {
    return value;
  }

  const keyring = getKeyring();
  const preferred = keyring.byKid.get(value.kid);
  const candidates = preferred
    ? [preferred, ...keyring.entries.filter((item) => item.kid !== value.kid).map((item) => item.key)]
    : keyring.entries.map((item) => item.key);
  if (!candidates.length) {
    throw new Error('Encrypted payload present but no APP_ENCRYPTION_KEY(S) are configured');
  }

  const iv = Buffer.from(value.iv, 'base64');
  const ct = Buffer.from(value.ct, 'base64');
  const tag = Buffer.from(value.tag, 'base64');

  for (const key of candidates) {
    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
      decipher.setAAD(Buffer.from(`${ENCRYPTION_AAD_BASE}:${purpose}`, 'utf8'));
      decipher.setAuthTag(tag);
      const plaintext = Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
      return JSON.parse(plaintext);
    } catch {
      // Try next key for rotation/backward compatibility.
    }
  }

  throw new Error('Failed to decrypt encrypted payload with configured APP_ENCRYPTION_KEY(S)');
}
