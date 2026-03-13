import 'dotenv/config';
import { readDb, updateDb } from '../localDb.js';
import { getDbPool } from './pool.js';
import { decryptJsonValue, encryptJsonValue, hasEncryptionKeyring } from '../cryptoEnvelope.js';

const SESSION_SENSITIVE_KEYS = ['accessToken', 'refreshToken', 'idTokenClaims'];

function isPostgresMode() {
  return String(process.env.DB_MODE || 'file').trim().toLowerCase() === 'postgres';
}

function reencryptSessionRecord(record) {
  if (!record || typeof record !== 'object') {
    return { changed: false, next: record };
  }

  let changed = false;
  const next = { ...record };

  if (record.__enc_sensitive !== undefined) {
    const sensitive = decryptJsonValue(record.__enc_sensitive, 'session-sensitive');
    next.__enc_sensitive = encryptJsonValue(sensitive, 'session-sensitive');
    if (JSON.stringify(next.__enc_sensitive) !== JSON.stringify(record.__enc_sensitive)) {
      changed = true;
    }
    for (const key of SESSION_SENSITIVE_KEYS) {
      if (next[key] !== undefined) {
        delete next[key];
        changed = true;
      }
    }
    return { changed, next };
  }

  const sensitive = {};
  for (const key of SESSION_SENSITIVE_KEYS) {
    if (record[key] !== undefined) {
      sensitive[key] = record[key];
    }
  }
  if (!Object.keys(sensitive).length) {
    return { changed: false, next: record };
  }

  next.__enc_sensitive = encryptJsonValue(sensitive, 'session-sensitive');
  for (const key of SESSION_SENSITIVE_KEYS) {
    delete next[key];
  }
  return { changed: true, next };
}

function reencryptSigningKeyRecord(record) {
  if (!record || typeof record !== 'object' || record.privateJwk === undefined) {
    return { changed: false, next: record };
  }
  const privateJwk = decryptJsonValue(record.privateJwk, 'oidc-private-jwk');
  const encryptedPrivateJwk = encryptJsonValue(privateJwk, 'oidc-private-jwk');
  const changed = JSON.stringify(encryptedPrivateJwk) !== JSON.stringify(record.privateJwk);
  return {
    changed,
    next: {
      ...record,
      privateJwk: encryptedPrivateJwk
    }
  };
}

async function runFileMode({ dryRun }) {
  const db = readDb();
  const sessions = Object.entries(db.sessions || {});
  let sessionUpdated = 0;

  let nextSessions = db.sessions || {};
  for (const [id, record] of sessions) {
    const { changed, next } = reencryptSessionRecord(record);
    if (changed) {
      nextSessions = {
        ...nextSessions,
        [id]: next
      };
      sessionUpdated += 1;
    }
  }

  const signingKeys = Array.isArray(db.oidcSigningKeys) ? db.oidcSigningKeys : [];
  let signingKeyUpdated = 0;
  const nextSigningKeys = signingKeys.map((item) => {
    const { changed, next } = reencryptSigningKeyRecord(item);
    if (changed) {
      signingKeyUpdated += 1;
    }
    return next;
  });

  if (!dryRun && (sessionUpdated > 0 || signingKeyUpdated > 0)) {
    updateDb((current) => ({
      ...current,
      sessions: nextSessions,
      oidcSigningKeys: nextSigningKeys
    }));
  }

  return {
    mode: 'file',
    sessionsScanned: sessions.length,
    sessionsUpdated: sessionUpdated,
    signingKeysScanned: signingKeys.length,
    signingKeysUpdated: signingKeyUpdated
  };
}

async function runPostgresMode({ dryRun }) {
  const pool = await getDbPool();
  const sessionsResult = await pool.query('SELECT id, session_json FROM sessions_auth');
  let sessionsUpdated = 0;
  for (const row of sessionsResult.rows) {
    const current = row.session_json || {};
    const { changed, next } = reencryptSessionRecord(current);
    if (!changed) {
      continue;
    }
    sessionsUpdated += 1;
    if (!dryRun) {
      await pool.query(
        'UPDATE sessions_auth SET session_json = $2::jsonb WHERE id = $1',
        [row.id, JSON.stringify(next)]
      );
    }
  }

  const keysResult = await pool.query('SELECT kid, private_jwk FROM oidc_signing_keys');
  let signingKeysUpdated = 0;
  for (const row of keysResult.rows) {
    const current = row.private_jwk;
    const { changed, next } = reencryptSigningKeyRecord({ privateJwk: current });
    if (!changed) {
      continue;
    }
    signingKeysUpdated += 1;
    if (!dryRun) {
      await pool.query(
        'UPDATE oidc_signing_keys SET private_jwk = $2::jsonb WHERE kid = $1',
        [row.kid, JSON.stringify(next.privateJwk)]
      );
    }
  }

  return {
    mode: 'postgres',
    sessionsScanned: sessionsResult.rowCount || 0,
    sessionsUpdated,
    signingKeysScanned: keysResult.rowCount || 0,
    signingKeysUpdated
  };
}

async function main() {
  const args = new Set(process.argv.slice(2));
  const dryRun = args.has('--dry-run');
  if (!hasEncryptionKeyring()) {
    throw new Error('APP_ENCRYPTION_KEY or APP_ENCRYPTION_KEYS must be configured before re-encryption');
  }
  if (args.has('--strict-rotation')) {
    const activeKid = String(process.env.APP_ACTIVE_ENCRYPTION_KID || '').trim();
    const keyring = String(process.env.APP_ENCRYPTION_KEYS || '').trim();
    if (!activeKid || !keyring) {
      throw new Error('strict-rotation requires APP_ENCRYPTION_KEYS and APP_ACTIVE_ENCRYPTION_KID');
    }
  }

  const summary = isPostgresMode()
    ? await runPostgresMode({ dryRun })
    : await runFileMode({ dryRun });

  const out = {
    ts: new Date().toISOString(),
    dryRun,
    ...summary
  };

  console.log(JSON.stringify(out, null, 2));
}

main().catch((error) => {
  console.error(error.message || String(error));
  process.exit(1);
});
