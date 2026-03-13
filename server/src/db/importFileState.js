import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Pool } from 'pg';
import { initialDb, normalizeDb } from './stateShape.js';

function parseArgs(argv) {
  const args = new Set(argv.slice(2));
  return {
    truncate: args.has('--truncate')
  };
}

function poolOptions(databaseUrl) {
  const sslMode = String(process.env.DB_SSL_MODE || '').trim().toLowerCase();
  const sslRejectUnauthorized = String(process.env.DB_SSL_REJECT_UNAUTHORIZED || 'true').toLowerCase() !== 'false';
  const isProduction = String(process.env.NODE_ENV || '').trim().toLowerCase() === 'production';
  const shouldUseSsl = sslMode === 'require' || sslMode === 'verify-full' || (isProduction && sslMode !== 'disable');
  return {
    connectionString: databaseUrl,
    ...(shouldUseSsl
      ? {
        ssl: {
          rejectUnauthorized: sslRejectUnauthorized
        }
      }
      : {})
  };
}

function readFileState() {
  const defaultPath = path.resolve(process.cwd(), '../data/app-db.json');
  const sourcePath = process.env.DB_IMPORT_SOURCE || defaultPath;
  const raw = fs.readFileSync(sourcePath, 'utf8');
  const parsed = raw ? JSON.parse(raw) : {};
  return {
    sourcePath,
    state: normalizeDb(parsed)
  };
}

function safeIso(value) {
  if (!value) return new Date().toISOString();
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return new Date().toISOString();
  return date.toISOString();
}

async function truncateTables(client) {
  await client.query(`
    TRUNCATE TABLE
      users_auth,
      sessions_auth,
      oidc_clients,
      oidc_consents,
      oidc_auth_codes,
      oidc_par_requests,
      oidc_access_tokens,
      oidc_refresh_tokens,
      oidc_signing_keys,
      audit_events
    RESTART IDENTITY CASCADE
  `);
  await client.query('UPDATE oidc_meta SET active_signing_kid = NULL WHERE id = 1');
}

async function importUsers(client, usersMap = {}) {
  const users = Object.values(usersMap || {});
  for (const user of users) {
    const aadhaarJson = user.aadhaar ? JSON.stringify(user.aadhaar) : null;
    await client.query(
      `INSERT INTO users_auth (
        id, role, status, username, name, email, phone, city, aadhaar_json,
        password_hash, password_salt, password_nonce, password_algorithm,
        failed_login_count, locked_until_ms, created_at, approved_at
      ) VALUES (
        $1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb,
        $10, $11, $12, $13, $14, $15, $16::timestamptz, $17::timestamptz
      ) ON CONFLICT (email) DO UPDATE
      SET role = EXCLUDED.role,
          status = EXCLUDED.status,
          username = EXCLUDED.username,
          name = EXCLUDED.name,
          phone = EXCLUDED.phone,
          city = EXCLUDED.city,
          aadhaar_json = EXCLUDED.aadhaar_json,
          password_hash = EXCLUDED.password_hash,
          password_salt = EXCLUDED.password_salt,
          password_nonce = EXCLUDED.password_nonce,
          password_algorithm = EXCLUDED.password_algorithm,
          failed_login_count = EXCLUDED.failed_login_count,
          locked_until_ms = EXCLUDED.locked_until_ms,
          created_at = EXCLUDED.created_at,
          approved_at = EXCLUDED.approved_at`,
      [
        user.id,
        user.role,
        user.status || 'approved',
        user.username || null,
        user.name || '',
        user.email,
        user.phone || null,
        user.city || null,
        aadhaarJson,
        user.passwordHash || '',
        user.passwordSalt || null,
        user.passwordNonce || null,
        user.passwordAlgorithm || null,
        Number(user.failedLoginCount || 0),
        user.lockedUntil || null,
        safeIso(user.createdAt),
        user.approvedAt ? safeIso(user.approvedAt) : null
      ]
    );
  }
  return users.length;
}

async function importSessions(client, sessionsMap = {}) {
  const rows = Object.entries(sessionsMap || {});
  for (const [id, session] of rows) {
    await client.query(
      `INSERT INTO sessions_auth (id, session_json, expires_at_ms)
       VALUES ($1, $2::jsonb, $3)
       ON CONFLICT (id) DO UPDATE
       SET session_json = EXCLUDED.session_json,
           expires_at_ms = EXCLUDED.expires_at_ms`,
      [id, JSON.stringify(session || {}), Number(session?.expiresAt || 0)]
    );
  }
  return rows.length;
}

async function importOidcClients(client, clientsMap = {}) {
  const rows = Object.values(clientsMap || {});
  for (const item of rows) {
    await client.query(
      `INSERT INTO oidc_clients (client_id, client_secret_hash, redirect_uris, allowed_scopes, confidential, updated_at)
       VALUES ($1, $2, $3::jsonb, $4::jsonb, $5, $6::timestamptz)
       ON CONFLICT (client_id) DO UPDATE
       SET client_secret_hash = EXCLUDED.client_secret_hash,
           redirect_uris = EXCLUDED.redirect_uris,
           allowed_scopes = EXCLUDED.allowed_scopes,
           confidential = EXCLUDED.confidential,
           updated_at = EXCLUDED.updated_at`,
      [
        item.clientId,
        item.clientSecretHash || null,
        JSON.stringify(Array.isArray(item.redirectUris) ? item.redirectUris : []),
        JSON.stringify(Array.isArray(item.allowedScopes) ? item.allowedScopes : []),
        Boolean(item.confidential),
        safeIso(item.updatedAt)
      ]
    );
  }
  return rows.length;
}

async function importOidcConsents(client, consentsMap = {}) {
  const rows = Object.values(consentsMap || {});
  for (const item of rows) {
    await client.query(
      `INSERT INTO oidc_consents (consent_key, user_sub, client_id, scopes, updated_at)
       VALUES ($1, $2, $3, $4::jsonb, $5::timestamptz)
       ON CONFLICT (consent_key) DO UPDATE
       SET user_sub = EXCLUDED.user_sub,
           client_id = EXCLUDED.client_id,
           scopes = EXCLUDED.scopes,
           updated_at = EXCLUDED.updated_at`,
      [
        item.key,
        item.userSub,
        item.clientId,
        JSON.stringify(Array.isArray(item.scopes) ? item.scopes : []),
        safeIso(item.updatedAt)
      ]
    );
  }
  return rows.length;
}

async function importOidcAuthCodes(client, map = {}) {
  const rows = Object.values(map || {});
  for (const item of rows) {
    await client.query(
      `INSERT INTO oidc_auth_codes (
        code_hash, user_json, client_id, redirect_uri, scope, nonce,
        code_challenge, code_challenge_method, auth_time, amr, acr,
        created_at_ms, expires_at_ms, used_at_ms, revoked_at_ms
      ) VALUES (
        $1, $2::jsonb, $3, $4, $5, $6,
        $7, $8, $9, $10::jsonb, $11,
        $12, $13, $14, $15
      ) ON CONFLICT (code_hash) DO UPDATE
      SET user_json = EXCLUDED.user_json,
          client_id = EXCLUDED.client_id,
          redirect_uri = EXCLUDED.redirect_uri,
          scope = EXCLUDED.scope,
          nonce = EXCLUDED.nonce,
          code_challenge = EXCLUDED.code_challenge,
          code_challenge_method = EXCLUDED.code_challenge_method,
          auth_time = EXCLUDED.auth_time,
          amr = EXCLUDED.amr,
          acr = EXCLUDED.acr,
          created_at_ms = EXCLUDED.created_at_ms,
          expires_at_ms = EXCLUDED.expires_at_ms,
          used_at_ms = EXCLUDED.used_at_ms,
          revoked_at_ms = EXCLUDED.revoked_at_ms`,
      [
        item.codeHash,
        JSON.stringify(item.user || {}),
        item.clientId,
        item.redirectUri,
        item.scope || '',
        item.nonce || null,
        item.codeChallenge,
        item.codeChallengeMethod,
        Number(item.authTime || 0),
        JSON.stringify(Array.isArray(item.amr) ? item.amr : ['pwd']),
        item.acr || 'urn:doctorsapp:acr:pwd',
        Number(item.createdAt || 0),
        Number(item.expiresAt || 0),
        item.usedAt ? Number(item.usedAt) : null,
        item.revokedAt ? Number(item.revokedAt) : null
      ]
    );
  }
  return rows.length;
}

async function importOidcParRequests(client, map = {}) {
  const rows = Object.values(map || {});
  for (const item of rows) {
    await client.query(
      `INSERT INTO oidc_par_requests (request_uri, client_id, params_json, created_at_ms, expires_at_ms, used_at_ms)
       VALUES ($1, $2, $3::jsonb, $4, $5, $6)
       ON CONFLICT (request_uri) DO UPDATE
       SET client_id = EXCLUDED.client_id,
           params_json = EXCLUDED.params_json,
           created_at_ms = EXCLUDED.created_at_ms,
           expires_at_ms = EXCLUDED.expires_at_ms,
           used_at_ms = EXCLUDED.used_at_ms`,
      [
        item.requestUri,
        item.clientId,
        JSON.stringify(item.params || {}),
        Number(item.createdAt || 0),
        Number(item.expiresAt || 0),
        item.usedAt ? Number(item.usedAt) : null
      ]
    );
  }
  return rows.length;
}

async function importOidcAccessTokens(client, map = {}) {
  const rows = Object.values(map || {});
  for (const item of rows) {
    await client.query(
      `INSERT INTO oidc_access_tokens (
        token_hash, user_json, client_id, scope, family_id, created_at_ms, expires_at_ms, revoked_at_ms
      ) VALUES ($1, $2::jsonb, $3, $4, $5, $6, $7, $8)
      ON CONFLICT (token_hash) DO UPDATE
      SET user_json = EXCLUDED.user_json,
          client_id = EXCLUDED.client_id,
          scope = EXCLUDED.scope,
          family_id = EXCLUDED.family_id,
          created_at_ms = EXCLUDED.created_at_ms,
          expires_at_ms = EXCLUDED.expires_at_ms,
          revoked_at_ms = EXCLUDED.revoked_at_ms`,
      [
        item.tokenHash,
        JSON.stringify(item.user || {}),
        item.clientId,
        item.scope || '',
        item.familyId || null,
        Number(item.createdAt || 0),
        Number(item.expiresAt || 0),
        item.revokedAt ? Number(item.revokedAt) : null
      ]
    );
  }
  return rows.length;
}

async function importOidcRefreshTokens(client, map = {}) {
  const rows = Object.values(map || {});
  for (const item of rows) {
    await client.query(
      `INSERT INTO oidc_refresh_tokens (
        token_hash, user_json, client_id, scope, auth_time, amr, acr,
        family_id, parent_token_hash, used_at_ms, rotated_to_hash, compromised_at_ms,
        created_at_ms, expires_at_ms, revoked_at_ms
      ) VALUES (
        $1, $2::jsonb, $3, $4, $5, $6::jsonb, $7,
        $8, $9, $10, $11, $12, $13, $14, $15
      ) ON CONFLICT (token_hash) DO UPDATE
      SET user_json = EXCLUDED.user_json,
          client_id = EXCLUDED.client_id,
          scope = EXCLUDED.scope,
          auth_time = EXCLUDED.auth_time,
          amr = EXCLUDED.amr,
          acr = EXCLUDED.acr,
          family_id = EXCLUDED.family_id,
          parent_token_hash = EXCLUDED.parent_token_hash,
          used_at_ms = EXCLUDED.used_at_ms,
          rotated_to_hash = EXCLUDED.rotated_to_hash,
          compromised_at_ms = EXCLUDED.compromised_at_ms,
          created_at_ms = EXCLUDED.created_at_ms,
          expires_at_ms = EXCLUDED.expires_at_ms,
          revoked_at_ms = EXCLUDED.revoked_at_ms`,
      [
        item.tokenHash,
        JSON.stringify(item.user || {}),
        item.clientId,
        item.scope || '',
        Number(item.authTime || 0),
        JSON.stringify(Array.isArray(item.amr) ? item.amr : ['pwd']),
        item.acr || 'urn:doctorsapp:acr:pwd',
        item.familyId,
        item.parentTokenHash || null,
        item.usedAt ? Number(item.usedAt) : null,
        item.rotatedToHash || null,
        item.compromisedAt ? Number(item.compromisedAt) : null,
        Number(item.createdAt || 0),
        Number(item.expiresAt || 0),
        item.revokedAt ? Number(item.revokedAt) : null
      ]
    );
  }
  return rows.length;
}

async function importOidcSigningKeys(client, keys = [], activeKid = null) {
  for (const item of keys) {
    await client.query(
      `INSERT INTO oidc_signing_keys (
        kid, private_jwk, public_jwk, status, activated_at_ms, retire_at_ms, created_at
      ) VALUES ($1, $2::jsonb, $3::jsonb, $4, $5, $6, $7::timestamptz)
      ON CONFLICT (kid) DO UPDATE
      SET private_jwk = EXCLUDED.private_jwk,
          public_jwk = EXCLUDED.public_jwk,
          status = EXCLUDED.status,
          activated_at_ms = EXCLUDED.activated_at_ms,
          retire_at_ms = EXCLUDED.retire_at_ms,
          created_at = EXCLUDED.created_at`,
      [
        item.kid,
        JSON.stringify(item.privateJwk || {}),
        JSON.stringify(item.publicJwk || {}),
        item.status || (item.kid === activeKid ? 'active' : 'retired'),
        item.activatedAt ? Number(item.activatedAt) : null,
        item.retireAt ? Number(item.retireAt) : null,
        safeIso(item.createdAt)
      ]
    );
  }

  const active = activeKid || keys.find((item) => item.status === 'active')?.kid || null;
  await client.query('UPDATE oidc_meta SET active_signing_kid = $1 WHERE id = 1', [active]);
  return keys.length;
}

async function importLegacyAppState(client, state) {
  await client.query(
    `INSERT INTO app_state (id, state_json, version)
     VALUES (1, $1::jsonb, 1)
     ON CONFLICT (id) DO UPDATE
     SET state_json = EXCLUDED.state_json,
         version = app_state.version + 1,
         updated_at = NOW()`,
    [JSON.stringify(normalizeDb(state || initialDb))]
  );
}

async function run() {
  const { DATABASE_URL } = process.env;
  if (!DATABASE_URL) {
    throw new Error('DATABASE_URL is required');
  }

  const { truncate } = parseArgs(process.argv);
  const { sourcePath, state } = readFileState();

  const pool = new Pool(poolOptions(DATABASE_URL));
  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    if (truncate) {
      await truncateTables(client);
    }

    const importedUsers = await importUsers(client, state.users);
    const importedSessions = await importSessions(client, state.sessions);
    const importedClients = await importOidcClients(client, state.oidcClients);
    const importedConsents = await importOidcConsents(client, state.oidcConsents);
    const importedCodes = await importOidcAuthCodes(client, state.oidcAuthCodes);
    const importedPar = await importOidcParRequests(client, state.oidcParRequests);
    const importedAccess = await importOidcAccessTokens(client, state.oidcAccessTokens);
    const importedRefresh = await importOidcRefreshTokens(client, state.oidcRefreshTokens);
    const importedKeys = await importOidcSigningKeys(client, state.oidcSigningKeys, state.oidcActiveSigningKid);

    await importLegacyAppState(client, state);

    await client.query('COMMIT');

    console.log(`Imported state from ${sourcePath}`);
    console.log(`users=${importedUsers} sessions=${importedSessions} clients=${importedClients} consents=${importedConsents}`);
    console.log(`auth_codes=${importedCodes} par=${importedPar} access_tokens=${importedAccess} refresh_tokens=${importedRefresh} signing_keys=${importedKeys}`);
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
    await pool.end();
  }
}

run().catch((error) => {
  console.error(error);
  process.exit(1);
});
