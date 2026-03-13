import fs from 'node:fs';
import path from 'node:path';
import { readDb, updateDb } from './localDb.js';

const defaultInfrastructureConfig = {
  databaseUrl: '',
  redisUrl: '',
  redirectUris: []
};

function normalizeString(value, maxLen = 2000) {
  return String(value || '').trim().slice(0, maxLen);
}

function normalizeRedirectUris(input) {
  const values = Array.isArray(input) ? input : [];
  const seen = new Set();
  const uris = [];
  for (const item of values) {
    const raw = normalizeString(item, 2048);
    if (!raw) continue;
    let parsed;
    try {
      parsed = new URL(raw);
    } catch {
      throw new Error(`Invalid redirect URI: ${raw}`);
    }
    if (!['http:', 'https:'].includes(parsed.protocol)) {
      throw new Error(`Unsupported redirect URI protocol: ${raw}`);
    }
    if (parsed.hash) {
      throw new Error(`redirect URI must not include fragments: ${raw}`);
    }
    const canonical = parsed.toString();
    if (!seen.has(canonical)) {
      seen.add(canonical);
      uris.push(canonical);
    }
  }
  return uris;
}

function validateDatabaseUrl(databaseUrl) {
  const value = normalizeString(databaseUrl, 2048);
  if (!value) return '';
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error('Invalid database URL');
  }
  if (!['postgres:', 'postgresql:'].includes(parsed.protocol)) {
    throw new Error('DATABASE_URL must use postgres:// or postgresql://');
  }
  if (!parsed.hostname) {
    throw new Error('DATABASE_URL host is required');
  }
  return value;
}

function validateRedisUrl(redisUrl) {
  const value = normalizeString(redisUrl, 2048);
  if (!value) return '';
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error('Invalid Redis URL');
  }
  if (!['redis:', 'rediss:'].includes(parsed.protocol)) {
    throw new Error('REDIS_URL must use redis:// or rediss://');
  }
  if (!parsed.hostname) {
    throw new Error('REDIS_URL host is required');
  }
  return value;
}

function sanitizeInfrastructureInput(input = {}) {
  return {
    databaseUrl: validateDatabaseUrl(input.databaseUrl),
    redisUrl: validateRedisUrl(input.redisUrl),
    redirectUris: normalizeRedirectUris(input.redirectUris || [])
  };
}

export function getInfrastructureConfig() {
  const db = readDb();
  const config = db.infrastructureConfig || {};
  return {
    ...defaultInfrastructureConfig,
    ...config
  };
}

export function saveInfrastructureConfig(input = {}) {
  const next = sanitizeInfrastructureInput(input);
  let saved = null;
  updateDb((db) => {
    db.infrastructureConfig = {
      ...defaultInfrastructureConfig,
      ...next,
      updatedAt: new Date().toISOString()
    };
    saved = db.infrastructureConfig;
    return db;
  });
  return saved;
}

export async function testPostgresConnection(databaseUrl) {
  const url = validateDatabaseUrl(databaseUrl);
  if (!url) {
    return { ok: false, message: 'DATABASE_URL is empty' };
  }

  try {
    const { Client } = await import('pg');
    const client = new Client({
      connectionString: url,
      statement_timeout: 5000,
      query_timeout: 5000,
      connectionTimeoutMillis: 5000
    });
    await client.connect();
    const result = await client.query('SELECT 1 as ok');
    await client.end();
    return {
      ok: true,
      message: result.rows?.[0]?.ok === 1 ? 'Postgres connection successful' : 'Postgres responded'
    };
  } catch (error) {
    return {
      ok: false,
      message: `Postgres connection failed: ${error.message || 'unknown error'}`
    };
  }
}

export async function testRedisConnection(redisUrl) {
  const url = validateRedisUrl(redisUrl);
  if (!url) {
    return { ok: false, message: 'REDIS_URL is empty' };
  }

  try {
    const { createClient } = await import('redis');
    const client = createClient({
      url,
      socket: {
        connectTimeout: 5000
      }
    });
    await client.connect();
    const pong = await client.ping();
    await client.quit();
    return {
      ok: String(pong || '').toUpperCase() === 'PONG',
      message: 'Redis connection successful'
    };
  } catch (error) {
    return {
      ok: false,
      message: `Redis connection failed: ${error.message || 'unknown error'}`
    };
  }
}

export function persistEnvConfig({ databaseUrl = '', redisUrl = '', redirectUris = [] } = {}) {
  const envPath = path.resolve(process.cwd(), '.env');
  if (!fs.existsSync(envPath)) {
    return { ok: false, message: `Env file not found at ${envPath}` };
  }

  const updates = {
    DATABASE_URL: databaseUrl || '',
    REDIS_URL: redisUrl || '',
    OIDC_REDIRECT_URIS: Array.isArray(redirectUris) ? redirectUris.join(',') : ''
  };

  let content = fs.readFileSync(envPath, 'utf8');
  for (const [key, value] of Object.entries(updates)) {
    const matcher = new RegExp(`^${key}=.*$`, 'm');
    const line = `${key}=${String(value ?? '').replace(/\r?\n/g, '').trim()}`;
    if (matcher.test(content)) {
      content = content.replace(matcher, line);
    } else {
      content = `${content.trimEnd()}\n${line}\n`;
    }
  }
  fs.writeFileSync(envPath, content, 'utf8');
  return { ok: true, message: 'Environment updated. Restart server to fully apply DB mode changes.' };
}
