import { stdin, stdout, stderr } from 'node:process';
import { Pool } from 'pg';
import { initialDb, normalizeDb } from './stateShape.js';

function readStdin() {
  return new Promise((resolve, reject) => {
    let data = '';
    stdin.setEncoding('utf8');
    stdin.on('data', (chunk) => {
      data += chunk;
    });
    stdin.on('end', () => resolve(data));
    stdin.on('error', reject);
  });
}

async function ensureSchema(client) {
  await client.query(`
    CREATE TABLE IF NOT EXISTS app_state (
      id SMALLINT PRIMARY KEY,
      state_json JSONB NOT NULL,
      version BIGINT NOT NULL DEFAULT 0,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      CHECK (id = 1)
    )
  `);

  await client.query(
    `INSERT INTO app_state (id, state_json, version)
     VALUES (1, $1::jsonb, 0)
     ON CONFLICT (id) DO NOTHING`,
    [JSON.stringify(initialDb)]
  );
}

async function readState(client) {
  await ensureSchema(client);
  const result = await client.query('SELECT state_json, version FROM app_state WHERE id = 1');
  const row = result.rows[0];
  return {
    state: normalizeDb(row?.state_json || initialDb),
    version: Number(row?.version || 0)
  };
}

async function writeState(client, expectedVersion, state) {
  await ensureSchema(client);
  await client.query('BEGIN');
  try {
    const locked = await client.query('SELECT version FROM app_state WHERE id = 1 FOR UPDATE');
    const currentVersion = Number(locked.rows[0]?.version || 0);

    if (currentVersion !== Number(expectedVersion)) {
      await client.query('ROLLBACK');
      return { conflict: true, version: currentVersion };
    }

    const normalized = normalizeDb(state || initialDb);
    const nextVersion = currentVersion + 1;
    await client.query(
      `UPDATE app_state
       SET state_json = $1::jsonb,
           version = $2,
           updated_at = NOW()
       WHERE id = 1`,
      [JSON.stringify(normalized), nextVersion]
    );
    await client.query('COMMIT');
    return {
      conflict: false,
      version: nextVersion,
      state: normalized
    };
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  }
}

async function main() {
  const raw = await readStdin();
  const payload = raw ? JSON.parse(raw) : {};
  const { DATABASE_URL } = process.env;

  if (!DATABASE_URL) {
    throw new Error('DATABASE_URL is required for DB_MODE=postgres');
  }

  const sslMode = String(process.env.DB_SSL_MODE || '').trim().toLowerCase();
  const sslRejectUnauthorized = String(process.env.DB_SSL_REJECT_UNAUTHORIZED || 'true').toLowerCase() !== 'false';
  const isProduction = String(process.env.NODE_ENV || '').trim().toLowerCase() === 'production';
  const shouldUseSsl = sslMode === 'require' || sslMode === 'verify-full' || (isProduction && sslMode !== 'disable');
  const pool = new Pool({
    connectionString: DATABASE_URL,
    ...(shouldUseSsl
      ? {
        ssl: {
          rejectUnauthorized: sslRejectUnauthorized
        }
      }
      : {})
  });
  const client = await pool.connect();

  try {
    let output = null;
    if (payload.op === 'read') {
      output = await readState(client);
    } else if (payload.op === 'write') {
      output = await writeState(client, payload.expectedVersion, payload.state);
    } else {
      throw new Error(`Unsupported op: ${payload.op || 'unknown'}`);
    }

    stdout.write(JSON.stringify({ ok: true, ...output }));
  } finally {
    client.release();
    await pool.end();
  }
}

main().catch((error) => {
  stderr.write(JSON.stringify({ ok: false, error: error.message }) + '\n');
  process.exit(1);
});
