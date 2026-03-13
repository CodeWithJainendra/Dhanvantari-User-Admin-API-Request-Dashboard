import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import { Pool } from 'pg';
import { initialDb } from './stateShape.js';

const { DATABASE_URL } = process.env;

if (!DATABASE_URL) {
  console.error('DATABASE_URL is required for migrations');
  process.exit(1);
}

const migrationsDir = path.resolve(process.cwd(), 'src/db/migrations');
const files = fs.readdirSync(migrationsDir)
  .filter((name) => name.endsWith('.sql'))
  .sort();

function poolOptions() {
  const sslMode = String(process.env.DB_SSL_MODE || '').trim().toLowerCase();
  const sslRejectUnauthorized = String(process.env.DB_SSL_REJECT_UNAUTHORIZED || 'true').toLowerCase() !== 'false';
  const isProduction = String(process.env.NODE_ENV || '').trim().toLowerCase() === 'production';
  const shouldUseSsl = sslMode === 'require' || sslMode === 'verify-full' || (isProduction && sslMode !== 'disable');
  return {
    connectionString: DATABASE_URL,
    ...(shouldUseSsl
      ? {
        ssl: {
          rejectUnauthorized: sslRejectUnauthorized
        }
      }
      : {})
  };
}

const pool = new Pool(poolOptions());

async function run() {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    await client.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        id TEXT PRIMARY KEY,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);

    const appliedResult = await client.query('SELECT id FROM schema_migrations');
    const applied = new Set(appliedResult.rows.map((row) => row.id));

    for (const file of files) {
      if (applied.has(file)) {
        continue;
      }
      const sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
      await client.query(sql);
      await client.query('INSERT INTO schema_migrations (id) VALUES ($1)', [file]);
      console.log(`applied: ${file}`);
    }

    await client.query(
      `INSERT INTO app_state (id, state_json, version)
       VALUES (1, $1::jsonb, 0)
       ON CONFLICT (id) DO NOTHING`,
      [JSON.stringify(initialDb)]
    );

    await client.query('COMMIT');
    console.log('migrations complete');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

run()
  .then(async () => {
    await pool.end();
  })
  .catch(async (error) => {
    console.error(error);
    await pool.end();
    process.exit(1);
  });
