let pool = null;

function isPostgresMode() {
  return String(process.env.DB_MODE || 'file').trim().toLowerCase() === 'postgres';
}

export async function getDbPool() {
  if (!isPostgresMode()) {
    return null;
  }

  if (!process.env.DATABASE_URL) {
    throw new Error('DATABASE_URL is required when DB_MODE=postgres');
  }

  if (!pool) {
    const { Pool } = await import('pg');
    pool = new Pool({
      connectionString: process.env.DATABASE_URL
    });
  }

  return pool;
}

export async function postgresEnabled() {
  return Boolean(await getDbPool());
}
