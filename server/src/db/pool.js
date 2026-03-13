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
    const sslMode = String(process.env.DB_SSL_MODE || '').trim().toLowerCase();
    const sslRejectUnauthorized = String(process.env.DB_SSL_REJECT_UNAUTHORIZED || 'true').toLowerCase() !== 'false';
    const isProduction = String(process.env.NODE_ENV || '').trim().toLowerCase() === 'production';
    const shouldUseSsl = sslMode === 'require' || sslMode === 'verify-full' || (isProduction && sslMode !== 'disable');
    pool = new Pool({
      connectionString: process.env.DATABASE_URL,
      ...(shouldUseSsl
        ? {
          ssl: {
            rejectUnauthorized: sslRejectUnauthorized
          }
        }
        : {})
    });
  }

  return pool;
}

export async function postgresEnabled() {
  return Boolean(await getDbPool());
}
