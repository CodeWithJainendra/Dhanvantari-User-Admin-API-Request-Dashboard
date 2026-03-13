import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { getDbPool } from './db/pool.js';

const dataDir = path.resolve(process.cwd(), 'data');
const auditFile = path.join(dataDir, 'audit-events.log');
const observabilityAuditFile = process.env.AUDIT_OBSERVABILITY_FILE
  ? path.resolve(process.cwd(), process.env.AUDIT_OBSERVABILITY_FILE)
  : null;
const auditWebhookUrl = process.env.AUDIT_WEBHOOK_URL || '';
const auditStdoutEnabled = String(process.env.AUDIT_STDOUT_ENABLED || 'false').toLowerCase() === 'true';
let previousHash = 'genesis';
let hashInitialized = false;
let auditQueue = Promise.resolve();

function isPostgresMode() {
  return String(process.env.DB_MODE || 'file').trim().toLowerCase() === 'postgres';
}

function appendAuditLine(line) {
  fs.mkdirSync(dataDir, { recursive: true });
  fs.appendFileSync(auditFile, `${line}\n`, 'utf8');
}

async function hydratePreviousHash() {
  if (hashInitialized) {
    return;
  }
  hashInitialized = true;

  if (isPostgresMode()) {
    try {
      const pool = await getDbPool();
      const result = await pool.query(
        'SELECT chain_hash FROM audit_events ORDER BY id DESC LIMIT 1'
      );
      const lastHash = result.rows[0]?.chain_hash || null;
      if (lastHash) {
        previousHash = String(lastHash);
      }
      return;
    } catch {
      // Fall through to file hydration.
    }
  }

  try {
    if (!fs.existsSync(auditFile)) {
      return;
    }
    const content = fs.readFileSync(auditFile, 'utf8').trim();
    if (!content) {
      return;
    }
    const lines = content.split('\n');
    const lastLine = lines[lines.length - 1];
    const parsed = JSON.parse(lastLine);
    if (parsed?.hash) {
      previousHash = String(parsed.hash);
    }
  } catch {
    // Ignore hydration errors; keep genesis.
  }
}

async function persistAuditRecord(payload, entryHash) {
  if (isPostgresMode()) {
    const pool = await getDbPool();
    await pool.query(
      `INSERT INTO audit_events (event_type, payload, chain_hash, previous_hash)
       VALUES ($1, $2::jsonb, $3, $4)`,
      [payload.type, JSON.stringify(payload), entryHash, previousHash]
    );
    return;
  }

  appendAuditLine(JSON.stringify({
    ...payload,
    hash: entryHash
  }));
}

function appendObservabilityLine(line) {
  if (!observabilityAuditFile) return;
  const dir = path.dirname(observabilityAuditFile);
  fs.mkdirSync(dir, { recursive: true });
  fs.appendFileSync(observabilityAuditFile, `${line}\n`, 'utf8');
}

async function pushWebhook(record) {
  if (!auditWebhookUrl) return;

  try {
    await fetch(auditWebhookUrl, {
      method: 'POST',
      signal: AbortSignal.timeout(3000),
      headers: {
        'content-type': 'application/json'
      },
      body: JSON.stringify(record)
    });
  } catch {
    // Non-fatal; auth path must stay resilient.
  }
}

export function logSecurityEvent(event, details = {}) {
  auditQueue = auditQueue.then(async () => {
    await hydratePreviousHash();

    const payload = {
      ts: new Date().toISOString(),
      type: 'security_event',
      event,
      ...details
    };
    const canonical = JSON.stringify(payload);
    const entryHash = crypto.createHash('sha256').update(`${previousHash}:${canonical}`).digest('hex');

    const record = {
      ...payload,
      hash: entryHash
    };

    await persistAuditRecord(payload, entryHash);
    previousHash = entryHash;
    if (auditStdoutEnabled) {
      console.log(JSON.stringify(record));
    }
    appendObservabilityLine(JSON.stringify(record));
    await pushWebhook(record);
  }).catch(() => {
    // Keep auth path non-blocking even if persistence fails.
  });
}
