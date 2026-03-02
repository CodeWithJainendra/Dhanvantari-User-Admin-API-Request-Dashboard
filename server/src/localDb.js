import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { initialDb, normalizeDb } from './db/stateShape.js';

const dataDir = path.resolve(process.cwd(), 'data');
const dbFile = path.join(dataDir, 'app-db.json');
const dbMode = String(process.env.DB_MODE || 'file').trim().toLowerCase();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const pgBridgePath = path.join(__dirname, 'db', 'pgSyncBridge.js');

function ensureDbFile() {
  fs.mkdirSync(dataDir, { recursive: true });
  if (!fs.existsSync(dbFile)) {
    fs.writeFileSync(dbFile, JSON.stringify(initialDb, null, 2), 'utf8');
  }
}

function readDbFile() {
  ensureDbFile();
  const raw = fs.readFileSync(dbFile, 'utf8');
  let parsed = {};
  try {
    parsed = JSON.parse(raw || '{}');
  } catch {
    const backupPath = path.join(dataDir, `app-db.corrupt.${Date.now()}.json`);
    fs.copyFileSync(dbFile, backupPath);
    parsed = { ...initialDb };
    fs.writeFileSync(dbFile, JSON.stringify(parsed, null, 2), 'utf8');
  }
  return normalizeDb(parsed);
}

function writeDbFile(nextDb) {
  ensureDbFile();
  const payload = JSON.stringify(nextDb, null, 2);
  const dbTempFile = path.join(dataDir, `app-db.${process.pid}.${crypto.randomUUID()}.tmp.json`);
  fs.writeFileSync(dbTempFile, payload, 'utf8');
  fs.renameSync(dbTempFile, dbFile);
}

function runPgBridge(payload) {
  const result = spawnSync(process.execPath, [pgBridgePath], {
    input: JSON.stringify(payload),
    encoding: 'utf8',
    env: process.env,
    maxBuffer: 1024 * 1024 * 8
  });

  if (result.status !== 0) {
    const stderr = String(result.stderr || '').trim();
    throw new Error(`Postgres bridge failed: ${stderr || 'unknown error'}`);
  }

  const stdout = String(result.stdout || '').trim();
  if (!stdout) {
    throw new Error('Postgres bridge returned empty response');
  }

  const response = JSON.parse(stdout);
  if (!response.ok) {
    throw new Error(response.error || 'Postgres bridge returned failure');
  }

  return response;
}

function readDbPostgres() {
  const response = runPgBridge({ op: 'read' });
  return normalizeDb(response.state || initialDb);
}

function writeDbPostgres(nextDb) {
  const maxRetries = 6;
  for (let attempt = 0; attempt < maxRetries; attempt += 1) {
    const snapshot = runPgBridge({ op: 'read' });
    const writeResult = runPgBridge({
      op: 'write',
      expectedVersion: snapshot.version,
      state: normalizeDb(nextDb)
    });
    if (!writeResult.conflict) {
      return;
    }
  }

  throw new Error('Failed to write DB state to Postgres after retries');
}

function updateDbPostgres(updater) {
  const maxRetries = 6;
  for (let attempt = 0; attempt < maxRetries; attempt += 1) {
    const snapshot = runPgBridge({ op: 'read' });
    const current = normalizeDb(snapshot.state || initialDb);
    const next = normalizeDb((updater(current) || current));

    const writeResult = runPgBridge({
      op: 'write',
      expectedVersion: snapshot.version,
      state: next
    });

    if (!writeResult.conflict) {
      return next;
    }
  }

  throw new Error('Failed to update DB state in Postgres due to concurrent writes');
}

export function readDb() {
  if (dbMode === 'postgres') {
    return readDbPostgres();
  }
  return readDbFile();
}

export function writeDb(nextDb) {
  if (dbMode === 'postgres') {
    writeDbPostgres(nextDb);
    return;
  }
  writeDbFile(nextDb);
}

export function updateDb(updater) {
  if (dbMode === 'postgres') {
    return updateDbPostgres(updater);
  }

  const db = readDbFile();
  const nextDb = updater(db) || db;
  writeDbFile(nextDb);
  return nextDb;
}
