import fs from 'node:fs';
import path from 'node:path';

const dataDir = path.resolve(process.cwd(), 'data');
const dbFile = path.join(dataDir, 'app-db.json');

const initialDb = {
  users: {},
  sessions: {},
  settings: {},
  apiAccess: {},
  apiAccessRequests: {},
  aadhaarOtpChallenges: {},
  aadhaarVerifications: {},
  faceAuthSessions: {}
};

function ensureDbFile() {
  fs.mkdirSync(dataDir, { recursive: true });
  if (!fs.existsSync(dbFile)) {
    fs.writeFileSync(dbFile, JSON.stringify(initialDb, null, 2), 'utf8');
  }
}

export function readDb() {
  ensureDbFile();
  const raw = fs.readFileSync(dbFile, 'utf8');
  const parsed = JSON.parse(raw || '{}');
  return {
    users: parsed.users || {},
    sessions: parsed.sessions || {},
    settings: parsed.settings || {},
    apiAccess: parsed.apiAccess || {},
    apiAccessRequests: parsed.apiAccessRequests || {},
    aadhaarOtpChallenges: parsed.aadhaarOtpChallenges || {},
    aadhaarVerifications: parsed.aadhaarVerifications || {},
    faceAuthSessions: parsed.faceAuthSessions || {}
  };
}

export function writeDb(nextDb) {
  ensureDbFile();
  fs.writeFileSync(dbFile, JSON.stringify(nextDb, null, 2), 'utf8');
}

export function updateDb(updater) {
  const db = readDb();
  const nextDb = updater(db) || db;
  writeDb(nextDb);
  return nextDb;
}
