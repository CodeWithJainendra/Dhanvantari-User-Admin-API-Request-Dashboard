#!/usr/bin/env node
import { createServer } from 'node:net';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline/promises';
import process from 'node:process';

const ROOT_DIR = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const SERVER_ENV_FILE = path.join(ROOT_DIR, 'server', '.env');
const SERVER_ENV_EXAMPLE = path.join(ROOT_DIR, 'server', '.env.example');
const ENCRYPTION_KEYS_FILE = path.join(ROOT_DIR, '.runtime', 'app-encryption.keys');

function commandExists(command) {
  const result = spawnSync(command, ['--version'], { stdio: 'ignore', shell: false });
  return result.status === 0 || result.error?.code !== 'ENOENT';
}

function runCommand(cmd, args, options = {}) {
  return spawnSync(cmd, args, {
    cwd: ROOT_DIR,
    stdio: 'inherit',
    env: process.env,
    ...options
  });
}

function normalizeYesNo(input, fallback = true) {
  const value = String(input || '').trim().toLowerCase();
  if (!value) return fallback;
  if (value === 'y' || value === 'yes') return true;
  if (value === 'n' || value === 'no') return false;
  return fallback;
}

function detectInstaller() {
  const platform = process.platform;
  if (platform === 'darwin' && commandExists('brew')) {
    return { cmd: 'brew', args: ['install'] };
  }
  if (platform === 'linux' && commandExists('apt-get')) {
    return { cmd: 'sudo', args: ['apt-get', 'install', '-y'] };
  }
  if (platform === 'win32' && commandExists('choco')) {
    return { cmd: 'choco', args: ['install', '-y'] };
  }
  return null;
}

function packageForCommand(command) {
  const platform = process.platform;
  if (platform === 'darwin') {
    if (command === 'node' || command === 'npm') return 'node';
    if (command === 'psql' || command === 'createdb') return 'postgresql@16';
    return command;
  }
  if (platform === 'linux') {
    if (command === 'node') return 'nodejs';
    if (command === 'npm') return 'npm';
    if (command === 'psql' || command === 'createdb') return 'postgresql-client';
    return command;
  }
  if (platform === 'win32') {
    if (command === 'node' || command === 'npm') return 'nodejs';
    if (command === 'psql' || command === 'createdb') return 'postgresql';
    return command;
  }
  return command;
}

async function findFreePort(startPort) {
  let port = Number(startPort);
  while (port < 65535) {
    // eslint-disable-next-line no-await-in-loop
    const available = await new Promise((resolve) => {
      const tester = createServer()
        .once('error', () => resolve(false))
        .once('listening', () => tester.close(() => resolve(true)))
        .listen(port, '127.0.0.1');
    });
    if (available) return port;
    port += 1;
  }
  throw new Error('No free port available');
}

function ensureEnvFile() {
  if (fs.existsSync(SERVER_ENV_FILE)) return;
  if (!fs.existsSync(SERVER_ENV_EXAMPLE)) {
    throw new Error(`Missing env template: ${SERVER_ENV_EXAMPLE}`);
  }
  fs.copyFileSync(SERVER_ENV_EXAMPLE, SERVER_ENV_FILE);
}

function setEnvValue(content, key, value) {
  const escaped = String(value ?? '').replace(/\r?\n/g, '').trim();
  const matcher = new RegExp(`^${key}=.*$`, 'm');
  if (matcher.test(content)) {
    return content.replace(matcher, `${key}=${escaped}`);
  }
  return `${content.trimEnd()}\n${key}=${escaped}\n`;
}

function updateServerEnv(updates) {
  ensureEnvFile();
  let envContent = fs.readFileSync(SERVER_ENV_FILE, 'utf8');
  for (const [key, value] of Object.entries(updates)) {
    if (value === undefined || value === null) continue;
    envContent = setEnvValue(envContent, key, value);
  }
  fs.writeFileSync(SERVER_ENV_FILE, envContent, 'utf8');
}

function parseDatabaseUrl(databaseUrl) {
  const parsed = new URL(databaseUrl);
  return {
    PGHOST: parsed.hostname || '127.0.0.1',
    PGPORT: parsed.port || '5432',
    PGUSER: decodeURIComponent(parsed.username || os.userInfo().username),
    PGDATABASE: decodeURIComponent(parsed.pathname.replace(/^\//, '') || 'doctorsapp_oauth')
  };
}

function openUrl(url) {
  if (process.platform === 'darwin') {
    runCommand('open', [url]);
    return;
  }
  if (process.platform === 'win32') {
    runCommand('cmd.exe', ['/c', 'start', '', url], { shell: true });
    return;
  }
  runCommand('xdg-open', [url]);
}

async function main() {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
  });

  try {
    console.log('\nOAuth Setup Wizard\n');
    const installer = detectInstaller();
    const required = ['node', 'npm', 'curl', 'lsof'];
    const missing = required.filter((item) => !commandExists(item));

    if (missing.length) {
      console.log(`Missing tools: ${missing.join(', ')}`);
      for (const item of missing) {
        const answer = await rl.question(`Install "${item}" now? (Y/N): `);
        const shouldInstall = normalizeYesNo(answer, true);
        if (!shouldInstall) {
          throw new Error(`Setup aborted. "${item}" is required.`);
        }
        if (!installer) {
          throw new Error(`No supported package manager found for auto install of "${item}".`);
        }
        const pkg = packageForCommand(item);
        console.log(`Installing ${pkg}...`);
        const result = runCommand(installer.cmd, [...installer.args, pkg]);
        if (result.status !== 0) {
          throw new Error(`Failed to install "${item}".`);
        }
      }
    }

    const serverPort = await findFreePort(4000);
    const clientPort = await findFreePort(5173);
    const defaultClientUrl = `http://127.0.0.1:${clientPort}`;

    const dbModeRaw = await rl.question('Choose DB mode [postgres/file/auto] (default: postgres): ');
    const dbMode = ['postgres', 'file', 'auto'].includes(dbModeRaw.trim().toLowerCase())
      ? dbModeRaw.trim().toLowerCase()
      : 'postgres';

    const dbUrlDefault = 'postgres://localhost:5432/doctorsapp_oauth';
    const dbUrlInput = dbMode === 'file'
      ? ''
      : await rl.question(`Database URL (default: ${dbUrlDefault}): `);
    const databaseUrl = (dbUrlInput || dbUrlDefault).trim();

    const redisInput = await rl.question('Redis URL (optional, press Enter to skip): ');
    const redisUrl = redisInput.trim();

    const clientUrlInput = await rl.question(`Client URL (default: ${defaultClientUrl}): `);
    const clientUrl = (clientUrlInput || defaultClientUrl).trim();

    const redirectsInput = await rl.question('Extra OAuth redirect URLs (comma separated, optional): ');
    const extraRedirects = redirectsInput
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean);
    const redirectUris = Array.from(new Set([
      clientUrl,
      `${clientUrl.replace(/\/+$/, '')}/callback`,
      ...extraRedirects
    ]));

    updateServerEnv({
      CLIENT_URL: clientUrl,
      OIDC_REDIRECT_URIS: redirectUris.join(','),
      REDIS_URL: redisUrl || '',
      DATABASE_URL: dbMode === 'file' ? '' : databaseUrl,
      APP_ENCRYPTION_KEYS_FILE: ENCRYPTION_KEYS_FILE,
      STRICT_SESSION_BINDING: 'true',
      OIDC_REQUIRE_DPOP_NONCE: 'true',
      OIDC_DYNAMIC_CLIENT_REGISTRATION_ENABLED: 'false'
    });

    const startNow = normalizeYesNo(await rl.question('Start OAuth stack now? (Y/N, default Y): '), true);
    if (!startNow) {
      console.log('\nSetup saved. Start later with: npm run setup:oauth:start\n');
      return;
    }

    const startEnv = {
      ...process.env,
      SERVER_LOCAL_PORT: String(serverPort),
      CLIENT_LOCAL_PORT: String(clientPort),
      LOCAL_DB_MODE: dbMode,
      AUTO_OPEN_LOGIN: 'false'
    };

    if (dbMode !== 'file') {
      try {
        const parsed = parseDatabaseUrl(databaseUrl);
        Object.assign(startEnv, parsed);
      } catch {
        console.warn('Warning: DATABASE_URL parse failed. Using default PGHOST/PGPORT/PGUSER/PGDATABASE.');
      }
    }

    console.log('\nStarting local OAuth stack...\n');
    const startResult = spawnSync('bash', ['./scripts/start-local-oauth-stack.sh'], {
      cwd: ROOT_DIR,
      stdio: 'inherit',
      env: startEnv
    });
    if (startResult.status !== 0) {
      throw new Error('OAuth stack start failed.');
    }

    const superAdminUrl = `${clientUrl.replace(/\/+$/, '')}/admin-login`;
    console.log(`\nSuper Admin panel: ${superAdminUrl}`);
    const openAnswer = await rl.question('Open Super Admin panel now? (Y/N, default Y): ');
    if (normalizeYesNo(openAnswer, true)) {
      openUrl(superAdminUrl);
    }

    console.log('\nSetup complete.');
  } finally {
    rl.close();
  }
}

main().catch((error) => {
  console.error(`\nSetup failed: ${error.message}`);
  process.exit(1);
});
