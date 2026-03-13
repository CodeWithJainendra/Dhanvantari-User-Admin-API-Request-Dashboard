#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const TEMPLATE_ROOT = path.resolve(SCRIPT_DIR, '..');

const argv = process.argv.slice(2);
const flags = new Set(argv.filter((item) => item.startsWith('--')));
const values = argv.filter((item) => !item.startsWith('--'));

const showHelp = flags.has('--help') || flags.has('-h');
if (showHelp) {
  console.log([
    'Usage: doauth <target-directory> [--start] [--force] [--no-install]',
    '',
    'Options:',
    '  --start       Run interactive setup wizard and start full OAuth stack (opens Super Admin panel)',
    '  --force       Allow target directory if it already exists and is non-empty',
    '  --no-install  Skip npm install in server/client',
    '  --help        Show help'
  ].join('\n'));
  process.exit(0);
}

if (!values.length) {
  console.error('Target directory is required. Example: doauth my-oauth-app --start');
  process.exit(1);
}

const targetInput = values[0];
const targetDir = path.resolve(process.cwd(), targetInput);
const shouldStart = flags.has('--start');
const shouldForce = flags.has('--force');
const shouldInstall = !flags.has('--no-install');

const COPY_ALLOWLIST = [
  'README.md',
  '.gitignore',
  'start',
  'stop',
  'scripts',
  'client',
  'server',
  'data'
];

function fail(message) {
  console.error(message);
  process.exit(1);
}

function run(cmd, args, cwd) {
  const result = spawnSync(cmd, args, {
    cwd,
    stdio: 'inherit',
    env: process.env
  });
  if (result.status !== 0) {
    fail(`Command failed: ${cmd} ${args.join(' ')}`);
  }
}

function ensureTarget() {
  if (!fs.existsSync(targetDir)) {
    fs.mkdirSync(targetDir, { recursive: true });
    return;
  }

  const entries = fs.readdirSync(targetDir);
  if (entries.length > 0 && !shouldForce) {
    fail(`Target directory is not empty: ${targetDir}\nUse --force to continue.`);
  }
}

function shouldSkip(relPath, name, isDirectory) {
  if (name === '.git' || name === '.runtime' || name === 'node_modules' || name === 'dist') return true;
  if (name === '.env' && relPath.startsWith('server')) return true;
  if (name === 'app-db.json' && (relPath === 'data' || relPath === 'server/data')) return true;
  if (!isDirectory && (name.endsWith('.log') || name.endsWith('.pid'))) return true;
  return false;
}

function copyRecursive(source, destination, relPath = '') {
  const stats = fs.statSync(source);
  const baseName = path.basename(source);

  if (shouldSkip(relPath, baseName, stats.isDirectory())) {
    return;
  }

  if (stats.isDirectory()) {
    fs.mkdirSync(destination, { recursive: true });
    for (const entry of fs.readdirSync(source)) {
      copyRecursive(
        path.join(source, entry),
        path.join(destination, entry),
        relPath ? path.join(relPath, entry) : entry
      );
    }
    return;
  }

  fs.copyFileSync(source, destination);
}

function randomToken(length = 32) {
  return crypto.randomBytes(length).toString('base64url');
}

function randomPassword() {
  return `Adm!${crypto.randomBytes(12).toString('base64url')}9`;
}

function setEnvValue(content, key, value) {
  const safeValue = String(value).replace(/\n/g, '');
  const matcher = new RegExp(`^${key}=.*$`, 'm');
  if (matcher.test(content)) {
    return content.replace(matcher, `${key}=${safeValue}`);
  }
  return `${content.trimEnd()}\n${key}=${safeValue}\n`;
}

function writeServerEnv() {
  const envExamplePath = path.join(targetDir, 'server', '.env.example');
  const envPath = path.join(targetDir, 'server', '.env');
  const runtimeDir = path.join(targetDir, '.runtime');
  const encryptionKeysFile = path.join(runtimeDir, 'app-encryption.keys');

  if (!fs.existsSync(envExamplePath)) {
    fail(`Missing expected file: ${envExamplePath}`);
  }

  let envContent = fs.readFileSync(envExamplePath, 'utf8');
  const generatedAdminPassword = randomPassword();

  envContent = setEnvValue(envContent, 'COOKIE_SIGNING_SECRET', randomToken(48));
  envContent = setEnvValue(envContent, 'FACE_AUTH_CALLBACK_SECRET', randomToken(24));
  fs.mkdirSync(runtimeDir, { recursive: true });
  fs.writeFileSync(encryptionKeysFile, `local-v1:${crypto.randomBytes(32).toString('base64')}\n`, { mode: 0o600 });
  envContent = setEnvValue(envContent, 'APP_ENCRYPTION_KEYS_FILE', encryptionKeysFile);
  envContent = setEnvValue(envContent, 'ADMIN_DEFAULT_PASSWORD', generatedAdminPassword);
  envContent = setEnvValue(envContent, 'STRICT_SESSION_BINDING', 'true');
  envContent = setEnvValue(envContent, 'ALLOW_DEMO_LOGIN', 'false');

  fs.writeFileSync(envPath, envContent, 'utf8');

  const summaryPath = path.join(runtimeDir, 'bootstrap-summary.json');
  fs.writeFileSync(summaryPath, JSON.stringify({
    generatedAt: new Date().toISOString(),
    serverEnv: envPath,
    adminUsername: 'Admin'
  }, null, 2));

  return { summaryPath };
}

function printNextSteps(summary) {
  console.log('');
  console.log('OAuth app scaffold created successfully.');
  console.log(`Location: ${targetDir}`);
  console.log(`Admin username: Admin`);
  console.log(`Admin password: stored in ${path.join(targetDir, 'server', '.env')} as ADMIN_DEFAULT_PASSWORD`);
  console.log(`Credentials summary: ${summary.summaryPath}`);
  console.log('');

  if (!shouldStart) {
    console.log('Next command:');
    console.log(`  cd ${targetDir}`);
    console.log('  npm run setup:oauth');
  }
}

ensureTarget();
for (const entry of COPY_ALLOWLIST) {
  const source = path.join(TEMPLATE_ROOT, entry);
  if (!fs.existsSync(source)) {
    fail(`Template entry missing: ${source}`);
  }
  copyRecursive(source, path.join(targetDir, entry), entry);
}

const summary = writeServerEnv();

if (shouldInstall) {
  run('npm', ['install'], path.join(targetDir, 'server'));
  run('npm', ['install'], path.join(targetDir, 'client'));
}

printNextSteps(summary);

if (shouldStart) {
  run('npm', ['run', 'setup:oauth'], targetDir);
}
