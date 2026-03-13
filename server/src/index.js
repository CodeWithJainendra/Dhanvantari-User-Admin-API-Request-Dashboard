import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import crypto from 'node:crypto';
import QRCode from 'qrcode';
import {
  calculateJwkThumbprint,
  createLocalJWKSet,
  decodeProtectedHeader,
  jwtVerify
} from 'jose';
import {
  createPkcePair,
  randomToken,
  sealState,
  unsealState,
  exchangeAuthorizationCode,
  fetchUserInfo,
  verifyIdToken,
  refreshAccessToken,
  revokeToken
} from './oauth.js';
import {
  codeChallengeFromVerifier,
  ensureOidcSigningKey,
  exchangeAuthorizationCodeForTokens,
  exchangeRefreshToken,
  getJwksResponse,
  introspectTokenValue,
  issueAuthorizationCode,
  normalizeScope,
  parseScope,
  resolveUserInfo,
  revokeTokenByValue,
  rotateOidcSigningKeyNow,
  issueAuthorizationResponseJwt,
  oidcSignerUsesLocalKeys
} from './oidcProvider.js';
import {
  clearOidcConsent,
  consumePushedAuthorizationRequest,
  createPushedAuthorizationRequest,
  deleteOidcClient,
  getAccessToken,
  getOidcClient,
  hasOidcConsent,
  listOidcClients,
  rotateOidcClientSecret,
  saveOidcConsent,
  upsertOidcClient,
  verifyClientSecret
} from './oidcStore.js';
import {
  createSession,
  getSession,
  touchSession,
  deleteSession,
  sessionMaxAgeMs
} from './sessionStore.js';
import {
  createUser,
  verifyUserCredentialsDetailed,
  verifyAdminCredentialsDetailed,
  ensureDefaultAdmin,
  isEmailInUseAsync,
  listUsers,
  countPendingUsers,
  approveUserById,
  deleteUserById
} from './userStore.js';
import {
  createOtpChallenge,
  assertChallengeForVerification,
  verifyMockOtp,
  markChallengeVerified,
  consumeVerificationToken
} from './aadhaarVerificationStore.js';
import {
  getAadhaarOtpProvider,
  requestAadhaarOtp,
  verifyAadhaarOtp
} from './aadhaarProvider.js';
import {
  createFaceAuthSession,
  validateFaceAuthAccess,
  updateFaceAuthFromCallback,
  markFaceAuthSessionCompleted
} from './faceAuthStore.js';
import { getUserSettings, saveUserSettings } from './settingsStore.js';
import {
  getInfrastructureConfig,
  persistEnvConfig,
  saveInfrastructureConfig,
  testPostgresConnection,
  testRedisConnection
} from './infrastructureStore.js';
import {
  getCatalogForUser,
  getOpenApiSpecForUser,
  createAccessRequest,
  getUserAccessRequests,
  listAccessRequests,
  getPendingRequestCount,
  approveAccessRequest,
  rejectAccessRequest,
  listUserAccessProfiles,
  getUserAccessProfile,
  revokeUserApiAccess
} from './apiDocsStore.js';
import { logSecurityEvent } from './audit.js';
import { createDistributedCache } from './distributedCache.js';
import {
  ensureAdminMfaConfig,
  verifyAndActivateAdminMfa
} from './adminMfaStore.js';

const app = express();

const {
  PORT = 4000,
  HOST = '127.0.0.1',
  NODE_ENV = 'development',
  CLIENT_URL,
  OAUTH_CLIENT_ID,
  OAUTH_CLIENT_SECRET,
  OAUTH_REDIRECT_URI,
  OAUTH_AUTHORIZATION_ENDPOINT,
  OAUTH_TOKEN_ENDPOINT,
  OAUTH_USERINFO_ENDPOINT,
  OAUTH_SCOPE = 'openid profile email',
  OAUTH_ISSUER,
  OAUTH_JWKS_URI,
  OAUTH_AUDIENCE = OAUTH_CLIENT_ID,
  OAUTH_REVOCATION_ENDPOINT,
  OIDC_ISSUER,
  OIDC_CLIENT_ID,
  OIDC_CLIENT_SECRET,
  OIDC_REDIRECT_URIS = '',
  OIDC_ALLOWED_SCOPES = 'openid profile email',
  OIDC_CLIENT_CONFIDENTIAL = 'false',
  OIDC_CLIENT_ASSERTION_JWKS_JSON = '',
  OIDC_CLIENT_ASSERTION_PUBLIC_JWK = '',
  OIDC_SIGNING_KEY_ROTATE_INTERVAL_HOURS = '720',
  OIDC_ENABLE_JARM = 'true',
  OIDC_ENABLE_DPOP = 'true',
  OIDC_ENABLE_MTLS_BOUND = 'true',
  OIDC_REQUIRE_DPOP = 'true',
  OIDC_DISABLE_HEADER_MTLS = 'true',
  OIDC_REQUIRE_PRIVATE_KEY_JWT_FOR_CONFIDENTIAL = 'true',
  OIDC_REQUIRE_DPOP_NONCE = 'true',
  OIDC_DYNAMIC_CLIENT_REGISTRATION_ENABLED = 'false',
  OIDC_MTLS_THUMBPRINT_HEADER = 'x-client-cert-thumbprint',
  REQUIRE_MFA = 'false',
  REQUIRE_ADMIN_MFA = 'true',
  ADMIN_MFA_ISSUER = 'DoctorsApp OAuth',
  STRICT_SESSION_BINDING = 'true',
  ALLOW_DEMO_LOGIN = 'false',
  ADMIN_DEFAULT_USERNAME = 'Admin',
  ADMIN_DEFAULT_PASSWORD = 'Admin',
  COOKIE_SIGNING_SECRET,
  REQUIRE_AADHAAR_VERIFICATION_FOR_SIGNUP = 'true',
  REQUIRE_ADMIN_APPROVAL_FOR_SIGNUP = 'false',
  FACE_AUTH_ENABLED = 'true',
  FACE_AUTH_SESSION_TTL_MS = '300000',
  FACE_AUTH_APP_DEEPLINK_SCHEME = 'abhaface://auth',
  FACE_AUTH_CALLBACK_SECRET = ''
} = process.env;

if (!CLIENT_URL || !COOKIE_SIGNING_SECRET) {
  throw new Error('Missing required environment variables. Check server/.env.example');
}
if (COOKIE_SIGNING_SECRET.length < 32) {
  throw new Error('COOKIE_SIGNING_SECRET must be at least 32 characters');
}

const isProduction = NODE_ENV === 'production';
const requireMfa = REQUIRE_MFA === 'true';
const strictSessionBinding = STRICT_SESSION_BINDING === 'true';
const allowDemoLogin = ALLOW_DEMO_LOGIN === 'true';
const requireAadhaarVerificationForSignup = REQUIRE_AADHAAR_VERIFICATION_FOR_SIGNUP === 'true';
const requireAdminApprovalForSignup = REQUIRE_ADMIN_APPROVAL_FOR_SIGNUP === 'true';
const faceAuthEnabled = FACE_AUTH_ENABLED === 'true';
const faceAuthSessionTtlMs = Number(FACE_AUTH_SESSION_TTL_MS) || 300000;
const clientOrigin = new URL(CLIENT_URL).origin;
const allowedClientOrigins = new Set([clientOrigin]);
try {
  const clientUrlObj = new URL(CLIENT_URL);
  if (clientUrlObj.hostname === 'localhost') {
    allowedClientOrigins.add(`${clientUrlObj.protocol}//127.0.0.1${clientUrlObj.port ? `:${clientUrlObj.port}` : ''}`);
  } else if (clientUrlObj.hostname === '127.0.0.1') {
    allowedClientOrigins.add(`${clientUrlObj.protocol}//localhost${clientUrlObj.port ? `:${clientUrlObj.port}` : ''}`);
  }
} catch {
  // keep base client origin only
}
const oidcIssuer = OIDC_ISSUER || `http://localhost:${PORT}`;
const oidcDefaultClientId = OIDC_CLIENT_ID || 'doctorsapp-web';
const oidcDefaultClientSecret = OIDC_CLIENT_SECRET || null;
const oidcDefaultRedirectUris = OIDC_REDIRECT_URIS
  ? OIDC_REDIRECT_URIS.split(',').map((item) => item.trim()).filter(Boolean)
  : [CLIENT_URL];
const oidcDashboardCallbackPath = '/auth/oidc/callback';
const oidcDashboardTxCookieName = 'oidc_dashboard_tx';
const oauthUiLoginPath = '/_/oidc-auth';
const oauthUiConsentPath = '/_/oidc-consent';
const oidcDashboardCallbackUri = `${oidcIssuer}${oidcDashboardCallbackPath}`;
const oidcLoopbackDashboardCallbackUris = Array.from(new Set([
  `http://127.0.0.1:${PORT}${oidcDashboardCallbackPath}`,
  `http://localhost:${PORT}${oidcDashboardCallbackPath}`
]));
const oidcPopupCallbackUris = Array.from(new Set([
  `${oidcDashboardCallbackUri}?popup=1`,
  ...oidcLoopbackDashboardCallbackUris.map((uri) => `${uri}?popup=1`)
]));
const oidcSeedRedirectUris = Array.from(new Set([
  ...oidcDefaultRedirectUris,
  oidcDashboardCallbackUri,
  ...oidcLoopbackDashboardCallbackUris,
  ...oidcPopupCallbackUris
]));
const oidcDefaultAllowedScopes = OIDC_ALLOWED_SCOPES
  .split(/\s+/)
  .map((scope) => scope.trim())
  .filter(Boolean);
const oidcDefaultClientConfidential = OIDC_CLIENT_CONFIDENTIAL === 'true';
const oidcEnableJarm = OIDC_ENABLE_JARM === 'true';
const oidcEnableDpop = OIDC_ENABLE_DPOP === 'true';
const oidcEnableMtlsBound = OIDC_ENABLE_MTLS_BOUND === 'true';
const oidcRequireDpop = OIDC_REQUIRE_DPOP === 'true';
const oidcDisableHeaderMtls = OIDC_DISABLE_HEADER_MTLS === 'true';
const oidcRequirePrivateKeyJwtForConfidential = OIDC_REQUIRE_PRIVATE_KEY_JWT_FOR_CONFIDENTIAL === 'true';
const oidcRequireDpopNonce = OIDC_REQUIRE_DPOP_NONCE === 'true';
const oidcDynamicClientRegistrationEnabled = OIDC_DYNAMIC_CLIENT_REGISTRATION_ENABLED === 'true';
const oidcMtlsThumbprintHeader = String(OIDC_MTLS_THUMBPRINT_HEADER || 'x-client-cert-thumbprint').toLowerCase();
const oidcSigningKeyRotateIntervalMsRaw = Math.max(24, Number(OIDC_SIGNING_KEY_ROTATE_INTERVAL_HOURS) || 720) * 60 * 60 * 1000;
const oidcSigningKeyRotateIntervalMs = Math.min(oidcSigningKeyRotateIntervalMsRaw, 2_147_000_000);
const oauthEnabled = Boolean(
  OAUTH_CLIENT_ID &&
  OAUTH_REDIRECT_URI &&
  OAUTH_AUTHORIZATION_ENDPOINT &&
  OAUTH_TOKEN_ENDPOINT &&
  OAUTH_ISSUER &&
  OAUTH_JWKS_URI
);
const authCookieMaxAgeMs = 1000 * 60 * 10;
const distributedCache = createDistributedCache({ namespace: 'doctorsapp-oauth' });
const PRIVATE_KEY_JWT_ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
const requireAdminMfa = REQUIRE_ADMIN_MFA === 'true';
const adminMfaIssuer = String(ADMIN_MFA_ISSUER || 'DoctorsApp OAuth');

if (isProduction) {
  const requiredHttpsEndpoints = [CLIENT_URL, oidcIssuer];

  if (oauthEnabled) {
    requiredHttpsEndpoints.push(
      OAUTH_REDIRECT_URI,
      OAUTH_AUTHORIZATION_ENDPOINT,
      OAUTH_TOKEN_ENDPOINT,
      OAUTH_ISSUER,
      OAUTH_JWKS_URI
    );
    if (OAUTH_USERINFO_ENDPOINT) {
      requiredHttpsEndpoints.push(OAUTH_USERINFO_ENDPOINT);
    }
    if (OAUTH_REVOCATION_ENDPOINT) {
      requiredHttpsEndpoints.push(OAUTH_REVOCATION_ENDPOINT);
    }
  }

  for (const endpoint of requiredHttpsEndpoints) {
    const url = new URL(endpoint);
    if (url.protocol !== 'https:') {
      throw new Error(`In production, URLs must be HTTPS. Invalid: ${endpoint}`);
    }
  }

  if (ADMIN_DEFAULT_USERNAME === 'Admin' && ADMIN_DEFAULT_PASSWORD === 'Admin') {
    throw new Error('Default admin credentials are not allowed in production');
  }
  if (faceAuthEnabled && !FACE_AUTH_CALLBACK_SECRET) {
    throw new Error('FACE_AUTH_CALLBACK_SECRET is required in production when FACE_AUTH_ENABLED=true');
  }
}
if (!isProduction && ADMIN_DEFAULT_USERNAME === 'Admin' && ADMIN_DEFAULT_PASSWORD === 'Admin') {
  console.warn('[security] ADMIN_DEFAULT_PASSWORD is using development default. Change it before sharing this environment.');
}

await ensureDefaultAdmin({
  username: ADMIN_DEFAULT_USERNAME,
  password: ADMIN_DEFAULT_PASSWORD
});
await upsertOidcClient({
  clientId: oidcDefaultClientId,
  clientSecret: oidcDefaultClientSecret,
  redirectUris: oidcSeedRedirectUris,
  allowedScopes: oidcDefaultAllowedScopes,
  confidential: oidcDefaultClientConfidential
});
await ensureOidcSigningKey();
await distributedCache.init();
if (oidcSignerUsesLocalKeys()) {
  setInterval(async () => {
    try {
      await rotateOidcSigningKeyNow();
      logSecurityEvent('oidc_signing_key_rotated', {
        issuer: oidcIssuer
      });
    } catch (error) {
      logSecurityEvent('oidc_signing_key_rotation_failed', {
        issuer: oidcIssuer,
        error: error.message
      });
    }
  }, oidcSigningKeyRotateIntervalMs).unref();
}

app.disable('x-powered-by');
if (isProduction) {
  app.set('trust proxy', 1);
}

app.use(helmet({
  hsts: isProduction ? {
    maxAge: 31536000,
    includeSubDomains: true,
    preload: true
  } : false
}));
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: false, limit: '10kb' }));
app.use(cookieParser(COOKIE_SIGNING_SECRET));
app.use(cors({
  origin(origin, callback) {
    if (!origin) return callback(null, true);
    return callback(null, allowedClientOrigins.has(origin));
  },
  credentials: true,
  methods: ['GET', 'POST']
}));
app.use(rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false
}));
const authRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: 'Too many authentication requests. Try again in 15 minutes.'
});
const aadhaarOtpRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: 'Too many Aadhaar OTP requests. Please try again in 15 minutes.'
});
const loginComboWindowMs = Math.max(60_000, Number(process.env.LOGIN_COMBO_WINDOW_MS || 10 * 60 * 1000));
const loginComboMaxFailures = Math.max(3, Number(process.env.LOGIN_COMBO_MAX_FAILURES || 8));
const oauthRateLimitWindowMs = Math.max(60_000, Number(process.env.OAUTH_RATE_LIMIT_WINDOW_MS || 15 * 60 * 1000));
const oauthRateLimitMax = Math.max(30, Number(process.env.OAUTH_RATE_LIMIT_MAX || 300));

function loginComboCacheKey(scope, req, identifier) {
  const normalizedIdentifier = String(identifier || '').trim().toLowerCase();
  const normalizedIp = String(req.ip || '').trim();
  const token = `${scope}|${normalizedIp}|${normalizedIdentifier}`;
  return crypto.createHash('sha256').update(token).digest('hex');
}

async function readLoginComboState(key) {
  const raw = await distributedCache.get(`login_combo:${key}`);
  if (!raw) {
    return null;
  }
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

async function ensureLoginComboAllowed(scope, req, identifier) {
  const key = loginComboCacheKey(scope, req, identifier);
  const now = Date.now();
  const state = await readLoginComboState(key);
  if (!state || typeof state !== 'object') {
    return { allowed: true, retryAfterSec: 0 };
  }
  const lockUntil = Number(state.lockUntil || 0);
  if (lockUntil > now) {
    return {
      allowed: false,
      retryAfterSec: Math.max(1, Math.ceil((lockUntil - now) / 1000))
    };
  }
  return { allowed: true, retryAfterSec: 0 };
}

async function recordLoginComboFailure(scope, req, identifier) {
  const key = loginComboCacheKey(scope, req, identifier);
  const now = Date.now();
  const existing = await readLoginComboState(key);
  const windowStartedAt = existing?.windowStartedAt && (now - existing.windowStartedAt) < loginComboWindowMs
    ? existing.windowStartedAt
    : now;
  const failCount = (existing?.windowStartedAt === windowStartedAt ? Number(existing?.failCount || 0) : 0) + 1;

  const next = {
    failCount,
    windowStartedAt,
    updatedAt: now,
    lockUntil: failCount >= loginComboMaxFailures ? (now + loginComboWindowMs) : 0
  };
  await distributedCache.set(`login_combo:${key}`, JSON.stringify(next), loginComboWindowMs * 2);
}

async function clearLoginComboFailures(scope, req, identifier) {
  const key = loginComboCacheKey(scope, req, identifier);
  await distributedCache.del(`login_combo:${key}`);
}

async function oauthEndpointRateLimit(req, res, next) {
  try {
    const key = crypto
      .createHash('sha256')
      .update(`${req.path}|${req.ip || ''}`)
      .digest('hex');
    const count = await distributedCache.incrWithWindow(`oauth_rl:${key}`, oauthRateLimitWindowMs);
    if (count > oauthRateLimitMax) {
      return res.status(429).json({
        error: 'rate_limited',
        error_description: 'Too many OAuth endpoint requests'
      });
    }
    return next();
  } catch {
    return next();
  }
}

app.use((req, res, next) => {
  if (!isProduction) {
    return next();
  }

  const proto = req.get('x-forwarded-proto') || (req.secure ? 'https' : 'http');
  if (proto !== 'https') {
    return res.status(400).send('HTTPS required');
  }

  return next();
});

function cookieOptions(maxAge) {
  return {
    httpOnly: true,
    secure: isProduction,
    sameSite: 'lax',
    signed: true,
    maxAge,
    path: '/'
  };
}

function setSessionCookies(res, sessionId, csrfToken) {
  res.cookie('sid', sessionId, cookieOptions(sessionMaxAgeMs()));
  res.cookie('csrf_token', csrfToken, {
    httpOnly: false,
    secure: isProduction,
    sameSite: 'lax',
    maxAge: sessionMaxAgeMs(),
    path: '/'
  });
}

async function requireAuth(req, res, next) {
  try {
    const sessionId = req.signedCookies.sid;
    const session = await getSession(sessionId);

    if (!session) {
      return res.status(401).json({ error: 'Unauthorized' });
    }
    if (session.pendingOidc) {
      await deleteSession(sessionId);
      res.clearCookie('sid', cookieOptions(0));
      res.clearCookie('csrf_token', {
        httpOnly: false,
        secure: isProduction,
        sameSite: 'lax',
        path: '/'
      });
      return res.status(401).json({ error: 'OIDC login not completed' });
    }

    const requestIp = req.ip || null;
    const requestUa = req.get('user-agent') || null;

    const ipChanged = Boolean(session.lastIp && requestIp && session.lastIp !== requestIp);
    const uaChanged = Boolean(session.lastUserAgent && requestUa && session.lastUserAgent !== requestUa);

    if (ipChanged || uaChanged) {
      logSecurityEvent('session_fingerprint_changed', {
        sessionId,
        userSub: session.user?.sub || null,
        previousIp: session.lastIp,
        currentIp: requestIp,
        previousUserAgent: session.lastUserAgent,
        currentUserAgent: requestUa
      });

      if (strictSessionBinding) {
        await deleteSession(sessionId);
        return res.status(401).json({ error: 'Session validation failed' });
      }
    }

    const updatedSession = await touchSession(sessionId, {
      lastIp: requestIp,
      lastUserAgent: requestUa
    });

    req.session = updatedSession || session;
    req.sessionId = sessionId;
    return next();
  } catch (error) {
    return next(error);
  }
}

function requireRole(role) {
  return (req, res, next) => {
    if (req.session?.user?.role !== role) {
      return res.status(403).json({ error: 'Forbidden' });
    }
    return next();
  };
}

function requireCsrf(req, res, next) {
  const session = req.session;
  const csrfHeader = req.get('x-csrf-token');
  const csrfCookie = req.cookies.csrf_token;

  if (!csrfHeader || !csrfCookie || csrfHeader !== csrfCookie || csrfHeader !== session.csrfToken) {
    return res.status(403).send('CSRF validation failed');
  }

  return next();
}

function requireTrustedOrigin(req, res, next) {
  const origin = req.get('origin');
  const referer = req.get('referer');

  if (!origin && !referer) {
    return res.status(403).send('Origin or referer is required');
  }

  if (origin) {
    if (!allowedClientOrigins.has(origin)) {
      return res.status(403).send('Invalid origin');
    }
    return next();
  }

  let refererOrigin = '';
  try {
    refererOrigin = new URL(referer).origin;
  } catch {
    return res.status(403).send('Invalid referer');
  }
  if (!allowedClientOrigins.has(refererOrigin)) {
    return res.status(403).send('Invalid referer');
  }

  return next();
}

function noStore(_req, res, next) {
  res.setHeader('Cache-Control', 'no-store');
  return next();
}

function requireFaceCallbackAuth(req, res, next) {
  if (!FACE_AUTH_CALLBACK_SECRET) {
    return next();
  }
  const secret = req.get('x-face-callback-secret');
  if (secret !== FACE_AUTH_CALLBACK_SECRET) {
    return res.status(401).send('Invalid face callback secret');
  }
  return next();
}

app.get('/health', (_req, res) => {
  res.json({ status: 'ok' });
});

app.get('/', (_req, res) => {
  return res.status(200).json({
    message: 'OAuth backend is running',
    frontend: CLIENT_URL,
    health: '/health'
  });
});

function oauthErrorResponse({
  res,
  status = 400,
  error,
  description,
  redirectUri = null,
  state = null
}) {
  if (redirectUri) {
    const url = new URL(redirectUri);
    url.searchParams.set('error', error);
    if (description) {
      url.searchParams.set('error_description', description);
    }
    if (state) {
      url.searchParams.set('state', state);
    }
    return res.redirect(url.toString());
  }

  return res.status(status).json({
    error,
    error_description: description
  });
}

function htmlEscape(input) {
  return String(input || '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll('\'', '&#39;');
}

function renderPopupResultPage({
  source = 'doctorsapp-oidc-popup',
  ok,
  message = ''
}) {
  const payloadJson = JSON.stringify({
    source: String(source || 'doctorsapp-oidc-popup'),
    ok: Boolean(ok),
    message: String(message || '')
  }).replaceAll('<', '\\u003c');
  const targetOriginJson = JSON.stringify(clientOrigin);

  return `<!doctype html>
<html>
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Authentication</title>
    <style>
      :root { color-scheme: dark; }
      body {
        margin: 0;
        min-height: 100vh;
        display: grid;
        place-items: center;
        padding: 24px;
        font-family: "Segoe UI", -apple-system, BlinkMacSystemFont, Roboto, Arial, sans-serif;
        background: radial-gradient(1200px 500px at 10% -10%, #1d4ed8 0%, rgba(29, 78, 216, 0) 60%), #0b1224;
        color: #e2e8f0;
      }
      .card {
        width: min(460px, 100%);
        background: rgba(15, 23, 42, 0.86);
        border: 1px solid rgba(148, 163, 184, 0.35);
        border-radius: 18px;
        padding: 28px 24px;
        box-shadow: 0 20px 44px rgba(2, 6, 23, 0.45);
        text-align: center;
      }
      h1 { margin: 0 0 10px; font-size: 1.2rem; color: #f8fafc; }
      p { margin: 0; color: #cbd5e1; line-height: 1.45; }
      .ok { color: #86efac; }
      .err { color: #fca5a5; }
    </style>
  </head>
  <body>
    <main class="card">
      <h1 class="${Boolean(ok) ? 'ok' : 'err'}">${Boolean(ok) ? 'Login Successful' : 'Login Failed'}</h1>
      <p>${htmlEscape(Boolean(ok) ? 'Sign-in complete. Redirecting to dashboard...' : (message || 'Sign-in failed. You can close this window.'))}</p>
    </main>
    <script>
      (() => {
        const payload = ${payloadJson};
        try {
          if (window.opener && !window.opener.closed) {
            setTimeout(() => window.opener.postMessage(payload, ${targetOriginJson}), 900);
          }
        } catch {}
        setTimeout(() => window.close(), 1800);
      })();
    </script>
  </body>
</html>`;
}

function sendInlineScriptHtml(res, html, status = 200) {
  res.status(status);
  res.set('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'");
  return res.type('html').send(html);
}

const scopeDescriptions = {
  openid: 'Basic identity sign-in (required for OIDC).',
  profile: 'Your profile details (name, avatar, basic account info).',
  email: 'Your verified email address.',
  offline_access: 'Refresh access in background without asking you to login repeatedly.'
};

function parseClientCredentials(req) {
  const clientAssertionType = req.body?.client_assertion_type
    ? String(req.body.client_assertion_type)
    : null;
  const clientAssertion = req.body?.client_assertion
    ? String(req.body.client_assertion)
    : null;
  const authorization = req.get('authorization') || '';
  if (authorization.startsWith('Basic ')) {
    try {
      const decoded = Buffer.from(authorization.slice('Basic '.length), 'base64').toString('utf8');
      const separator = decoded.indexOf(':');
      if (separator > -1) {
        return {
          clientId: decoded.slice(0, separator),
          clientSecret: decoded.slice(separator + 1),
          clientAssertionType,
          clientAssertion
        };
      }
    } catch {
      return {
        clientId: null,
        clientSecret: null,
        clientAssertionType,
        clientAssertion
      };
    }
  }

  return {
    clientId: req.body?.client_id || null,
    clientSecret: req.body?.client_secret || null,
    clientAssertionType,
    clientAssertion
  };
}

async function authenticateOidcClient(req, {
  endpointPath,
  requireConfidential = false
}) {
  const {
    clientId,
    clientSecret,
    clientAssertionType,
    clientAssertion
  } = parseClientCredentials(req);
  if (!clientId) {
    return { ok: false, status: 401, error: 'invalid_client', description: 'client_id is required' };
  }

  const client = await getOidcClient(clientId);
  if (!client) {
    return { ok: false, status: 401, error: 'invalid_client', description: 'Client authentication failed' };
  }

  if (clientAssertionType || clientAssertion) {
    if (clientAssertionType !== PRIVATE_KEY_JWT_ASSERTION_TYPE) {
      return { ok: false, status: 401, error: 'invalid_client', description: 'Unsupported client_assertion_type' };
    }
    if (!clientAssertion) {
      return { ok: false, status: 401, error: 'invalid_client', description: 'client_assertion is required' };
    }
    const verified = await verifyPrivateKeyJwtAssertion({
      req,
      clientId,
      assertion: String(clientAssertion),
      endpointPath
    });
    if (!verified.ok) {
      return { ok: false, status: 401, error: 'invalid_client', description: verified.reason || 'Invalid client assertion' };
    }
    if (requireConfidential && !client.confidential) {
      return { ok: false, status: 401, error: 'invalid_client', description: 'Confidential client required' };
    }
    return { ok: true, client, clientId, method: 'private_key_jwt' };
  }

  if (!(await verifyClientSecret(client, clientSecret))) {
    return { ok: false, status: 401, error: 'invalid_client', description: 'Client authentication failed' };
  }
  if (client.confidential && oidcRequirePrivateKeyJwtForConfidential) {
    return {
      ok: false,
      status: 401,
      error: 'invalid_client',
      description: 'private_key_jwt is required for confidential clients'
    };
  }
  if (requireConfidential && !client.confidential) {
    return { ok: false, status: 401, error: 'invalid_client', description: 'Confidential client required' };
  }
  return { ok: true, client, clientId, method: client.confidential ? 'client_secret' : 'none' };
}

function parsePositiveInt(value) {
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed < 0) {
    return null;
  }
  return Math.floor(parsed);
}

function encodeQuery(params = {}) {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') {
      continue;
    }
    search.set(key, String(value));
  }
  return search.toString();
}

function base64UrlSha256(value) {
  return crypto.createHash('sha256').update(String(value || '')).digest('base64url');
}

function getRuntimeEndpointUrl(req, path) {
  return `${resolveRequestOrigin(req)}${path}`;
}

function getRuntimeDpopRequestUrl(req) {
  return `${resolveRequestOrigin(req)}${req.baseUrl || ''}${req.path}`;
}

function normalizeUri(input) {
  try {
    return new URL(String(input || '')).toString();
  } catch {
    return String(input || '');
  }
}

function alternateLoopbackCallbackUris(callbackUri) {
  let parsed;
  try {
    parsed = new URL(String(callbackUri || ''));
  } catch {
    return [];
  }
  if (!isLoopbackHost(parsed.hostname)) {
    return [];
  }
  const variants = [];
  if (parsed.hostname === 'localhost') {
    const next = new URL(parsed.toString());
    next.hostname = '127.0.0.1';
    variants.push(next.toString());
  } else if (parsed.hostname === '127.0.0.1') {
    const next = new URL(parsed.toString());
    next.hostname = 'localhost';
    variants.push(next.toString());
  }
  return variants;
}

function isLoopbackHost(hostname) {
  const normalized = String(hostname || '').toLowerCase();
  return normalized === 'localhost' || normalized === '127.0.0.1' || normalized === '::1';
}

function findLoopbackRedirectAlias(redirectUris, requestedRedirectUri) {
  const requested = String(requestedRedirectUri || '');
  if (!requested) {
    return null;
  }
  let requestedUrl;
  try {
    requestedUrl = new URL(requested);
  } catch {
    return null;
  }
  if (!isLoopbackHost(requestedUrl.hostname)) {
    return null;
  }
  for (const candidate of redirectUris || []) {
    const raw = String(candidate || '');
    if (!raw) continue;
    let candidateUrl;
    try {
      candidateUrl = new URL(raw);
    } catch {
      continue;
    }
    if (!isLoopbackHost(candidateUrl.hostname)) {
      continue;
    }
    const sameShape = requestedUrl.protocol === candidateUrl.protocol
      && requestedUrl.port === candidateUrl.port
      && requestedUrl.pathname === candidateUrl.pathname
      && requestedUrl.search === candidateUrl.search
      && requestedUrl.hash === candidateUrl.hash;
    if (sameShape && requestedUrl.hostname !== candidateUrl.hostname) {
      return raw;
    }
  }
  return null;
}

function isAllowedDefaultClientLoopbackCallback(redirectUri, clientId, runtimeIsLoopback = false) {
  if (!runtimeIsLoopback) {
    return false;
  }
  if (String(clientId || '') !== String(oidcDefaultClientId || '')) {
    return false;
  }
  let parsed;
  try {
    parsed = new URL(String(redirectUri || ''));
  } catch {
    return false;
  }
  if (parsed.protocol !== 'http:' || !isLoopbackHost(parsed.hostname)) {
    return false;
  }
  if (parsed.pathname !== oidcDashboardCallbackPath) {
    return false;
  }
  const popup = parsed.searchParams.get('popup');
  if (popup !== null && popup !== '1') {
    return false;
  }
  const allowedParams = new Set(['popup']);
  for (const key of parsed.searchParams.keys()) {
    if (!allowedParams.has(key)) {
      return false;
    }
  }
  return true;
}

function validateClientRedirectUris(uris) {
  if (!Array.isArray(uris) || uris.length === 0) {
    return { ok: false, reason: 'redirect_uris must be a non-empty array' };
  }

  const normalizedUris = [];
  const seen = new Set();

  for (const item of uris) {
    const raw = String(item || '').trim();
    if (!raw) {
      return { ok: false, reason: 'redirect_uris cannot contain empty values' };
    }

    let parsed;
    try {
      parsed = new URL(raw);
    } catch {
      return { ok: false, reason: `Invalid redirect URI: ${raw}` };
    }

    const isHttps = parsed.protocol === 'https:';
    const isHttp = parsed.protocol === 'http:';
    const isDevLoopbackHttp = !isProduction && isHttp && isLoopbackHost(parsed.hostname);
    if (!isHttps && !isDevLoopbackHttp) {
      return { ok: false, reason: `Only https redirect URIs are allowed${isProduction ? '' : ' (except localhost/127.0.0.1 in development)'}` };
    }
    if (parsed.hash) {
      return { ok: false, reason: 'redirect_uris must not include URL fragments' };
    }
    if (parsed.username || parsed.password) {
      return { ok: false, reason: 'redirect_uris must not include userinfo' };
    }

    const canonical = parsed.toString();
    if (!seen.has(canonical)) {
      seen.add(canonical);
      normalizedUris.push(canonical);
    }
  }

  return { ok: true, uris: normalizedUris };
}

function parseClientAssertionJwksMap() {
  const map = {};
  if (OIDC_CLIENT_ASSERTION_JWKS_JSON) {
    try {
      const parsed = JSON.parse(OIDC_CLIENT_ASSERTION_JWKS_JSON);
      if (parsed && typeof parsed === 'object') {
        Object.assign(map, parsed);
      }
    } catch {
      // Ignore malformed assertion JWKS map in env.
    }
  }
  if (OIDC_CLIENT_ASSERTION_PUBLIC_JWK) {
    try {
      const parsed = JSON.parse(OIDC_CLIENT_ASSERTION_PUBLIC_JWK);
      map[oidcDefaultClientId] = parsed;
    } catch {
      // Ignore malformed default assertion key in env.
    }
  }
  return map;
}

const clientAssertionJwksMap = parseClientAssertionJwksMap();

function resolveClientAssertionJwks(clientId) {
  const candidate = clientAssertionJwksMap[String(clientId || '').trim()];
  if (!candidate) {
    return null;
  }
  if (Array.isArray(candidate)) {
    return { keys: candidate };
  }
  if (candidate.keys && Array.isArray(candidate.keys)) {
    return candidate;
  }
  if (candidate.kty) {
    return { keys: [candidate] };
  }
  return null;
}

async function markReplay(key, ttlMs = 5 * 60 * 1000) {
  return distributedCache.setIfAbsent(`replay:${key}`, '1', ttlMs);
}

async function issueDpopNonce(res, ttlMs = 2 * 60 * 1000) {
  const nonce = randomToken(18);
  await distributedCache.set(`dpop_nonce:${nonce}`, '1', ttlMs);
  res.set('DPoP-Nonce', nonce);
  return nonce;
}

async function consumeDpopNonce(nonce) {
  const key = String(nonce || '');
  if (!key) {
    return false;
  }
  const cacheKey = `dpop_nonce:${key}`;
  const exists = await distributedCache.get(cacheKey);
  if (!exists) {
    return false;
  }
  await distributedCache.del(cacheKey);
  return true;
}

function shouldStrictlyEnforceDpopNonce(req) {
  if (!oidcRequireDpopNonce) {
    return false;
  }
  if (isProduction) {
    return true;
  }
  try {
    const originHost = new URL(resolveRequestOrigin(req)).hostname;
    return !isLoopbackHost(originHost);
  } catch {
    return true;
  }
}

async function verifyPrivateKeyJwtAssertion({
  req,
  clientId,
  assertion,
  endpointPath
}) {
  const jwks = resolveClientAssertionJwks(clientId);
  if (!jwks) {
    return { ok: false, reason: 'No public key is configured for private_key_jwt' };
  }
  try {
    const keyset = createLocalJWKSet(jwks);
    const endpointAudience = getRuntimeEndpointUrl(req, endpointPath);
    const { payload } = await jwtVerify(assertion, keyset, {
      issuer: clientId,
      subject: clientId,
      audience: [endpointAudience, oidcIssuer, `${oidcIssuer}${endpointPath}`],
      clockTolerance: 30
    });
    const jti = String(payload?.jti || '');
    if (!jti) {
      return { ok: false, reason: 'Missing jti in client assertion' };
    }
    if (!(await markReplay(`${clientId}:${jti}`, 5 * 60 * 1000))) {
      return { ok: false, reason: 'Replayed client assertion detected' };
    }
    return { ok: true };
  } catch (error) {
    return { ok: false, reason: error.message || 'Invalid client assertion' };
  }
}

function getMtlsThumbprint(req) {
  const raw = req.get(oidcMtlsThumbprintHeader) || '';
  const normalized = String(raw).trim();
  if (!normalized) return null;
  return normalized;
}

async function verifyDpopProof({
  req,
  htm,
  htu,
  accessToken = null
}) {
  if (!oidcEnableDpop) {
    return { ok: false, reason: 'DPoP is disabled' };
  }

  const proof = req.get('dpop');
  if (!proof) {
    return { ok: false, reason: 'Missing DPoP proof' };
  }
  let header;
  try {
    header = decodeProtectedHeader(proof);
  } catch {
    return { ok: false, reason: 'Invalid DPoP proof header' };
  }
  const typ = String(header?.typ || '').toLowerCase();
  if (typ !== 'dpop+jwt') {
    return { ok: false, reason: 'Invalid DPoP typ header' };
  }
  if (!header?.jwk || typeof header.jwk !== 'object') {
    return { ok: false, reason: 'DPoP JWK is missing' };
  }
  const alg = String(header?.alg || '');
  if (!alg || alg.toLowerCase() === 'none') {
    return { ok: false, reason: 'Invalid DPoP alg header' };
  }

  const jwks = createLocalJWKSet({ keys: [header.jwk] });
  try {
    const { payload } = await jwtVerify(proof, jwks, { clockTolerance: 15, maxTokenAge: '120s' });
    const expectedHtm = String(htm || '').toUpperCase();
    const proofHtm = String(payload?.htm || '').toUpperCase();
    if (!proofHtm || proofHtm !== expectedHtm) {
      return { ok: false, reason: 'DPoP htm mismatch' };
    }
    const expectedHtu = normalizeUri(htu);
    const proofHtu = normalizeUri(payload?.htu);
    if (!proofHtu || proofHtu !== expectedHtu) {
      return { ok: false, reason: 'DPoP htu mismatch' };
    }
    const jti = String(payload?.jti || '');
    if (!jti) {
      return { ok: false, reason: 'Missing DPoP jti' };
    }
    const jkt = await calculateJwkThumbprint(header.jwk, 'sha256');
    if (!(await markReplay(`dpop:${jkt}:${jti}`, 5 * 60 * 1000))) {
      return { ok: false, reason: 'Replayed DPoP proof detected' };
    }
    if (accessToken) {
      const ath = String(payload?.ath || '');
      if (!ath || ath !== base64UrlSha256(accessToken)) {
        return { ok: false, reason: 'DPoP ath mismatch' };
      }
    }
    return { ok: true, jkt, nonce: String(payload?.nonce || '') };
  } catch (error) {
    return { ok: false, reason: error.message || 'Invalid DPoP proof' };
  }
}

async function requireDpopForProtectedApis(req, res, next) {
  if (!oidcRequireDpop) {
    return next();
  }
  const dpopCheck = await verifyDpopProof({
    req,
    htm: req.method,
    htu: getRuntimeDpopRequestUrl(req)
  });
  if (!dpopCheck.ok) {
    await issueDpopNonce(res);
    res.set('WWW-Authenticate', 'DPoP error="use_dpop_nonce"');
    return res.status(401).json({ error: 'use_dpop_nonce' });
  }
  if (oidcRequireDpopNonce && !(await consumeDpopNonce(dpopCheck.nonce))) {
    await issueDpopNonce(res);
    if (shouldStrictlyEnforceDpopNonce(req)) {
      res.set('WWW-Authenticate', 'DPoP error="use_dpop_nonce"');
      return res.status(401).json({ error: 'use_dpop_nonce' });
    }
  }
  if (oidcRequireDpopNonce) {
    await issueDpopNonce(res);
  }
  req.dpopJkt = dpopCheck.jkt;
  return next();
}

function renderFormPostRedirect({ action, fields = {} }) {
  const target = htmlEscape(action);
  const hiddenInputs = Object.entries(fields)
    .filter(([, value]) => value !== undefined && value !== null && String(value) !== '')
    .map(([name, value]) => `<input type="hidden" name="${htmlEscape(name)}" value="${htmlEscape(value)}" />`)
    .join('');
  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8" /><title>Redirecting...</title></head>
<body>
  <form id="oauth-post-redirect" method="post" action="${target}">
    ${hiddenInputs}
  </form>
  <script>document.getElementById('oauth-post-redirect').submit();</script>
</body>
</html>`;
}

async function buildAuthorizeResponse({
  req,
  clientId,
  redirectUri,
  responseMode = 'query',
  params = {}
}) {
  const mode = String(responseMode || 'query').toLowerCase();
  if (mode === 'query') {
    const redirect = new URL(redirectUri);
    for (const [key, value] of Object.entries(params)) {
      if (value === undefined || value === null || value === '') continue;
      redirect.searchParams.set(key, String(value));
    }
    return { type: 'redirect', value: redirect.toString() };
  }
  if (mode === 'form_post') {
    return { type: 'form_post', value: renderFormPostRedirect({ action: redirectUri, fields: params }) };
  }

  if (oidcEnableJarm && (mode === 'query.jwt' || mode === 'form_post.jwt')) {
    const responseJwt = await issueAuthorizationResponseJwt({
      issuer: oidcIssuer,
      audience: clientId,
      payload: params
    });
    if (mode === 'query.jwt') {
      const redirect = new URL(redirectUri);
      redirect.searchParams.set('response', responseJwt);
      return { type: 'redirect', value: redirect.toString() };
    }
    return {
      type: 'form_post',
      value: renderFormPostRedirect({ action: redirectUri, fields: { response: responseJwt } })
    };
  }
  throw new Error('Unsupported response_mode');
}

function resolveRequestOrigin(req) {
  const forwardedProto = req.get('x-forwarded-proto');
  const forwardedHost = req.get('x-forwarded-host');

  const proto = forwardedProto
    ? String(forwardedProto).split(',')[0].trim()
    : (isProduction ? 'https' : req.protocol);
  const host = forwardedHost
    ? String(forwardedHost).split(',')[0].trim()
    : req.get('host');

  if (proto && host) {
    return `${proto}://${host}`;
  }
  if (host) {
    return `${req.protocol}://${host}`;
  }
  return oidcIssuer;
}

function getClientDashboardUrl() {
  try {
    const url = new URL(CLIENT_URL);
    url.pathname = '/dashboard';
    url.search = '';
    url.hash = '';
    return url.toString();
  } catch {
    return `${String(CLIENT_URL || '').replace(/\/+$/, '')}/dashboard`;
  }
}

async function resolvePrincipalFromLogin(login, password) {
  let principal = null;
  let authFailure = null;

  if (login.includes('@')) {
    const result = await verifyUserCredentialsDetailed({ email: login, password });
    principal = result.user;
    authFailure = result;
  } else {
    const result = await verifyAdminCredentialsDetailed({ username: login, password });
    principal = result.user;
    authFailure = result;
  }

  return { principal, authFailure };
}

async function buildDashboardAuthorizeUrl(req, res, loginHint = '', returnMode = 'redirect') {
  const verifier = randomToken(64);
  const nonce = randomToken(24);
  const state = randomToken(24);
  const runtimeIssuer = resolveRequestOrigin(req);
  const callbackUrl = new URL(`${runtimeIssuer}${oidcDashboardCallbackPath}`);
  if (returnMode === 'popup') {
    callbackUrl.searchParams.set('popup', '1');
  }
  const runtimeCallbackUri = callbackUrl.toString();
  const txState = {
    state,
    nonce,
    verifier,
    callbackUri: runtimeCallbackUri,
    createdAt: Date.now(),
    returnMode: returnMode === 'popup' ? 'popup' : 'redirect'
  };
  res.cookie(
    oidcDashboardTxCookieName,
    sealState(txState, COOKIE_SIGNING_SECRET),
    cookieOptions(authCookieMaxAgeMs)
  );

  const registeredClient = await getOidcClient(oidcDefaultClientId);
  const isLoopbackRuntimeCallback = (() => {
    try {
      const parsed = new URL(runtimeCallbackUri);
      return isLoopbackHost(parsed.hostname);
    } catch {
      return false;
    }
  })();
  if (registeredClient && isLoopbackRuntimeCallback && !registeredClient.redirectUris?.includes(runtimeCallbackUri)) {
    const expandedRedirectUris = Array.from(new Set([
      ...(registeredClient.redirectUris || []),
      runtimeCallbackUri
    ]));
    await upsertOidcClient({
      clientId: registeredClient.clientId,
      clientSecret: null,
      redirectUris: expandedRedirectUris,
      allowedScopes: registeredClient.allowedScopes || oidcDefaultAllowedScopes,
      confidential: Boolean(registeredClient.confidential)
    });
    logSecurityEvent('oidc_default_client_redirect_autofixed', {
      clientId: registeredClient.clientId,
      redirectUri: runtimeCallbackUri
    });
  }
  const allowedScopeSet = new Set(
    (registeredClient?.allowedScopes || oidcDefaultAllowedScopes)
      .map((item) => String(item || '').trim())
      .filter(Boolean)
  );

  const requestedScopes = ['openid', 'profile', 'email'].filter((scope) => allowedScopeSet.has(scope));
  if (allowedScopeSet.has('offline_access')) {
    requestedScopes.push('offline_access');
  }
  if (!requestedScopes.includes('openid')) {
    throw new Error('OIDC client is misconfigured: openid scope is required');
  }

  const parParams = {
    client_id: oidcDefaultClientId,
    response_type: 'code',
    redirect_uri: runtimeCallbackUri,
    scope: requestedScopes.join(' '),
    state,
    code_challenge: codeChallengeFromVerifier(verifier),
    code_challenge_method: 'S256',
    nonce
  };
  if (loginHint) {
    parParams.login_hint = loginHint;
  }

  const { requestUri } = await createPushedAuthorizationRequest({
    clientId: oidcDefaultClientId,
    params: parParams
  });

  const authorizeUrl = new URL(`${runtimeIssuer}/oauth/authorize`);
  authorizeUrl.searchParams.set('client_id', oidcDefaultClientId);
  authorizeUrl.searchParams.set('request_uri', requestUri);

  return authorizeUrl.toString();
}

async function isAllowedPostLogoutRedirect(redirectUri) {
  if (!redirectUri) return false;

  let parsed = null;
  try {
    parsed = new URL(redirectUri);
  } catch {
    return false;
  }

  const clients = await listOidcClients();
  const allowedUris = new Set([CLIENT_URL, ...clients.flatMap((client) => client.redirectUris || [])]);
  if (allowedUris.has(parsed.toString())) {
    return true;
  }

  return false;
}

function renderConsentPage({
  clientId,
  scope,
  redirectUri,
  state,
  consentNonce
}) {
  const normalizedClientId = String(clientId || '').trim();
  const displayClientName = normalizedClientId.toLowerCase() === 'doctorsapp-web' ? 'CDIS' : normalizedClientId;
  const escapedClientName = htmlEscape(displayClientName);
  const escapedState = htmlEscape(state);
  const escapedConsentNonce = htmlEscape(consentNonce);
  const clientInitial = htmlEscape((displayClientName || 'A').charAt(0).toUpperCase());
  const requestedScopes = parseScope(scope || '');
  const scopeListHtml = requestedScopes.map((item) => {
    const label = htmlEscape(item);
    const description = htmlEscape(scopeDescriptions[item] || 'Additional access requested by this client.');
    return `<li class="scope-item">
            <div class="scope-bullet"></div>
            <div>
              <div class="scope-key">${label}</div>
              <div class="scope-val">${description}</div>
            </div>
          </li>`;
  }).join('');

  return `<!doctype html>
<html lang="en" data-theme="light">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>CDIS Suite — Review Access</title>
  <link href="https://fonts.googleapis.com/css2?family=Cormorant+Garamond:ital,wght@0,400;0,500;0,600;1,400;1,500&family=Outfit:wght@300;400;500;600&display=swap" rel="stylesheet">
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    :root { --transition: background 0.35s ease, color 0.35s ease, border-color 0.35s ease, box-shadow 0.35s ease; }

    [data-theme="dark"] {
      --bg: #0a0a0a;
      --bg-2: #111111;
      --card: #141414;
      --card-2: #181818;
      --card-hi: #1c1c1c;
      --border: rgba(255,255,255,0.09);
      --border-hi: rgba(255,255,255,0.22);
      --text-1: #f5f5f5;
      --text-2: #999999;
      --text-3: #444444;
      --accent: #ffffff;
      --accent-inv: #000000;
      --rule: rgba(255,255,255,0.07);
      --shadow: rgba(0,0,0,0.7);
      --noise-op: 0.03;
      --input-bg: #0d0d0d;
      --danger: #ff6b6b;
      --danger-bg: rgba(255,107,107,0.08);
      --warn-bg: rgba(255,255,255,0.03);
      --warn-border: rgba(255,255,255,0.08);
      --warn-text: #666666;
    }

    [data-theme="light"] {
      --bg: #f7f7f5;
      --bg-2: #efefec;
      --card: #ffffff;
      --card-2: #f4f4f2;
      --card-hi: #f9f9f7;
      --border: rgba(0,0,0,0.1);
      --border-hi: rgba(0,0,0,0.3);
      --text-1: #0a0a0a;
      --text-2: #666666;
      --text-3: #aaaaaa;
      --accent: #000000;
      --accent-inv: #ffffff;
      --rule: rgba(0,0,0,0.07);
      --shadow: rgba(0,0,0,0.1);
      --noise-op: 0.02;
      --input-bg: #f2f2ef;
      --danger: #cc2222;
      --danger-bg: rgba(204,34,34,0.07);
      --warn-bg: rgba(0,0,0,0.02);
      --warn-border: rgba(0,0,0,0.08);
      --warn-text: #888888;
    }

    html, body { height: 100%; }
    body {
      font-family: 'Outfit', sans-serif;
      background: var(--bg);
      color: var(--text-1);
      min-height: 100dvh;
      display: grid; place-items: center;
      padding: 32px 20px;
      transition: var(--transition);
      position: relative;
      overflow: hidden;
    }

    body::after {
      content: '';
      position: fixed; inset: 0;
      background-image: url("data:image/svg+xml,%3Csvg viewBox='0 0 256 256' xmlns='http://www.w3.org/2000/svg'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.85' numOctaves='4' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)' opacity='1'/%3E%3C/svg%3E");
      background-size: 200px;
      opacity: var(--noise-op);
      pointer-events: none;
      z-index: 0;
    }

    .theme-toggle {
      position: fixed; top: 20px; right: 20px; z-index: 100;
      background: var(--card); border: 1px solid var(--border); border-radius: 999px;
      padding: 8px 14px; display: flex; align-items: center; gap: 8px;
      cursor: pointer; font-family: 'Outfit', sans-serif; font-size: 11px; font-weight: 500;
      letter-spacing: 0.08em; color: var(--text-2);
      transition: var(--transition), transform 0.15s;
      box-shadow: 0 2px 12px var(--shadow); user-select: none;
    }
    .theme-toggle:hover { border-color: var(--border-hi); color: var(--text-1); transform: translateY(-1px); }
    .theme-toggle svg { transition: transform 0.4s ease; }
    .theme-toggle:hover svg { transform: rotate(20deg); }

    .page {
      position: relative; z-index: 1;
      width: 100%; max-width: 510px;
      animation: rise 0.65s cubic-bezier(0.16,1,0.3,1) both;
    }
    @keyframes rise {
      from { opacity: 0; transform: translateY(22px); }
      to { opacity: 1; transform: translateY(0); }
    }
    .wordmark { text-align: center; margin-bottom: 28px; }
    .wordmark-inner {
      display: inline-flex; align-items: center; gap: 14px;
      font-family: 'Cormorant Garamond', serif; font-size: 12px; font-weight: 600;
      letter-spacing: 0.4em; text-transform: uppercase; color: var(--text-2);
      transition: color 0.35s;
    }
    .wordmark-inner::before,
    .wordmark-inner::after {
      content: '';
      width: 28px; height: 1px;
      background: var(--border-hi);
      transition: background 0.35s;
    }
    .card {
      background: var(--card); border: 1px solid var(--border); border-radius: 3px;
      overflow: hidden;
      position: relative;
      box-shadow: 0 0 0 1px rgba(0,0,0,0.15), 0 24px 60px var(--shadow), inset 0 1px 0 var(--rule);
      transition: var(--transition);
    }
    .card::before {
      content: '';
      position: absolute; top: 0; left: 0; right: 0;
      height: 2px; background: var(--accent); opacity: 0.7; z-index: 1;
    }

    .identity-block { padding: 36px 40px 28px; border-bottom: 1px solid var(--rule); transition: border-color 0.35s; }
    .eyebrow {
      font-size: 10px; font-weight: 600; letter-spacing: 0.25em; text-transform: uppercase;
      color: var(--text-3); margin-bottom: 20px; display: flex; align-items: center; gap: 10px;
      transition: color 0.35s;
    }
    .eyebrow::after { content: ''; flex: 1; height: 1px; background: var(--rule); transition: background 0.35s; }
    .client-row { display: flex; align-items: center; gap: 16px; margin-bottom: 12px; }
    .client-seal {
      width: 48px; height: 48px; flex-shrink: 0; border-radius: 3px;
      background: var(--card-2); border: 1px solid var(--border); display: grid; place-items: center;
      font-family: 'Cormorant Garamond', serif; font-size: 22px; color: var(--text-2); transition: var(--transition);
    }
    .client-name {
      font-family: 'Cormorant Garamond', serif; font-size: 30px; font-weight: 500; color: var(--text-1);
      letter-spacing: -0.02em; line-height: 1.1; word-break: break-all; transition: color 0.35s;
    }
    .client-sub { font-size: 12.5px; font-weight: 300; color: var(--text-2); line-height: 1.55; transition: color 0.35s; }

    .redirect-strip {
      padding: 10px 40px; background: var(--bg-2); border-bottom: 1px solid var(--rule);
      display: flex; align-items: center; gap: 8px; font-size: 11px; color: var(--text-3); overflow: hidden;
      transition: var(--transition);
    }
    .redirect-strip strong { color: var(--text-2); font-weight: 500; }
    .redirect-url {
      font-family: 'SF Mono', 'Fira Code', monospace; font-size: 11px; color: var(--text-3);
      white-space: nowrap; overflow: hidden; text-overflow: ellipsis; transition: color 0.35s;
    }

    .perms-block { padding: 28px 40px 24px; border-bottom: 1px solid var(--rule); transition: border-color 0.35s; }
    .perms-label {
      font-size: 10px; font-weight: 600; letter-spacing: 0.2em; text-transform: uppercase;
      color: var(--text-3); margin-bottom: 14px; transition: color 0.35s;
    }
    .scope-list { list-style: none; display: flex; flex-direction: column; gap: 8px; }
    .scope-item {
      display: flex; align-items: flex-start; gap: 13px; padding: 13px 16px;
      background: var(--card-2); border: 1px solid var(--border); border-radius: 3px;
      transition: var(--transition);
    }
    .scope-item:hover { border-color: var(--border-hi); }
    .scope-bullet {
      margin-top: 5px; width: 4px; height: 4px; border-radius: 50%;
      background: var(--text-3); flex-shrink: 0; transition: background 0.35s;
    }
    .scope-key {
      font-family: 'SF Mono', 'Fira Code', monospace; font-size: 12px; font-weight: 600;
      color: var(--text-1); letter-spacing: 0.04em; margin-bottom: 3px; transition: color 0.35s;
    }
    .scope-val { font-size: 12px; font-weight: 300; color: var(--text-2); line-height: 1.45; transition: color 0.35s; }

    .warn-strip {
      margin: 16px 40px 22px; padding: 11px 15px; background: var(--warn-bg); border: 1px solid var(--warn-border);
      border-radius: 3px; display: flex; gap: 10px; font-size: 11.5px; color: var(--warn-text); line-height: 1.5;
      transition: var(--transition);
    }
    .warn-strip svg { flex-shrink: 0; margin-top: 1px; }

    .actions-block { padding: 0 40px 36px; display: flex; gap: 10px; }
    .btn {
      border-radius: 3px; font-family: 'Outfit', sans-serif; font-size: 10.5px; font-weight: 600;
      letter-spacing: 0.2em; text-transform: uppercase; cursor: pointer; padding: 13px 18px;
      transition: var(--transition), transform 0.15s, opacity 0.15s;
    }
    .btn-approve { flex: 2; background: var(--accent); color: var(--accent-inv); border: 1px solid var(--accent); }
    .btn-approve:hover { opacity: 0.82; transform: translateY(-1px); box-shadow: 0 6px 20px var(--shadow); }
    .btn-approve:active { transform: translateY(0); }
    .btn-deny { flex: 1; background: transparent; color: var(--text-3); border: 1px solid var(--border); }
    .btn-deny:hover { border-color: var(--danger); color: var(--danger); background: var(--danger-bg); }

    .footer-note {
      margin-top: 22px; text-align: center; font-size: 9.5px; color: var(--text-3); letter-spacing: 0.1em;
      text-transform: uppercase; display: flex; align-items: center; justify-content: center; gap: 8px; transition: color 0.35s;
    }
    .footer-note svg { opacity: 0.3; }

    @media (max-width: 520px) {
      .identity-block, .perms-block { padding: 22px 20px; }
      .redirect-strip { padding: 10px 20px; }
      .warn-strip { margin: 12px 20px 0; }
      .actions-block { flex-direction: column-reverse; padding: 16px 20px 28px; }
      .btn { padding: 13px; }
      .theme-toggle span { display: none; }
      .theme-toggle { padding: 8px 10px; }
    }
  </style>
</head>
<body>
  <button type="button" id="theme-toggle" class="theme-toggle" aria-label="Toggle theme">
    <svg id="theme-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
      <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>
    </svg>
    <span id="theme-label">Dark</span>
  </button>

  <main class="page">
    <div class="wordmark"><div class="wordmark-inner">CDIS Suite</div></div>
    <div class="card">
      <div class="identity-block">
        <div class="eyebrow">Access Request</div>
        <div class="client-row">
          <div class="client-seal">${clientInitial}</div>
          <div class="client-name">${escapedClientName}</div>
        </div>
        <p class="client-sub">This application is requesting permission to access your account. Review the permissions carefully before approving.</p>
      </div>

      <div class="redirect-strip">
        <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
          <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/>
          <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>
        </svg>
        <strong>Redirect&nbsp;→&nbsp;</strong>
        <span class="redirect-url">Verified redirect destination</span>
      </div>

      <div class="perms-block">
        <div class="perms-label">Permissions Requested</div>
        <ul class="scope-list">${scopeListHtml}</ul>
        <div class="warn-strip">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
            <line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>
          </svg>
          Only approve if you recognise and trust this application. Access can be revoked at any time from your account settings.
        </div>
      </div>

      <div class="actions-block">
        <form method="post" action="${oauthUiConsentPath}" style="flex:1;display:flex;">
          <input type="hidden" name="decision" value="deny" />
          <input type="hidden" name="state" value="${escapedState}" />
          <input type="hidden" name="consent_nonce" value="${escapedConsentNonce}" />
          <button type="submit" class="btn btn-deny" style="width:100%">Deny</button>
        </form>
        <form method="post" action="${oauthUiConsentPath}" style="flex:2;display:flex;">
          <input type="hidden" name="decision" value="approve" />
          <input type="hidden" name="state" value="${escapedState}" />
          <input type="hidden" name="consent_nonce" value="${escapedConsentNonce}" />
          <button type="submit" class="btn btn-approve" style="width:100%">Approve &amp; Continue</button>
        </form>
      </div>
    </div>
    <div class="footer-note">
      <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
      </svg>
      Secured by CDIS Suite &nbsp;·&nbsp; End-to-end encrypted
    </div>
  </main>
  <script>
    const OIDC_THEME_KEY = 'cdis_oidc_theme';
    const SUN_ICON = '<circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/>';
    const MOON_ICON = '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>';

    function syncThemeUi(theme) {
      const label = document.getElementById('theme-label');
      const icon = document.getElementById('theme-icon');
      if (label) {
        label.textContent = theme === 'dark' ? 'Light' : 'Dark';
      }
      if (icon) {
        icon.innerHTML = theme === 'dark' ? SUN_ICON : MOON_ICON;
      }
    }

    function loadStoredTheme() {
      let theme = 'light';
      try {
        const saved = localStorage.getItem(OIDC_THEME_KEY);
        if (saved === 'light' || saved === 'dark') {
          theme = saved;
        }
      } catch {
        // Ignore storage read failure.
      }
      document.documentElement.setAttribute('data-theme', theme);
      syncThemeUi(theme);
    }

    function toggleTheme() {
      const html = document.documentElement;
      const isDark = html.getAttribute('data-theme') === 'dark';
      const nextTheme = isDark ? 'light' : 'dark';
      html.setAttribute('data-theme', nextTheme);
      try {
        localStorage.setItem(OIDC_THEME_KEY, nextTheme);
      } catch {
        // Ignore storage write failure.
      }
      syncThemeUi(nextTheme);
    }

    const themeToggleBtn = document.getElementById('theme-toggle');
    if (themeToggleBtn) {
      themeToggleBtn.addEventListener('click', toggleTheme);
    }
    loadStoredTheme();
  </script>
</body>
</html>`;
}

app.get('/.well-known/openid-configuration', noStore, (_req, res) => {
  return res.json({
    issuer: oidcIssuer,
    authorization_endpoint: `${oidcIssuer}/oauth/authorize`,
    token_endpoint: `${oidcIssuer}/oauth/token`,
    userinfo_endpoint: `${oidcIssuer}/oauth/userinfo`,
    jwks_uri: `${oidcIssuer}/oauth/jwks`,
    revocation_endpoint: `${oidcIssuer}/oauth/revoke`,
    introspection_endpoint: `${oidcIssuer}/oauth/introspect`,
    end_session_endpoint: `${oidcIssuer}/oauth/logout`,
    pushed_authorization_request_endpoint: `${oidcIssuer}/oauth/par`,
    response_types_supported: ['code'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
    authorization_signing_alg_values_supported: ['RS256'],
    code_challenge_methods_supported: ['S256'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    token_endpoint_auth_methods_supported: ['client_secret_post', 'client_secret_basic', 'private_key_jwt', 'none'],
    token_endpoint_auth_signing_alg_values_supported: ['RS256'],
    introspection_endpoint_auth_methods_supported: ['client_secret_post', 'client_secret_basic', 'private_key_jwt'],
    introspection_endpoint_auth_signing_alg_values_supported: ['RS256'],
    revocation_endpoint_auth_methods_supported: ['client_secret_post', 'client_secret_basic', 'private_key_jwt'],
    revocation_endpoint_auth_signing_alg_values_supported: ['RS256'],
    response_modes_supported: ['query', 'form_post', 'query.jwt', 'form_post.jwt'],
    prompt_values_supported: ['none', 'login', 'consent'],
    claims_parameter_supported: false,
    scopes_supported: ['openid', 'profile', 'email', 'offline_access'],
    dpop_signing_alg_values_supported: ['RS256', 'ES256', 'EdDSA']
  });
});

app.get('/oauth/jwks', noStore, async (_req, res) => {
  return res.json(await getJwksResponse());
});

app.get([oauthUiLoginPath, '/oauth/login'], authRateLimit, oauthEndpointRateLimit, noStore, (req, res) => {
  if (req.path === '/oauth/login') {
    const query = req.originalUrl.includes('?') ? req.originalUrl.slice(req.originalUrl.indexOf('?')) : '';
    return res.redirect(`${oauthUiLoginPath}${query}`);
  }
  const tx = unsealState(req.signedCookies.oidc_tx, COOKIE_SIGNING_SECRET);
  if (!tx || Date.now() - tx.createdAt > authCookieMaxAgeMs) {
    return res.status(400).send('OIDC login transaction is missing or expired.');
  }

  const html = `<!doctype html>
<html lang="en" data-theme="light">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>CDIS Suite — Sign In</title>
  <link href="https://fonts.googleapis.com/css2?family=Cormorant+Garamond:ital,wght@0,400;0,500;0,600;1,400;1,500&family=Outfit:wght@300;400;500;600&display=swap" rel="stylesheet">
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    :root { --transition: background 0.35s ease, color 0.35s ease, border-color 0.35s ease, box-shadow 0.35s ease; }

    [data-theme="dark"] {
      --bg: #0a0a0a; --bg-2: #111111; --card: #141414; --card-hi: #1a1a1a;
      --border: rgba(255,255,255,0.09); --border-hi: rgba(255,255,255,0.22);
      --text-1: #f5f5f5; --text-2: #999999; --text-3: #444444;
      --accent: #ffffff; --accent-inv: #000000; --rule: rgba(255,255,255,0.07);
      --shadow: rgba(0,0,0,0.7); --noise-op: 0.03; --tag-bg: rgba(255,255,255,0.06);
      --input-bg: #0d0d0d; --danger: #ff6b6b; --danger-bg: rgba(255,107,107,0.08);
    }

    [data-theme="light"] {
      --bg: #f7f7f5; --bg-2: #efefec; --card: #ffffff; --card-hi: #f9f9f7;
      --border: rgba(0,0,0,0.1); --border-hi: rgba(0,0,0,0.3);
      --text-1: #0a0a0a; --text-2: #666666; --text-3: #aaaaaa;
      --accent: #000000; --accent-inv: #ffffff; --rule: rgba(0,0,0,0.07);
      --shadow: rgba(0,0,0,0.12); --noise-op: 0.025; --tag-bg: rgba(0,0,0,0.05);
      --input-bg: #f2f2ef; --danger: #cc2222; --danger-bg: rgba(204,34,34,0.07);
    }

    html, body { height: 100%; }
    body {
      font-family: 'Outfit', sans-serif; background: var(--bg); color: var(--text-1);
      min-height: 100vh; display: grid; place-items: center; padding: 24px;
      transition: var(--transition); position: relative; overflow: hidden;
    }
    body::after {
      content: ''; position: fixed; inset: 0;
      background-image: url("data:image/svg+xml,%3Csvg viewBox='0 0 256 256' xmlns='http://www.w3.org/2000/svg'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.85' numOctaves='4' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)' opacity='1'/%3E%3C/svg%3E");
      background-size: 200px; opacity: var(--noise-op); pointer-events: none; z-index: 0;
    }
    body::before {
      content: ''; position: fixed; inset: 0;
      background: radial-gradient(ellipse 80% 60% at 50% 0%, rgba(255,255,255,0.03) 0%, transparent 70%);
      pointer-events: none; z-index: 0;
    }
    [data-theme="light"] body::before {
      background: radial-gradient(ellipse 80% 60% at 50% 0%, rgba(0,0,0,0.02) 0%, transparent 70%);
    }

    .theme-toggle {
      position: fixed; top: 20px; right: 20px; z-index: 100; background: var(--card);
      border: 1px solid var(--border); border-radius: 999px; padding: 8px 14px;
      display: flex; align-items: center; gap: 8px; cursor: pointer; font-family: 'Outfit', sans-serif;
      font-size: 11px; font-weight: 500; letter-spacing: 0.08em; color: var(--text-2);
      transition: var(--transition), transform 0.15s; box-shadow: 0 2px 12px var(--shadow); user-select: none;
    }
    .theme-toggle:hover { border-color: var(--border-hi); color: var(--text-1); transform: translateY(-1px); }
    .theme-toggle svg { transition: transform 0.4s ease; }
    .theme-toggle:hover svg { transform: rotate(20deg); }

    .wrapper {
      position: relative; z-index: 1; width: 100%; max-width: 430px;
      animation: rise 0.65s cubic-bezier(0.16,1,0.3,1) both;
    }
    @keyframes rise {
      from { opacity: 0; transform: translateY(22px); }
      to { opacity: 1; transform: translateY(0); }
    }
    .wordmark { text-align: center; margin-bottom: 32px; }
    .wordmark-inner {
      display: inline-flex; align-items: center; gap: 14px; font-family: 'Cormorant Garamond', serif;
      font-size: 12px; font-weight: 600; letter-spacing: 0.4em; text-transform: uppercase;
      color: var(--text-2); transition: color 0.35s;
    }
    .wordmark-inner::before,
    .wordmark-inner::after {
      content: ''; width: 28px; height: 1px; background: var(--border-hi); transition: background 0.35s;
    }
    .card {
      background: var(--card); border: 1px solid var(--border); border-radius: 3px; padding: 44px 40px 40px;
      position: relative; box-shadow: 0 0 0 1px rgba(0,0,0,0.15), 0 24px 60px var(--shadow), inset 0 1px 0 var(--rule);
      transition: var(--transition); overflow: hidden;
    }
    .card::before {
      content: ''; position: absolute; top: 0; left: 0; right: 0; height: 2px; background: var(--accent); opacity: 0.7;
    }
    .card-header { margin-bottom: 30px; }
    .eyebrow {
      font-size: 10px; font-weight: 600; letter-spacing: 0.25em; text-transform: uppercase;
      color: var(--text-3); margin-bottom: 16px; display: flex; align-items: center; gap: 10px; transition: color 0.35s;
    }
    .eyebrow::after { content: ''; flex: 1; height: 1px; background: var(--rule); transition: background 0.35s; }
    h1 {
      font-family: 'Cormorant Garamond', serif; font-size: 48px; font-weight: 400; line-height: 1.0;
      letter-spacing: -0.03em; color: var(--text-1); margin-bottom: 10px; transition: color 0.35s;
    }
    h1 em { font-style: italic; opacity: 0.5; }
    .subtitle { font-size: 13px; font-weight: 300; color: var(--text-2); letter-spacing: 0.01em; line-height: 1.5; transition: color 0.35s; }
    .error-box {
      margin-bottom: 20px; padding: 11px 14px; background: var(--danger-bg);
      border: 1px solid rgba(255,107,107,0.2); border-radius: 3px; font-size: 12.5px;
      color: var(--danger); display: flex; align-items: center; gap: 8px;
    }
    hr { border: none; height: 1px; background: var(--rule); margin: 0 0 28px; transition: background 0.35s; }
    .field { margin-bottom: 18px; }
    label {
      display: block; font-size: 10px; font-weight: 600; letter-spacing: 0.18em; text-transform: uppercase;
      color: var(--text-3); margin-bottom: 8px; transition: color 0.35s;
    }
    .input-shell { position: relative; }
    input[type="text"], input[type="email"], input[type="password"] {
      width: 100%; background: var(--input-bg); border: 1px solid var(--border); border-radius: 3px; color: var(--text-1);
      font-family: 'Outfit', sans-serif; font-size: 14px; font-weight: 400; padding: 13px 42px 13px 14px; outline: none;
      transition: var(--transition); -webkit-appearance: none;
    }
    input::placeholder { color: var(--text-3); font-weight: 300; }
    input:focus { border-color: var(--border-hi); background: var(--card-hi); box-shadow: 0 0 0 3px rgba(128,128,128,0.1); }
    .field-icon {
      position: absolute; right: 13px; top: 50%; transform: translateY(-50%); color: var(--text-3);
      pointer-events: none; transition: color 0.35s;
    }
    .input-shell:focus-within .field-icon { color: var(--text-2); }
    .toggle-pw {
      position: absolute; right: 11px; top: 50%; transform: translateY(-50%); background: none; border: none;
      color: var(--text-3); cursor: pointer; padding: 4px; border-radius: 3px; display: grid; place-items: center; transition: color 0.2s;
    }
    .toggle-pw:hover { color: var(--text-2); }
    .btn-submit {
      width: 100%; margin-top: 8px; padding: 14px; background: var(--accent); color: var(--accent-inv);
      border: 1px solid var(--accent); border-radius: 3px; font-family: 'Outfit', sans-serif; font-size: 11px; font-weight: 600;
      letter-spacing: 0.22em; text-transform: uppercase; cursor: pointer; transition: var(--transition), transform 0.15s, opacity 0.15s;
      position: relative; overflow: hidden;
    }
    .btn-submit:hover { opacity: 0.85; transform: translateY(-1px); box-shadow: 0 6px 20px var(--shadow); }
    .btn-submit:active { transform: translateY(0); }
    .card-foot {
      margin-top: 24px; padding-top: 20px; border-top: 1px solid var(--rule); text-align: center;
      font-size: 11.5px; color: var(--text-3); transition: color 0.35s, border-color 0.35s;
    }
    .sec-note {
      margin-top: 24px; display: flex; align-items: center; justify-content: center; gap: 8px;
      font-size: 9.5px; color: var(--text-3); letter-spacing: 0.1em; text-transform: uppercase; transition: color 0.35s;
    }
    .sec-note svg { opacity: 0.4; flex-shrink: 0; }
    @media (max-width: 480px) {
      .card { padding: 32px 22px 28px; }
      h1 { font-size: 38px; }
      .theme-toggle span { display: none; }
      .theme-toggle { padding: 8px 10px; }
    }
  </style>
</head>
<body>
  <button type="button" id="theme-toggle" class="theme-toggle" aria-label="Toggle theme">
    <svg id="theme-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
      <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>
    </svg>
    <span id="theme-label">Dark</span>
  </button>
  <div class="wrapper">
    <div class="wordmark"><div class="wordmark-inner">CDIS Suite</div></div>
    <div class="card">
      <div class="card-header">
        <div class="eyebrow">Secure Access</div>
        <h1>Welcome<br><em>back.</em></h1>
        <p class="subtitle">Sign in to continue with secure identity authorization.</p>
      </div>
      <hr />
      ${req.query.error ? `<div class="error-box">${htmlEscape(req.query.error)}</div>` : ''}
      <form method="post" action="${oauthUiLoginPath}" autocomplete="on">
        <div class="field">
          <label for="login">Email or Username</label>
          <div class="input-shell">
            <input id="login" name="login" type="text" placeholder="you@organization.com" required autofocus />
            <span class="field-icon">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round">
                <path d="M20 4H4c-1.1 0-2 .9-2 2v12c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V6c0-1.1-.9-2-2-2z"/>
                <polyline points="22,6 12,13 2,6"/>
              </svg>
            </span>
          </div>
        </div>
        <div class="field">
          <label for="password">Password</label>
          <div class="input-shell">
            <input id="password" name="password" type="password" placeholder="••••••••••••" required />
            <button type="button" id="toggle-pw" class="toggle-pw" aria-label="Show password">
              <svg id="eye-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round">
                <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
                <circle cx="12" cy="12" r="3"/>
              </svg>
            </button>
          </div>
        </div>
        <button type="submit" class="btn-submit">Continue Securely</button>
      </form>
      <div class="card-foot">Need access? <a href="#" style="color:var(--text-2);text-decoration:none;transition:color .2s;">Request an account</a></div>
    </div>
    <div class="sec-note">
      <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
      </svg>
      256-bit TLS &nbsp;·&nbsp; SOC 2 Type II &nbsp;·&nbsp; Zero-knowledge
    </div>
  </div>
  <script>
    const OIDC_THEME_KEY = 'cdis_oidc_theme';
    const SUN_ICON = '<circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/>';
    const MOON_ICON = '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>';

    function syncThemeUi(theme) {
      const label = document.getElementById('theme-label');
      const icon = document.getElementById('theme-icon');
      if (label) {
        label.textContent = theme === 'dark' ? 'Light' : 'Dark';
      }
      if (icon) {
        icon.innerHTML = theme === 'dark' ? SUN_ICON : MOON_ICON;
      }
    }

    function loadStoredTheme() {
      let theme = 'light';
      try {
        const saved = localStorage.getItem(OIDC_THEME_KEY);
        if (saved === 'light' || saved === 'dark') {
          theme = saved;
        }
      } catch {
        // Ignore storage read failure.
      }
      document.documentElement.setAttribute('data-theme', theme);
      syncThemeUi(theme);
    }

    function toggleTheme() {
      const html = document.documentElement;
      const isDark = html.getAttribute('data-theme') === 'dark';
      const nextTheme = isDark ? 'light' : 'dark';
      html.setAttribute('data-theme', nextTheme);
      try {
        localStorage.setItem(OIDC_THEME_KEY, nextTheme);
      } catch {
        // Ignore storage write failure.
      }
      syncThemeUi(nextTheme);
    }

    const themeToggleBtn = document.getElementById('theme-toggle');
    if (themeToggleBtn) {
      themeToggleBtn.addEventListener('click', toggleTheme);
    }
    const togglePwBtn = document.getElementById('toggle-pw');
    if (togglePwBtn) {
      togglePwBtn.addEventListener('click', togglePw);
    }
    loadStoredTheme();

    function togglePw() {
      const pw = document.getElementById('password');
      const icon = document.getElementById('eye-icon');
      if (pw.type === 'password') {
        pw.type = 'text';
        icon.innerHTML = '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><line x1="1" y1="1" x2="23" y2="23"/>';
      } else {
        pw.type = 'password';
        icon.innerHTML = '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>';
      }
    }
  </script>
</body>
</html>`;

  return sendInlineScriptHtml(res, html, 200);
});

app.post([oauthUiLoginPath, '/oauth/login'], authRateLimit, oauthEndpointRateLimit, noStore, async (req, res) => {
  const tx = unsealState(req.signedCookies.oidc_tx, COOKIE_SIGNING_SECRET);
  if (!tx || Date.now() - tx.createdAt > authCookieMaxAgeMs) {
    return res.status(400).send('OIDC login transaction is missing or expired.');
  }

  const login = String(req.body?.login || '').trim();
  const password = String(req.body?.password || '');
  if (!login || !password) {
    return res.redirect(`${oauthUiLoginPath}?error=Email%2Fusername%20and%20password%20are%20required`);
  }

  const { principal, authFailure } = await resolvePrincipalFromLogin(login, password);

  if (!principal) {
    if (authFailure?.reason === 'locked') {
      return res.redirect(`${oauthUiLoginPath}?error=Account%20temporarily%20locked`);
    }
    return res.redirect(`${oauthUiLoginPath}?error=Invalid%20credentials`);
  }
  if (principal.status === 'pending') {
    return res.redirect(`${oauthUiLoginPath}?error=Account%20approval%20is%20pending`);
  }

  const previousSessionId = req.signedCookies.sid;
  if (previousSessionId) {
    await deleteSession(previousSessionId);
  }

  const user = { ...principal, sub: principal.id };
  const { id: sessionId, csrfToken } = await createSession({
    user,
    authType: 'local_oidc_pending',
    pendingOidc: true,
    authenticatedAt: Date.now(),
    amr: ['pwd'],
    acr: 'urn:doctorsapp:acr:pwd'
  }, {
    ip: req.ip,
    userAgent: req.get('user-agent') || null
  });
  setSessionCookies(res, sessionId, csrfToken);

  return res.redirect('/oauth/authorize');
});

app.get([oauthUiConsentPath, '/oauth/consent'], authRateLimit, oauthEndpointRateLimit, noStore, async (req, res) => {
  if (req.path === '/oauth/consent') {
    const query = req.originalUrl.includes('?') ? req.originalUrl.slice(req.originalUrl.indexOf('?')) : '';
    return res.redirect(`${oauthUiConsentPath}${query}`);
  }
  const tx = unsealState(req.signedCookies.oidc_tx, COOKIE_SIGNING_SECRET);
  if (!tx || Date.now() - tx.createdAt > authCookieMaxAgeMs) {
    return res.status(400).send('OIDC consent transaction is missing or expired.');
  }

  const session = await getSession(req.signedCookies.sid);
  if (!session?.user?.sub) {
    return res.redirect(oauthUiLoginPath);
  }

  return sendInlineScriptHtml(res, renderConsentPage({
    clientId: tx.clientId,
    scope: tx.scope,
    redirectUri: tx.redirectUri,
    state: tx.state,
    consentNonce: tx.consentNonce || ''
  }), 200);
});

app.post([oauthUiConsentPath, '/oauth/consent'], authRateLimit, oauthEndpointRateLimit, noStore, async (req, res) => {
  const tx = unsealState(req.signedCookies.oidc_tx, COOKIE_SIGNING_SECRET);
  if (!tx || Date.now() - tx.createdAt > authCookieMaxAgeMs) {
    return res.status(400).send('OIDC consent transaction is missing or expired.');
  }

  const decision = String(req.body?.decision || '').toLowerCase();
  const state = String(req.body?.state || '');
  const consentNonce = String(req.body?.consent_nonce || '');
  if (!decision || !state || !consentNonce || state !== tx.state || consentNonce !== tx.consentNonce) {
    return res.status(400).send('Invalid consent form submission.');
  }

  const session = await getSession(req.signedCookies.sid);
  if (!session?.user?.sub) {
    return res.redirect(oauthUiLoginPath);
  }

  if (decision !== 'approve') {
    const sid = req.signedCookies.sid;
    if (sid) {
      const currentSession = await getSession(sid);
      if (currentSession?.pendingOidc) {
        await deleteSession(sid);
        res.clearCookie('sid', cookieOptions(0));
        res.clearCookie('csrf_token', {
          httpOnly: false,
          secure: isProduction,
          sameSite: 'lax',
          path: '/'
        });
      }
    }
    const response = await buildAuthorizeResponse({
      req,
      clientId: tx.clientId,
      redirectUri: tx.redirectUri,
      responseMode: tx.responseMode || 'query',
      params: {
        error: 'access_denied',
        error_description: 'User denied consent',
        state: tx.state
      }
    });
    if (response.type === 'form_post') {
      return res.status(200).type('html').send(response.value);
    }
    return res.redirect(response.value);
  }

  await saveOidcConsent({
    userSub: session.user.sub,
    clientId: tx.clientId,
    scopes: parseScope(tx.scope)
  });
  const nextPrompt = parseScope(tx.prompt || '')
    .filter((value) => value !== 'consent')
    .join(' ');

  return res.redirect(`/oauth/authorize?${encodeQuery({
    response_type: tx.responseType,
    client_id: tx.clientId,
    redirect_uri: tx.redirectUri,
    scope: tx.scope,
    state: tx.state,
    nonce: tx.nonce || undefined,
    code_challenge: tx.codeChallenge,
    code_challenge_method: tx.codeChallengeMethod,
    prompt: nextPrompt || undefined,
    max_age: tx.maxAge !== null && tx.maxAge !== undefined ? String(tx.maxAge) : undefined,
    ui_locales: tx.uiLocales || undefined
  })}`);
});

app.post('/oauth/par', authRateLimit, oauthEndpointRateLimit, noStore, async (req, res) => {
  const clientAuth = await authenticateOidcClient(req, {
    endpointPath: '/oauth/par',
    requireConfidential: false
  });
  if (!clientAuth.ok) {
    return res.status(clientAuth.status).json({
      error: clientAuth.error,
      error_description: clientAuth.description
    });
  }
  const { clientId } = clientAuth;

  const {
    response_type,
    redirect_uri,
    scope,
    state,
    nonce,
    login_hint,
    code_challenge,
    code_challenge_method,
    response_mode,
    prompt,
    max_age,
    ui_locales,
    claims
  } = req.body || {};

  const { requestUri, expiresIn } = await createPushedAuthorizationRequest({
    clientId,
    params: {
      client_id: clientId,
      response_type,
      redirect_uri,
      scope,
      state,
      nonce,
      login_hint,
      code_challenge,
      code_challenge_method,
      response_mode,
      prompt,
      max_age,
      ui_locales,
      claims
    }
  });

  return res.status(201).json({
    request_uri: requestUri,
    expires_in: expiresIn
  });
});

app.get('/oauth/authorize', authRateLimit, oauthEndpointRateLimit, noStore, async (req, res) => {
  const requestUri = req.query.request_uri ? String(req.query.request_uri) : null;
  const queryClientId = String(req.query.client_id || '');
  let parParams = {};
  if (requestUri) {
    if (!queryClientId) {
      return oauthErrorResponse({
        res,
        error: 'invalid_request',
        description: 'client_id is required with request_uri'
      });
    }
    const parRecord = await consumePushedAuthorizationRequest({
      requestUri,
      clientId: queryClientId
    });
    if (!parRecord) {
      return oauthErrorResponse({
        res,
        error: 'invalid_request_uri',
        description: 'request_uri is invalid or expired'
      });
    }
    parParams = parRecord.params || {};
  }

  const responseType = String(req.query.response_type || parParams.response_type || 'code');
  const clientId = String(req.query.client_id || parParams.client_id || '');
  const redirectUri = String(req.query.redirect_uri || parParams.redirect_uri || '');
  const requestedScope = normalizeScope(req.query.scope || parParams.scope || '');
  const state = String(req.query.state || parParams.state || '');
  const nonce = String(req.query.nonce || parParams.nonce || '');
  const codeChallenge = String(req.query.code_challenge || parParams.code_challenge || '');
  const codeChallengeMethod = String(req.query.code_challenge_method || parParams.code_challenge_method || '');
  const prompt = String(req.query.prompt || parParams.prompt || '');
  const responseMode = String(req.query.response_mode || parParams.response_mode || '');
  const maxAgeSource = req.query.max_age ?? parParams.max_age;
  const maxAge = maxAgeSource !== undefined ? parsePositiveInt(maxAgeSource) : null;
  const uiLocales = req.query.ui_locales ? String(req.query.ui_locales) : (parParams.ui_locales ? String(parParams.ui_locales) : null);
  const claims = req.query.claims ? String(req.query.claims) : (parParams.claims ? String(parParams.claims) : null);

  const txCookie = req.signedCookies.oidc_tx;
  const tx = unsealState(txCookie, COOKIE_SIGNING_SECRET);
  const currentTx = tx && Date.now() - tx.createdAt <= authCookieMaxAgeMs ? tx : null;

  const finalClientId = clientId || currentTx?.clientId || '';
  const finalRedirectUri = redirectUri || currentTx?.redirectUri || '';
  const finalScope = requestedScope || currentTx?.scope || '';
  const finalState = state || currentTx?.state || '';
  const finalNonce = nonce || currentTx?.nonce || '';
  const finalCodeChallenge = codeChallenge || currentTx?.codeChallenge || '';
  const finalChallengeMethod = codeChallengeMethod || currentTx?.codeChallengeMethod || '';
  const finalResponseType = responseType || currentTx?.responseType || 'code';
  const finalResponseMode = (responseMode || currentTx?.responseMode || 'query').toLowerCase();
  const finalPrompt = prompt || currentTx?.prompt || '';
  const finalMaxAge = maxAge !== null ? maxAge : (currentTx?.maxAge ?? null);
  const finalUiLocales = uiLocales || currentTx?.uiLocales || null;
  const finalClaims = claims || currentTx?.claims || null;
  const promptValues = finalPrompt.split(/\s+/).filter(Boolean);
  const promptHasNone = promptValues.includes('none');
  const promptHasLogin = promptValues.includes('login');
  const promptHasConsent = promptValues.includes('consent');
  const allowedPromptValues = new Set(['none', 'login', 'consent']);
  const allowedResponseModes = new Set(['query', 'form_post', 'query.jwt', 'form_post.jwt']);
  if (maxAgeSource !== undefined && maxAge === null) {
    return oauthErrorResponse({
      res,
      error: 'invalid_request',
      description: 'max_age must be a non-negative integer'
    });
  }

  const sendAuthorizeResponse = async (params) => {
    const response = await buildAuthorizeResponse({
      req,
      clientId: finalClientId,
      redirectUri: finalRedirectUri,
      responseMode: finalResponseMode,
      params
    });
    if (response.type === 'form_post') {
      return sendInlineScriptHtml(res, response.value, 200);
    }
    return res.redirect(response.value);
  };

  const sendAuthorizeError = async ({ error, description, status = 400 }) => {
    if (!finalRedirectUri) {
      return res.status(status).json({
        error,
        error_description: description
      });
    }
    return sendAuthorizeResponse({
      error,
      error_description: description,
      state: finalState || undefined
    });
  };

  const client = await getOidcClient(finalClientId);
  if (!client) {
    return sendAuthorizeError({
      error: 'invalid_client',
      description: 'Unknown client_id'
    });
  }

  if (!finalRedirectUri || !client.redirectUris.includes(finalRedirectUri)) {
    const aliasRedirect = findLoopbackRedirectAlias(client.redirectUris || [], finalRedirectUri);
    const runtimeIsLoopback = (() => {
      try {
        return isLoopbackHost(new URL(resolveRequestOrigin(req)).hostname);
      } catch {
        return false;
      }
    })();
    const allowLoopbackDefaultCallback = isAllowedDefaultClientLoopbackCallback(
      finalRedirectUri,
      client.clientId,
      runtimeIsLoopback
    );
    if (aliasRedirect || allowLoopbackDefaultCallback) {
      const expandedRedirectUris = Array.from(new Set([
        ...(client.redirectUris || []),
        finalRedirectUri
      ]));
      await upsertOidcClient({
        clientId: client.clientId,
        clientSecret: null,
        redirectUris: expandedRedirectUris,
        allowedScopes: client.allowedScopes || oidcDefaultAllowedScopes,
        confidential: Boolean(client.confidential)
      });
      logSecurityEvent('oidc_client_redirect_alias_autofixed', {
        clientId: client.clientId,
        existingRedirectUri: aliasRedirect || null,
        requestedRedirectUri: finalRedirectUri
      });
    } else {
      return res.status(400).json({
        error: 'invalid_request',
        error_description: 'redirect_uri is invalid'
      });
    }
  }
  if (!allowedResponseModes.has(finalResponseMode)) {
    return sendAuthorizeError({
      error: 'invalid_request',
      description: 'Unsupported response_mode'
    });
  }
  if (!oidcEnableJarm && finalResponseMode.endsWith('.jwt')) {
    return sendAuthorizeError({
      error: 'invalid_request',
      description: 'JARM response modes are disabled'
    });
  }

  if (finalResponseType !== 'code') {
    return sendAuthorizeError({
      error: 'unsupported_response_type',
      description: 'Only response_type=code is supported'
    });
  }

  if (!finalState) {
    return sendAuthorizeError({
      error: 'invalid_request',
      description: 'state is required'
    });
  }

  if (finalPrompt && promptHasNone && promptValues.length > 1) {
    return sendAuthorizeError({
      error: 'invalid_request',
      description: 'prompt=none cannot be combined with other prompt values'
    });
  }
  if (promptValues.some((value) => !allowedPromptValues.has(value))) {
    return sendAuthorizeError({
      error: 'invalid_request',
      description: 'Unsupported prompt value'
    });
  }

  if (finalClaims) {
    return sendAuthorizeError({
      error: 'invalid_request',
      description: 'claims parameter is not supported'
    });
  }

  if (!finalCodeChallenge || finalChallengeMethod !== 'S256') {
    return sendAuthorizeError({
      error: 'invalid_request',
      description: 'PKCE with code_challenge_method=S256 is required'
    });
  }

  const scopes = parseScope(finalScope);
  if (!scopes.length) {
    return sendAuthorizeError({
      error: 'invalid_scope',
      description: 'scope is required'
    });
  }

  if (!scopes.every((scope) => client.allowedScopes.includes(scope))) {
    return sendAuthorizeError({
      error: 'invalid_scope',
      description: 'One or more requested scopes are not allowed'
    });
  }

  if (scopes.includes('openid') && !finalNonce) {
    return sendAuthorizeError({
      error: 'invalid_request',
      description: 'nonce is required when requesting openid scope'
    });
  }

  let session = await getSession(req.signedCookies.sid);
  const loginAgeExceeded = Boolean(
    session?.authenticatedAt &&
    finalMaxAge !== null &&
    finalMaxAge >= 0 &&
    ((Date.now() - Number(session.authenticatedAt || 0)) / 1000) > finalMaxAge
  );
  const loginPromptSatisfied = Boolean(
    promptHasLogin &&
    session?.authenticatedAt &&
    currentTx?.createdAt &&
    Number(session.authenticatedAt) >= Number(currentTx.createdAt)
  );
  const requiresLogin = !session?.user?.sub || loginAgeExceeded || (promptHasLogin && !loginPromptSatisfied);

  if (requiresLogin) {
    if (promptHasNone) {
      return sendAuthorizeError({
        error: 'login_required',
        description: 'User authentication is required'
      });
    }

    if (session?.user?.sub && loginAgeExceeded) {
      await deleteSession(req.signedCookies.sid);
      res.clearCookie('sid', cookieOptions(0));
      res.clearCookie('csrf_token', {
        httpOnly: false,
        secure: isProduction,
        sameSite: 'lax',
        path: '/'
      });
      session = null;
    }

    const txState = sealState({
      responseType: finalResponseType,
      clientId: finalClientId,
      redirectUri: finalRedirectUri,
      scope: finalScope,
      state: finalState,
      consentNonce: currentTx?.consentNonce || randomToken(16),
      nonce: finalNonce || null,
      codeChallenge: finalCodeChallenge,
      codeChallengeMethod: finalChallengeMethod,
      responseMode: finalResponseMode,
      prompt: finalPrompt,
      maxAge: finalMaxAge,
      uiLocales: finalUiLocales,
      claims: finalClaims,
      createdAt: Date.now()
    }, COOKIE_SIGNING_SECRET);
    res.cookie('oidc_tx', txState, cookieOptions(authCookieMaxAgeMs));
    return res.redirect(oauthUiLoginPath);
  }

  if (session.user.status === 'pending') {
    return sendAuthorizeError({
      error: 'access_denied',
      description: 'User account is pending approval'
    });
  }

  const requireConsent = promptHasConsent || !(await hasOidcConsent({
    userSub: session.user.sub,
    clientId: finalClientId,
    requestedScopes: scopes
  }));
  if (requireConsent) {
    if (promptHasNone) {
      return sendAuthorizeError({
        error: 'consent_required',
        description: 'User consent is required'
      });
    }

    const consentTxState = sealState({
      responseType: finalResponseType,
      clientId: finalClientId,
      redirectUri: finalRedirectUri,
      scope: finalScope,
      state: finalState,
      consentNonce: currentTx?.consentNonce || randomToken(16),
      nonce: finalNonce || null,
      codeChallenge: finalCodeChallenge,
      codeChallengeMethod: finalChallengeMethod,
      responseMode: finalResponseMode,
      prompt: finalPrompt,
      maxAge: finalMaxAge,
      uiLocales: finalUiLocales,
      claims: finalClaims,
      createdAt: currentTx?.createdAt || Date.now()
    }, COOKIE_SIGNING_SECRET);
    res.cookie('oidc_tx', consentTxState, cookieOptions(authCookieMaxAgeMs));
    return res.redirect(oauthUiConsentPath);
  }

  const { code } = await issueAuthorizationCode({
    user: session.user,
    clientId: finalClientId,
    redirectUri: finalRedirectUri,
    scope: finalScope,
    nonce: finalNonce || null,
    codeChallenge: finalCodeChallenge,
    codeChallengeMethod: finalChallengeMethod,
    authTime: Math.floor(Number(session.authenticatedAt || Date.now()) / 1000),
    amr: Array.isArray(session.amr) ? session.amr : ['pwd'],
    acr: session.acr || 'urn:doctorsapp:acr:pwd'
  });

  res.clearCookie('oidc_tx', cookieOptions(0));
  return sendAuthorizeResponse({
    code,
    state: finalState
  });
});

app.post('/oauth/token', authRateLimit, oauthEndpointRateLimit, noStore, async (req, res) => {
  try {
    const grantType = String(req.body?.grant_type || '');
    const clientAuth = await authenticateOidcClient(req, {
      endpointPath: '/oauth/token',
      requireConfidential: false
    });
    if (!clientAuth.ok) {
      res.set('WWW-Authenticate', 'Basic realm="oauth2/token"');
      return res.status(401).json({
        error: clientAuth.error,
        error_description: clientAuth.description
      });
    }
    const { clientId } = clientAuth;

    const tokenEndpointUrl = getRuntimeEndpointUrl(req, '/oauth/token');
    const hasDpop = Boolean(req.get('dpop'));
    if (oidcRequireDpop && !hasDpop) {
      await issueDpopNonce(res);
      res.set('WWW-Authenticate', 'DPoP error="use_dpop_nonce"');
      return res.status(401).json({
        error: 'use_dpop_nonce',
        error_description: 'DPoP proof is required'
      });
    }
    const mtlsThumbprint = (!oidcDisableHeaderMtls && oidcEnableMtlsBound) ? getMtlsThumbprint(req) : null;
    if (hasDpop && mtlsThumbprint) {
      return res.status(400).json({
        error: 'invalid_request',
        error_description: 'Use either DPoP or mTLS binding, not both'
      });
    }
    let cnf = null;
    let tokenType = 'Bearer';
    if (hasDpop) {
      const dpopCheck = await verifyDpopProof({
        req,
        htm: 'POST',
        htu: tokenEndpointUrl
      });
      if (!dpopCheck.ok) {
        await issueDpopNonce(res);
        res.set('WWW-Authenticate', `DPoP error="invalid_dpop_proof", error_description="${htmlEscape(dpopCheck.reason || 'Invalid DPoP proof')}"`);
        return res.status(401).json({
          error: 'invalid_dpop_proof',
          error_description: dpopCheck.reason || 'Invalid DPoP proof'
        });
      }
      if (oidcRequireDpopNonce && !(await consumeDpopNonce(dpopCheck.nonce))) {
        await issueDpopNonce(res);
        if (shouldStrictlyEnforceDpopNonce(req)) {
          res.set('WWW-Authenticate', 'DPoP error="use_dpop_nonce"');
          return res.status(401).json({
            error: 'use_dpop_nonce',
            error_description: 'Valid DPoP nonce is required'
          });
        }
      }
      if (oidcRequireDpopNonce) {
        await issueDpopNonce(res);
      }
      cnf = { jkt: dpopCheck.jkt };
      tokenType = 'DPoP';
    } else if (mtlsThumbprint) {
      cnf = { 'x5t#S256': mtlsThumbprint };
    }

    if (grantType === 'authorization_code') {
      const code = String(req.body?.code || '');
      const redirectUri = String(req.body?.redirect_uri || '');
      const codeVerifier = String(req.body?.code_verifier || '');
      if (!code || !redirectUri || !codeVerifier) {
        return res.status(400).json({
          error: 'invalid_request',
          error_description: 'code, redirect_uri, and code_verifier are required'
        });
      }

      const tokenSet = await exchangeAuthorizationCodeForTokens({
        code,
        clientId,
        redirectUri,
        codeVerifier,
        issuer: oidcIssuer,
        cnf,
        tokenType
      });
      return res.json(tokenSet);
    }

    if (grantType === 'refresh_token') {
      const refreshToken = String(req.body?.refresh_token || '');
      if (!refreshToken) {
        return res.status(400).json({
          error: 'invalid_request',
          error_description: 'refresh_token is required'
        });
      }

      const tokenSet = await exchangeRefreshToken({
        refreshToken,
        clientId,
        issuer: oidcIssuer,
        cnf,
        tokenType
      });
      return res.json(tokenSet);
    }

    return res.status(400).json({
      error: 'unsupported_grant_type',
      error_description: 'Supported grants: authorization_code, refresh_token'
    });
  } catch (error) {
    return res.status(400).json({
      error: 'invalid_grant',
      error_description: error.message
    });
  }
});

app.get('/oauth/userinfo', noStore, async (req, res) => {
  const authorization = req.get('authorization') || '';
  const hasBearer = authorization.startsWith('Bearer ');
  const hasDpopScheme = authorization.startsWith('DPoP ');
  if (!hasBearer && !hasDpopScheme) {
    res.set('WWW-Authenticate', 'Bearer realm="userinfo"');
    return res.status(401).json({ error: 'invalid_token' });
  }

  const accessToken = authorization.slice((hasDpopScheme ? 'DPoP ' : 'Bearer ').length).trim();
  const accessRecord = await getAccessToken(accessToken);
  if (!accessRecord) {
    res.set('WWW-Authenticate', 'Bearer error="invalid_token"');
    return res.status(401).json({ error: 'invalid_token' });
  }

  if (oidcRequireDpop) {
    const dpopRequiredCheck = await verifyDpopProof({
      req,
      htm: 'GET',
      htu: getRuntimeEndpointUrl(req, '/oauth/userinfo'),
      accessToken
    });
    if (!dpopRequiredCheck.ok) {
      await issueDpopNonce(res);
      res.set('WWW-Authenticate', 'DPoP error="use_dpop_nonce"');
      return res.status(401).json({ error: 'use_dpop_nonce' });
    }
    if (oidcRequireDpopNonce && !(await consumeDpopNonce(dpopRequiredCheck.nonce))) {
      await issueDpopNonce(res);
      if (shouldStrictlyEnforceDpopNonce(req)) {
        res.set('WWW-Authenticate', 'DPoP error="use_dpop_nonce"');
        return res.status(401).json({ error: 'use_dpop_nonce' });
      }
    }
    if (oidcRequireDpopNonce) {
      await issueDpopNonce(res);
    }
    const tokenJkt = accessRecord.user?.cnf?.jkt || null;
    if (tokenJkt && dpopRequiredCheck.jkt !== tokenJkt) {
      res.set('WWW-Authenticate', 'DPoP error="invalid_dpop_proof"');
      return res.status(401).json({ error: 'invalid_dpop_proof' });
    }
  }

  const tokenCnf = accessRecord.user?.cnf || null;
  if (!oidcRequireDpop && tokenCnf?.jkt) {
    const dpopCheck = await verifyDpopProof({
      req,
      htm: 'GET',
      htu: getRuntimeEndpointUrl(req, '/oauth/userinfo'),
      accessToken
    });
    if (!dpopCheck.ok || dpopCheck.jkt !== tokenCnf.jkt) {
      res.set('WWW-Authenticate', 'DPoP error="invalid_dpop_proof"');
      return res.status(401).json({ error: 'invalid_dpop_proof' });
    }
  }
  if (!oidcDisableHeaderMtls && tokenCnf?.['x5t#S256']) {
    const presentedThumbprint = getMtlsThumbprint(req);
    if (!presentedThumbprint || presentedThumbprint !== tokenCnf['x5t#S256']) {
      res.set('WWW-Authenticate', 'Bearer error="invalid_token"');
      return res.status(401).json({ error: 'invalid_token' });
    }
  }

  return res.json({
    sub: accessRecord.user.sub || accessRecord.user.id,
    role: accessRecord.user.role || 'user',
    status: accessRecord.user.status || 'approved',
    name: accessRecord.user.name || null,
    email: accessRecord.user.email || null,
    email_verified: Boolean(accessRecord.user.email)
  });
});

app.post('/oauth/introspect', authRateLimit, oauthEndpointRateLimit, noStore, async (req, res) => {
  const clientAuth = await authenticateOidcClient(req, {
    endpointPath: '/oauth/introspect',
    requireConfidential: true
  });
  if (!clientAuth.ok) {
    return res.status(401).json({ error: 'invalid_client' });
  }
  const { clientId } = clientAuth;

  const token = String(req.body?.token || '');
  if (!token) {
    return res.status(400).json({ error: 'invalid_request' });
  }

  const payload = await introspectTokenValue(token);
  if (payload.active && payload.client_id !== clientId) {
    return res.json({ active: false });
  }

  return res.json(payload);
});

app.post('/oauth/revoke', authRateLimit, oauthEndpointRateLimit, noStore, async (req, res) => {
  const clientAuth = await authenticateOidcClient(req, {
    endpointPath: '/oauth/revoke',
    requireConfidential: true
  });
  if (!clientAuth.ok) {
    res.set('WWW-Authenticate', 'Basic realm="oauth2/revoke"');
    return res.status(401).json({ error: 'invalid_client' });
  }
  const { clientId } = clientAuth;

  const token = String(req.body?.token || '');
  const tokenTypeHint = req.body?.token_type_hint ? String(req.body.token_type_hint) : null;
  if (token) {
    const payload = await introspectTokenValue(token);
    if (payload.active && payload.client_id === clientId) {
      await revokeTokenByValue(token, tokenTypeHint);
    }
  }

  return res.status(200).send();
});

app.get('/oauth/logout', noStore, async (req, res) => {
  const postLogoutRedirectUri = req.query.post_logout_redirect_uri
    ? String(req.query.post_logout_redirect_uri)
    : null;
  const state = req.query.state ? String(req.query.state) : null;

  if (req.signedCookies.sid) {
    const session = await getSession(req.signedCookies.sid);
    if (session?.user?.sub) {
      await clearOidcConsent({
        userSub: session.user.sub
      });
    }
    await deleteSession(req.signedCookies.sid);
  }
  res.clearCookie('sid', cookieOptions(0));
  res.clearCookie('csrf_token', {
    httpOnly: false,
    secure: isProduction,
    sameSite: 'lax',
    path: '/'
  });

  if (postLogoutRedirectUri) {
    if (!(await isAllowedPostLogoutRedirect(postLogoutRedirectUri))) {
      return res.status(400).json({
        error: 'invalid_request',
        error_description: 'post_logout_redirect_uri is not allowed'
      });
    }
    const redirect = new URL(postLogoutRedirectUri);
    if (state) {
      redirect.searchParams.set('state', state);
    }
    return res.redirect(redirect.toString());
  }
  return res.status(204).send();
});

app.get('/auth/oidc/popup-launch', authRateLimit, noStore, (_req, res) => {
  const loginUrl = `${oidcIssuer}/auth/oidc/login?mode=popup`;
  const escapedLoginUrl = JSON.stringify(loginUrl);
  const escapedClientUrl = JSON.stringify(getClientDashboardUrl());
  const escapedClientOrigin = JSON.stringify(clientOrigin);

  return sendInlineScriptHtml(res, `<!doctype html>
<html>
  <head>
    <meta charset="utf-8" />
    <title>CDIS OAuth Popup</title>
    <meta name="viewport" content="width=device-width, initial-scale=1" />
  </head>
  <body style="font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;padding:24px;max-width:520px;margin:0 auto;">
    <h1 style="margin:0 0 12px;font-size:1.1rem;">CDIS OAuth Login</h1>
    <p style="margin:0 0 16px;color:#334155;">Opening secure login popup. If blocked, click the button.</p>
    <button id="open" style="padding:10px 14px;border-radius:8px;border:1px solid #cbd5e1;background:#0f172a;color:#fff;cursor:pointer;">Open Login Popup</button>
    <p id="status" style="margin-top:12px;color:#475569;font-size:0.9rem;"></p>
    <script>
      (() => {
        const popupUrl = ${escapedLoginUrl};
        const clientUrl = ${escapedClientUrl};
        const clientOrigin = ${escapedClientOrigin};
        const statusEl = document.getElementById('status');
        const button = document.getElementById('open');
        let popupWindow = null;

        const openPopup = () => {
          const width = 520;
          const height = 700;
          const left = Math.max(0, Math.round((window.screen.width - width) / 2));
          const top = Math.max(0, Math.round((window.screen.height - height) / 2));
          popupWindow = window.open(
            popupUrl,
            'cdis_oauth_popup',
            'popup=yes,toolbar=no,location=yes,status=no,menubar=no,scrollbars=yes,resizable=yes,width=' + width + ',height=' + height + ',left=' + left + ',top=' + top
          );
          if (!popupWindow) {
            statusEl.textContent = 'Popup blocked. Please allow popups and click again.';
            return;
          }
          statusEl.textContent = 'Popup opened. Complete login there.';
          popupWindow.focus();
        };

        button.addEventListener('click', openPopup);
        window.addEventListener('message', (event) => {
          if (event.origin !== new URL(popupUrl).origin) return;
          if (event.data?.source !== 'doctorsapp-oidc-popup') return;
          if (event.data?.ok) {
            statusEl.textContent = 'Login successful. Redirecting...';
            window.location.assign(clientUrl);
            return;
          }
          statusEl.textContent = event.data?.message || 'Login failed.';
        });

        setTimeout(openPopup, 80);
      })();
    </script>
  </body>
</html>`);
});

app.get('/auth/oidc/login', authRateLimit, noStore, async (req, res) => {
  try {
    const loginHint = req.query.login_hint ? String(req.query.login_hint).trim() : '';
    const mode = req.query.mode === 'popup' ? 'popup' : 'redirect';
    const authorizeUrl = await buildDashboardAuthorizeUrl(req, res, loginHint, mode);
    return res.redirect(authorizeUrl);
  } catch (error) {
    return res.status(500).send(error.message || 'OIDC login init failed');
  }
});

app.post('/auth/oidc/login/password', authRateLimit, noStore, requireTrustedOrigin, async (req, res) => {
  const login = String(req.body?.login || '').trim();
  const password = String(req.body?.password || '');
  const mode = req.body?.mode === 'popup' ? 'popup' : 'redirect';
  const comboGuard = await ensureLoginComboAllowed('oidc_password_login', req, login || 'unknown');
  if (!comboGuard.allowed) {
    return res.status(429).send(`Too many login attempts. Retry in ${comboGuard.retryAfterSec}s`);
  }
  if (!login || !password) {
    return res.status(400).send('Email/username and password are required');
  }

  const { principal, authFailure } = await resolvePrincipalFromLogin(login, password);
  if (!principal) {
    await recordLoginComboFailure('oidc_password_login', req, login || 'unknown');
    if (authFailure?.reason === 'locked') {
      return res.status(429).send('Account temporarily locked');
    }
    return res.status(401).send('Invalid credentials');
  }
  if (principal.status === 'pending') {
    return res.status(403).send('Account approval is pending');
  }

  if (req.signedCookies.sid) {
    await deleteSession(req.signedCookies.sid);
  }

  const user = { ...principal, sub: principal.id };
  const { id: sessionId, csrfToken } = await createSession({
    user,
    authType: 'local_oidc_pending',
    pendingOidc: true,
    authenticatedAt: Date.now(),
    amr: ['pwd'],
    acr: 'urn:doctorsapp:acr:pwd'
  }, {
    ip: req.ip,
    userAgent: req.get('user-agent') || null
  });
  setSessionCookies(res, sessionId, csrfToken);
  await clearLoginComboFailures('oidc_password_login', req, login || principal.id || 'unknown');

  try {
    const authorizeUrl = await buildDashboardAuthorizeUrl(req, res, login.includes('@') ? login : '', mode);
    return res.status(200).json({ authorizeUrl });
  } catch (error) {
    return res.status(500).send(error.message || 'OIDC login init failed');
  }
});

app.get('/auth/oidc/callback', authRateLimit, noStore, async (req, res) => {
  const { code, state, error, error_description: errorDescription } = req.query;
  const txCookie = req.signedCookies[oidcDashboardTxCookieName];
  const txState = unsealState(String(txCookie || ''), COOKIE_SIGNING_SECRET);
  const returnMode = (txState?.returnMode === 'popup' || String(req.query.popup || '') === '1')
    ? 'popup'
    : 'redirect';
  const clearPendingOidcSession = async () => {
    const sid = req.signedCookies.sid;
    if (!sid) return;
    const session = await getSession(sid);
    if (!session?.pendingOidc) return;
    await deleteSession(sid);
    res.clearCookie('sid', cookieOptions(0));
    res.clearCookie('csrf_token', {
      httpOnly: false,
      secure: isProduction,
      sameSite: 'lax',
      path: '/'
    });
  };

    if (error) {
      await clearPendingOidcSession();
      const errorMessage = `OIDC login failed: ${error}${errorDescription ? ` (${errorDescription})` : ''}`;
      if (returnMode === 'popup') {
        return sendInlineScriptHtml(res, renderPopupResultPage({
          source: 'doctorsapp-oidc-popup',
          ok: false,
          message: errorMessage
        }), 400);
      }
      return res.status(400).send(errorMessage);
    }
    if (!code || !state) {
      await clearPendingOidcSession();
      if (returnMode === 'popup') {
        return sendInlineScriptHtml(res, renderPopupResultPage({
          source: 'doctorsapp-oidc-popup',
          ok: false,
          message: 'Missing code or state'
        }), 400);
      }
      return res.status(400).send('Missing code or state');
    }

  if (!txState || Date.now() - Number(txState.createdAt || 0) > authCookieMaxAgeMs) {
    await clearPendingOidcSession();
    res.clearCookie(oidcDashboardTxCookieName, cookieOptions(0));
    if (returnMode === 'popup') {
      return sendInlineScriptHtml(res, renderPopupResultPage({
        source: 'doctorsapp-oidc-popup',
        ok: false,
        message: 'Invalid or expired OIDC login transaction'
      }), 400);
    }
    return res.status(400).send('Invalid or expired OIDC login transaction');
  }
  if (String(state) !== String(txState.state || '')) {
    await clearPendingOidcSession();
    res.clearCookie(oidcDashboardTxCookieName, cookieOptions(0));
    if (returnMode === 'popup') {
      return sendInlineScriptHtml(res, renderPopupResultPage({
        source: 'doctorsapp-oidc-popup',
        ok: false,
        message: 'OIDC state mismatch'
      }), 400);
    }
    return res.status(400).send('OIDC state mismatch');
  }

  try {
    const callbackCandidates = Array.from(new Set([
      txState.callbackUri || `${resolveRequestOrigin(req)}${oidcDashboardCallbackPath}`,
      ...alternateLoopbackCallbackUris(txState.callbackUri || `${resolveRequestOrigin(req)}${oidcDashboardCallbackPath}`)
    ]));

    let tokenSet = null;
    let exchangeError = null;
    for (const redirectCandidate of callbackCandidates) {
      try {
        tokenSet = await exchangeAuthorizationCodeForTokens({
          code: String(code),
          clientId: oidcDefaultClientId,
          redirectUri: redirectCandidate,
          codeVerifier: txState.verifier,
          issuer: oidcIssuer
        });
        break;
      } catch (error) {
        exchangeError = error;
      }
    }
    if (!tokenSet) {
      throw exchangeError || new Error('OIDC code exchange failed');
    }

    const userInfo = await resolveUserInfo(tokenSet.access_token);
    if (!userInfo?.sub) {
      return res.status(401).send('Unable to resolve user profile');
    }

    const user = {
      sub: userInfo.sub,
      id: userInfo.sub,
      role: userInfo.role || 'user',
      status: userInfo.status || 'approved',
      name: userInfo.name || 'User',
      email: userInfo.email || null
    };

    if (req.signedCookies.sid) {
      await deleteSession(req.signedCookies.sid);
    }

    const { id: sessionId, csrfToken } = await createSession({
      user,
      authType: 'local_oidc',
      accessToken: tokenSet.access_token,
      refreshToken: tokenSet.refresh_token || null,
      tokenType: tokenSet.token_type || 'Bearer',
      expiresIn: tokenSet.expires_in || null,
      authenticatedAt: Date.now(),
      amr: ['pwd'],
      acr: 'urn:doctorsapp:acr:pwd'
    }, {
      ip: req.ip,
      userAgent: req.get('user-agent') || null
    });

    setSessionCookies(res, sessionId, csrfToken);
    res.clearCookie(oidcDashboardTxCookieName, cookieOptions(0));
    if (returnMode === 'popup') {
      return sendInlineScriptHtml(res, renderPopupResultPage({
        source: 'doctorsapp-oidc-popup',
        ok: true
      }), 200);
    }
    return res.redirect(getClientDashboardUrl());
  } catch (callbackError) {
    await clearPendingOidcSession();
    res.clearCookie(oidcDashboardTxCookieName, cookieOptions(0));
    logSecurityEvent('oidc_dashboard_login_failed', {
      error: callbackError.message,
      ip: req.ip
    });
    if (returnMode === 'popup') {
      return sendInlineScriptHtml(res, renderPopupResultPage({
        source: 'doctorsapp-oidc-popup',
        ok: false,
        message: `OIDC login callback failed: ${callbackError.message || 'unknown error'}`
      }), 401);
    }
    return res.status(401).send(`OIDC login callback failed: ${callbackError.message || 'unknown error'}`);
  }
});

app.post('/oauth/register', authRateLimit, oauthEndpointRateLimit, noStore, requireAuth, requireRole('admin'), requireTrustedOrigin, requireCsrf, async (req, res) => {
  if (isProduction && !oidcDynamicClientRegistrationEnabled) {
    return res.status(403).json({
      error: 'dynamic_client_registration_disabled'
    });
  }
  const {
    client_id: clientId,
    client_secret: clientSecret,
    redirect_uris: redirectUris,
    scope,
    confidential = false
  } = req.body || {};

  const normalizedClientId = String(clientId || '').trim();
  if (!normalizedClientId || !Array.isArray(redirectUris) || !redirectUris.length) {
    return res.status(400).json({
      error: 'client_id and redirect_uris are required'
    });
  }
  const validatedRedirectUris = validateClientRedirectUris(redirectUris);
  if (!validatedRedirectUris.ok) {
    return res.status(400).json({
      error: validatedRedirectUris.reason
    });
  }
  if (typeof clientSecret === 'string' && clientSecret.length > 0 && clientSecret.length < 32) {
    return res.status(400).json({
      error: 'client_secret must be at least 32 characters'
    });
  }

  const record = await upsertOidcClient({
    clientId: normalizedClientId,
    clientSecret: clientSecret ? String(clientSecret) : null,
    redirectUris: validatedRedirectUris.uris,
    allowedScopes: parseScope(scope || OIDC_ALLOWED_SCOPES),
    confidential: Boolean(confidential)
  });

  return res.status(201).json(record);
});

app.get('/oauth/clients', noStore, requireAuth, requireRole('admin'), async (_req, res) => {
  return res.json({ clients: await listOidcClients() });
});

app.post('/oauth/clients/:clientId/rotate-secret', authRateLimit, oauthEndpointRateLimit, noStore, requireAuth, requireRole('admin'), requireTrustedOrigin, requireCsrf, async (req, res) => {
  const newSecret = randomToken(32);
  const updated = await rotateOidcClientSecret(req.params.clientId, newSecret);
  if (!updated) {
    return res.status(404).json({ error: 'Client not found' });
  }
  return res.status(200).json({
    ...updated,
    clientSecret: newSecret
  });
});

app.post('/oauth/clients/:clientId/revoke', authRateLimit, oauthEndpointRateLimit, noStore, requireAuth, requireRole('admin'), requireTrustedOrigin, requireCsrf, async (req, res) => {
  const deleted = await deleteOidcClient(req.params.clientId);
  if (!deleted) {
    return res.status(404).json({ error: 'Client not found' });
  }
  return res.status(204).send();
});

app.get('/api/admin/infrastructure', noStore, requireAuth, requireRole('admin'), async (_req, res) => {
  const saved = getInfrastructureConfig();
  return res.status(200).json({
    config: {
      databaseUrl: saved.databaseUrl || process.env.DATABASE_URL || '',
      redisUrl: saved.redisUrl || process.env.REDIS_URL || '',
      redirectUris: saved.redirectUris?.length
        ? saved.redirectUris
        : (process.env.OIDC_REDIRECT_URIS || '')
          .split(',')
          .map((item) => item.trim())
          .filter(Boolean),
      updatedAt: saved.updatedAt || null
    }
  });
});

app.post('/api/admin/infrastructure/test', authRateLimit, noStore, requireAuth, requireRole('admin'), requireTrustedOrigin, requireCsrf, async (req, res) => {
  const { databaseUrl = '', redisUrl = '', redirectUris = [] } = req.body || {};
  const redirectValidationFailureMessage = 'Redirect URI validation failed. Check scheme/domain and try again.';

  const [dbTest, redisTest] = await Promise.all([
    databaseUrl ? testPostgresConnection(databaseUrl) : Promise.resolve({ ok: false, message: 'Skipped (empty DATABASE_URL)' }),
    redisUrl ? testRedisConnection(redisUrl) : Promise.resolve({ ok: false, message: 'Skipped (empty REDIS_URL)' })
  ]);

  let redirectsValidation = { ok: true, message: 'Redirect URIs are valid' };
  const checkedRedirects = Array.isArray(redirectUris) ? redirectUris : [];
  if (checkedRedirects.length > 0) {
    const validated = validateClientRedirectUris(checkedRedirects);
    if (!validated.ok) {
      redirectsValidation = { ok: false, message: redirectValidationFailureMessage };
    }
  }

  return res.status(200).json({
    tests: {
      database: dbTest,
      redis: redisTest,
      redirects: redirectsValidation
    }
  });
});

app.post('/api/admin/infrastructure', authRateLimit, noStore, requireAuth, requireRole('admin'), requireTrustedOrigin, requireCsrf, async (req, res) => {
  const { databaseUrl = '', redisUrl = '', redirectUris = [] } = req.body || {};
  const redirectValidationFailureMessage = 'Redirect URI validation failed. Check scheme/domain and try again.';
  const proposedRedirectUris = Array.isArray(redirectUris)
    ? redirectUris.map((item) => String(item || '').trim()).filter(Boolean)
    : [];

  let nextRedirectUris = proposedRedirectUris;
  if (nextRedirectUris.length === 0) {
    const existing = getInfrastructureConfig();
    const fallbackFromEnv = (process.env.OIDC_REDIRECT_URIS || '')
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean);
    nextRedirectUris = existing.redirectUris?.length ? existing.redirectUris : fallbackFromEnv;
  }

  const validatedRedirectUris = validateClientRedirectUris(nextRedirectUris);
  if (!validatedRedirectUris.ok) {
    return res.status(400).json({ error: redirectValidationFailureMessage });
  }

  try {
    const saved = saveInfrastructureConfig({
      databaseUrl,
      redisUrl,
      redirectUris: validatedRedirectUris.uris
    });

    process.env.DATABASE_URL = saved.databaseUrl || '';
    process.env.REDIS_URL = saved.redisUrl || '';
    process.env.OIDC_REDIRECT_URIS = saved.redirectUris.join(',');

    const currentDefaultClient = await getOidcClient(oidcDefaultClientId);
    if (currentDefaultClient) {
      const nextRedirectUris = Array.from(new Set([
        ...(currentDefaultClient.redirectUris || []),
        ...saved.redirectUris
      ]));
      await upsertOidcClient({
        clientId: currentDefaultClient.clientId,
        clientSecret: null,
        redirectUris: nextRedirectUris,
        allowedScopes: currentDefaultClient.allowedScopes || oidcDefaultAllowedScopes,
        confidential: Boolean(currentDefaultClient.confidential)
      });
    }

    const envPersist = persistEnvConfig(saved);
    if (saved.redisUrl) {
      try {
        await distributedCache.init();
      } catch {
        // Keep in-memory if redis setup is not reachable yet.
      }
    }

    return res.status(200).json({
      config: saved,
      message: envPersist.ok
        ? 'Infrastructure saved. Redis is applied immediately if reachable. Restart recommended for DB-mode consistency.'
        : `Infrastructure saved, but env persistence failed: ${envPersist.message}`
    });
  } catch (error) {
    return res.status(400).json({
      error: error.message || 'Failed to save infrastructure config'
    });
  }
});

app.post('/auth/admin/login', authRateLimit, noStore, requireTrustedOrigin, async (req, res) => {
  const { username, password } = req.body || {};
  const loginId = String(username || '').trim().toLowerCase();
  const comboGuard = await ensureLoginComboAllowed('admin_login', req, loginId || 'unknown');
  if (!comboGuard.allowed) {
    return res.status(429).send(`Too many login attempts. Retry in ${comboGuard.retryAfterSec}s`);
  }
  const result = await verifyAdminCredentialsDetailed({ username, password });
  const admin = result.user;
  if (!admin) {
    await recordLoginComboFailure('admin_login', req, loginId || 'unknown');
    if (result.reason === 'locked') {
      return res.status(429).send('Admin account temporarily locked due to failed attempts');
    }
    logSecurityEvent('admin_login_failed', {
      ip: req.ip,
      userAgent: req.get('user-agent') || null
    });
    return res.status(401).send('Invalid admin credentials');
  }

  if (requireAdminMfa) {
    const mfaCode = String(req.body?.mfaCode || '').trim();
    const mfaUsername = String(admin.username || username || '').trim();
    const mfaConfig = ensureAdminMfaConfig({
      username: mfaUsername,
      accountName: String(admin.email || mfaUsername || 'admin'),
      issuer: adminMfaIssuer
    });

    if (!mfaCode) {
      const response = {
        mfaRequired: true,
        mfaSetupRequired: Boolean(mfaConfig.setupPending),
        message: 'MFA code is required for admin login'
      };
      if (mfaConfig.setupPending) {
        response.otpauthUrl = mfaConfig.otpauthUrl;
        try {
          response.qrCodeDataUrl = await QRCode.toDataURL(mfaConfig.otpauthUrl);
        } catch {
          response.qrCodeDataUrl = null;
        }
      }
      return res.status(mfaConfig.setupPending ? 428 : 401).json(response);
    }

    const mfaVerify = verifyAndActivateAdminMfa({
      username: mfaUsername,
      token: mfaCode
    });
    if (!mfaVerify.ok) {
      return res.status(401).json({
        mfaRequired: true,
        message: 'Invalid MFA code'
      });
    }
  }

  if (req.signedCookies.sid) {
    await deleteSession(req.signedCookies.sid);
  }

  const user = { ...admin, sub: admin.id };

  const { id: sessionId, csrfToken } = await createSession({
    user,
    authType: 'local_admin',
    authenticatedAt: Date.now(),
    amr: requireAdminMfa ? ['pwd', 'otp'] : ['pwd'],
    acr: requireAdminMfa ? 'urn:doctorsapp:acr:pwd+otp' : 'urn:doctorsapp:acr:pwd'
  }, {
    ip: req.ip,
    userAgent: req.get('user-agent') || null
  });

  setSessionCookies(res, sessionId, csrfToken);
  await clearLoginComboFailures('admin_login', req, loginId || admin.username || 'unknown');

  logSecurityEvent('admin_login_succeeded', {
    sessionId,
    ip: req.ip
  });

  return res.status(200).json({ authenticated: true, user });
});

app.post('/auth/user/check-email', authRateLimit, noStore, requireTrustedOrigin, async (req, res) => {
  const { email } = req.body || {};
  const normalizedEmail = String(email || '').trim().toLowerCase();
  if (!normalizedEmail) {
    return res.status(400).send('email is required');
  }
  const available = !(await isEmailInUseAsync(normalizedEmail));
  return res.status(200).json({ available });
});

app.post('/auth/user/signup', authRateLimit, noStore, requireTrustedOrigin, async (req, res) => {
  const {
    name,
    email,
    phone,
    city,
    password,
    aadhaarVerificationToken
  } = req.body || {};

  if (!name || !email || !phone || !password) {
    return res.status(400).send('name, email, phone, and password are required');
  }
  if (String(password).length < 8) {
    return res.status(400).send('password must be at least 8 characters');
  }

  let aadhaarVerification = null;
  if (requireAadhaarVerificationForSignup) {
    if (!aadhaarVerificationToken) {
      return res.status(400).send('Aadhaar verification is required before signup');
    }
    try {
      aadhaarVerification = consumeVerificationToken(String(aadhaarVerificationToken));
    } catch (error) {
      return res.status(400).send(error.message || 'Invalid Aadhaar verification token');
    }
  }

  try {
    const shouldAutoApprove = !requireAdminApprovalForSignup;
    const approvedAt = shouldAutoApprove ? new Date().toISOString() : null;
    const createdUser = await createUser({
      name,
      email,
      phone,
      city,
      password,
      status: shouldAutoApprove ? 'approved' : 'pending',
      approvedAt,
      aadhaar: aadhaarVerification
        ? {
          masked: aadhaarVerification.aadhaarMasked,
          last4: aadhaarVerification.aadhaarLast4,
          verifiedAt: aadhaarVerification.verifiedAt,
          provider: aadhaarVerification.provider
        }
        : null
    });
    logSecurityEvent('user_signup_pending', {
      userSub: createdUser.id,
      ip: req.ip
    });

    const sessionUser = {
      ...createdUser,
      sub: createdUser.id
    };

    if (!shouldAutoApprove) {
      return res.status(201).json({
        authenticated: false,
        pending: true,
        user: sessionUser,
        message: 'Account created. Waiting for admin approval.'
      });
    }

    const { id: sessionId, csrfToken } = await createSession({
      user: sessionUser,
      authType: 'local_user',
      authenticatedAt: Date.now(),
      amr: ['pwd'],
      acr: 'urn:doctorsapp:acr:pwd'
    }, {
      ip: req.ip,
      userAgent: req.get('user-agent') || null
    });
    setSessionCookies(res, sessionId, csrfToken);

    return res.status(201).json({
      authenticated: true,
      pending: false,
      user: sessionUser,
      message: 'Account created and verified successfully.'
    });
  } catch (error) {
    return res.status(409).send(error.message || 'Signup failed');
  }
});

app.post('/auth/aadhaar-otp/request', aadhaarOtpRateLimit, noStore, requireTrustedOrigin, async (req, res) => {
  const { aadhaar } = req.body || {};
  const normalizedAadhaar = String(aadhaar || '').replace(/\D/g, '');

  if (!/^\d{12}$/.test(normalizedAadhaar)) {
    return res.status(400).send('Valid 12-digit Aadhaar number is required');
  }

  try {
    const providerResponse = await requestAadhaarOtp({ aadhaar: normalizedAadhaar });
    const challenge = createOtpChallenge({
      aadhaar: normalizedAadhaar,
      provider: providerResponse.provider,
      providerTxnId: providerResponse.providerTxnId || null,
      mobileMask: providerResponse.mobileMask || null,
      otp: providerResponse.otp || null
    });

    const payload = {
      provider: getAadhaarOtpProvider(),
      challengeId: challenge.challengeId,
      expiresAt: challenge.expiresAt,
      aadhaarMasked: challenge.maskedAadhaar,
      mobileMask: challenge.mobileMask || null
    };

    if (providerResponse.debugOtp) {
      payload.debugOtp = providerResponse.debugOtp;
    }

    return res.status(200).json(payload);
  } catch (error) {
    logSecurityEvent('aadhaar_otp_request_failed', {
      ip: req.ip,
      error: error.message
    });
    return res.status(502).send(error.message || 'Failed to request Aadhaar OTP');
  }
});

app.post('/auth/aadhaar-otp/verify', aadhaarOtpRateLimit, noStore, requireTrustedOrigin, async (req, res) => {
  const { challengeId, otp } = req.body || {};
  if (!challengeId || !otp) {
    return res.status(400).send('challengeId and otp are required');
  }

  let challenge = null;
  try {
    challenge = assertChallengeForVerification(String(challengeId));
  } catch (error) {
    return res.status(400).send(error.message || 'Invalid Aadhaar OTP challenge');
  }

  try {
    if (challenge.provider === 'mock') {
      verifyMockOtp(challenge.id, String(otp));
    } else {
      await verifyAadhaarOtp({ challenge, otp: String(otp) });
    }

    const verification = markChallengeVerified(challenge.id);
    return res.status(200).json({
      verified: true,
      provider: challenge.provider,
      verificationToken: verification.token,
      verificationExpiresAt: verification.expiresAt,
      aadhaarMasked: verification.aadhaarMasked
    });
  } catch (error) {
    logSecurityEvent('aadhaar_otp_verify_failed', {
      ip: req.ip,
      challengeId: String(challengeId),
      error: error.message
    });
    return res.status(400).send(error.message || 'Aadhaar OTP verification failed');
  }
});

app.post('/auth/user/login', authRateLimit, noStore, requireTrustedOrigin, async (req, res) => {
  const { email, password } = req.body || {};
  const comboEmail = String(email || '').trim().toLowerCase() || 'unknown';
  const comboGuard = await ensureLoginComboAllowed('user_login', req, comboEmail);
  if (!comboGuard.allowed) {
    return res.status(429).send(`Too many login attempts. Retry in ${comboGuard.retryAfterSec}s`);
  }
  if (!email || !password) {
    return res.status(400).send('email and password are required');
  }

  let validUser = null;
  const normalizedEmail = String(email || '').trim().toLowerCase();

  if (allowDemoLogin && normalizedEmail === 'demo' && password === 'Demo') {
    validUser = {
      id: 'demo-user-id',
      role: 'user',
      status: 'approved',
      name: 'Demo User',
      email: 'demo@example.com',
      phone: '0000000000',
      city: 'Demo City',
      aadhaar: {
        masked: 'XXXXXXXX0000',
        last4: '0000',
        verifiedAt: new Date().toISOString(),
        provider: 'bypass'
      },
      createdAt: new Date().toISOString(),
      approvedAt: new Date().toISOString()
    };
  } else {
    const result = await verifyUserCredentialsDetailed({ email, password });
    validUser = result.user;
    if (!validUser && result.reason === 'locked') {
      return res.status(429).send('Account temporarily locked due to failed attempts');
    }
  }

  if (!validUser) {
    await recordLoginComboFailure('user_login', req, comboEmail);
    logSecurityEvent('user_login_failed', {
      email,
      ip: req.ip
    });
    return res.status(401).send('Invalid email or password');
  }
  if (requireAadhaarVerificationForSignup && !validUser.aadhaar?.verifiedAt) {
    logSecurityEvent('user_login_blocked_aadhaar_unverified', {
      email,
      userSub: validUser.id,
      ip: req.ip
    });
    return res.status(403).send('Aadhaar verification is required before dashboard access');
  }
  if (validUser.status !== 'approved') {
    logSecurityEvent('user_login_blocked_pending', {
      email,
      userSub: validUser.id,
      ip: req.ip
    });
    return res.status(403).send('Account is pending admin approval');
  }

  const user = {
    ...validUser,
    sub: validUser.id
  };

  if (req.signedCookies.sid) {
    await deleteSession(req.signedCookies.sid);
  }

  const { id: sessionId, csrfToken } = await createSession({
    user,
    authType: 'local_user',
    authenticatedAt: Date.now(),
    amr: ['pwd'],
    acr: 'urn:doctorsapp:acr:pwd'
  }, {
    ip: req.ip,
    userAgent: req.get('user-agent') || null
  });

  setSessionCookies(res, sessionId, csrfToken);
  await clearLoginComboFailures('user_login', req, comboEmail);

  logSecurityEvent('user_login_succeeded', {
    sessionId,
    userSub: user.sub,
    ip: req.ip
  });

  return res.status(200).json({ authenticated: true, user });
});

app.get('/auth/user/login', noStore, (_req, res) => {
  return res.redirect('/auth/oidc/login');
});

app.post('/auth/face/handoff/init', authRateLimit, noStore, requireTrustedOrigin, async (req, res) => {
  if (!faceAuthEnabled) {
    return res.status(403).send('Face auth handoff is disabled');
  }

  const {
    name,
    email,
    phone,
    city,
    password
  } = req.body || {};

  if (!name || !email || !phone || !password) {
    return res.status(400).send('name, email, phone, and password are required');
  }
  if (String(password).length < 8) {
    return res.status(400).send('password must be at least 8 characters');
  }

  const session = createFaceAuthSession({
    signupPayload: {
      name: String(name).trim(),
      email: String(email).trim(),
      phone: String(phone).trim(),
      city: city ? String(city).trim() : null,
      password: String(password)
    },
    expiresInMs: faceAuthSessionTtlMs
  });

  const deepLink = `${FACE_AUTH_APP_DEEPLINK_SCHEME}?sessionId=${encodeURIComponent(session.sessionId)}&callback=${encodeURIComponent(`${CLIENT_URL}/face-auth-complete`)}`;
  const serverBaseUrl = `${req.protocol}://${req.get('host')}`;
  const handoffUrl = `${serverBaseUrl}/face-auth-launch?sessionId=${encodeURIComponent(session.sessionId)}&deepLink=${encodeURIComponent(deepLink)}`;
  const qrPayload = JSON.stringify({
    sessionId: session.sessionId,
    deepLink,
    handoffUrl
  });

  return res.status(200).json({
    sessionId: session.sessionId,
    webToken: session.webToken,
    status: 'pending',
    deepLink,
    handoffUrl,
    qrPayload,
    expiresAt: session.expiresAt
  });
});

app.get('/face-auth-launch', noStore, (req, res) => {
  const sessionId = String(req.query.sessionId || '');
  const deepLink = String(req.query.deepLink || '');

  if (!sessionId || !deepLink) {
    return res.status(400).send('Invalid face auth launch request');
  }

  const escapedDeepLink = deepLink.replace(/"/g, '&quot;');
  return res.status(200).type('html').send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>ABHA Face Auth Launch</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, Segoe UI, Roboto, sans-serif; padding: 24px; background: #0f1f3a; color: #e6eefc; }
    .card { max-width: 560px; margin: 0 auto; background: #1f3554; border: 1px solid #38577f; border-radius: 12px; padding: 20px; }
    .btn { display: inline-block; margin-top: 12px; padding: 10px 14px; border-radius: 10px; background: #5ea3e7; color: #fff; text-decoration: none; font-weight: 600; }
    code { display: block; margin-top: 12px; padding: 10px; background: #10233f; border-radius: 8px; overflow-wrap: anywhere; }
    p { line-height: 1.45; }
  </style>
</head>
<body>
  <div class="card">
    <h2>ABHA Face Authentication</h2>
    <p>If ABHA Face app is installed, tap the button below to open it.</p>
    <a class="btn" id="openApp" href="${escapedDeepLink}">Open ABHA Face App</a>
    <p>If app does not open, install/update ABHA app and retry.</p>
    <code>${escapedDeepLink}</code>
  </div>
  <script>
    setTimeout(function() {
      window.location.href = "${escapedDeepLink}";
    }, 400);
  </script>
</body>
</html>`);
});

app.get('/auth/face/handoff/:sessionId/status', noStore, requireTrustedOrigin, async (req, res) => {
  if (!faceAuthEnabled) {
    return res.status(403).send('Face auth handoff is disabled');
  }
  const { sessionId } = req.params;
  const webToken = String(req.query.webToken || '');

  try {
    const record = validateFaceAuthAccess({ sessionId, webToken });
    return res.status(200).json({
      sessionId: record.sessionId,
      status: record.status,
      updatedAt: record.updatedAt,
      expiresAt: record.expiresAt,
      error: record.result?.error || null
    });
  } catch (error) {
    return res.status(400).send(error.message || 'Invalid face auth session');
  }
});

app.post('/auth/face/handoff/callback', noStore, requireFaceCallbackAuth, async (req, res) => {
  if (!faceAuthEnabled) {
    return res.status(403).send('Face auth handoff is disabled');
  }

  const {
    sessionId,
    success,
    providerTxnId,
    aadhaarMasked,
    aadhaarLast4,
    error
  } = req.body || {};

  if (!sessionId || typeof success !== 'boolean') {
    return res.status(400).send('sessionId and success are required');
  }

  const updated = updateFaceAuthFromCallback({
    sessionId: String(sessionId),
    providerTxnId: providerTxnId ? String(providerTxnId) : null,
    success,
    aadhaar: success
      ? {
        masked: aadhaarMasked ? String(aadhaarMasked) : (aadhaarLast4 ? `XXXXXXXX${String(aadhaarLast4)}` : null),
        last4: aadhaarLast4 ? String(aadhaarLast4) : null,
        provider: 'abha-face'
      }
      : null,
    error: error ? String(error) : null
  });

  if (!updated) {
    return res.status(404).send('Face auth session not found');
  }

  return res.status(200).json({
    sessionId: updated.sessionId,
    status: updated.status,
    updatedAt: updated.updatedAt
  });
});

app.post('/auth/face/handoff/:sessionId/complete', authRateLimit, noStore, requireTrustedOrigin, async (req, res) => {
  if (!faceAuthEnabled) {
    return res.status(403).send('Face auth handoff is disabled');
  }
  const { sessionId } = req.params;
  const { webToken } = req.body || {};
  if (!webToken) {
    return res.status(400).send('webToken is required');
  }

  let record = null;
  try {
    record = validateFaceAuthAccess({ sessionId, webToken: String(webToken) });
  } catch (error) {
    return res.status(400).send(error.message || 'Invalid face auth session');
  }

  if (record.status !== 'completed') {
    return res.status(409).send('Face auth not completed yet');
  }
  if (record.completedAt) {
    return res.status(409).send('Face auth session already completed');
  }

  const faceAadhaar = record.result?.aadhaar || null;
  if (requireAadhaarVerificationForSignup && !faceAadhaar?.masked) {
    return res.status(400).send('Aadhaar verification missing from face auth callback');
  }

  try {
    const shouldAutoApprove = !requireAdminApprovalForSignup;
    const approvedAt = shouldAutoApprove ? new Date().toISOString() : null;

    const createdUser = await createUser({
      ...record.signupPayload,
      status: shouldAutoApprove ? 'approved' : 'pending',
      approvedAt,
      aadhaar: faceAadhaar
        ? {
          masked: faceAadhaar.masked || null,
          last4: faceAadhaar.last4 || null,
          verifiedAt: record.result?.verifiedAt || new Date().toISOString(),
          provider: faceAadhaar.provider || 'abha-face'
        }
        : null
    });

    const user = { ...createdUser, sub: createdUser.id };
    markFaceAuthSessionCompleted(sessionId);

    if (!shouldAutoApprove) {
      return res.status(201).json({
        authenticated: false,
        pending: true,
        user,
        message: 'Account created. Waiting for admin approval.'
      });
    }

    const { id: browserSessionId, csrfToken } = await createSession({
      user,
      authType: 'local_user',
      authenticatedAt: Date.now(),
      amr: ['pwd'],
      acr: 'urn:doctorsapp:acr:pwd'
    }, {
      ip: req.ip,
      userAgent: req.get('user-agent') || null
    });
    setSessionCookies(res, browserSessionId, csrfToken);

    return res.status(201).json({
      authenticated: true,
      pending: false,
      user,
      message: 'Face authentication completed and dashboard access granted.'
    });
  } catch (error) {
    return res.status(409).send(error.message || 'Face signup completion failed');
  }
});

if (oauthEnabled) {
  app.get('/auth/oauth/login', authRateLimit, oauthEndpointRateLimit, noStore, (req, res) => {
    const { verifier, challenge } = createPkcePair();
    const state = randomToken(24);
    const nonce = randomToken(24);

    const txState = {
      state,
      nonce,
      verifier,
      createdAt: Date.now()
    };

    const sealedState = sealState(txState, COOKIE_SIGNING_SECRET);

    res.cookie('oauth_tx', sealedState, cookieOptions(authCookieMaxAgeMs));

    const authUrl = new URL(OAUTH_AUTHORIZATION_ENDPOINT);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('client_id', OAUTH_CLIENT_ID);
    authUrl.searchParams.set('redirect_uri', OAUTH_REDIRECT_URI);
    authUrl.searchParams.set('scope', OAUTH_SCOPE);
    authUrl.searchParams.set('state', state);
    authUrl.searchParams.set('code_challenge', challenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');
    authUrl.searchParams.set('nonce', nonce);

    return res.redirect(authUrl.toString());
  });

  app.get('/auth/oauth/callback', authRateLimit, oauthEndpointRateLimit, noStore, async (req, res) => {
    try {
      const { code, state, error, error_description: errorDescription } = req.query;

      if (error) {
        logSecurityEvent('oauth_callback_provider_error', {
          error,
          errorDescription: errorDescription || null,
          ip: req.ip
        });
        return res.status(400).send(`OAuth provider error: ${error}${errorDescription ? ` (${errorDescription})` : ''}`);
      }

      if (!code || !state) {
        return res.status(400).send('Missing code or state');
      }

      const sealedTx = req.signedCookies.oauth_tx;
      const txState = unsealState(sealedTx, COOKIE_SIGNING_SECRET);

      if (!txState || txState.state !== state || Date.now() - txState.createdAt > authCookieMaxAgeMs) {
        return res.status(400).send('Invalid or expired OAuth transaction state');
      }

      const tokens = await exchangeAuthorizationCode({
        code,
        codeVerifier: txState.verifier,
        tokenEndpoint: OAUTH_TOKEN_ENDPOINT,
        clientId: OAUTH_CLIENT_ID,
        clientSecret: OAUTH_CLIENT_SECRET,
        redirectUri: OAUTH_REDIRECT_URI
      });

      if (!tokens.id_token) {
        return res.status(400).send('Missing id_token in OAuth response');
      }

      const idTokenClaims = await verifyIdToken({
        idToken: tokens.id_token,
        jwksUri: OAUTH_JWKS_URI,
        issuer: OAUTH_ISSUER,
        audience: OAUTH_AUDIENCE,
        nonce: txState.nonce,
        requireMfa
      });

      const userInfo = tokens.access_token
        ? await fetchUserInfo(OAUTH_USERINFO_ENDPOINT, tokens.access_token)
        : null;

      const user = {
        sub: idTokenClaims.sub,
        role: 'user',
        name: userInfo?.name || idTokenClaims.name || 'OAuth User',
        email: userInfo?.email || idTokenClaims.email || null,
        phone: null,
        city: null
      };

      const { id: sessionId, csrfToken } = await createSession({
        user,
        accessToken: tokens.access_token,
        refreshToken: tokens.refresh_token,
        tokenType: tokens.token_type,
        expiresIn: tokens.expires_in,
        idTokenClaims,
        authType: 'oauth',
        authenticatedAt: Date.now(),
        amr: idTokenClaims.amr || ['federated'],
        acr: idTokenClaims.acr || 'urn:doctorsapp:acr:federated'
      }, {
        ip: req.ip,
        userAgent: req.get('user-agent') || null
      });

      res.clearCookie('oauth_tx', cookieOptions(0));
      setSessionCookies(res, sessionId, csrfToken);

      return res.redirect(CLIENT_URL);
    } catch (error) {
      logSecurityEvent('oauth_callback_failed', {
        error: error.message,
        ip: req.ip
      });
      return res.status(500).send('OAuth callback failed');
    }
  });
}

app.post('/auth/refresh', authRateLimit, noStore, requireAuth, requireTrustedOrigin, requireCsrf, async (req, res) => {
  try {
    if (req.session.authType !== 'oauth') {
      return res.status(400).send('Refresh is only available for OAuth sessions');
    }
    if (!req.session.refreshToken) {
      return res.status(400).send('No refresh token available');
    }

    const oldRefreshToken = req.session.refreshToken;

    const tokens = await refreshAccessToken({
      refreshToken: oldRefreshToken,
      tokenEndpoint: OAUTH_TOKEN_ENDPOINT,
      clientId: OAUTH_CLIENT_ID,
      clientSecret: OAUTH_CLIENT_SECRET
    });

    let updatedClaims = req.session.idTokenClaims || null;
    if (tokens.id_token) {
      updatedClaims = await verifyIdToken({
        idToken: tokens.id_token,
        jwksUri: OAUTH_JWKS_URI,
        issuer: OAUTH_ISSUER,
        audience: OAUTH_AUDIENCE,
        requireMfa
      });
    }

    const nextRefreshToken = tokens.refresh_token || oldRefreshToken;
    const refreshRotated = Boolean(tokens.refresh_token && tokens.refresh_token !== oldRefreshToken);

    if (refreshRotated && OAUTH_REVOCATION_ENDPOINT) {
      try {
        await revokeToken({
          token: oldRefreshToken,
          revocationEndpoint: OAUTH_REVOCATION_ENDPOINT,
          clientId: OAUTH_CLIENT_ID,
          clientSecret: OAUTH_CLIENT_SECRET,
          tokenTypeHint: 'refresh_token'
        });
      } catch (error) {
        logSecurityEvent('refresh_old_token_revoke_failed', {
          error: error.message,
          userSub: req.session.user?.sub || null,
          sessionId: req.sessionId
        });
      }
    }

    await touchSession(req.sessionId, {
      accessToken: tokens.access_token || req.session.accessToken,
      refreshToken: nextRefreshToken,
      tokenType: tokens.token_type || req.session.tokenType,
      expiresIn: tokens.expires_in || req.session.expiresIn,
      idTokenClaims: updatedClaims
    });

    return res.status(204).send();
  } catch (error) {
    logSecurityEvent('token_refresh_failed', {
      error: error.message,
      userSub: req.session.user?.sub || null,
      sessionId: req.sessionId
    });

    await deleteSession(req.sessionId);
    res.clearCookie('sid', cookieOptions(0));
    res.clearCookie('csrf_token', {
      httpOnly: false,
      secure: isProduction,
      sameSite: 'lax',
      path: '/'
    });

    return res.status(401).send('Session refresh failed, please sign in again');
  }
});

app.get('/auth/me', noStore, async (req, res, next) => {
  try {
    const session = await getSession(req.signedCookies.sid);
    if (!session || session.pendingOidc) {
      return res.json({ authenticated: false, user: null });
    }

    return res.json({ authenticated: true, user: session.user });
  } catch (error) {
    return next(error);
  }
});

app.post('/auth/logout', noStore, requireTrustedOrigin, async (req, res, next) => {
  try {
    const sessionId = req.signedCookies.sid || null;
    const session = sessionId ? await getSession(sessionId) : null;

    if (session?.authType === 'oauth' && OAUTH_REVOCATION_ENDPOINT) {
      const revokeTasks = [];
      if (session.refreshToken) {
        revokeTasks.push(
          revokeToken({
            token: session.refreshToken,
            revocationEndpoint: OAUTH_REVOCATION_ENDPOINT,
            clientId: OAUTH_CLIENT_ID,
            clientSecret: OAUTH_CLIENT_SECRET,
            tokenTypeHint: 'refresh_token'
          })
        );
      }
      if (session.accessToken) {
        revokeTasks.push(
          revokeToken({
            token: session.accessToken,
            revocationEndpoint: OAUTH_REVOCATION_ENDPOINT,
            clientId: OAUTH_CLIENT_ID,
            clientSecret: OAUTH_CLIENT_SECRET,
            tokenTypeHint: 'access_token'
          })
        );
      }

      await Promise.allSettled(revokeTasks);
    }

    if (sessionId) {
      if (session?.user?.sub) {
        await clearOidcConsent({
          userSub: session.user.sub
        });
      }
      await deleteSession(sessionId);
    }
    res.clearCookie('sid', cookieOptions(0));
    res.clearCookie('csrf_token', {
      httpOnly: false,
      secure: isProduction,
      sameSite: 'lax',
      path: '/'
    });

    return res.status(204).send();
  } catch (error) {
    return next(error);
  }
});

app.use('/api', requireDpopForProtectedApis);

app.get('/api/protected', noStore, requireAuth, (req, res) => {
  return res.json({
    message: `Protected data for ${req.session.user?.name || req.session.user?.sub || 'user'}`
  });
});

app.get('/api/admin/dashboard', noStore, requireAuth, requireRole('admin'), async (_req, res) => {
  const users = await listUsers();
  const pendingApprovals = await countPendingUsers();
  return res.json({
    title: 'Admin Dashboard',
    stats: {
      totalUsers: users.length,
      pendingApprovals,
      pendingApiAccessRequests: getPendingRequestCount(),
      systemHealth: 'healthy',
      activeAlerts: 0
    }
  });
});

app.get('/api/admin/users', noStore, requireAuth, requireRole('admin'), async (_req, res) => {
  return res.json({ users: await listUsers() });
});

app.post('/api/admin/users/:userId/approve', noStore, requireAuth, requireRole('admin'), requireTrustedOrigin, requireCsrf, async (req, res) => {
  const approvedUser = await approveUserById(req.params.userId);
  if (!approvedUser) {
    return res.status(404).send('User not found');
  }

  logSecurityEvent('admin_user_approved', {
    adminSub: req.session.user?.sub || null,
    userSub: approvedUser.id
  });

  return res.status(200).json({ user: approvedUser });
});

app.post('/api/admin/users/:userId/delete', noStore, requireAuth, requireRole('admin'), requireTrustedOrigin, requireCsrf, async (req, res) => {
  const deletedUser = await deleteUserById(req.params.userId);
  if (!deletedUser) {
    return res.status(404).send('User not found');
  }

  logSecurityEvent('admin_user_deleted', {
    adminSub: req.session.user?.sub || null,
    userSub: deletedUser.id
  });

  return res.status(200).json({ user: deletedUser });
});

app.get('/api/user/dashboard', noStore, requireAuth, requireRole('user'), (req, res) => {
  return res.json({
    title: 'User Dashboard',
    profile: req.session.user,
    tips: [
      'Keep your profile updated.',
      'Use a unique password.',
      'Enable MFA at your identity provider.'
    ]
  });
});

app.get('/api/user/settings', noStore, requireAuth, (req, res) => {
  const userSub = req.session.user?.sub;
  if (!userSub) {
    return res.status(400).send('Invalid session user');
  }

  const settings = getUserSettings(userSub);
  return res.status(200).json({ settings });
});

app.post('/api/user/settings', noStore, requireAuth, requireTrustedOrigin, requireCsrf, (req, res) => {
  const userSub = req.session.user?.sub;
  if (!userSub) {
    return res.status(400).send('Invalid session user');
  }

  try {
    const settings = saveUserSettings(userSub, req.body || {});
    return res.status(200).json({ settings });
  } catch (error) {
    return res.status(400).send(error.message || 'Invalid settings payload');
  }
});

app.get('/api/docs/catalog', noStore, requireAuth, (req, res) => {
  const payload = getCatalogForUser(req.session.user);
  return res.status(200).json(payload);
});

app.get('/api/docs/requests/mine', noStore, requireAuth, requireRole('user'), (req, res) => {
  const requests = getUserAccessRequests(req.session.user?.sub);
  return res.status(200).json({ requests });
});

app.post('/api/docs/requests', noStore, requireAuth, requireRole('user'), requireTrustedOrigin, requireCsrf, (req, res) => {
  try {
    const created = createAccessRequest({
      user: req.session.user,
      apiKeys: req.body?.apiKeys || [],
      note: req.body?.note || null
    });

    logSecurityEvent('api_access_requested', {
      userSub: req.session.user?.sub || null,
      requestId: created.id,
      apiCount: created.apiKeys.length
    });

    return res.status(201).json({ request: created });
  } catch (error) {
    return res.status(400).send(error.message || 'Failed to create access request');
  }
});

app.get('/api/admin/docs/requests', noStore, requireAuth, requireRole('admin'), (req, res) => {
  const status = String(req.query.status || 'all').trim().toLowerCase();
  const safeStatus = ['all', 'pending', 'approved', 'rejected'].includes(status) ? status : 'all';
  const requests = listAccessRequests(safeStatus);
  return res.status(200).json({ requests });
});

app.get('/api/admin/docs/requests/pending-count', noStore, requireAuth, requireRole('admin'), (_req, res) => {
  return res.status(200).json({ pendingCount: getPendingRequestCount() });
});

app.post('/api/admin/docs/requests/:requestId/approve', noStore, requireAuth, requireRole('admin'), requireTrustedOrigin, requireCsrf, (req, res) => {
  const note = String(req.body?.note || '').trim();
  if (note.length < 8) {
    return res.status(400).send('Approval note must be at least 8 characters');
  }
  const resolved = approveAccessRequest(req.params.requestId, req.session.user?.sub || 'admin', note);
  if (!resolved) {
    return res.status(404).send('Pending request not found');
  }

  logSecurityEvent('api_access_request_approved', {
    adminSub: req.session.user?.sub || null,
    requestId: resolved.id,
    userSub: resolved.userSub,
    apiCount: resolved.apiKeys.length
  });

  return res.status(200).json({ request: resolved });
});

app.post('/api/admin/docs/requests/:requestId/reject', noStore, requireAuth, requireRole('admin'), requireTrustedOrigin, requireCsrf, (req, res) => {
  const note = String(req.body?.note || '').trim();
  if (note.length < 8) {
    return res.status(400).send('Rejection note must be at least 8 characters');
  }
  const resolved = rejectAccessRequest(req.params.requestId, req.session.user?.sub || 'admin', note);
  if (!resolved) {
    return res.status(404).send('Pending request not found');
  }

  logSecurityEvent('api_access_request_rejected', {
    adminSub: req.session.user?.sub || null,
    requestId: resolved.id,
    userSub: resolved.userSub
  });

  return res.status(200).json({ request: resolved });
});

app.get('/api/admin/docs/users-access', noStore, requireAuth, requireRole('admin'), async (_req, res) => {
  const usersById = new Map((await listUsers()).map((user) => [user.id, user]));
  const profiles = listUserAccessProfiles().map((profile) => ({
    ...profile,
    user: usersById.get(profile.userSub) || null
  }));

  return res.status(200).json({ profiles });
});

app.get('/api/admin/docs/users-access/:userSub', noStore, requireAuth, requireRole('admin'), async (req, res) => {
  const profile = getUserAccessProfile(req.params.userSub);
  if (!profile) {
    return res.status(404).send('User access profile not found');
  }

  const user = (await listUsers()).find((item) => item.id === req.params.userSub) || null;
  return res.status(200).json({ profile: { ...profile, user } });
});

app.post('/api/admin/docs/users-access/:userSub/revoke', noStore, requireAuth, requireRole('admin'), requireTrustedOrigin, requireCsrf, (req, res) => {
  const apiKey = req.body?.apiKey;

  try {
    const changed = revokeUserApiAccess(req.params.userSub, apiKey);
    if (!changed) {
      return res.status(404).send('Granted API not found for user');
    }

    logSecurityEvent('api_access_revoked', {
      adminSub: req.session.user?.sub || null,
      userSub: req.params.userSub,
      apiKey
    });

    return res.status(200).json({ success: true });
  } catch (error) {
    return res.status(400).send(error.message || 'Failed to revoke API access');
  }
});

app.get('/api/docs/openapi', noStore, requireAuth, (req, res) => {
  const spec = getOpenApiSpecForUser(req.session.user);
  return res.status(200).json(spec);
});

app.get('/docs/swagger', noStore, requireAuth, (_req, res) => {
  const html = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>CDIS Swagger UI</title>
    <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css" />
    <style>
      html, body { margin: 0; padding: 0; background: #f8fafc; }
      #swagger-ui { max-width: 1200px; margin: 0 auto; }
    </style>
  </head>
  <body>
    <div id="swagger-ui"></div>
    <script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
    <script>
      window.ui = SwaggerUIBundle({
        url: '/api/docs/openapi',
        dom_id: '#swagger-ui',
        deepLinking: true,
        presets: [SwaggerUIBundle.presets.apis],
        layout: 'BaseLayout'
      });
    </script>
  </body>
</html>`;
  return res.status(200).send(html);
});

app.use((error, req, res, _next) => {
  logSecurityEvent('server_error', {
    error: error.message,
    path: req.path
  });

  return res.status(500).json({ error: 'Internal server error' });
});

app.listen(PORT, HOST, () => {
  console.log(`OAuth server listening on http://${HOST}:${PORT}`);
});
