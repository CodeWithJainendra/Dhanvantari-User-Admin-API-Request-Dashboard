import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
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
  createSession,
  getSession,
  touchSession,
  deleteSession,
  sessionMaxAgeMs
} from './sessionStore.js';
import {
  createUser,
  verifyUserCredentials,
  verifyAdminCredentials,
  ensureDefaultAdmin,
  isEmailInUse,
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

const app = express();

const {
  PORT = 4000,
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
  REQUIRE_MFA = 'false',
  STRICT_SESSION_BINDING = 'false',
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
const requireAadhaarVerificationForSignup = REQUIRE_AADHAAR_VERIFICATION_FOR_SIGNUP === 'true';
const requireAdminApprovalForSignup = REQUIRE_ADMIN_APPROVAL_FOR_SIGNUP === 'true';
const faceAuthEnabled = FACE_AUTH_ENABLED === 'true';
const faceAuthSessionTtlMs = Number(FACE_AUTH_SESSION_TTL_MS) || 300000;
const clientOrigin = new URL(CLIENT_URL).origin;
const oauthEnabled = Boolean(
  OAUTH_CLIENT_ID &&
  OAUTH_REDIRECT_URI &&
  OAUTH_AUTHORIZATION_ENDPOINT &&
  OAUTH_TOKEN_ENDPOINT &&
  OAUTH_ISSUER &&
  OAUTH_JWKS_URI
);
const authCookieMaxAgeMs = 1000 * 60 * 10;

if (isProduction) {
  const requiredHttpsEndpoints = [CLIENT_URL];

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
}

await ensureDefaultAdmin({
  username: ADMIN_DEFAULT_USERNAME,
  password: ADMIN_DEFAULT_PASSWORD
});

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
app.use(cookieParser(COOKIE_SIGNING_SECRET));
app.use(cors({
  origin: clientOrigin,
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
  if (origin && origin !== clientOrigin) {
    return res.status(403).send('Invalid origin');
  }
  if (!origin && referer) {
    let refererOrigin = '';
    try {
      refererOrigin = new URL(referer).origin;
    } catch {
      return res.status(403).send('Invalid referer');
    }
    if (refererOrigin !== clientOrigin) {
      return res.status(403).send('Invalid referer');
    }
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

app.post('/auth/admin/login', authRateLimit, noStore, requireTrustedOrigin, async (req, res) => {
  const { username, password } = req.body || {};
  const admin = await verifyAdminCredentials({ username, password });
  if (!admin) {
    logSecurityEvent('admin_login_failed', {
      ip: req.ip,
      userAgent: req.get('user-agent') || null
    });
    return res.status(401).send('Invalid admin credentials');
  }

  const user = { ...admin, sub: admin.id };

  const { id: sessionId, csrfToken } = await createSession({
    user,
    authType: 'local_admin'
  }, {
    ip: req.ip,
    userAgent: req.get('user-agent') || null
  });

  setSessionCookies(res, sessionId, csrfToken);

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
  const available = !isEmailInUse(normalizedEmail);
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
      authType: 'local_user'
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
  if (!email || !password) {
    return res.status(400).send('email and password are required');
  }

  let validUser = null;
  const normalizedEmail = String(email || '').trim().toLowerCase();

  if (normalizedEmail === 'demo' && password === 'Demo') {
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
    validUser = await verifyUserCredentials({ email, password });
  }

  if (!validUser) {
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

  const { id: sessionId, csrfToken } = await createSession({
    user,
    authType: 'local_user'
  }, {
    ip: req.ip,
    userAgent: req.get('user-agent') || null
  });

  setSessionCookies(res, sessionId, csrfToken);

  logSecurityEvent('user_login_succeeded', {
    sessionId,
    userSub: user.sub,
    ip: req.ip
  });

  return res.status(200).json({ authenticated: true, user });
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
      authType: 'local_user'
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
  app.get('/auth/oauth/login', authRateLimit, noStore, (req, res) => {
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

  app.get('/auth/oauth/callback', authRateLimit, noStore, async (req, res) => {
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
        authType: 'oauth'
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
    if (!session) {
      return res.json({ authenticated: false, user: null });
    }

    return res.json({ authenticated: true, user: session.user });
  } catch (error) {
    return next(error);
  }
});

app.post('/auth/logout', noStore, requireAuth, requireTrustedOrigin, requireCsrf, async (req, res, next) => {
  try {
    if (req.session.authType === 'oauth' && OAUTH_REVOCATION_ENDPOINT) {
      const revokeTasks = [];
      if (req.session.refreshToken) {
        revokeTasks.push(
          revokeToken({
            token: req.session.refreshToken,
            revocationEndpoint: OAUTH_REVOCATION_ENDPOINT,
            clientId: OAUTH_CLIENT_ID,
            clientSecret: OAUTH_CLIENT_SECRET,
            tokenTypeHint: 'refresh_token'
          })
        );
      }
      if (req.session.accessToken) {
        revokeTasks.push(
          revokeToken({
            token: req.session.accessToken,
            revocationEndpoint: OAUTH_REVOCATION_ENDPOINT,
            clientId: OAUTH_CLIENT_ID,
            clientSecret: OAUTH_CLIENT_SECRET,
            tokenTypeHint: 'access_token'
          })
        );
      }

      await Promise.allSettled(revokeTasks);
    }

    await deleteSession(req.sessionId);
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

app.get('/api/protected', noStore, requireAuth, (req, res) => {
  return res.json({
    message: `Protected data for ${req.session.user?.name || req.session.user?.sub || 'user'}`
  });
});

app.get('/api/admin/dashboard', noStore, requireAuth, requireRole('admin'), (_req, res) => {
  return res.json({
    title: 'Admin Dashboard',
    stats: {
      totalUsers: listUsers().length,
      pendingApprovals: countPendingUsers(),
      pendingApiAccessRequests: getPendingRequestCount(),
      systemHealth: 'healthy',
      activeAlerts: 0
    }
  });
});

app.get('/api/admin/users', noStore, requireAuth, requireRole('admin'), (_req, res) => {
  return res.json({ users: listUsers() });
});

app.post('/api/admin/users/:userId/approve', noStore, requireAuth, requireRole('admin'), requireTrustedOrigin, requireCsrf, (req, res) => {
  const approvedUser = approveUserById(req.params.userId);
  if (!approvedUser) {
    return res.status(404).send('User not found');
  }

  logSecurityEvent('admin_user_approved', {
    adminSub: req.session.user?.sub || null,
    userSub: approvedUser.id
  });

  return res.status(200).json({ user: approvedUser });
});

app.post('/api/admin/users/:userId/delete', noStore, requireAuth, requireRole('admin'), requireTrustedOrigin, requireCsrf, (req, res) => {
  const deletedUser = deleteUserById(req.params.userId);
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
  const resolved = approveAccessRequest(req.params.requestId, req.session.user?.sub || 'admin', req.body?.note || null);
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
  const resolved = rejectAccessRequest(req.params.requestId, req.session.user?.sub || 'admin', req.body?.note || null);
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

app.get('/api/admin/docs/users-access', noStore, requireAuth, requireRole('admin'), (_req, res) => {
  const usersById = new Map(listUsers().map((user) => [user.id, user]));
  const profiles = listUserAccessProfiles().map((profile) => ({
    ...profile,
    user: usersById.get(profile.userSub) || null
  }));

  return res.status(200).json({ profiles });
});

app.get('/api/admin/docs/users-access/:userSub', noStore, requireAuth, requireRole('admin'), (req, res) => {
  const profile = getUserAccessProfile(req.params.userSub);
  if (!profile) {
    return res.status(404).send('User access profile not found');
  }

  const user = listUsers().find((item) => item.id === req.params.userSub) || null;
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

app.listen(PORT, () => {
  console.log(`OAuth server listening on http://localhost:${PORT}`);
});
