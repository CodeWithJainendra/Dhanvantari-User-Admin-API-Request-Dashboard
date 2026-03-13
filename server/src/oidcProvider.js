import crypto from 'node:crypto';
import { SignJWT, exportJWK, generateKeyPair, importJWK } from 'jose';
import {
  createAccessToken,
  createAuthorizationCode,
  createRefreshToken,
  consumeAuthorizationCode,
  getAccessToken,
  getJwksKeys,
  getOidcSigningKey,
  introspectToken,
  revokeAccessToken,
  revokeRefreshToken,
  rotateOidcSigningKey,
  saveOidcSigningKey,
  useRefreshToken
} from './oidcStore.js';

const OIDC_SIGNER_MODE = String(process.env.OIDC_SIGNER_MODE || 'local').trim().toLowerCase();
const REMOTE_SIGNER_URL = String(process.env.OIDC_REMOTE_SIGNER_URL || '').trim();
const REMOTE_JWKS_JSON = String(process.env.OIDC_REMOTE_JWKS_JSON || '').trim();
const REMOTE_JWKS_URL = String(process.env.OIDC_REMOTE_JWKS_URL || '').trim();
const REMOTE_ACTIVE_KID = String(process.env.OIDC_REMOTE_ACTIVE_KID || '').trim();
let remoteJwksCache = {
  expiresAt: 0,
  keys: null
};

export function randomOpaqueToken(size = 32) {
  return crypto.randomBytes(size).toString('base64url');
}

export function codeChallengeFromVerifier(verifier) {
  return crypto.createHash('sha256').update(verifier).digest('base64url');
}

export function parseScope(scope) {
  return String(scope || '')
    .trim()
    .split(/\s+/)
    .filter(Boolean);
}

export function normalizeScope(scope) {
  return Array.from(new Set(parseScope(scope))).join(' ');
}

function accessTokenHashClaim(accessToken) {
  const digest = crypto.createHash('sha256').update(accessToken).digest();
  return digest.subarray(0, digest.length / 2).toString('base64url');
}

function remoteSignerEnabled() {
  return OIDC_SIGNER_MODE === 'remote';
}

async function loadRemoteJwksKeys() {
  if (REMOTE_JWKS_JSON) {
    const parsed = JSON.parse(REMOTE_JWKS_JSON);
    if (!parsed?.keys || !Array.isArray(parsed.keys)) {
      throw new Error('OIDC_REMOTE_JWKS_JSON must contain {"keys":[...]}');
    }
    return parsed.keys;
  }

  if (REMOTE_JWKS_URL) {
    if (remoteJwksCache.keys && remoteJwksCache.expiresAt > Date.now()) {
      return remoteJwksCache.keys;
    }
    const response = await fetch(REMOTE_JWKS_URL, {
      signal: AbortSignal.timeout(5000)
    });
    if (!response.ok) {
      throw new Error(`Remote JWKS fetch failed (${response.status})`);
    }
    const payload = await response.json();
    if (!payload?.keys || !Array.isArray(payload.keys)) {
      throw new Error('Remote JWKS response is invalid');
    }
    remoteJwksCache = {
      keys: payload.keys,
      expiresAt: Date.now() + (5 * 60 * 1000)
    };
    return payload.keys;
  }

  throw new Error('Remote signer mode requires OIDC_REMOTE_JWKS_JSON or OIDC_REMOTE_JWKS_URL');
}

async function getRemoteSigningMetadata() {
  const keys = await loadRemoteJwksKeys();
  const selected = REMOTE_ACTIVE_KID
    ? keys.find((key) => key?.kid === REMOTE_ACTIVE_KID)
    : keys.find((key) => key?.kid) || keys[0];
  if (!selected?.kid) {
    throw new Error('Remote JWKS does not contain a usable key with kid');
  }
  return {
    kid: selected.kid,
    publicJwk: selected
  };
}

async function signWithRemoteSigner({ payload, issuer, audience, subject = null, expiresInSec = 300, typ = 'JWT', kid }) {
  if (!REMOTE_SIGNER_URL) {
    throw new Error('OIDC_REMOTE_SIGNER_URL is required in remote signer mode');
  }
  const now = Math.floor(Date.now() / 1000);
  const body = {
    payload,
    header: {
      alg: 'RS256',
      kid,
      typ
    },
    registeredClaims: {
      iss: issuer,
      aud: audience,
      iat: now,
      exp: now + expiresInSec,
      ...(subject ? { sub: subject } : {})
    }
  };
  const response = await fetch(REMOTE_SIGNER_URL, {
    method: 'POST',
    signal: AbortSignal.timeout(5000),
    headers: {
      'content-type': 'application/json'
    },
    body: JSON.stringify(body)
  });
  if (!response.ok) {
    const text = await response.text();
    throw new Error(`Remote signer failed (${response.status}): ${text}`);
  }
  const result = await response.json();
  if (!result?.jwt || typeof result.jwt !== 'string') {
    throw new Error('Remote signer response must include jwt');
  }
  return result.jwt;
}

async function signOidcJwt({ payload, issuer, audience, subject = null, expiresInSec = 300, typ = 'JWT' }) {
  const signingKey = await ensureOidcSigningKey();
  if (remoteSignerEnabled()) {
    const aud = Array.isArray(audience) ? audience[0] : audience;
    return signWithRemoteSigner({
      payload,
      issuer,
      audience: aud,
      subject,
      expiresInSec,
      typ,
      kid: signingKey.kid
    });
  }

  const privateKey = await importJWK(signingKey.privateJwk, 'RS256');
  const now = Math.floor(Date.now() / 1000);
  const jwt = new SignJWT(payload)
    .setProtectedHeader({
      alg: 'RS256',
      kid: signingKey.kid,
      typ
    })
    .setIssuer(issuer)
    .setAudience(audience)
    .setIssuedAt(now)
    .setExpirationTime(now + expiresInSec);
  if (subject) {
    jwt.setSubject(subject);
  }
  return jwt.sign(privateKey);
}

export function oidcSignerUsesLocalKeys() {
  return !remoteSignerEnabled();
}

export async function ensureOidcSigningKey() {
  if (remoteSignerEnabled()) {
    const remote = await getRemoteSigningMetadata();
    return {
      kid: remote.kid,
      privateJwk: null,
      publicJwk: remote.publicJwk,
      createdAt: new Date().toISOString()
    };
  }

  const existing = await getOidcSigningKey();
  if (existing?.privateJwk && existing?.publicJwk && existing?.kid) {
    return existing;
  }

  const { privateKey, publicKey } = await generateKeyPair('RS256', { extractable: true });
  const privateJwk = await exportJWK(privateKey);
  const publicJwk = await exportJWK(publicKey);
  const kid = crypto.randomUUID();

  const signingKey = {
    kid,
    privateJwk: {
      ...privateJwk,
      kid,
      use: 'sig',
      alg: 'RS256'
    },
    publicJwk: {
      ...publicJwk,
      kid,
      use: 'sig',
      alg: 'RS256'
    },
    createdAt: new Date().toISOString()
  };

  await saveOidcSigningKey(signingKey);
  return signingKey;
}

export async function rotateOidcSigningKeyNow() {
  if (remoteSignerEnabled()) {
    throw new Error('Local signing key rotation is disabled when OIDC_SIGNER_MODE=remote');
  }
  const { privateKey, publicKey } = await generateKeyPair('RS256', { extractable: true });
  const privateJwk = await exportJWK(privateKey);
  const publicJwk = await exportJWK(publicKey);
  const kid = crypto.randomUUID();
  const next = {
    kid,
    privateJwk: {
      ...privateJwk,
      kid,
      use: 'sig',
      alg: 'RS256'
    },
    publicJwk: {
      ...publicJwk,
      kid,
      use: 'sig',
      alg: 'RS256'
    },
    createdAt: new Date().toISOString()
  };
  await rotateOidcSigningKey(next);
  return next;
}

export async function issueAuthorizationCode({
  user,
  clientId,
  redirectUri,
  scope,
  nonce,
  codeChallenge,
  codeChallengeMethod,
  authTime = Math.floor(Date.now() / 1000),
  amr = ['pwd'],
  acr = 'urn:doctorsapp:acr:pwd'
}) {
  const code = randomOpaqueToken(32);
  const metadata = await createAuthorizationCode({
    code,
    user,
    clientId,
    redirectUri,
    scope,
    nonce,
    codeChallenge,
    codeChallengeMethod,
    authTime,
    amr,
    acr
  });

  return {
    code,
    expiresAt: metadata.expiresAt
  };
}

export async function issueTokenSet({
  issuer,
  audience,
  user,
  scope,
  nonce,
  cnf = null,
  tokenType = 'Bearer',
  includeRefreshToken = false,
  refreshTokenValue = null,
  familyId = null,
  parentRefreshToken = null,
  authTime = Math.floor(Date.now() / 1000),
  amr = ['pwd'],
  acr = 'urn:doctorsapp:acr:pwd'
}) {
  const signingKey = await ensureOidcSigningKey();

  const accessToken = randomOpaqueToken(32);
  const accessMetadata = await createAccessToken({
    token: accessToken,
    user,
    clientId: audience,
    scope,
    familyId,
    cnf
  });

  const idTokenClaims = {
    sub: user.sub,
    name: user.name || undefined,
    email: user.email || undefined,
    email_verified: Boolean(user.email),
    auth_time: authTime,
    amr,
    acr,
    at_hash: accessTokenHashClaim(accessToken)
  };
  if (nonce) {
    idTokenClaims.nonce = nonce;
  }

  const idToken = await signOidcJwt({
    payload: idTokenClaims,
    issuer,
    audience,
    subject: user.sub,
    expiresInSec: 5 * 60,
    typ: 'JWT'
  });

  const tokenSet = {
    token_type: tokenType,
    access_token: accessToken,
    expires_in: accessMetadata.expiresIn,
    scope,
    id_token: idToken
  };
  if (cnf && typeof cnf === 'object') {
    tokenSet.cnf = cnf;
  }

  if (includeRefreshToken) {
    const refreshToken = refreshTokenValue || randomOpaqueToken(48);
    const refreshMetadata = await createRefreshToken({
      token: refreshToken,
      user,
      clientId: audience,
      scope,
      familyId: familyId || undefined,
      parentToken: parentRefreshToken,
      cnf,
      authTime,
      amr,
      acr
    });
    tokenSet.refresh_token = refreshToken;
    tokenSet.family_id = refreshMetadata.familyId;
  }

  return tokenSet;
}

export async function exchangeAuthorizationCodeForTokens({
  code,
  clientId,
  redirectUri,
  codeVerifier,
  issuer,
  cnf = null,
  tokenType = 'Bearer'
}) {
  const codeRecord = await consumeAuthorizationCode({
    code,
    clientId,
    redirectUri
  });
  if (!codeRecord) {
    throw new Error('Invalid, expired, or already-used authorization code');
  }

  if (codeRecord.codeChallengeMethod !== 'S256') {
    throw new Error('Unsupported code challenge method');
  }

  const computedChallenge = codeChallengeFromVerifier(codeVerifier);
  if (computedChallenge !== codeRecord.codeChallenge) {
    throw new Error('Invalid PKCE code_verifier');
  }

  const scopes = parseScope(codeRecord.scope);
  const includeRefreshToken = scopes.includes('offline_access');

  return issueTokenSet({
    issuer,
    audience: clientId,
    user: codeRecord.user,
    scope: codeRecord.scope,
    nonce: codeRecord.nonce,
    cnf,
    tokenType,
    includeRefreshToken,
    authTime: codeRecord.authTime,
    amr: codeRecord.amr || ['pwd'],
    acr: codeRecord.acr || 'urn:doctorsapp:acr:pwd'
  });
}

export async function exchangeRefreshToken({
  refreshToken,
  clientId,
  issuer,
  cnf = null,
  tokenType = 'Bearer'
}) {
  const nextRefreshToken = randomOpaqueToken(48);
  const refreshUseResult = await useRefreshToken({
    token: refreshToken,
    clientId,
    nextToken: nextRefreshToken
  });
  if (refreshUseResult.reuseDetected) {
    throw new Error('Refresh token reuse detected');
  }

  const refreshRecord = refreshUseResult.record;
  if (!refreshRecord) {
    throw new Error('Invalid refresh token');
  }
  const existingCnf = refreshRecord.user?.cnf || null;
  if (existingCnf?.jkt) {
    if (!cnf?.jkt || cnf.jkt !== existingCnf.jkt) {
      throw new Error('DPoP proof does not match refresh token binding');
    }
  }
  if (existingCnf?.['x5t#S256']) {
    if (!cnf?.['x5t#S256'] || cnf['x5t#S256'] !== existingCnf['x5t#S256']) {
      throw new Error('mTLS certificate thumbprint does not match refresh token binding');
    }
  }

  const scopes = parseScope(refreshRecord.scope);
  const includeRefreshToken = scopes.includes('offline_access');

  const tokenSet = await issueTokenSet({
    issuer,
    audience: clientId,
    user: refreshRecord.user,
    scope: refreshRecord.scope,
    nonce: null,
    cnf: existingCnf || cnf,
    tokenType,
    includeRefreshToken,
    refreshTokenValue: nextRefreshToken,
    familyId: refreshRecord.familyId,
    parentRefreshToken: refreshToken,
    authTime: refreshRecord.authTime || Math.floor(Date.now() / 1000),
    amr: refreshRecord.amr || ['pwd'],
    acr: refreshRecord.acr || 'urn:doctorsapp:acr:pwd'
  });
  return tokenSet;
}

export async function resolveUserInfo(accessToken) {
  const accessRecord = await getAccessToken(accessToken);
  if (!accessRecord) {
    return null;
  }
  return {
    sub: accessRecord.user.sub || accessRecord.user.id,
    role: accessRecord.user.role || 'user',
    status: accessRecord.user.status || 'approved',
    name: accessRecord.user.name || null,
    email: accessRecord.user.email || null,
    email_verified: Boolean(accessRecord.user.email)
  };
}

export async function revokeTokenByValue(token, tokenTypeHint = null) {
  if (!token) return false;

  if (tokenTypeHint === 'access_token') {
    return revokeAccessToken(token);
  }
  if (tokenTypeHint === 'refresh_token') {
    return revokeRefreshToken(token);
  }

  const revokedRefresh = await revokeRefreshToken(token);
  const revokedAccess = await revokeAccessToken(token);
  return revokedRefresh || revokedAccess;
}

export async function introspectTokenValue(token) {
  return introspectToken(token);
}

export async function getJwksResponse() {
  if (remoteSignerEnabled()) {
    return { keys: await loadRemoteJwksKeys() };
  }
  return { keys: await getJwksKeys() };
}

export async function issueAuthorizationResponseJwt({
  issuer,
  audience,
  payload = {}
}) {
  return signOidcJwt({
    payload,
    issuer,
    audience,
    expiresInSec: 60,
    typ: 'oauth-authz-resp+jwt'
  });
}
