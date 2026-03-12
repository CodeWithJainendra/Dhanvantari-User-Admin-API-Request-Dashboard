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

export async function ensureOidcSigningKey() {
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
  const privateKey = await importJWK(signingKey.privateJwk, 'RS256');

  const now = Math.floor(Date.now() / 1000);
  const idTokenExp = now + (5 * 60);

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

  const idToken = await new SignJWT(idTokenClaims)
    .setProtectedHeader({
      alg: 'RS256',
      kid: signingKey.kid,
      typ: 'JWT'
    })
    .setIssuer(issuer)
    .setAudience(audience)
    .setIssuedAt(now)
    .setExpirationTime(idTokenExp)
    .setSubject(user.sub)
    .sign(privateKey);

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
  return { keys: await getJwksKeys() };
}

export async function issueAuthorizationResponseJwt({
  issuer,
  audience,
  payload = {}
}) {
  const signingKey = await ensureOidcSigningKey();
  const privateKey = await importJWK(signingKey.privateJwk, 'RS256');
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT(payload)
    .setProtectedHeader({ alg: 'RS256', kid: signingKey.kid, typ: 'oauth-authz-resp+jwt' })
    .setIssuer(issuer)
    .setAudience(audience)
    .setIssuedAt(now)
    .setExpirationTime(now + 60)
    .sign(privateKey);
}
