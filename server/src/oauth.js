import crypto from 'node:crypto';
import { createRemoteJWKSet, jwtVerify } from 'jose';

function base64url(input) {
  return Buffer.from(input)
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function signPayload(payload, secret) {
  return crypto.createHmac('sha256', secret).update(payload).digest('base64url');
}

function fromBase64Url(input) {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLength = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + '='.repeat(padLength);
  return Buffer.from(padded, 'base64');
}

export function createPkcePair() {
  const verifier = crypto.randomBytes(64).toString('base64url');
  const challenge = base64url(crypto.createHash('sha256').update(verifier).digest());
  return { verifier, challenge };
}

export function randomToken(size = 32) {
  return crypto.randomBytes(size).toString('base64url');
}

export function sealState(obj, secret) {
  const payload = base64url(JSON.stringify(obj));
  const sig = signPayload(payload, secret);
  return `${payload}.${sig}`;
}

export function unsealState(token, secret) {
  if (!token || !token.includes('.')) return null;
  const [payload, sig] = token.split('.');
  if (!payload || !sig) return null;

  const expectedSig = signPayload(payload, secret);
  const sigBuffer = Buffer.from(sig);
  const expectedSigBuffer = Buffer.from(expectedSig);
  if (sigBuffer.length !== expectedSigBuffer.length) return null;

  const valid = crypto.timingSafeEqual(sigBuffer, expectedSigBuffer);
  if (!valid) return null;

  try {
    const raw = fromBase64Url(payload).toString('utf8');
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

export async function exchangeAuthorizationCode({
  code,
  codeVerifier,
  tokenEndpoint,
  clientId,
  clientSecret,
  redirectUri
}) {
  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    code_verifier: codeVerifier,
    redirect_uri: redirectUri,
    client_id: clientId
  });

  if (clientSecret) {
    form.set('client_secret', clientSecret);
  }

  const response = await fetch(tokenEndpoint, {
    method: 'POST',
    signal: AbortSignal.timeout(10_000),
    headers: {
      'content-type': 'application/x-www-form-urlencoded'
    },
    body: form.toString()
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(`Token exchange failed (${response.status}): ${text}`);
  }

  return response.json();
}

export async function fetchUserInfo(userInfoEndpoint, accessToken) {
  if (!userInfoEndpoint) {
    return null;
  }

  const response = await fetch(userInfoEndpoint, {
    signal: AbortSignal.timeout(10_000),
    headers: {
      authorization: `Bearer ${accessToken}`
    }
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(`Userinfo request failed (${response.status}): ${text}`);
  }

  return response.json();
}

const jwksByUrl = new Map();

function getJwks(jwksUri) {
  if (!jwksByUrl.has(jwksUri)) {
    jwksByUrl.set(jwksUri, createRemoteJWKSet(new URL(jwksUri)));
  }

  return jwksByUrl.get(jwksUri);
}

export async function verifyIdToken({
  idToken,
  jwksUri,
  issuer,
  audience,
  nonce,
  requireMfa = false
}) {
  const jwks = getJwks(jwksUri);
  const { payload } = await jwtVerify(idToken, jwks, {
    issuer,
    audience,
    clockTolerance: 60
  });

  if (nonce && (!payload.nonce || payload.nonce !== nonce)) {
    throw new Error('Invalid id_token nonce');
  }

  if (requireMfa) {
    const amr = Array.isArray(payload.amr) ? payload.amr : [];
    const hasMfa = amr.some((method) => String(method).toLowerCase().includes('mfa'));
    if (!hasMfa) {
      throw new Error('MFA is required but id_token does not indicate MFA');
    }
  }

  return payload;
}

export async function refreshAccessToken({
  refreshToken,
  tokenEndpoint,
  clientId,
  clientSecret
}) {
  const form = new URLSearchParams({
    grant_type: 'refresh_token',
    refresh_token: refreshToken,
    client_id: clientId
  });

  if (clientSecret) {
    form.set('client_secret', clientSecret);
  }

  const response = await fetch(tokenEndpoint, {
    method: 'POST',
    signal: AbortSignal.timeout(10_000),
    headers: {
      'content-type': 'application/x-www-form-urlencoded'
    },
    body: form.toString()
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(`Token refresh failed (${response.status}): ${text}`);
  }

  return response.json();
}

export async function revokeToken({
  token,
  revocationEndpoint,
  clientId,
  clientSecret,
  tokenTypeHint
}) {
  if (!revocationEndpoint || !token) {
    return;
  }

  const form = new URLSearchParams({
    token,
    client_id: clientId
  });
  if (clientSecret) {
    form.set('client_secret', clientSecret);
  }
  if (tokenTypeHint) {
    form.set('token_type_hint', tokenTypeHint);
  }

  const response = await fetch(revocationEndpoint, {
    method: 'POST',
    signal: AbortSignal.timeout(10_000),
    headers: {
      'content-type': 'application/x-www-form-urlencoded'
    },
    body: form.toString()
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(`Token revocation failed (${response.status}): ${text}`);
  }
}
