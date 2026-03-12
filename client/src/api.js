const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:4000';
const dpopRuntime = {
  keyPairPromise: null,
  publicJwk: null,
  nonce: null
};

function getCookie(name) {
  return document.cookie
    .split('; ')
    .find((row) => row.startsWith(`${name}=`))
    ?.split('=')[1];
}

function base64UrlEncodeBytes(bytes) {
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlEncodeText(text) {
  return base64UrlEncodeBytes(new TextEncoder().encode(text));
}

function randomJti() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return base64UrlEncodeBytes(bytes);
}

function trimLeadingZeros(bytes) {
  let index = 0;
  while (index < bytes.length - 1 && bytes[index] === 0) {
    index += 1;
  }
  return bytes.subarray(index);
}

function derToJoseEs256(signature) {
  const bytes = new Uint8Array(signature);
  if (bytes.length === 64) {
    return bytes;
  }
  if (bytes.length < 8 || bytes[0] !== 0x30) {
    throw new Error('Invalid ECDSA signature format');
  }

  let offset = 1;
  let sequenceLength = bytes[offset];
  offset += 1;
  if (sequenceLength & 0x80) {
    const lengthBytes = sequenceLength & 0x7f;
    sequenceLength = 0;
    for (let i = 0; i < lengthBytes; i += 1) {
      sequenceLength = (sequenceLength << 8) | bytes[offset + i];
    }
    offset += lengthBytes;
  }

  if (bytes[offset] !== 0x02) {
    throw new Error('Invalid ECDSA DER encoding (r)');
  }
  offset += 1;
  const rLen = bytes[offset];
  offset += 1;
  const r = trimLeadingZeros(bytes.subarray(offset, offset + rLen));
  offset += rLen;

  if (bytes[offset] !== 0x02) {
    throw new Error('Invalid ECDSA DER encoding (s)');
  }
  offset += 1;
  const sLen = bytes[offset];
  offset += 1;
  const s = trimLeadingZeros(bytes.subarray(offset, offset + sLen));

  const out = new Uint8Array(64);
  out.set(r.subarray(Math.max(0, r.length - 32)), 32 - Math.min(32, r.length));
  out.set(s.subarray(Math.max(0, s.length - 32)), 64 - Math.min(32, s.length));
  return out;
}

async function getDpopKeyMaterial() {
  if (!crypto?.subtle) {
    throw new Error('DPoP requires WebCrypto support in the browser');
  }
  if (!dpopRuntime.keyPairPromise) {
    dpopRuntime.keyPairPromise = crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
  }
  const keyPair = await dpopRuntime.keyPairPromise;
  if (!dpopRuntime.publicJwk) {
    dpopRuntime.publicJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
  }
  return {
    privateKey: keyPair.privateKey,
    publicJwk: dpopRuntime.publicJwk
  };
}

function shouldAttachDpop(path) {
  return String(path || '').startsWith('/api/');
}

function buildHtu(path) {
  const absolute = new URL(`${API_BASE_URL}${path}`);
  return `${absolute.origin}${absolute.pathname}`;
}

async function createDpopProof({ method, htu, nonce }) {
  const { privateKey, publicJwk } = await getDpopKeyMaterial();
  const iat = Math.floor(Date.now() / 1000);

  const header = {
    typ: 'dpop+jwt',
    alg: 'ES256',
    jwk: publicJwk
  };
  const payload = {
    htm: String(method || 'GET').toUpperCase(),
    htu,
    iat,
    jti: randomJti()
  };
  if (nonce) {
    payload.nonce = String(nonce);
  }

  const encodedHeader = base64UrlEncodeText(JSON.stringify(header));
  const encodedPayload = base64UrlEncodeText(JSON.stringify(payload));
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    new TextEncoder().encode(signingInput)
  );
  const joseSignature = derToJoseEs256(signature);
  return `${signingInput}.${base64UrlEncodeBytes(joseSignature)}`;
}

function extractDpopNonce(response) {
  return response.headers.get('dpop-nonce') || response.headers.get('DPoP-Nonce');
}

export async function apiFetch(path, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const attachDpop = shouldAttachDpop(path);

  const buildHeaders = async (nonce) => {
    const headers = new Headers(options.headers || {});

    if (method !== 'GET' && method !== 'HEAD') {
      const csrfToken = getCookie('csrf_token');
      if (csrfToken) {
        headers.set('x-csrf-token', decodeURIComponent(csrfToken));
      }
    }

    if (attachDpop) {
      const htu = buildHtu(path);
      const dpopProof = await createDpopProof({ method, htu, nonce });
      headers.set('DPoP', dpopProof);
    }

    return headers;
  };

  let response;
  try {
    const initialHeaders = await buildHeaders(dpopRuntime.nonce);
    response = await fetch(`${API_BASE_URL}${path}`, {
      ...options,
      headers: initialHeaders,
      credentials: 'include'
    });

    const challengeNonce = extractDpopNonce(response);
    if (challengeNonce) {
      dpopRuntime.nonce = challengeNonce;
    }

    if (
      attachDpop &&
      response.status === 401 &&
      challengeNonce
    ) {
      const retryHeaders = await buildHeaders(challengeNonce);
      response = await fetch(`${API_BASE_URL}${path}`, {
        ...options,
        headers: retryHeaders,
        credentials: 'include'
      });
      const retryNonce = extractDpopNonce(response);
      if (retryNonce) {
        dpopRuntime.nonce = retryNonce;
      }
    }
  } catch (err) {
    const isNetworkError = err instanceof TypeError;
    if (isNetworkError) {
      throw new Error(`Backend unreachable at ${API_BASE_URL}. Start server and retry.`);
    }
    throw err;
  }

  if (!response.ok) {
    const message = await response.text();
    throw new Error(message || `Request failed: ${response.status}`);
  }

  return response;
}

export function getApiBaseUrl() {
  return API_BASE_URL;
}
