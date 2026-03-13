const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:4000';
const API_BASE_CANDIDATES = (() => {
  const fromEnv = import.meta.env.VITE_API_BASE_URL;
  if (fromEnv) {
    const primary = String(fromEnv);
    const candidates = [primary];
    try {
      const url = new URL(primary);
      if (url.hostname === 'localhost') {
        url.hostname = '127.0.0.1';
        candidates.push(url.toString().replace(/\/$/, ''));
      } else if (url.hostname === '127.0.0.1') {
        url.hostname = 'localhost';
        candidates.push(url.toString().replace(/\/$/, ''));
      }
    } catch {
      // keep env base only
    }
    return [...new Set(candidates)];
  }

  const candidates = ['http://localhost:4000', 'http://127.0.0.1:4000'];
  return [...new Set(candidates)];
})();
let activeApiBaseUrl = API_BASE_CANDIDATES[0] || API_BASE_URL;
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

function buildHtu(baseUrl, path) {
  const absolute = new URL(`${baseUrl}${path}`);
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

  const buildHeaders = async (nonce, baseUrl) => {
    const headers = new Headers(options.headers || {});

    if (method !== 'GET' && method !== 'HEAD') {
      const csrfToken = getCookie('csrf_token');
      if (csrfToken) {
        headers.set('x-csrf-token', decodeURIComponent(csrfToken));
      }
    }

    if (attachDpop) {
      const htu = buildHtu(baseUrl, path);
      const dpopProof = await createDpopProof({ method, htu, nonce });
      headers.set('DPoP', dpopProof);
    }

    return headers;
  };

  let response;
  let lastNetworkError = null;
  try {
    for (const baseUrl of API_BASE_CANDIDATES) {
      try {
        let nonceForAttempt = dpopRuntime.nonce;
        let dpopRetryCount = 0;
        while (true) {
          const requestHeaders = await buildHeaders(nonceForAttempt, baseUrl);
          response = await fetch(`${baseUrl}${path}`, {
            ...options,
            headers: requestHeaders,
            credentials: 'include'
          });

          activeApiBaseUrl = baseUrl;

          const challengeNonce = extractDpopNonce(response);
          if (challengeNonce) {
            dpopRuntime.nonce = challengeNonce;
          }

          if (
            attachDpop &&
            response.status === 401 &&
            challengeNonce &&
            dpopRetryCount < 2
          ) {
            nonceForAttempt = challengeNonce;
            dpopRetryCount += 1;
            continue;
          }
          break;
        }
        break;
      } catch (err) {
        if (err instanceof TypeError) {
          lastNetworkError = err;
          continue;
        }
        throw err;
      }
    }

    if (!response && lastNetworkError) {
      throw lastNetworkError;
    }
  } catch (err) {
    const isNetworkError = err instanceof TypeError;
    if (isNetworkError) {
      throw new Error(`Backend unreachable at ${API_BASE_CANDIDATES.join(' or ')}. Start server and retry.`);
    }
    throw err;
  }

  if (!response.ok) {
    let message = '';
    const contentType = response.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      try {
        const payload = await response.json();
        message = payload?.error_description || payload?.error || JSON.stringify(payload);
      } catch {
        message = '';
      }
    }
    if (!message) {
      message = await response.text();
    }
    throw new Error(message || `Request failed: ${response.status}`);
  }

  return response;
}

export function getApiBaseUrl() {
  return activeApiBaseUrl;
}
