import crypto from 'node:crypto';

const {
  AADHAAR_OTP_PROVIDER = 'mock',
  AADHAAR_OTP_MOCK_FIXED = '',
  AADHAAR_OTP_MOCK_RETURN_IN_RESPONSE = 'false',
  AADHAAR_OTP_ABDM_TIMEOUT_MS = '15000',
  ABDM_GATEWAY_TOKEN_URL = 'https://dev.abdm.gov.in/gateway/v0.5/sessions',
  ABDM_CLIENT_ID = '',
  ABDM_CLIENT_SECRET = '',
  ABDM_AADHAAR_GENERATE_OTP_URL = 'https://hpridsbx.abdm.gov.in/api/v1/registration/aadhaar/generateOtp',
  ABDM_AADHAAR_VERIFY_OTP_URL = 'https://hpridsbx.abdm.gov.in/api/v1/registration/aadhaar/verifyOTP',
  ABDM_AADHAAR_VERIFY_DOMAIN_NAME = '@hpr.abdm',
  ABDM_AADHAAR_VERIFY_ID_TYPE = 'hpr_id',
  ABDM_AADHAAR_VERIFY_RESTRICTIONS = '[]',
  SANDBOX_API_BASE_URL = 'https://api.sandbox.co.in',
  SANDBOX_AUTHENTICATE_PATH = '/authenticate',
  SANDBOX_API_KEY = '',
  SANDBOX_API_SECRET = '',
  SANDBOX_API_VERSION = '2.0',
  SANDBOX_AADHAAR_GENERATE_OTP_PATH = '/kyc/aadhaar/okyc/otp',
  SANDBOX_AADHAAR_VERIFY_OTP_PATH = '/kyc/aadhaar/okyc/otp/verify'
} = process.env;

const provider = String(AADHAAR_OTP_PROVIDER || 'mock').toLowerCase();
const includeMockOtp = AADHAAR_OTP_MOCK_RETURN_IN_RESPONSE === 'true';
const timeoutMs = Number(AADHAAR_OTP_ABDM_TIMEOUT_MS) || 15000;

let gatewayTokenCache = {
  accessToken: null,
  expiresAtMs: 0
};
let sandboxTokenCache = {
  accessToken: null,
  expiresAtMs: 0
};

function randomOtp() {
  if (AADHAAR_OTP_MOCK_FIXED && /^\d{6}$/.test(AADHAAR_OTP_MOCK_FIXED)) {
    return AADHAAR_OTP_MOCK_FIXED;
  }
  return String(crypto.randomInt(100000, 1000000));
}

function parseRestrictions() {
  if (!ABDM_AADHAAR_VERIFY_RESTRICTIONS) {
    return [];
  }
  try {
    const parsed = JSON.parse(ABDM_AADHAAR_VERIFY_RESTRICTIONS);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

async function requestJson(url, payload, headers = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(url, {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
        ...headers
      },
      body: JSON.stringify(payload),
      signal: controller.signal
    });

    const text = await response.text();
    let data = {};
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = { raw: text };
      }
    }

    if (!response.ok) {
      const providerMessage = data?.message || data?.error?.message || data?.raw;
      throw new Error(providerMessage || `Provider request failed (${response.status})`);
    }

    return data;
  } catch (error) {
    if (error.name === 'AbortError') {
      throw new Error('Aadhaar provider timeout');
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

function isInvalidRequestBodyError(error) {
  const message = String(error?.message || '').toLowerCase();
  return message.includes('invalid request body')
    || message.includes('request body is invalid')
    || message.includes('bad request');
}

function toAbsoluteUrl(base, pathOrUrl) {
  if (!pathOrUrl) return '';
  if (/^https?:\/\//i.test(pathOrUrl)) {
    return pathOrUrl;
  }
  const normalizedBase = String(base || '').replace(/\/+$/, '');
  const normalizedPath = String(pathOrUrl).startsWith('/') ? pathOrUrl : `/${pathOrUrl}`;
  return `${normalizedBase}${normalizedPath}`;
}

function safeJsonParse(value, fallback = {}) {
  try {
    return JSON.parse(value);
  } catch {
    return fallback;
  }
}

function decodeJwtExpMs(token) {
  if (!token || typeof token !== 'string') return 0;
  const parts = token.split('.');
  if (parts.length < 2) return 0;
  const payloadRaw = parts[1].replace(/-/g, '+').replace(/_/g, '/');
  const padded = payloadRaw + '='.repeat((4 - (payloadRaw.length % 4)) % 4);
  const payload = safeJsonParse(Buffer.from(padded, 'base64').toString('utf8'), {});
  if (!payload?.exp) return 0;
  return Number(payload.exp) * 1000;
}

async function getGatewayAccessToken() {
  if (gatewayTokenCache.accessToken && Date.now() < gatewayTokenCache.expiresAtMs) {
    return gatewayTokenCache.accessToken;
  }

  if (!ABDM_CLIENT_ID || !ABDM_CLIENT_SECRET) {
    throw new Error('ABDM credentials are missing. Set ABDM_CLIENT_ID and ABDM_CLIENT_SECRET.');
  }

  const data = await requestJson(ABDM_GATEWAY_TOKEN_URL, {
    clientId: ABDM_CLIENT_ID,
    clientSecret: ABDM_CLIENT_SECRET
  });

  const token = data?.accessToken || data?.token;
  if (!token) {
    throw new Error('ABDM gateway token was not returned');
  }

  const expiresInSec = Number(data?.expiresIn || 300);
  gatewayTokenCache = {
    accessToken: token,
    expiresAtMs: Date.now() + Math.max(60, expiresInSec - 30) * 1000
  };
  return token;
}

async function getSandboxAccessToken() {
  if (sandboxTokenCache.accessToken && Date.now() < sandboxTokenCache.expiresAtMs) {
    return sandboxTokenCache.accessToken;
  }

  if (!SANDBOX_API_KEY || !SANDBOX_API_SECRET) {
    throw new Error('Sandbox credentials are missing. Set SANDBOX_API_KEY and SANDBOX_API_SECRET.');
  }

  const authUrl = toAbsoluteUrl(SANDBOX_API_BASE_URL, SANDBOX_AUTHENTICATE_PATH);
  if (!authUrl) {
    throw new Error('Sandbox authenticate URL is not configured');
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(authUrl, {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'x-api-key': SANDBOX_API_KEY,
        'x-api-secret': SANDBOX_API_SECRET,
        'x-api-version': SANDBOX_API_VERSION
      },
      signal: controller.signal
    });

    const text = await response.text();
    const data = safeJsonParse(text, {});
    if (!response.ok) {
      const message = data?.message || data?.error || data?.raw;
      throw new Error(message || `Sandbox authentication failed (${response.status})`);
    }

    const token = data?.data?.access_token || data?.access_token || null;
    if (!token) {
      throw new Error('Sandbox access token was not returned');
    }

    const jwtExp = decodeJwtExpMs(token);
    const defaultExpiry = Date.now() + (23 * 60 * 60 * 1000);
    sandboxTokenCache = {
      accessToken: token,
      expiresAtMs: jwtExp > Date.now() ? jwtExp - (5 * 60 * 1000) : defaultExpiry
    };
    return token;
  } catch (error) {
    if (error.name === 'AbortError') {
      throw new Error('Sandbox authentication timeout');
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

function extractTxnId(data) {
  return data?.data?.reference_id
    || data?.reference_id
    || data?.data?.txn_id
    || data?.data?.txnId
    || data?.txn_id
    || data?.txnId
    || data?.transaction_id
    || data?.transactionId
    || null;
}

function extractMobileMask(data) {
  return data?.data?.mobile_number
    || data?.data?.mobileNumber
    || data?.data?.mobile
    || data?.mobile_number
    || data?.mobileNumber
    || data?.mobile
    || null;
}

function sandboxPathRequired(pathValue, type) {
  if (!pathValue) {
    throw new Error(`Sandbox ${type} path is not configured`);
  }
  return toAbsoluteUrl(SANDBOX_API_BASE_URL, pathValue);
}

export function getAadhaarOtpProvider() {
  if (provider === 'abdm') return 'abdm';
  if (provider === 'sandbox') return 'sandbox';
  return 'mock';
}

export async function requestAadhaarOtp({ aadhaar }) {
  if (getAadhaarOtpProvider() === 'mock') {
    const otp = randomOtp();
    return {
      provider: 'mock',
      otp,
      providerTxnId: null,
      mobileMask: null,
      debugOtp: includeMockOtp ? otp : undefined
    };
  }

  if (getAadhaarOtpProvider() === 'sandbox') {
    const accessToken = await getSandboxAccessToken();
    const generateUrl = sandboxPathRequired(SANDBOX_AADHAAR_GENERATE_OTP_PATH, 'generate OTP');
    const data = await requestJson(
      generateUrl,
      {
        '@entity': 'in.co.sandbox.kyc.aadhaar.okyc.otp.request',
        aadhaar_number: aadhaar,
        consent: 'Y',
        reason: 'User registration Aadhaar verification'
      },
      {
        Authorization: accessToken,
        'x-api-key': SANDBOX_API_KEY,
        'x-api-version': SANDBOX_API_VERSION
      }
    );

    const providerTxnId = extractTxnId(data);
    if (!providerTxnId) {
      throw new Error('Sandbox did not return transaction id for OTP challenge');
    }

    return {
      provider: 'sandbox',
      otp: null,
      providerTxnId,
      mobileMask: extractMobileMask(data)
    };
  }

  const accessToken = await getGatewayAccessToken();
  const data = await requestJson(
    ABDM_AADHAAR_GENERATE_OTP_URL,
    { aadhaar },
    { Authorization: `Bearer ${accessToken}` }
  );

  const providerTxnId = data?.txnId || data?.transactionId || null;
  if (!providerTxnId) {
    throw new Error('ABDM did not return transaction id for OTP challenge');
  }

  return {
    provider: 'abdm',
    otp: null,
    providerTxnId,
    mobileMask: data?.mobileNumber || data?.mobile || null
  };
}

export async function verifyAadhaarOtp({ challenge, otp }) {
  if (getAadhaarOtpProvider() === 'mock') {
    return {
      provider: 'mock',
      success: true,
      payload: { verified: true }
    };
  }

  if (getAadhaarOtpProvider() === 'sandbox') {
    const accessToken = await getSandboxAccessToken();
    const verifyUrl = sandboxPathRequired(SANDBOX_AADHAAR_VERIFY_OTP_PATH, 'verify OTP');

    const headers = {
      Authorization: accessToken,
      'x-api-key': SANDBOX_API_KEY,
      'x-api-version': SANDBOX_API_VERSION
    };
    const txnValue = String(challenge.providerTxnId || '').trim();
    const entityCandidates = [
      'in.co.sandbox.kyc.aadhaar.okyc.request',
      'in.co.sandbox.kyc.aadhaar.okyc.otp.verify',
      'in.co.sandbox.kyc.aadhaar.okyc.otp.verify.request'
    ];

    const idFieldCandidates = ['reference_id', 'otp_id', 'transaction_id', 'txn_id', 'request_id'];
    const otpFieldCandidates = ['otp', 'otp_value'];

    const payloadCandidates = [];
    for (const idField of idFieldCandidates) {
      for (const otpField of otpFieldCandidates) {
        payloadCandidates.push({
          [idField]: txnValue,
          [otpField]: otp
        });
        payloadCandidates.push({
          data: {
            [idField]: txnValue,
            [otpField]: otp
          }
        });
        for (const entity of entityCandidates) {
          payloadCandidates.push({
            '@entity': entity,
            [idField]: txnValue,
            [otpField]: otp
          });
          payloadCandidates.push({
            '@entity': entity,
            data: {
              [idField]: txnValue,
              [otpField]: otp
            }
          });
        }
      }
    }

    let data = null;
    let lastError = null;
    for (const candidate of payloadCandidates) {
      try {
        data = await requestJson(verifyUrl, candidate, headers);
        lastError = null;
        break;
      } catch (error) {
        lastError = error;
        if (!isInvalidRequestBodyError(error)) {
          throw error;
        }
      }
    }

    if (!data) {
      const message = lastError?.message || 'Sandbox OTP verification failed';
      throw new Error(`${message} (all payload variants rejected)`);
    }

    const isFailure = Number(data?.code || 200) >= 400
      || String(data?.data?.status || '').toUpperCase() === 'INVALID';
    if (isFailure) {
      throw new Error(data?.message || 'Sandbox OTP verification failed');
    }

    return {
      provider: 'sandbox',
      success: true,
      payload: data
    };
  }

  const accessToken = await getGatewayAccessToken();
  const payload = {
    txnId: challenge.providerTxnId,
    otp,
    domainName: ABDM_AADHAAR_VERIFY_DOMAIN_NAME,
    idType: ABDM_AADHAAR_VERIFY_ID_TYPE,
    restrictions: parseRestrictions()
  };

  const data = await requestJson(
    ABDM_AADHAAR_VERIFY_OTP_URL,
    payload,
    { Authorization: `Bearer ${accessToken}` }
  );

  if (data?.error) {
    const message = data.error.message || 'ABDM OTP verification failed';
    throw new Error(message);
  }

  return {
    provider: 'abdm',
    success: true,
    payload: data
  };
}
