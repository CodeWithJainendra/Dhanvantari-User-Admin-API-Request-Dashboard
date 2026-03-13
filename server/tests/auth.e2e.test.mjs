import test from 'node:test';
import assert from 'node:assert/strict';

const baseUrl = process.env.E2E_BASE_URL || 'http://127.0.0.1:4000';
const clientOrigin = process.env.E2E_CLIENT_ORIGIN || 'http://127.0.0.1:5173';

async function request(path, options = {}) {
  const response = await fetch(`${baseUrl}${path}`, options);
  const text = await response.text();
  return { response, text };
}

test('health endpoint is reachable', async () => {
  const { response } = await request('/health');
  assert.equal(response.status, 200);
});

test('popup launcher endpoint is reachable', async () => {
  const { response, text } = await request('/auth/oidc/popup-launch');
  assert.equal(response.status, 200);
  assert.match(text, /Open Login Popup/i);
});

test('state-changing auth endpoint rejects missing origin/referer', async () => {
  const { response, text } = await request('/auth/user/check-email', {
    method: 'POST',
    headers: {
      'content-type': 'application/json'
    },
    body: JSON.stringify({ email: 'check@example.com' })
  });
  assert.equal(response.status, 403);
  assert.match(text, /origin or referer is required/i);
});

test('state-changing auth endpoint rejects invalid origin', async () => {
  const { response, text } = await request('/auth/user/check-email', {
    method: 'POST',
    headers: {
      origin: 'http://evil.example',
      'content-type': 'application/json'
    },
    body: JSON.stringify({ email: 'check@example.com' })
  });
  assert.equal(response.status, 403);
  assert.match(text, /invalid origin/i);
});

test('state-changing auth endpoint accepts trusted origin', async () => {
  const { response } = await request('/auth/user/check-email', {
    method: 'POST',
    headers: {
      origin: clientOrigin,
      'content-type': 'application/json'
    },
    body: JSON.stringify({ email: 'check@example.com' })
  });
  assert.equal(response.status, 200);
});
