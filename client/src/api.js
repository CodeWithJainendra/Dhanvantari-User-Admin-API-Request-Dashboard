const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:4000';

function getCookie(name) {
  return document.cookie
    .split('; ')
    .find((row) => row.startsWith(`${name}=`))
    ?.split('=')[1];
}

export async function apiFetch(path, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const headers = new Headers(options.headers || {});

  if (method !== 'GET' && method !== 'HEAD') {
    const csrfToken = getCookie('csrf_token');
    if (csrfToken) {
      headers.set('x-csrf-token', decodeURIComponent(csrfToken));
    }
  }

  let response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      ...options,
      headers,
      credentials: 'include'
    });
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
