/** Origin validation for host-side HTTP secret use. */

function isLoopbackHostname(hostname) {
  return hostname === 'localhost'
    || hostname === '[::1]'
    || hostname === '::1'
    || /^127(?:\.\d{1,3}){3}$/.test(hostname);
}

function assertAllowedProtocol(url, what) {
  const loopbackHttp = url.protocol === 'http:' && isLoopbackHostname(url.hostname);
  if (url.protocol !== 'https:' && !loopbackHttp) {
    throw new Error(`${what} must use https:// (plain http:// is allowed only for localhost/127.0.0.1/[::1])`);
  }
}

/** Normalize one user-approved origin. Credentials, paths and queries are rejected. */
export function normalizeOrigin(raw) {
  if (typeof raw !== 'string' || raw.trim() === '') throw new Error('Each allowed origin must be a non-empty string');
  if (raw.length > 2048) throw new Error('An allowed origin is too long');
  let url;
  try {
    url = new URL(raw.trim());
  } catch {
    throw new Error(`Invalid allowed origin: ${raw.slice(0, 120)}`);
  }
  if (url.username || url.password) throw new Error('Allowed origins must not contain credentials');
  if (url.search || url.hash) throw new Error('Allowed origins must not contain a query or fragment');
  if (url.pathname !== '/' && url.pathname !== '') throw new Error('Allowed origins must name only scheme, host and optional port');
  assertAllowedProtocol(url, 'An allowed origin');
  return url.origin;
}

export function normalizeOrigins(value) {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) throw new Error('allowedOrigins must be an array of origin strings');
  if (value.length > 8) throw new Error('At most 8 allowed origins may be attached to one secret');
  return [...new Set(value.map(normalizeOrigin))];
}

/** Parse a target URL for host-side HTTP use and return its normalized origin. */
export function parseTargetUrl(raw) {
  if (typeof raw !== 'string' || raw.trim() === '') throw new Error('url is required');
  if (raw.length > 2048) throw new Error('url is too long');
  let url;
  try {
    url = new URL(raw.trim());
  } catch {
    throw new Error('url must be an absolute http(s) URL');
  }
  if (url.username || url.password) throw new Error('url must not contain credentials; the secret is injected by the plugin');
  assertAllowedProtocol(url, 'url');
  return { url: url.href, origin: url.origin };
}
