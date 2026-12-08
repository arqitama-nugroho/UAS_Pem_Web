'use strict';

const { timingSafeEqual } = require('node:crypto');
const loopbackHosts = new Set(['localhost', '127.0.0.1', '[::1]']);

function normalizeEmail(value) {
  if (typeof value !== 'string') return null;
  const email = value.trim().toLowerCase();
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return null;
  return email;
}

function passwordError(value) {
  if (typeof value !== 'string') return 'invalid';
  const bytes = Buffer.byteLength(value, 'utf8');
  if ([...value].length < 8) return 'too_short';
  if (bytes > 72) return 'too_long';
  return null;
}

function safeEqual(left, right) {
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  const leftBuffer = Buffer.from(left);
  const rightBuffer = Buffer.from(right);
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer);
}

function originIsValid(req, configuredOrigin, allowLoopbackAliases = false) {
  if (typeof req.headers.origin !== 'string') return false;
  let actual;
  let configured;
  try {
    actual = new URL(req.headers.origin);
    configured = new URL(configuredOrigin);
  } catch {
    return false;
  }
  if (actual.origin !== req.headers.origin) return false;

  const exactOrigin = actual.origin === configured.origin;
  const loopbackAlias = !exactOrigin
    && allowLoopbackAliases
    && configured.protocol === 'http:'
    && actual.protocol === configured.protocol
    && actual.port === configured.port
    && loopbackHosts.has(configured.hostname)
    && loopbackHosts.has(actual.hostname);
  if (!exactOrigin && !loopbackAlias) return false;

  const fetchSite = req.headers['sec-fetch-site'];
  return !fetchSite || fetchSite === 'same-origin'
    || (loopbackAlias && (fetchSite === 'same-site' || fetchSite === 'cross-site'));
}

function parseCookies(header) {
  const cookies = Object.create(null);
  if (typeof header !== 'string') return cookies;
  for (const part of header.split(';')) {
    const separator = part.indexOf('=');
    if (separator <= 0) continue;
    const key = part.slice(0, separator).trim();
    const value = part.slice(separator + 1).trim();
    if (key && !Object.hasOwn(cookies, key)) cookies[key] = value;
  }
  return cookies;
}

async function readForm(req, maxBytes = 16 * 1024) {
  const contentType = (req.headers['content-type'] || '').split(';', 1)[0].trim().toLowerCase();
  if (contentType !== 'application/x-www-form-urlencoded') {
    const error = new Error('unsupported_content_type');
    error.statusCode = 415;
    throw error;
  }

  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      req.resume();
      const error = new Error('request_too_large');
      error.statusCode = 413;
      throw error;
    }
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }

  const params = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
  const values = Object.create(null);
  for (const [key, value] of params) {
    if (Object.hasOwn(values, key)) {
      const error = new Error('duplicate_form_field');
      error.statusCode = 400;
      throw error;
    }
    values[key] = value;
  }
  return values;
}

function createRateLimiter(limit, windowMs, now = Date.now) {
  const buckets = new Map();
  return {
    consume(key) {
      const currentTime = now();
      let bucket = buckets.get(key);
      if (!bucket || currentTime >= bucket.resetAt) {
        bucket = { count: 0, resetAt: currentTime + windowMs };
        buckets.set(key, bucket);
      }
      if (bucket.count >= limit) return false;
      bucket.count += 1;
      if (buckets.size > 10_000) {
        for (const [bucketKey, value] of buckets) {
          if (currentTime >= value.resetAt) buckets.delete(bucketKey);
        }
      }
      return true;
    },
  };
}

module.exports = {
  createRateLimiter,
  normalizeEmail,
  originIsValid,
  parseCookies,
  passwordError,
  readForm,
  safeEqual,
};
