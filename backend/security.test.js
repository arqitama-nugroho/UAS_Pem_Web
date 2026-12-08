'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { Readable } = require('node:stream');
const {
  createRateLimiter,
  normalizeEmail,
  originIsValid,
  parseCookies,
  passwordError,
  readForm,
  safeEqual,
} = require('./security');

test('normalizes valid emails and rejects malformed values', () => {
  assert.equal(normalizeEmail('  User@Example.com  '), 'user@example.com');
  assert.equal(normalizeEmail('not an email'), null);
  assert.equal(normalizeEmail('a'.repeat(250) + '@example.com'), null);
});

test('enforces bcrypt-safe password byte limits', () => {
  assert.equal(passwordError('short'), 'too_short');
  assert.equal(passwordError('1234567'), 'too_short');
  assert.equal(passwordError('12345678'), null);
  assert.equal(passwordError('é'.repeat(8)), null);
  assert.equal(passwordError('long-enough-password'), null);
  assert.equal(passwordError('é'.repeat(37)), 'too_long');
});

test('compares CSRF values without accepting different values', () => {
  assert.equal(safeEqual('token-value', 'token-value'), true);
  assert.equal(safeEqual('token-value', 'another-token'), false);
  assert.equal(safeEqual(undefined, 'token-value'), false);
});

test('accepts configured origin and local loopback aliases only in development', () => {
  const request = (origin, fetchSite = 'same-origin') => ({
    headers: { origin, 'sec-fetch-site': fetchSite },
  });
  const configured = 'http://localhost:8080';
  assert.equal(originIsValid(request(configured), configured), true);
  assert.equal(originIsValid(request('http://127.0.0.1:8080', 'cross-site'), configured, true), true);
  assert.equal(originIsValid(request('http://[::1]:8080', 'same-site'), configured, true), true);
  assert.equal(originIsValid(request('http://127.0.0.1:8080'), configured), false);
  assert.equal(originIsValid(request('http://127.0.0.1:8081'), configured, true), false);
  assert.equal(originIsValid(request('https://localhost:8080'), configured, true), false);
  assert.equal(originIsValid(request('http://localhost:8080', 'cross-site'), configured), false);
});

test('parses cookies without overwriting duplicate names', () => {
  const cookies = parseCookies('session=first; theme=dark; session=second');
  assert.equal(cookies.session, 'first');
  assert.equal(cookies.theme, 'dark');
});

test('limits repeated requests until the window expires', () => {
  let now = 1000;
  const limiter = createRateLimiter(2, 5000, () => now);
  assert.equal(limiter.consume('key'), true);
  assert.equal(limiter.consume('key'), true);
  assert.equal(limiter.consume('key'), false);
  now += 5000;
  assert.equal(limiter.consume('key'), true);
});

test('parses form bodies and rejects duplicate credential fields', async () => {
  const request = body => {
    const stream = Readable.from([body]);
    stream.headers = { 'content-type': 'application/x-www-form-urlencoded' };
    return stream;
  };
  assert.deepEqual({ ...await readForm(request('email=a%40example.com')) }, { email: 'a@example.com' });
  await assert.rejects(readForm(request('password=first&password=second')), /duplicate_form_field/);
});

test('rejects non-form content types', async () => {
  const stream = Readable.from(['email=a@example.com']);
  stream.headers = { 'content-type': 'application/json' };
  await assert.rejects(readForm(stream), /unsupported_content_type/);
});
