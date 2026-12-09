'use strict';

const http = require('node:http');
const fs = require('node:fs/promises');
const path = require('node:path');
const {
  createHash,
  randomBytes,
} = require('node:crypto');
const bcrypt = require('bcryptjs');
const { Pool } = require('pg');
const {
  createRateLimiter,
  normalizeEmail,
  originIsValid,
  parseCookies,
  passwordError,
  readForm,
  safeEqual,
} = require('./security');

const port = Number(process.env.PORT || 8080);
const appSecret = process.env.APP_SECRET || '';
const appOrigin = process.env.APP_ORIGIN || '';
const staticRoot = path.resolve(process.env.STATIC_ROOT || path.join(__dirname, 'public'));
const cookieSecure = process.env.COOKIE_SECURE === 'true';
const protectedPages = new Set([
  '/04-verifikasi-identitas.html',
  '/05-papan-request.html',
  '/06-detail-request-pemilik.html',
  '/07-detail-request-pengguna-lain-modal-tawaran.html',
  '/08-buat-request.html',
  '/09-katalog-jasa.html',
  '/10-detail-jasa.html',
  '/11-daftarkan-jasa.html',
  '/12-profil-pengguna.html',
  '/13-transaksi-saya.html',
]);
const adminPages = new Set([
  '/14-admin-verifikasi-akun.html',
  '/15-admin-verifikasi-jasa.html',
  '/16-admin-laporan-sengketa.html',
]);
const contentTypes = {
  '.css': 'text/css; charset=utf-8',
  '.gif': 'image/gif',
  '.html': 'text/html; charset=utf-8',
  '.ico': 'image/x-icon',
  '.jpeg': 'image/jpeg',
  '.jpg': 'image/jpeg',
  '.js': 'text/javascript; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.webp': 'image/webp',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
};
const cookieNames = {
  csrf: cookieSecure ? '__Host-surpin_csrf' : 'surpin_csrf',
  session: cookieSecure ? '__Host-surpin_session' : 'surpin_session',
};

if (Buffer.byteLength(appSecret, 'utf8') < 32 || appSecret.includes('replace-with')) {
  throw new Error('APP_SECRET must contain at least 32 bytes.');
}

let parsedOrigin;
try {
  parsedOrigin = new URL(appOrigin);
  if (!['http:', 'https:'].includes(parsedOrigin.protocol) || parsedOrigin.origin !== appOrigin) {
    throw new Error();
  }
} catch {
  throw new Error('APP_ORIGIN must be an exact http(s) origin, such as http://localhost:8080.');
}

const pool = new Pool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 5432),
  database: process.env.DB_NAME,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  max: 10,
  connectionTimeoutMillis: 5000,
  idleTimeoutMillis: 30000,
});

const loginLimiter = createRateLimiter(8, 15 * 60 * 1000);
const loginIpLimiter = createRateLimiter(40, 15 * 60 * 1000);
const registrationLimiter = createRateLimiter(3, 60 * 60 * 1000);
const registrationIpLimiter = createRateLimiter(12, 60 * 60 * 1000);
const dummyPasswordHashPromise = bcrypt.hash(randomBytes(32).toString('hex'), 12);

function hash(value) {
  return createHash('sha256').update(value).digest('hex');
}

function appendCookie(res, name, value, { httpOnly = false, sameSite = 'Lax', maxAge = 3600 } = {}) {
  const attributes = [
    `${name}=${value}`,
    'Path=/',
    `Max-Age=${maxAge}`,
    `SameSite=${sameSite}`,
  ];
  if (httpOnly) attributes.push('HttpOnly');
  if (cookieSecure) attributes.push('Secure');
  const current = res.getHeader('Set-Cookie');
  res.setHeader('Set-Cookie', [...(Array.isArray(current) ? current : current ? [current] : []), attributes.join('; ')]);
}

function clearCookie(res, name, { httpOnly = false, sameSite = 'Lax' } = {}) {
  const attributes = [`${name}=`, 'Path=/', 'Max-Age=0', 'Expires=Thu, 01 Jan 1970 00:00:00 GMT', `SameSite=${sameSite}`];
  if (httpOnly) attributes.push('HttpOnly');
  if (cookieSecure) attributes.push('Secure');
  const current = res.getHeader('Set-Cookie');
  res.setHeader('Set-Cookie', [...(Array.isArray(current) ? current : current ? [current] : []), attributes.join('; ')]);
}

function sendJson(res, statusCode, value) {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(JSON.stringify(value));
}

function sendText(res, statusCode, value) {
  res.writeHead(statusCode, {
    'Content-Type': 'text/plain; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(value);
}

function redirect(res, location) {
  res.writeHead(303, { Location: location, 'Cache-Control': 'no-store' });
  res.end();
}

function redirectPage(res, location) {
  res.writeHead(302, { Location: location, 'Cache-Control': 'no-store' });
  res.end();
}

function requestCookies(req) {
  return parseCookies(req.headers.cookie);
}

function setSessionCookie(res, token) {
  appendCookie(res, cookieNames.session, token, {
    httpOnly: true,
    sameSite: 'Lax',
    maxAge: 12 * 60 * 60,
  });
}

function clearSessionCookie(res) {
  clearCookie(res, cookieNames.session, { httpOnly: true, sameSite: 'Lax' });
}

function csrfIsValid(req, body) {
  const cookieToken = requestCookies(req)[cookieNames.csrf];
  return originIsValid(req, appOrigin, !cookieSecure) && safeEqual(cookieToken, body._csrf);
}

function clientAddress(req) {
  return req.headers['x-real-ip'] || req.socket.remoteAddress || 'unknown';
}

async function findSession(req) {
  const token = requestCookies(req)[cookieNames.session];
  if (!token || !/^[A-Za-z0-9_-]{40,50}$/.test(token)) return null;
  const result = await pool.query(
    `SELECT u.id, u.email, u.display_name, u.role
       FROM auth_sessions s
       JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = $1 AND s.expires_at > now()
        AND u.status_akun <> 'diblokir'`,
    [hash(token)],
  );
  return result.rows[0] || null;
}

async function createSession(userId) {
  const token = randomBytes(32).toString('base64url');
  await pool.query(
    `INSERT INTO auth_sessions (user_id, token_hash, expires_at)
     VALUES ($1, $2, now() + interval '12 hours')`,
    [userId, hash(token)],
  );
  return token;
}

async function validatePost(req, res) {
  if (!originIsValid(req, appOrigin, !cookieSecure)) {
    sendText(res, 403, 'Request origin rejected.');
    return null;
  }
  const body = await readForm(req);
  if (!csrfIsValid(req, body)) {
    sendText(res, 403, 'Request verification failed. Reload the page and try again.');
    return null;
  }
  return body;
}

function errorRedirect(page, error) {
  return `${page}?error=${encodeURIComponent(error)}`;
}

async function handleLogin(req, res) {
  const body = await validatePost(req, res);
  if (!body) return;
  const email = normalizeEmail(body.email);
  const password = typeof body.password === 'string' ? body.password : '';
  const validPasswordLength = Buffer.byteLength(password, 'utf8') <= 72;
  const address = clientAddress(req);
  const key = `${address}:${email || 'invalid'}`;
  if (!loginIpLimiter.consume(address) || !loginLimiter.consume(key)) {
    return redirect(res, errorRedirect('/02-masuk.html', 'rate'));
  }

  const result = email
    ? await pool.query(
        'SELECT id, password_hash, status_akun FROM users WHERE lower(email) = $1',
        [email],
      )
    : { rows: [] };
  const user = result.rows[0];
  const passwordMatches = await bcrypt.compare(password, user?.password_hash || await dummyPasswordHashPromise);
  if (!email || !validPasswordLength || !user || user.status_akun === 'diblokir' || !passwordMatches) {
    return redirect(res, errorRedirect('/02-masuk.html', 'credentials'));
  }

  const sessionToken = await createSession(user.id);
  setSessionCookie(res, sessionToken);
  appendCookie(res, cookieNames.csrf, randomBytes(32).toString('base64url'), {
    sameSite: 'Strict',
    maxAge: 12 * 60 * 60,
  });
  return redirect(res, '/05-papan-request.html');
}

async function handleRegistration(req, res) {
  const body = await validatePost(req, res);
  if (!body) return;
  const email = normalizeEmail(body.email);
  const displayName = typeof body.nama === 'string' ? body.nama.trim() : '';
  const password = body.password;
  if (!email || displayName.length < 2 || displayName.length > 80 || /[\u0000-\u001f\u007f]/.test(displayName)
      || passwordError(password) || password !== body.password_confirmation) {
    return redirect(res, errorRedirect('/03-daftar.html', 'register'));
  }

  const address = clientAddress(req);
  const key = `${address}:${email}`;
  if (!registrationIpLimiter.consume(address) || !registrationLimiter.consume(key)) {
    return redirect(res, errorRedirect('/03-daftar.html', 'rate'));
  }

  const passwordHash = await bcrypt.hash(password, 12);
  const sessionToken = randomBytes(32).toString('base64url');
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('DELETE FROM auth_sessions WHERE expires_at <= now()');
    const result = await client.query(
      `INSERT INTO users
         (email, display_name, nama_lengkap, password_hash, role, peran, status_akun)
       VALUES ($1, $2, $3, $4, 'user', 'pengguna', 'menunggu')
       ON CONFLICT (lower(email)) DO NOTHING
       RETURNING id`,
      [email, displayName, displayName, passwordHash],
    );
    if (result.rowCount !== 1) {
      await client.query('COMMIT');
      return redirect(res, errorRedirect('/03-daftar.html', 'register'));
    }
    await client.query(
      `INSERT INTO auth_sessions (user_id, token_hash, expires_at)
       VALUES ($1, $2, now() + interval '12 hours')`,
      [result.rows[0].id, hash(sessionToken)],
    );
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
  setSessionCookie(res, sessionToken);
  appendCookie(res, cookieNames.csrf, randomBytes(32).toString('base64url'), {
    sameSite: 'Strict',
    maxAge: 12 * 60 * 60,
  });
  return redirect(res, '/05-papan-request.html');
}

async function handleLogout(req, res) {
  const body = await validatePost(req, res);
  if (!body) return;
  const token = requestCookies(req)[cookieNames.session];
  if (token && /^[A-Za-z0-9_-]{40,50}$/.test(token)) {
    await pool.query('DELETE FROM auth_sessions WHERE token_hash = $1', [hash(token)]);
  }
  clearSessionCookie(res);
  return redirect(res, '/beranda.html');
}

async function seedAdmin() {
  const emailValue = process.env.ADMIN_EMAIL || '';
  const password = process.env.ADMIN_PASSWORD || '';
  if (!emailValue && !password) return;
  const email = normalizeEmail(emailValue);
  if (!email || passwordError(password)) {
    throw new Error('Set both ADMIN_EMAIL and an ADMIN_PASSWORD of at least 8 characters and at most 72 UTF-8 bytes, or leave both empty.');
  }
  const passwordHash = await bcrypt.hash(password, 12);
  await pool.query(
    `INSERT INTO users
       (email, display_name, nama_lengkap, password_hash, role, peran, status_akun)
     VALUES ($1, 'Surpin Admin', 'Surpin Admin', $2, 'admin', 'admin', 'disetujui')
     ON CONFLICT (lower(email)) DO NOTHING`,
    [email, passwordHash],
  );
}

function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; connect-src 'self'; img-src 'self' data:; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:",
  );
}

async function serveStatic(req, res, url) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.setHeader('Allow', 'GET, HEAD');
    return sendText(res, 405, 'Method not allowed.');
  }
  if (url.pathname === '/') return redirectPage(res, '/beranda.html');

  let decodedPath;
  try {
    decodedPath = decodeURIComponent(url.pathname);
  } catch {
    return sendText(res, 400, 'Invalid path.');
  }
  if (decodedPath.includes('\\')) return sendText(res, 400, 'Invalid path.');

  const relativePath = decodedPath.replace(/^\/+/, '');
  const segments = relativePath.split('/');
  if (segments.some(segment => !segment || segment === '..' || segment.startsWith('.') || segment.includes('\0'))) {
    return sendText(res, 404, 'Not found.');
  }
  const canonicalPath = `/${relativePath}`;
  if (path.extname(relativePath).toLowerCase() === '.php') {
    return sendText(res, 404, 'Not found.');
  }
  const filePath = path.resolve(staticRoot, relativePath);
  if (!filePath.startsWith(`${staticRoot}${path.sep}`)) {
    return sendText(res, 404, 'Not found.');
  }

  if (adminPages.has(canonicalPath)) {
    const user = await findSession(req);
    if (!user) return redirectPage(res, '/02-masuk.html');
    if (user.role !== 'admin') return sendText(res, 403, 'Forbidden.');
  } else if (protectedPages.has(canonicalPath) && !(await findSession(req))) {
    return redirectPage(res, '/02-masuk.html');
  }

  let content;
  try {
    content = await fs.readFile(filePath);
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'EISDIR') {
      return sendText(res, 404, 'Not found.');
    }
    throw error;
  }
  res.writeHead(200, {
    'Content-Type': contentTypes[path.extname(filePath).toLowerCase()] || 'application/octet-stream',
    'Content-Length': content.length,
  });
  return res.end(req.method === 'HEAD' ? undefined : content);
}

async function handleRequest(req, res) {
  setSecurityHeaders(res);
  const url = new URL(req.url, appOrigin);
  if (req.method === 'GET' && url.pathname === '/health') {
    await pool.query('SELECT 1 FROM users LIMIT 0');
    await pool.query('SELECT 1 FROM auth_sessions LIMIT 0');
    return sendJson(res, 200, { status: 'ok' });
  }
  if (req.method === 'GET' && url.pathname === '/api/csrf') {
    let token = requestCookies(req)[cookieNames.csrf];
    if (!token || !/^[A-Za-z0-9_-]{40,50}$/.test(token)) {
      token = randomBytes(32).toString('base64url');
    }
    appendCookie(res, cookieNames.csrf, token, { sameSite: 'Strict', maxAge: 12 * 60 * 60 });
    return sendJson(res, 200, { token });
  }
  if (req.method === 'GET' && url.pathname === '/api/me') {
    const user = await findSession(req);
    return user
      ? sendJson(res, 200, { authenticated: true, displayName: user.display_name, role: user.role })
      : sendText(res, 204, '');
  }
  if (req.method === 'POST' && url.pathname === '/api/login') return handleLogin(req, res);
  if (req.method === 'POST' && url.pathname === '/api/register') return handleRegistration(req, res);
  if (req.method === 'POST' && url.pathname === '/api/logout') return handleLogout(req, res);
  if (url.pathname.startsWith('/api/')) return sendText(res, 404, 'Not found.');
  return serveStatic(req, res, url);
}

async function start() {
  await seedAdmin();
  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((error) => {
      console.error('request failed:', error.code || error.statusCode || 'internal_error');
      if (!res.headersSent) {
        if (error.statusCode) return sendText(res, error.statusCode, 'Request could not be processed.');
        return sendText(res, 500, 'The request could not be completed.');
      }
      res.destroy();
    });
  });
  server.requestTimeout = 15000;
  server.headersTimeout = 10000;
  server.keepAliveTimeout = 5000;
  server.maxHeadersCount = 100;
  const shutdown = () => {
    server.close(() => {
      pool.end().then(() => process.exit(0)).catch(() => process.exit(1));
    });
  };
  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);
  server.listen(port, '0.0.0.0', () => {
    console.log(`Surpin auth service listening on port ${port}.`);
  });
}

if (require.main === module) {
  start().catch((error) => {
    console.error('auth service failed to start:', error.code || 'configuration_error');
    process.exitCode = 1;
  });
}
