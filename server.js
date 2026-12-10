const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { URL } = require('node:url');
const {
  db,
  roundMoney,
  hashPassword,
  verifyPassword,
  validatePasswordStrength,
  encryptSecret,
  decryptSecret,
  pruneExpiredSessions,
  logAudit,
  DEMO_ENABLED,
} = require('./db');

const PORT = Number(process.env.PORT || 3456);
const HOST = process.env.HOST || '127.0.0.1';
const PUBLIC_DIR = path.join(__dirname, 'public');
const SESSION_TTL_DAYS = 7;
const VALID_CURRENCIES = new Set(['USD', 'EUR', 'GBP', 'SGD', 'JPY', 'CAD', 'AUD']);
const VALID_ACCOUNT_TYPES = new Set(['checking', 'savings', 'investment', 'credit', 'loan']);
const VALID_VAULT_CATEGORIES = new Set(['bank_wire', 'tax_id', 'card_pin', 'recovery', 'legal']);
const MAX_VAULT_SECRET_LENGTH = 8000;
const MAX_ABS_BALANCE = 1e11;
const VAULT_UNLOCK_MINUTES = 5;
// Verified against when the email is unknown, so a miss costs the same scrypt time as a wrong password.
const DUMMY_PASSWORD_HASH = hashPassword(crypto.randomBytes(16).toString('hex'));

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

// Sliding-window SQLite-backed rate limiter (survives restarts)
function checkRateLimit(bucketKey, maxHits, windowMs) {
  const now = Date.now();
  const cutoff = now - windowMs;
  const row = db.prepare('SELECT hits FROM rate_limits WHERE bucket_key = ?').get(bucketKey);
  let hits = [];
  if (row) {
    try {
      hits = JSON.parse(row.hits).filter((t) => typeof t === 'number' && t > cutoff);
    } catch {
      hits = [];
    }
  }
  if (hits.length >= maxHits) {
    const retryAfterSec = Math.max(1, Math.ceil((hits[0] + windowMs - now) / 1000));
    return { allowed: false, retryAfterSec };
  }
  hits.push(now);
  db.prepare(
    `INSERT INTO rate_limits (bucket_key, hits, expires_at)
     VALUES (?, ?, ?)
     ON CONFLICT(bucket_key) DO UPDATE SET hits = excluded.hits, expires_at = excluded.expires_at`
  ).run(bucketKey, JSON.stringify(hits), now + windowMs);
  return { allowed: true, retryAfterSec: 0 };
}

function resetRateLimits() {
  db.prepare('DELETE FROM rate_limits').run();
}

// Periodic cleanup for expired rate buckets & sessions
setInterval(() => {
  try {
    db.prepare('DELETE FROM rate_limits WHERE expires_at <= ?').run(Date.now());
    pruneExpiredSessions();
  } catch {}
}, 5 * 60 * 1000).unref();

function isSecureRequest(req) {
  if (req.socket && req.socket.encrypted) return true;
  if (process.env.TRUST_PROXY === '1') {
    const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
    if (proto === 'https') return true;
  }
  return process.env.NODE_ENV === 'production';
}

function getClientIp(req) {
  if (process.env.TRUST_PROXY === '1' && req.headers['x-forwarded-for']) {
    // The trusted proxy appends the real client IP last; earlier entries are client-controlled.
    const hops = String(req.headers['x-forwarded-for']).split(',').map((h) => h.trim()).filter(Boolean);
    if (hops.length) return hops[hops.length - 1];
  }
  return String(req.socket?.remoteAddress || '127.0.0.1');
}

function applySecurityHeaders(req, res) {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  if (isSecureRequest(req)) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const cookies = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    try {
      cookies[key] = decodeURIComponent(part.slice(idx + 1).trim());
    } catch {
      cookies[key] = part.slice(idx + 1).trim();
    }
  }
  return cookies;
}

function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

function summarizeUserAgent(uaString) {
  const ua = String(uaString || '');
  if (!ua) return 'Browser Session';
  const browser = /Edg\//.test(ua)
    ? 'Edge'
    : /Chrome\//.test(ua)
      ? 'Chrome'
      : /Firefox\//.test(ua)
        ? 'Firefox'
        : /Safari\//.test(ua)
          ? 'Safari'
          : 'Web Client';
  const os = /Windows/.test(ua)
    ? 'Windows'
    : /Mac OS X/.test(ua)
      ? 'macOS'
      : /Linux/.test(ua)
        ? 'Linux'
        : /iPhone|iPad/.test(ua)
          ? 'iOS'
          : /Android/.test(ua)
            ? 'Android'
            : 'Desktop';
  return `${browser} on ${os}`;
}

function createSessionCookie(req, res, userId) {
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = hashToken(rawToken);
  const csrfToken = crypto.randomBytes(24).toString('hex');
  const expires = new Date(Date.now() + SESSION_TTL_DAYS * 24 * 60 * 60 * 1000).toISOString();
  const ip = getClientIp(req);
  const ua = summarizeUserAgent(req.headers['user-agent']);

  db.prepare(
    `INSERT INTO sessions (token_hash, user_id, csrf_token, ip_address, user_agent, last_seen_at, expires_at)
     VALUES (?, ?, ?, ?, ?, datetime('now'), ?)`
  ).run(tokenHash, userId, csrfToken, ip, ua, expires);

  const maxAge = SESSION_TTL_DAYS * 24 * 60 * 60;
  const secureFlag = isSecureRequest(req) ? '; Secure' : '';
  res.setHeader(
    'Set-Cookie',
    `vl_session=${encodeURIComponent(rawToken)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${secureFlag}`
  );
  return csrfToken;
}

function clearSessionCookie(req, res, token) {
  if (token) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(token));
  }
  const secureFlag = isSecureRequest(req) ? '; Secure' : '';
  res.setHeader('Set-Cookie', `vl_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secureFlag}`);
}

function authenticate(req) {
  const cookies = parseCookies(req);
  const token = cookies.vl_session;
  if (!token) return null;
  const tHash = hashToken(token);
  const row = db
    .prepare(
      `SELECT u.id, u.full_name, u.email, u.currency, u.created_at,
              s.expires_at, s.csrf_token, s.token_hash, s.vault_unlocked_until
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ?`
    )
    .get(tHash);
  if (!row) return null;
  if (new Date(row.expires_at) <= new Date()) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tHash);
    return null;
  }

  // Ensure legacy sessions lacking a csrf_token get one immediately
  let csrfToken = row.csrf_token;
  if (!csrfToken) {
    csrfToken = crypto.randomBytes(24).toString('hex');
    db.prepare("UPDATE sessions SET csrf_token = ?, last_seen_at = datetime('now') WHERE token_hash = ?").run(
      csrfToken,
      tHash
    );
  } else {
    db.prepare("UPDATE sessions SET last_seen_at = datetime('now') WHERE token_hash = ?").run(tHash);
  }

  return { ...row, csrfToken, sessionToken: token };
}

function verifyCsrf(req, user) {
  const headerToken = String(req.headers['x-csrf-token'] || '');
  if (!headerToken || !user.csrfToken) return false;
  const a = Buffer.from(headerToken, 'utf8');
  const b = Buffer.from(user.csrfToken, 'utf8');
  if (a.length !== b.length) return false;
  if (!crypto.timingSafeEqual(a, b)) return false;

  const origin = req.headers.origin;
  if (origin) {
    try {
      const originHost = new URL(origin).host;
      const reqHost = req.headers.host;
      if (reqHost && originHost !== reqHost) return false;
    } catch {
      return false;
    }
  }
  return true;
}

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 256 * 1024) {
        reject(new Error('Payload exceeds 256KB limit'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return reject(new Error('JSON body must be an object'));
        }
        resolve(parsed);
      } catch {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function runInTransaction(fn) {
  db.exec('BEGIN IMMEDIATE;');
  try {
    const result = fn();
    db.exec('COMMIT;');
    return result;
  } catch (err) {
    try { db.exec('ROLLBACK;'); } catch {}
    throw err;
  }
}

function isValidEmail(email) {
  return email.length <= 120 && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email);
}

function isValidDate(dateStr) {
  return /^\d{4}-\d{2}-\d{2}$/.test(dateStr) && !Number.isNaN(Date.parse(dateStr));
}

function sanitizeCsvCell(value) {
  let str = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

function serveStatic(req, res, pathname) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405);
    res.end('Method Not Allowed');
    return;
  }
  let decodedPath;
  try {
    decodedPath = decodeURIComponent(pathname);
  } catch {
    res.writeHead(400);
    res.end('Bad Request');
    return;
  }

  const relReq = decodedPath === '/' ? 'index.html' : decodedPath.replace(/^\/+/, '');
  const fullPath = path.resolve(PUBLIC_DIR, relReq);
  const relSafe = path.relative(PUBLIC_DIR, fullPath);

  if (
    relSafe.startsWith('..') ||
    path.isAbsolute(relSafe) ||
    relSafe.split(/[\\/]/).some((seg) => seg.startsWith('.'))
  ) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  fs.readFile(fullPath, (err, content) => {
    if (err) {
      if (err.code === 'ENOENT' || err.code === 'EISDIR') {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Not found');
      } else {
        res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Server error');
      }
      return;
    }
    const ext = path.extname(fullPath).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=300',
    });
    res.end(req.method === 'HEAD' ? undefined : content);
  });
}

function buildDashboardData(userId) {
  const accounts = db
    .prepare('SELECT * FROM accounts WHERE user_id = ? ORDER BY id ASC')
    .all(userId);

  let totalAssets = 0;
  let totalLiabilities = 0;
  for (const acc of accounts) {
    const bal = Number(acc.balance || 0);
    if (acc.type === 'credit' || acc.type === 'loan' || bal < 0) {
      totalLiabilities = roundMoney(totalLiabilities + Math.abs(bal));
    } else {
      totalAssets = roundMoney(totalAssets + bal);
    }
  }
  const netWorth = roundMoney(accounts.reduce((sum, a) => sum + Number(a.balance || 0), 0));

  const now = new Date();
  const currentYm = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;

  const monthStats = db
    .prepare(
      `SELECT
         COALESCE(SUM(CASE WHEN type = 'income' THEN amount ELSE 0 END), 0) AS monthly_income,
         COALESCE(SUM(CASE WHEN type = 'expense' THEN amount ELSE 0 END), 0) AS monthly_expenses
       FROM transactions
       WHERE user_id = ? AND substr(tx_date, 1, 7) = ?`
    )
    .get(userId, currentYm);

  const cashFlowDesc = db
    .prepare(
      `SELECT
         substr(tx_date, 1, 7) AS month,
         COALESCE(SUM(CASE WHEN type = 'income' THEN amount ELSE 0 END), 0) AS income,
         COALESCE(SUM(CASE WHEN type = 'expense' THEN amount ELSE 0 END), 0) AS expenses
       FROM transactions
       WHERE user_id = ?
       GROUP BY substr(tx_date, 1, 7)
       ORDER BY month DESC
       LIMIT 6`
    )
    .all(userId);
  const cashFlow = cashFlowDesc.reverse();

  const categoryBreakdown = db
    .prepare(
      `SELECT category, COALESCE(SUM(amount), 0) AS total
       FROM transactions
       WHERE user_id = ? AND type = 'expense' AND substr(tx_date, 1, 7) = ?
       GROUP BY category
       ORDER BY total DESC`
    )
    .all(userId, currentYm);

  const recentTransactions = db
    .prepare(
      `SELECT t.*, a.name AS account_name
       FROM transactions t
       JOIN accounts a ON a.id = t.account_id
       WHERE t.user_id = ?
       ORDER BY t.tx_date DESC, t.id DESC
       LIMIT 8`
    )
    .all(userId);

  const budgets = db
    .prepare(
      `SELECT b.*,
         COALESCE((
           SELECT SUM(t.amount)
           FROM transactions t
           WHERE t.user_id = b.user_id
             AND t.type = 'expense'
             AND t.category = b.category
             AND substr(t.tx_date, 1, 7) = ?
         ), 0) AS spent
       FROM budgets b
       WHERE b.user_id = ?
       ORDER BY b.category ASC`
    )
    .all(currentYm, userId);

  const goals = db
    .prepare(
      `SELECT * FROM goals
       WHERE user_id = ?
       ORDER BY CASE priority WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, id ASC`
    )
    .all(userId);

  const vaultCount = db
    .prepare('SELECT COUNT(*) AS count FROM vault_items WHERE user_id = ?')
    .get(userId).count;

  const liquidCash = roundMoney(
    accounts
      .filter((a) => a.type === 'checking' || a.type === 'savings')
      .reduce((s, a) => s + Math.max(0, Number(a.balance || 0)), 0)
  );

  const monthlyIncome = roundMoney(monthStats.monthly_income);
  const monthlyExpenses = roundMoney(monthStats.monthly_expenses);

  return {
    summary: {
      netWorth,
      totalAssets,
      totalLiabilities,
      liquidCash,
      monthlyIncome,
      monthlyExpenses,
      runwayMonths: monthlyExpenses > 0 ? Math.round((liquidCash / monthlyExpenses) * 10) / 10 : null,
      savingsRate:
        monthlyIncome > 0
          ? Math.round(((monthlyIncome - monthlyExpenses) / monthlyIncome) * 100)
          : 0,
      vaultCount,
      currentMonth: currentYm,
    },
    accounts,
    cashFlow,
    categoryBreakdown,
    recentTransactions,
    budgets,
    goals,
  };
}

async function handleApi(req, res, urlObj) {
  const pathname = urlObj.pathname;
  const method = req.method.toUpperCase();
  const ip = getClientIp(req);

  // Health check
  if (method === 'GET' && pathname === '/api/health') {
    db.prepare('SELECT 1').get();
    return sendJson(res, 200, { status: 'ok', demoEnabled: DEMO_ENABLED });
  }

  // Baseline IP rate limit across API
  const generalLimit = checkRateLimit(`api:${ip}`, 240, 60 * 1000);
  if (!generalLimit.allowed) {
    return sendJson(
      res,
      429,
      { error: 'Too many requests. Please slow down.' },
      { 'Retry-After': String(generalLimit.retryAfterSec) }
    );
  }

  // Public Auth Routes
  if (method === 'POST' && pathname === '/api/auth/register') {
    const authLimit = checkRateLimit(`reg:${ip}`, 10, 15 * 60 * 1000);
    if (!authLimit.allowed) {
      return sendJson(
        res,
        429,
        { error: 'Too many registration attempts. Please try again later.' },
        { 'Retry-After': String(authLimit.retryAfterSec) }
      );
    }

    const body = await readJsonBody(req);
    const fullName = String(body.fullName || '').trim().slice(0, 80);
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    const rawCurrency = String(body.currency || 'USD').toUpperCase().trim();
    const currency = VALID_CURRENCIES.has(rawCurrency) ? rawCurrency : 'USD';

    if (fullName.length < 2) return sendJson(res, 400, { error: 'Full name must be at least 2 characters.' });
    if (!isValidEmail(email)) return sendJson(res, 400, { error: 'Please enter a valid email address.' });
    const pwErr = validatePasswordStrength(password);
    if (pwErr) return sendJson(res, 400, { error: pwErr });

    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existing) return sendJson(res, 409, { error: 'An account with this email already exists.' });

    const userId = runInTransaction(() => {
      const result = db
        .prepare('INSERT INTO users (full_name, email, password_hash, currency) VALUES (?, ?, ?, ?)')
        .run(fullName, email, hashPassword(password), currency);
      const id = Number(result.lastInsertRowid);

      db.prepare(
        `INSERT INTO accounts (user_id, name, institution, type, last_four, balance, apy_or_apr)
         VALUES (?, 'Primary Checking', 'VaultLedger Bank', 'checking', '1001', 0, 0.5)`
      ).run(id);

      return id;
    });

    const csrfToken = createSessionCookie(req, res, userId);
    logAudit(userId, email, 'USER_REGISTERED', 'New encrypted workspace created', ip);

    const user = db.prepare('SELECT id, full_name, email, currency, created_at FROM users WHERE id = ?').get(userId);
    return sendJson(res, 201, { user, csrfToken });
  }

  if (method === 'POST' && pathname === '/api/auth/login') {
    const body = await readJsonBody(req);
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');

    const ipLimit = checkRateLimit(`login-ip:${ip}`, 12, 15 * 60 * 1000);
    const emailLimit = checkRateLimit(`login-email:${email}`, 8, 15 * 60 * 1000);
    if (!ipLimit.allowed || !emailLimit.allowed) {
      const retry = Math.max(ipLimit.retryAfterSec, emailLimit.retryAfterSec);
      logAudit(null, email, 'LOGIN_RATE_LIMITED', 'Blocked brute-force attempt', ip);
      return sendJson(
        res,
        429,
        { error: `Too many login attempts. Try again in ${retry}s.` },
        { 'Retry-After': String(retry) }
      );
    }

    const found = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    const user = found && (DEMO_ENABLED || email !== 'alex@vaultledger.io') ? found : null;
    const passwordOk = verifyPassword(password, user ? user.password_hash : DUMMY_PASSWORD_HASH);
    if (!user || !passwordOk) {
      logAudit(user ? user.id : null, email, 'LOGIN_FAILED', 'Invalid email or password', ip);
      return sendJson(res, 401, { error: 'Invalid email or password.' });
    }

    // Clear failed login bucket on success
    db.prepare('DELETE FROM rate_limits WHERE bucket_key = ?').run(`login-email:${email}`);

    const csrfToken = createSessionCookie(req, res, user.id);
    logAudit(user.id, user.email, 'LOGIN_SUCCESS', 'Authenticated session started', ip);

    return sendJson(res, 200, {
      user: {
        id: user.id,
        full_name: user.full_name,
        email: user.email,
        currency: user.currency,
        created_at: user.created_at,
      },
      csrfToken,
    });
  }

  if (method === 'POST' && pathname === '/api/auth/logout') {
    const user = authenticate(req);
    if (user && !verifyCsrf(req, user)) {
      return sendJson(res, 403, { error: 'Invalid CSRF token.' });
    }
    const cookies = parseCookies(req);
    clearSessionCookie(req, res, cookies.vl_session);
    if (user) {
      logAudit(user.id, user.email, 'LOGOUT', 'User signed out', ip);
    }
    return sendJson(res, 200, { ok: true });
  }

  // Protected Routes
  const user = authenticate(req);
  if (!user) {
    return sendJson(res, 401, { error: 'Authentication required. Please sign in.' });
  }

  // Enforce CSRF token on all state-mutating endpoints
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    if (!verifyCsrf(req, user)) {
      logAudit(user.id, user.email, 'CSRF_BLOCKED', `Rejected ${method} ${pathname}`, ip);
      return sendJson(res, 403, { error: 'Security token mismatch. Please refresh and try again.' });
    }
  }

  if (method === 'GET' && pathname === '/api/auth/me') {
    return sendJson(res, 200, {
      user: {
        id: user.id,
        full_name: user.full_name,
        email: user.email,
        currency: user.currency,
        created_at: user.created_at,
      },
      csrfToken: user.csrfToken,
    });
  }

  if (method === 'PATCH' && pathname === '/api/auth/profile') {
    const body = await readJsonBody(req);
    const fullName = String(body.fullName || '').trim().slice(0, 80);
    const rawCurrency = String(body.currency || user.currency).toUpperCase().trim();
    const currency = VALID_CURRENCIES.has(rawCurrency) ? rawCurrency : user.currency;

    if (fullName.length < 2) return sendJson(res, 400, { error: 'Full name must be at least 2 characters.' });

    db.prepare('UPDATE users SET full_name = ?, currency = ? WHERE id = ?').run(fullName, currency, user.id);
    logAudit(user.id, user.email, 'PROFILE_UPDATED', `Updated profile (${currency})`, ip);
    const updated = db.prepare('SELECT id, full_name, email, currency, created_at FROM users WHERE id = ?').get(user.id);
    return sendJson(res, 200, { user: updated });
  }

  if (method === 'POST' && pathname === '/api/auth/change-password') {
    const body = await readJsonBody(req);
    const currentPassword = String(body.currentPassword || '');
    const newPassword = String(body.newPassword || '');
    const pwErr = validatePasswordStrength(newPassword);
    if (pwErr) return sendJson(res, 400, { error: pwErr });

    // Stops a stolen session from brute-forcing the current password.
    const pwLimit = checkRateLimit(`change-pw:${user.id}`, 5, 15 * 60 * 1000);
    if (!pwLimit.allowed) {
      return sendJson(
        res,
        429,
        { error: 'Too many password change attempts. Please try again later.' },
        { 'Retry-After': String(pwLimit.retryAfterSec) }
      );
    }

    const row = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(user.id);
    if (!verifyPassword(currentPassword, row.password_hash)) {
      logAudit(user.id, user.email, 'PASSWORD_CHANGE_FAILED', 'Incorrect current password', ip);
      return sendJson(res, 400, { error: 'Current password is incorrect.' });
    }

    runInTransaction(() => {
      db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(newPassword), user.id);
      // Revoke all other sessions on password rotation
      db.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?').run(user.id, user.token_hash);
    });
    logAudit(user.id, user.email, 'PASSWORD_CHANGED', 'Password rotated & other sessions revoked', ip);
    return sendJson(res, 200, { ok: true });
  }

  // Active Sessions Management
  if (method === 'GET' && pathname === '/api/sessions') {
    pruneExpiredSessions();
    const rows = db
      .prepare(
        `SELECT token_hash, ip_address, user_agent, last_seen_at, created_at
         FROM sessions
         WHERE user_id = ?
         ORDER BY last_seen_at DESC, created_at DESC`
      )
      .all(user.id);
    const sessions = rows.map((s) => ({
      id: s.token_hash.slice(0, 12),
      ipAddress: s.ip_address || '127.0.0.1',
      userAgent: s.user_agent || 'Browser Session',
      lastSeenAt: s.last_seen_at || s.created_at,
      createdAt: s.created_at,
      isCurrent: s.token_hash === user.token_hash,
    }));
    return sendJson(res, 200, { sessions });
  }

  if (method === 'POST' && pathname === '/api/sessions/revoke-others') {
    const info = db
      .prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?')
      .run(user.id, user.token_hash);
    logAudit(user.id, user.email, 'SESSIONS_REVOKED', `Revoked ${info.changes} other session(s)`, ip);
    return sendJson(res, 200, { revoked: info.changes });
  }

  const sessionMatch = pathname.match(/^\/api\/sessions\/([0-9a-f]{12})$/);
  if (method === 'DELETE' && sessionMatch) {
    const prefix = sessionMatch[1];
    if (user.token_hash.startsWith(prefix)) {
      return sendJson(res, 400, { error: 'Use logout to end the current session.' });
    }
    const info = db
      .prepare('DELETE FROM sessions WHERE user_id = ? AND substr(token_hash, 1, 12) = ?')
      .run(user.id, prefix);
    if (!info.changes) return sendJson(res, 404, { error: 'Session not found.' });
    logAudit(user.id, user.email, 'SESSION_REVOKED', `Revoked session ${prefix}`, ip);
    return sendJson(res, 200, { ok: true });
  }

  // Dashboard
  if (method === 'GET' && pathname === '/api/dashboard') {
    return sendJson(res, 200, buildDashboardData(user.id));
  }

  // Accounts
  if (method === 'GET' && pathname === '/api/accounts') {
    const accounts = db.prepare('SELECT * FROM accounts WHERE user_id = ? ORDER BY id ASC').all(user.id);
    return sendJson(res, 200, { accounts });
  }

  if (method === 'POST' && pathname === '/api/accounts') {
    const body = await readJsonBody(req);
    const name = String(body.name || '').trim().slice(0, 80);
    const institution = String(body.institution || '').trim().slice(0, 80);
    const type = String(body.type || 'checking');
    const lastFour = String(body.lastFour || '0000').replace(/\D/g, '').slice(-4).padStart(4, '0');
    const balance = Number(body.balance ?? 0);
    const apyOrApr = Number(body.apyOrApr ?? 0);

    if (!name || !institution) return sendJson(res, 400, { error: 'Account name and institution are required.' });
    if (!VALID_ACCOUNT_TYPES.has(type)) return sendJson(res, 400, { error: 'Invalid account type.' });
    if (!Number.isFinite(balance) || Math.abs(balance) > MAX_ABS_BALANCE) return sendJson(res, 400, { error: 'Invalid balance.' });
    if (!Number.isFinite(apyOrApr) || apyOrApr < 0 || apyOrApr > 100) {
      return sendJson(res, 400, { error: 'APY/APR must be between 0 and 100%.' });
    }

    const normalizedBalance = roundMoney((type === 'credit' || type === 'loan') && balance > 0 ? -balance : balance);
    const resDb = db
      .prepare(
        `INSERT INTO accounts (user_id, name, institution, type, last_four, balance, apy_or_apr)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(user.id, name, institution, type, lastFour, normalizedBalance, roundMoney(apyOrApr));
    logAudit(user.id, user.email, 'ACCOUNT_CREATED', `Created ${type} account "${name}"`, ip);
    const account = db.prepare('SELECT * FROM accounts WHERE id = ?').get(Number(resDb.lastInsertRowid));
    return sendJson(res, 201, { account });
  }

  const accountMatch = pathname.match(/^\/api\/accounts\/(\d+)$/);
  if (method === 'PATCH' && accountMatch) {
    const id = Number(accountMatch[1]);
    const existing = db.prepare('SELECT * FROM accounts WHERE id = ? AND user_id = ?').get(id, user.id);
    if (!existing) return sendJson(res, 404, { error: 'Account not found.' });

    const body = await readJsonBody(req);
    if (body.type !== undefined && body.type !== existing.type) {
      return sendJson(res, 400, { error: 'Account type cannot be changed after creation.' });
    }
    const name = String(body.name ?? existing.name).trim().slice(0, 80);
    const institution = String(body.institution ?? existing.institution).trim().slice(0, 80);
    const type = existing.type;
    const lastFour = body.lastFour !== undefined
      ? String(body.lastFour).replace(/\D/g, '').slice(-4).padStart(4, '0')
      : existing.last_four;
    if (body.balance !== undefined && roundMoney(Number(body.balance)) !== roundMoney(existing.balance)) {
      return sendJson(res, 400, {
        error: 'Account balance cannot be modified directly; record a transaction or transfer instead.',
      });
    }
    const apyOrApr = body.apyOrApr !== undefined ? roundMoney(Number(body.apyOrApr)) : existing.apy_or_apr;

    if (!name || !institution) return sendJson(res, 400, { error: 'Account name and institution are required.' });
    if (!Number.isFinite(apyOrApr) || apyOrApr < 0 || apyOrApr > 100) {
      return sendJson(res, 400, { error: 'APY/APR must be between 0 and 100%.' });
    }

    db.prepare(
      `UPDATE accounts
       SET name = ?, institution = ?, type = ?, last_four = ?, apy_or_apr = ?
       WHERE id = ? AND user_id = ?`
    ).run(name, institution, type, lastFour, apyOrApr, id, user.id);
    logAudit(user.id, user.email, 'ACCOUNT_UPDATED', `Updated account "${name}"`, ip);
    const account = db.prepare('SELECT * FROM accounts WHERE id = ?').get(id);
    return sendJson(res, 200, { account });
  }

  if (method === 'DELETE' && accountMatch) {
    const id = Number(accountMatch[1]);
    const acc = runInTransaction(() => {
      const target = db.prepare('SELECT * FROM accounts WHERE id = ? AND user_id = ?').get(id, user.id);
      if (!target) return null;

      // Reverse and remove paired transfer legs on other accounts before cascade delete.
      const transferGroups = db
        .prepare('SELECT DISTINCT transfer_group FROM transactions WHERE account_id = ? AND user_id = ? AND transfer_group IS NOT NULL')
        .all(id, user.id);
      for (const { transfer_group } of transferGroups) {
        const peerLegs = db
          .prepare('SELECT * FROM transactions WHERE transfer_group = ? AND user_id = ? AND account_id != ?')
          .all(transfer_group, user.id, id);
        for (const leg of peerLegs) {
          const peerAcc = db.prepare('SELECT balance FROM accounts WHERE id = ? AND user_id = ?').get(leg.account_id, user.id);
          if (peerAcc) {
            const reversed = roundMoney(peerAcc.balance - leg.direction * leg.amount);
            db.prepare('UPDATE accounts SET balance = ? WHERE id = ?').run(reversed, leg.account_id);
          }
        }
        db.prepare('DELETE FROM transactions WHERE transfer_group = ? AND user_id = ?').run(transfer_group, user.id);
      }

      db.prepare('DELETE FROM accounts WHERE id = ? AND user_id = ?').run(id, user.id);
      return target;
    });
    if (!acc) return sendJson(res, 404, { error: 'Account not found.' });
    logAudit(user.id, user.email, 'ACCOUNT_DELETED', `Deleted account "${acc.name}"`, ip);
    return sendJson(res, 200, { ok: true });
  }

  // Atomic Account Transfers
  if (method === 'POST' && pathname === '/api/transfers') {
    const body = await readJsonBody(req);
    const fromId = Number(body.fromAccountId);
    const toId = Number(body.toAccountId);
    const amount = roundMoney(Number(body.amount));
    const notes = String(body.notes || 'Internal treasury transfer').trim().slice(0, 180);
    const txDate = String(body.txDate || new Date().toISOString().slice(0, 10));

    if (!fromId || !toId || fromId === toId) {
      return sendJson(res, 400, { error: 'Select two different accounts for transfer.' });
    }
    if (!Number.isFinite(amount) || amount <= 0 || amount > MAX_ABS_BALANCE) {
      return sendJson(res, 400, { error: 'Transfer amount must be positive and within allowed limits.' });
    }
    if (!isValidDate(txDate)) return sendJson(res, 400, { error: 'Invalid transfer date.' });

    const groupId = crypto.randomUUID();

    runInTransaction(() => {
      const fromAcc = db.prepare('SELECT * FROM accounts WHERE id = ? AND user_id = ?').get(fromId, user.id);
      const toAcc = db.prepare('SELECT * FROM accounts WHERE id = ? AND user_id = ?').get(toId, user.id);
      if (!fromAcc || !toAcc) throw new Error('Selected account not found.');
      if (fromAcc.type === 'credit' || fromAcc.type === 'loan') {
        throw new Error('Cannot transfer funds out of a credit or loan account.');
      }
      if (roundMoney(fromAcc.balance) < amount) {
        throw new Error('Insufficient funds in source account.');
      }

      db.prepare('UPDATE accounts SET balance = ? WHERE id = ?').run(roundMoney(fromAcc.balance - amount), fromId);
      db.prepare('UPDATE accounts SET balance = ? WHERE id = ?').run(roundMoney(toAcc.balance + amount), toId);

      db.prepare(
        `INSERT INTO transactions (user_id, account_id, type, direction, transfer_group, category, merchant, amount, tx_date, status, notes)
         VALUES (?, ?, 'transfer', -1, ?, 'Transfer', ?, ?, ?, 'cleared', ?)`
      ).run(user.id, fromId, groupId, `Transfer to ${toAcc.name}`, amount, txDate, notes);

      db.prepare(
        `INSERT INTO transactions (user_id, account_id, type, direction, transfer_group, category, merchant, amount, tx_date, status, notes)
         VALUES (?, ?, 'transfer', 1, ?, 'Transfer', ?, ?, ?, 'cleared', ?)`
      ).run(user.id, toId, groupId, `Transfer from ${fromAcc.name}`, amount, txDate, notes);
    });

    logAudit(user.id, user.email, 'TRANSFER_EXECUTED', `Transferred ${amount} between accounts`, ip);
    return sendJson(res, 201, { ok: true, transferGroup: groupId });
  }

  // Transactions
  if (method === 'GET' && pathname === '/api/transactions') {
    const search = (urlObj.searchParams.get('search') || '').trim();
    const type = (urlObj.searchParams.get('type') || '').trim();
    const category = (urlObj.searchParams.get('category') || '').trim();
    const accountId = Number(urlObj.searchParams.get('accountId') || 0);

    let sql = `
      SELECT t.*, a.name AS account_name
      FROM transactions t
      JOIN accounts a ON a.id = t.account_id
      WHERE t.user_id = ?
    `;
    const params = [user.id];

    if (search) {
      sql += ' AND (t.merchant LIKE ? OR t.category LIKE ? OR t.notes LIKE ?)';
      const like = `%${search}%`;
      params.push(like, like, like);
    }
    if (type && ['income', 'expense', 'transfer'].includes(type)) {
      sql += ' AND t.type = ?';
      params.push(type);
    }
    if (category) {
      sql += ' AND t.category = ?';
      params.push(category);
    }
    if (accountId > 0) {
      sql += ' AND t.account_id = ?';
      params.push(accountId);
    }
    sql += ' ORDER BY t.tx_date DESC, t.id DESC LIMIT 300';

    const transactions = db.prepare(sql).all(...params);
    return sendJson(res, 200, { transactions });
  }

  if (method === 'POST' && pathname === '/api/transactions') {
    const body = await readJsonBody(req);
    const accountId = Number(body.accountId);
    const type = String(body.type || 'expense');
    const category = String(body.category || '').trim().slice(0, 60);
    const merchant = String(body.merchant || '').trim().slice(0, 100);
    const amount = roundMoney(Number(body.amount));
    const txDate = String(body.txDate || new Date().toISOString().slice(0, 10));
    const status = body.status === 'pending' ? 'pending' : 'cleared';
    const notes = String(body.notes || '').trim().slice(0, 200);

    if (!['income', 'expense'].includes(type)) return sendJson(res, 400, { error: 'Invalid transaction type.' });
    if (!category || !merchant) return sendJson(res, 400, { error: 'Category and merchant are required.' });
    if (!Number.isFinite(amount) || amount <= 0 || amount > MAX_ABS_BALANCE) {
      return sendJson(res, 400, { error: 'Amount must be greater than 0 and within allowed limits.' });
    }
    if (!isValidDate(txDate)) return sendJson(res, 400, { error: 'Invalid transaction date.' });

    const direction = type === 'income' ? 1 : -1;

    const created = runInTransaction(() => {
      const acc = db.prepare('SELECT * FROM accounts WHERE id = ? AND user_id = ?').get(accountId, user.id);
      if (!acc) throw new Error('Account not found.');

      const newBal = roundMoney(acc.balance + direction * amount);
      if (['checking', 'savings', 'investment'].includes(acc.type) && newBal < 0) {
        throw new Error('Insufficient funds in account.');
      }
      db.prepare('UPDATE accounts SET balance = ? WHERE id = ?').run(newBal, accountId);

      const resDb = db
        .prepare(
          `INSERT INTO transactions (user_id, account_id, type, direction, category, merchant, amount, tx_date, status, notes)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(user.id, accountId, type, direction, category, merchant, amount, txDate, status, notes);

      return db.prepare('SELECT * FROM transactions WHERE id = ?').get(Number(resDb.lastInsertRowid));
    });

    logAudit(user.id, user.email, 'TRANSACTION_CREATED', `${type} ${amount} at ${merchant}`, ip);
    return sendJson(res, 201, { transaction: created });
  }

  const txMatch = pathname.match(/^\/api\/transactions\/(\d+)$/);
  if (method === 'PATCH' && txMatch) {
    const id = Number(txMatch[1]);
    const body = await readJsonBody(req);

    const updated = runInTransaction(() => {
      const tx = db.prepare('SELECT * FROM transactions WHERE id = ? AND user_id = ?').get(id, user.id);
      if (!tx) throw new Error('Transaction not found.');
      if (tx.type === 'transfer') throw new Error('Transfers cannot be edited directly; delete and recreate instead.');

      const newMerchant = String(body.merchant ?? tx.merchant).trim().slice(0, 100);
      const newCategory = String(body.category ?? tx.category).trim().slice(0, 60);
      const newAmount = body.amount !== undefined ? roundMoney(Number(body.amount)) : tx.amount;
      const newDate = String(body.txDate ?? tx.tx_date);
      const newStatus = body.status === 'pending' ? 'pending' : body.status === 'cleared' ? 'cleared' : tx.status;
      const newNotes = String(body.notes ?? tx.notes).trim().slice(0, 200);

      if (!newMerchant || !newCategory) throw new Error('Merchant and category are required.');
      if (!Number.isFinite(newAmount) || newAmount <= 0 || newAmount > MAX_ABS_BALANCE) {
        throw new Error('Amount must be greater than 0 and within allowed limits.');
      }
      if (!isValidDate(newDate)) throw new Error('Invalid date.');

      const dir = tx.type === 'income' ? 1 : -1;
      const diff = roundMoney((newAmount - tx.amount) * dir);
      if (diff !== 0) {
        const acc = db.prepare('SELECT type, balance FROM accounts WHERE id = ? AND user_id = ?').get(tx.account_id, user.id);
        const newBal = roundMoney(acc.balance + diff);
        if (['checking', 'savings', 'investment'].includes(acc.type) && newBal < 0) {
          throw new Error('Insufficient funds in account.');
        }
        db.prepare('UPDATE accounts SET balance = ? WHERE id = ?').run(newBal, tx.account_id);
      }

      db.prepare(
        `UPDATE transactions
         SET merchant = ?, category = ?, amount = ?, tx_date = ?, status = ?, notes = ?
         WHERE id = ? AND user_id = ?`
      ).run(newMerchant, newCategory, newAmount, newDate, newStatus, newNotes, id, user.id);

      return db.prepare('SELECT * FROM transactions WHERE id = ?').get(id);
    });

    logAudit(user.id, user.email, 'TRANSACTION_UPDATED', `Updated transaction #${id}`, ip);
    return sendJson(res, 200, { transaction: updated });
  }

  if (method === 'DELETE' && txMatch) {
    const id = Number(txMatch[1]);
    runInTransaction(() => {
      const tx = db.prepare('SELECT * FROM transactions WHERE id = ? AND user_id = ?').get(id, user.id);
      if (!tx) throw new Error('Transaction not found.');

      if (tx.transfer_group) {
        const legs = db
          .prepare('SELECT * FROM transactions WHERE transfer_group = ? AND user_id = ?')
          .all(tx.transfer_group, user.id);
        for (const leg of legs) {
          const acc = db.prepare('SELECT balance FROM accounts WHERE id = ? AND user_id = ?').get(leg.account_id, user.id);
          if (acc) {
            const reversed = roundMoney(acc.balance - leg.direction * leg.amount);
            db.prepare('UPDATE accounts SET balance = ? WHERE id = ?').run(reversed, leg.account_id);
          }
        }
        db.prepare('DELETE FROM transactions WHERE transfer_group = ? AND user_id = ?').run(tx.transfer_group, user.id);
      } else {
        const dir = tx.type === 'income' ? 1 : tx.type === 'expense' ? -1 : tx.direction;
        const acc = db.prepare('SELECT type, balance FROM accounts WHERE id = ? AND user_id = ?').get(tx.account_id, user.id);
        if (acc) {
          const reversed = roundMoney(acc.balance - dir * tx.amount);
          if (['checking', 'savings', 'investment'].includes(acc.type) && reversed < 0) {
            throw new Error('Insufficient funds in account.');
          }
          db.prepare('UPDATE accounts SET balance = ? WHERE id = ?').run(reversed, tx.account_id);
        }
        db.prepare('DELETE FROM transactions WHERE id = ? AND user_id = ?').run(id, user.id);
      }
    });
    logAudit(user.id, user.email, 'TRANSACTION_DELETED', `Deleted transaction #${id} & reversed balance`, ip);
    return sendJson(res, 200, { ok: true });
  }

  if (method === 'GET' && pathname === '/api/export/transactions.csv') {
    const rows = db
      .prepare(
        `SELECT t.tx_date, t.type, t.category, t.merchant, t.amount, t.status, a.name AS account_name, t.notes
         FROM transactions t
         JOIN accounts a ON a.id = t.account_id
         WHERE t.user_id = ?
         ORDER BY t.tx_date DESC, t.id DESC`
      )
      .all(user.id);

    const header = 'Date,Type,Category,Merchant,Amount,Status,Account,Notes';
    const lines = rows.map((r) =>
      [r.tx_date, r.type, r.category, r.merchant, r.amount, r.status, r.account_name, r.notes]
        .map(sanitizeCsvCell)
        .join(',')
    );
    logAudit(user.id, user.email, 'CSV_EXPORTED', `Exported ${rows.length} transactions`, ip);
    res.writeHead(200, {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': 'attachment; filename="vaultledger-transactions.csv"',
      'Cache-Control': 'no-store',
    });
    res.end([header, ...lines].join('\n'));
    return;
  }

  // Budgets
  if (method === 'GET' && pathname === '/api/budgets') {
    const now = new Date();
    const currentYm = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
    const budgets = db
      .prepare(
        `SELECT b.*,
           COALESCE((
             SELECT SUM(t.amount)
             FROM transactions t
             WHERE t.user_id = b.user_id AND t.type = 'expense' AND t.category = b.category AND substr(t.tx_date, 1, 7) = ?
           ), 0) AS spent
         FROM budgets b WHERE b.user_id = ? ORDER BY b.category ASC`
      )
      .all(currentYm, user.id);
    return sendJson(res, 200, { budgets });
  }

  if (method === 'POST' && pathname === '/api/budgets') {
    const body = await readJsonBody(req);
    const category = String(body.category || '').trim().slice(0, 60);
    const monthlyLimit = roundMoney(Number(body.monthlyLimit));
    if (!category || !Number.isFinite(monthlyLimit) || monthlyLimit <= 0 || monthlyLimit > MAX_ABS_BALANCE) {
      return sendJson(res, 400, { error: 'Valid category and positive monthly limit required.' });
    }
    db.prepare(
      `INSERT INTO budgets (user_id, category, monthly_limit) VALUES (?, ?, ?)
       ON CONFLICT(user_id, category) DO UPDATE SET monthly_limit = excluded.monthly_limit`
    ).run(user.id, category, monthlyLimit);
    logAudit(user.id, user.email, 'BUDGET_SAVED', `Set ${category} limit to ${monthlyLimit}`, ip);
    return sendJson(res, 201, { ok: true });
  }

  const budgetMatch = pathname.match(/^\/api\/budgets\/(\d+)$/);
  if (method === 'DELETE' && budgetMatch) {
    const id = Number(budgetMatch[1]);
    db.prepare('DELETE FROM budgets WHERE id = ? AND user_id = ?').run(id, user.id);
    return sendJson(res, 200, { ok: true });
  }

  // Goals
  if (method === 'GET' && pathname === '/api/goals') {
    const goals = db
      .prepare(
        `SELECT * FROM goals WHERE user_id = ?
         ORDER BY CASE priority WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, id ASC`
      )
      .all(user.id);
    return sendJson(res, 200, { goals });
  }

  if (method === 'POST' && pathname === '/api/goals') {
    const body = await readJsonBody(req);
    const title = String(body.title || '').trim().slice(0, 80);
    const targetAmount = roundMoney(Number(body.targetAmount));
    const currentAmount = roundMoney(Math.max(0, Number(body.currentAmount || 0)));
    const targetDate = String(body.targetDate || '2027-12-31');
    const priority = ['high', 'medium', 'low'].includes(body.priority) ? body.priority : 'medium';

    if (!title || !Number.isFinite(targetAmount) || targetAmount <= 0 || targetAmount > MAX_ABS_BALANCE) {
      return sendJson(res, 400, { error: 'Goal title and positive target amount required.' });
    }
    if (!Number.isFinite(currentAmount) || currentAmount > MAX_ABS_BALANCE) {
      return sendJson(res, 400, { error: 'Invalid current goal amount.' });
    }
    if (!isValidDate(targetDate)) return sendJson(res, 400, { error: 'Invalid target date.' });

    const resDb = db
      .prepare(
        `INSERT INTO goals (user_id, title, target_amount, current_amount, target_date, priority)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(user.id, title, targetAmount, currentAmount, targetDate, priority);
    logAudit(user.id, user.email, 'GOAL_CREATED', `Created goal "${title}"`, ip);
    const goal = db.prepare('SELECT * FROM goals WHERE id = ?').get(Number(resDb.lastInsertRowid));
    return sendJson(res, 201, { goal });
  }

  const goalContribMatch = pathname.match(/^\/api\/goals\/(\d+)\/contribute$/);
  if (method === 'POST' && goalContribMatch) {
    const id = Number(goalContribMatch[1]);
    const body = await readJsonBody(req);
    const amount = roundMoney(Number(body.amount));
    if (!Number.isFinite(amount) || amount <= 0 || amount > MAX_ABS_BALANCE) {
      return sendJson(res, 400, { error: 'Contribution must be positive and within allowed limits.' });
    }
    const goal = db.prepare('SELECT * FROM goals WHERE id = ? AND user_id = ?').get(id, user.id);
    if (!goal) return sendJson(res, 404, { error: 'Goal not found.' });
    const nextGoalAmt = roundMoney(goal.current_amount + amount);
    if (nextGoalAmt > MAX_ABS_BALANCE) {
      return sendJson(res, 400, { error: 'Goal amount exceeds allowed limit.' });
    }
    db.prepare('UPDATE goals SET current_amount = ? WHERE id = ? AND user_id = ?').run(
      nextGoalAmt,
      id,
      user.id
    );
    logAudit(user.id, user.email, 'GOAL_CONTRIBUTION', `Added ${amount} to "${goal.title}"`, ip);
    return sendJson(res, 200, { ok: true });
  }

  const goalDeleteMatch = pathname.match(/^\/api\/goals\/(\d+)$/);
  if (method === 'DELETE' && goalDeleteMatch) {
    const id = Number(goalDeleteMatch[1]);
    db.prepare('DELETE FROM goals WHERE id = ? AND user_id = ?').run(id, user.id);
    return sendJson(res, 200, { ok: true });
  }

  // Sensitive Encrypted Vault
  if (method === 'GET' && pathname === '/api/vault') {
    const items = db
      .prepare('SELECT id, title, category, label_hint, created_at FROM vault_items WHERE user_id = ? ORDER BY id DESC')
      .all(user.id);
    return sendJson(res, 200, { items });
  }

  if (method === 'POST' && pathname === '/api/vault') {
    const body = await readJsonBody(req);
    const title = String(body.title || '').trim().slice(0, 100);
    const category = String(body.category || 'bank_wire');
    const labelHint = String(body.labelHint || '').trim().slice(0, 60);
    const secretValue = String(body.secretValue || '').trim();

    if (!title || !secretValue) {
      return sendJson(res, 400, { error: 'Title and secret data are required.' });
    }
    if (secretValue.length > MAX_VAULT_SECRET_LENGTH) {
      return sendJson(res, 400, { error: 'Secret value exceeds maximum allowed length.' });
    }
    if (!VALID_VAULT_CATEGORIES.has(category)) {
      return sendJson(res, 400, { error: 'Invalid vault category.' });
    }

    const encrypted = encryptSecret(secretValue, user.id);
    const resDb = db
      .prepare(
        `INSERT INTO vault_items (user_id, title, category, label_hint, encrypted_payload)
         VALUES (?, ?, ?, ?, ?)`
      )
      .run(user.id, title, category, labelHint || 'Encrypted Record', encrypted);

    logAudit(user.id, user.email, 'VAULT_ITEM_STORED', `Encrypted & stored "${title}"`, ip);
    return sendJson(res, 201, { id: Number(resDb.lastInsertRowid) });
  }

  // Step-up auth: a session cookie alone can't decrypt the vault; the password must be re-entered.
  if (method === 'POST' && pathname === '/api/vault/unlock') {
    const uLimit = checkRateLimit(`vault-unlock:${user.id}`, 5, 15 * 60 * 1000);
    if (!uLimit.allowed) {
      return sendJson(
        res,
        429,
        { error: 'Too many vault unlock attempts. Please try again later.' },
        { 'Retry-After': String(uLimit.retryAfterSec) }
      );
    }
    const body = await readJsonBody(req);
    const row = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(user.id);
    if (!verifyPassword(String(body.password || ''), row.password_hash)) {
      logAudit(user.id, user.email, 'VAULT_UNLOCK_FAILED', 'Incorrect password', ip);
      return sendJson(res, 400, { error: 'Incorrect password.' });
    }
    const until = new Date(Date.now() + VAULT_UNLOCK_MINUTES * 60 * 1000).toISOString();
    db.prepare('UPDATE sessions SET vault_unlocked_until = ? WHERE token_hash = ?').run(until, user.token_hash);
    logAudit(user.id, user.email, 'VAULT_UNLOCKED', `Vault unlocked for ${VAULT_UNLOCK_MINUTES} minutes`, ip);
    return sendJson(res, 200, { unlockedUntil: until });
  }

  if (method === 'POST' && pathname === '/api/vault/lock') {
    db.prepare("UPDATE sessions SET vault_unlocked_until = '' WHERE token_hash = ?").run(user.token_hash);
    logAudit(user.id, user.email, 'VAULT_LOCKED', 'Vault manually locked', ip);
    return sendJson(res, 200, { ok: true });
  }

  const vaultRevealMatch = pathname.match(/^\/api\/vault\/(\d+)\/reveal$/);
  if (method === 'POST' && vaultRevealMatch) {
    const vLimit = checkRateLimit(`vault-reveal:${user.id}`, 25, 5 * 60 * 1000);
    if (!vLimit.allowed) {
      return sendJson(
        res,
        429,
        { error: 'Too many vault decryption requests. Please wait briefly.' },
        { 'Retry-After': String(vLimit.retryAfterSec) }
      );
    }

    if (!user.vault_unlocked_until || new Date(user.vault_unlocked_until) <= new Date()) {
      return sendJson(res, 403, { error: 'Re-enter your password to unlock the vault.', code: 'VAULT_LOCKED' });
    }

    const id = Number(vaultRevealMatch[1]);
    const item = db.prepare('SELECT * FROM vault_items WHERE id = ? AND user_id = ?').get(id, user.id);
    if (!item) return sendJson(res, 404, { error: 'Vault item not found.' });

    const plaintext = decryptSecret(item.encrypted_payload, user.id);
    logAudit(user.id, user.email, 'VAULT_ITEM_REVEALED', `Decrypted "${item.title}"`, ip);
    return sendJson(res, 200, { id: item.id, secretValue: plaintext });
  }

  const vaultItemMatch = pathname.match(/^\/api\/vault\/(\d+)$/);
  if (method === 'PATCH' && vaultItemMatch) {
    const id = Number(vaultItemMatch[1]);
    const item = db.prepare('SELECT * FROM vault_items WHERE id = ? AND user_id = ?').get(id, user.id);
    if (!item) return sendJson(res, 404, { error: 'Vault item not found.' });

    const body = await readJsonBody(req);
    const title = String(body.title ?? item.title).trim().slice(0, 100);
    const category = VALID_VAULT_CATEGORIES.has(body.category) ? body.category : item.category;
    const labelHint = String(body.labelHint ?? item.label_hint).trim().slice(0, 60);
    const newSecret = body.secretValue ? String(body.secretValue).trim() : '';

    if (!title) return sendJson(res, 400, { error: 'Title is required.' });
    if (newSecret.length > MAX_VAULT_SECRET_LENGTH) {
      return sendJson(res, 400, { error: 'Secret value exceeds maximum allowed length.' });
    }
    const payload = newSecret ? encryptSecret(newSecret, user.id) : item.encrypted_payload;

    db.prepare(
      `UPDATE vault_items SET title = ?, category = ?, label_hint = ?, encrypted_payload = ?
       WHERE id = ? AND user_id = ?`
    ).run(title, category, labelHint, payload, id, user.id);
    logAudit(user.id, user.email, 'VAULT_ITEM_UPDATED', `Updated "${title}"`, ip);
    return sendJson(res, 200, { ok: true });
  }

  if (method === 'DELETE' && vaultItemMatch) {
    const id = Number(vaultItemMatch[1]);
    const item = db.prepare('SELECT title FROM vault_items WHERE id = ? AND user_id = ?').get(id, user.id);
    if (!item) return sendJson(res, 404, { error: 'Vault item not found.' });
    db.prepare('DELETE FROM vault_items WHERE id = ? AND user_id = ?').run(id, user.id);
    logAudit(user.id, user.email, 'VAULT_ITEM_DELETED', `Deleted "${item.title}"`, ip);
    return sendJson(res, 200, { ok: true });
  }

  // Audit Logs
  if (method === 'GET' && pathname === '/api/audit-logs') {
    const filter = (urlObj.searchParams.get('filter') || '').trim().toUpperCase();
    let sql = 'SELECT id, action, details, ip_address, created_at FROM audit_logs WHERE user_id = ?';
    const params = [user.id];
    if (filter) {
      sql += ' AND action LIKE ?';
      params.push(`%${filter}%`);
    }
    sql += ' ORDER BY id DESC LIMIT 150';
    const logs = db.prepare(sql).all(...params);
    return sendJson(res, 200, { logs });
  }

  return sendJson(res, 404, { error: 'API endpoint not found.' });
}

const server = http.createServer(async (req, res) => {
  applySecurityHeaders(req, res);
  try {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    if (urlObj.pathname.startsWith('/api/')) {
      await handleApi(req, res, urlObj);
    } else {
      serveStatic(req, res, urlObj.pathname);
    }
  } catch (err) {
    const status =
      /not found/i.test(err.message) ? 404 :
      /invalid|required|exceeds|must be|cannot|insufficient/i.test(err.message) ? 400 : 500;
    if (!res.headersSent) {
      sendJson(res, status, {
        error: status === 500 ? 'Internal server error.' : err.message,
      });
    }
  }
});

server.requestTimeout = 30000;
server.headersTimeout = 10000;
server.keepAliveTimeout = 5000;

function gracefulShutdown() {
  server.close(() => {
    try { db.close(); } catch {}
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 3000).unref();
}

if (require.main === module) {
  process.on('SIGINT', gracefulShutdown);
  process.on('SIGTERM', gracefulShutdown);
  server.listen(PORT, HOST, () => {
    console.log(`VaultLedger Finance running at http://${HOST}:${PORT}`);
  });
}

module.exports = { server, resetRateLimits };
