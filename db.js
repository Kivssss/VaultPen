const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const DATA_DIR = process.env.DATA_DIR
  ? path.resolve(process.env.DATA_DIR)
  : path.join(__dirname, 'data');

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
}

const DB_PATH = path.join(DATA_DIR, 'vaultledger.db');
const KEY_PATH = path.join(DATA_DIR, '.vault_key');

function roundMoney(value) {
  const num = Number(value);
  if (!Number.isFinite(num)) return 0;
  return Math.round((num + Number.EPSILON) * 100) / 100;
}

const IS_PRODUCTION = process.env.NODE_ENV === 'production';
const PLACEHOLDER_MASTER_KEY = 'replace-with-32-byte-random-secret-in-production';

function getOrCreateVaultKey() {
  if (process.env.VAULT_MASTER_KEY) {
    if (process.env.VAULT_MASTER_KEY.length < 16) {
      throw new Error('VAULT_MASTER_KEY must be at least 16 characters long.');
    }
    if (process.env.VAULT_MASTER_KEY === PLACEHOLDER_MASTER_KEY) {
      throw new Error('VAULT_MASTER_KEY is still the .env.example placeholder. Set a real random secret.');
    }
    return crypto.scryptSync(process.env.VAULT_MASTER_KEY, 'vaultledger-master-kdf-v1', 32);
  }
  // A key file next to the DB means one stolen volume exposes both; never allow it in production.
  if (IS_PRODUCTION) {
    throw new Error('VAULT_MASTER_KEY is required when NODE_ENV=production.');
  }
  if (fs.existsSync(KEY_PATH)) {
    const hex = fs.readFileSync(KEY_PATH, 'utf8').trim();
    if (/^[0-9a-f]{64}$/i.test(hex)) {
      return Buffer.from(hex, 'hex');
    }
  }
  const key = crypto.randomBytes(32);
  fs.writeFileSync(KEY_PATH, key.toString('hex'), { mode: 0o600 });
  return key;
}

const VAULT_KEY = getOrCreateVaultKey();

const SCRYPT_OPTS = { N: 16384, r: 8, p: 1 };

function hashPassword(password) {
  const normalized = String(password).normalize('NFKC');
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(normalized, salt, 64, SCRYPT_OPTS).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  const parts = String(storedHash || '').split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  if (!/^[0-9a-f]+$/i.test(expectedHex)) return false;
  const normalized = String(password).normalize('NFKC');
  const derived = crypto.scryptSync(normalized, salt, 64, SCRYPT_OPTS);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function validatePasswordStrength(password) {
  const pw = String(password || '');
  if (pw.length < 8) return 'Password must be at least 8 characters long.';
  if (pw.length > 128) return 'Password must not exceed 128 characters.';
  if (!/[a-z]/i.test(pw) || !/[0-9!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?]/.test(pw)) {
    return 'Password must include letters and at least one number or symbol.';
  }
  return null;
}

function encryptSecret(plaintext, aad = '') {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', VAULT_KEY, iv);
  const hasAad = aad !== '' && aad !== null && aad !== undefined;
  if (hasAad) {
    cipher.setAAD(Buffer.from(String(aad), 'utf8'));
  }
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return JSON.stringify({
    v: hasAad ? 2 : 1,
    ...(hasAad ? { aad: true } : {}),
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    data: encrypted.toString('base64'),
  });
}

function decryptSecret(payload, aad = '') {
  const parsed = JSON.parse(payload);
  const iv = Buffer.from(parsed.iv, 'base64');
  const tag = Buffer.from(parsed.tag, 'base64');
  if (iv.length !== 12 || tag.length !== 16) {
    throw new Error('Malformed encrypted payload');
  }
  const decipher = crypto.createDecipheriv('aes-256-gcm', VAULT_KEY, iv);
  if (parsed.aad) {
    decipher.setAAD(Buffer.from(String(aad), 'utf8'));
  }
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(parsed.data, 'base64')),
    decipher.final(),
  ]);
  return decrypted.toString('utf8');
}

const db = new DatabaseSync(DB_PATH);
db.exec('PRAGMA journal_mode = WAL;');
db.exec('PRAGMA synchronous = NORMAL;');
db.exec('PRAGMA foreign_keys = ON;');
db.exec('PRAGMA busy_timeout = 5000;');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    currency TEXT NOT NULL DEFAULT 'USD',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    last_seen_at TEXT NOT NULL DEFAULT (datetime('now')),
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    institution TEXT NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('checking', 'savings', 'investment', 'credit', 'loan')),
    last_four TEXT NOT NULL DEFAULT '0000',
    balance REAL NOT NULL DEFAULT 0,
    apy_or_apr REAL NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    type TEXT NOT NULL CHECK (type IN ('income', 'expense', 'transfer')),
    direction INTEGER NOT NULL DEFAULT -1,
    transfer_group TEXT DEFAULT NULL,
    category TEXT NOT NULL,
    merchant TEXT NOT NULL,
    amount REAL NOT NULL CHECK (amount > 0),
    tx_date TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'cleared' CHECK (status IN ('cleared', 'pending')),
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS budgets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    category TEXT NOT NULL,
    monthly_limit REAL NOT NULL CHECK (monthly_limit > 0),
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(user_id, category)
  );

  CREATE TABLE IF NOT EXISTS goals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    target_amount REAL NOT NULL CHECK (target_amount > 0),
    current_amount REAL NOT NULL DEFAULT 0 CHECK (current_amount >= 0),
    target_date TEXT NOT NULL,
    priority TEXT NOT NULL DEFAULT 'medium' CHECK (priority IN ('high', 'medium', 'low')),
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS vault_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    category TEXT NOT NULL CHECK (category IN ('bank_wire', 'tax_id', 'card_pin', 'recovery', 'legal')),
    label_hint TEXT NOT NULL DEFAULT '',
    encrypted_payload TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    email TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS rate_limits (
    bucket_key TEXT PRIMARY KEY,
    hits TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_tx_user_date ON transactions(user_id, tx_date DESC);
  CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
  CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_logs(user_id, id DESC);
  CREATE INDEX IF NOT EXISTS idx_rate_limits_exp ON rate_limits(expires_at);
`);

function ensureColumn(table, column, definition) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all();
  if (!cols.some((c) => c.name === column)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
  }
}

// Safe idempotent migrations for existing databases
ensureColumn('sessions', 'csrf_token', "TEXT NOT NULL DEFAULT ''");
ensureColumn('sessions', 'ip_address', "TEXT NOT NULL DEFAULT ''");
ensureColumn('sessions', 'user_agent', "TEXT NOT NULL DEFAULT ''");
ensureColumn('sessions', 'last_seen_at', "TEXT NOT NULL DEFAULT ''");
ensureColumn('sessions', 'vault_unlocked_until', "TEXT NOT NULL DEFAULT ''");
ensureColumn('transactions', 'direction', 'INTEGER NOT NULL DEFAULT -1');
ensureColumn('transactions', 'transfer_group', 'TEXT DEFAULT NULL');

// Backfill direction on legacy income rows if needed
db.exec(`UPDATE transactions SET direction = 1 WHERE type = 'income' AND direction != 1`);

function pruneExpiredSessions() {
  db.prepare("DELETE FROM sessions WHERE expires_at <= datetime('now') OR expires_at <= ?").run(
    new Date().toISOString()
  );
}

const HIGH_SIGNAL_AUDIT_ACTIONS = new Set([
  'LOGIN_FAILED',
  'LOGIN_RATE_LIMITED',
  'CSRF_BLOCKED',
  'VAULT_UNLOCK_FAILED',
  'VAULT_ITEM_REVEALED',
  'VAULT_LOCKED',
  'PASSWORD_CHANGE_FAILED',
  'PASSWORD_CHANGED',
  'SESSIONS_REVOKED',
  'SESSION_REVOKED',
]);

const ATTCK_AUDIT_MAP = {
  LOGIN_FAILED: { tactic: 'TA0006', severity: 'medium' },
  LOGIN_RATE_LIMITED: { tactic: 'TA0006', severity: 'high' },
  LOGIN_SUCCESS: { tactic: 'TA0001', severity: 'low' },
  USER_REGISTERED: { tactic: 'TA0001', severity: 'low' },
  CSRF_BLOCKED: { tactic: 'TA0001', severity: 'high' },
  VAULT_UNLOCK_FAILED: { tactic: 'TA0006', severity: 'high' },
  VAULT_ITEM_REVEALED: { tactic: 'TA0009', severity: 'medium' },
  VAULT_LOCKED: { tactic: 'TA0005', severity: 'low' },
  PASSWORD_CHANGE_FAILED: { tactic: 'TA0006', severity: 'medium' },
  PASSWORD_CHANGED: { tactic: 'TA0003', severity: 'medium' },
  SESSIONS_REVOKED: { tactic: 'TA0005', severity: 'medium' },
  SESSION_REVOKED: { tactic: 'TA0005', severity: 'low' },
};

function logAudit(userId, email, action, details = '', ipAddress = '') {
  const cleanEmail = String(email || '').slice(0, 120);
  const cleanDetails = String(details || '').slice(0, 300);
  const cleanIp = String(ipAddress || '').slice(0, 64);
  db.prepare(`
    INSERT INTO audit_logs (user_id, email, action, details, ip_address)
    VALUES (?, ?, ?, ?, ?)
  `).run(userId ?? null, cleanEmail, action, cleanDetails, cleanIp);

  const ts = new Date().toISOString();
  if ((IS_PRODUCTION || process.env.AUDIT_STDOUT === '1') && HIGH_SIGNAL_AUDIT_ACTIONS.has(action)) {
    console.log(
      JSON.stringify({
        ts,
        event: 'SECURITY_AUDIT',
        userId: userId ?? null,
        action,
        details: cleanDetails,
        ip: cleanIp,
      })
    );
  }

  const attckLogFile = process.env.ATTCK_LOG_FILE;
  if (attckLogFile && ATTCK_AUDIT_MAP[action]) {
    const meta = ATTCK_AUDIT_MAP[action];
    try {
      fs.appendFileSync(
        attckLogFile,
        `${JSON.stringify({
          ts,
          service: 'vaultledger',
          tactic: meta.tactic,
          event: action.toLowerCase(),
          target: cleanEmail || (userId != null ? `user:${userId}` : '-'),
          src_ip: cleanIp,
          severity: meta.severity,
          details: cleanDetails,
        })}\n`
      );
    } catch {}
  }
}

function monthKeyOffset(offset) {
  const now = new Date();
  const d = new Date(now.getFullYear(), now.getMonth() + offset, 1);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
}

function seedDemoUser() {
  const existing = db
    .prepare("SELECT id, full_name, email FROM users WHERE email IN ('alex@vaultledger.io', 'demo@vaultledger.io')")
    .get();
  if (existing) {
    if (existing.email.toLowerCase() !== 'alex@vaultledger.io' || existing.full_name !== 'Allen Kalbo') {
      db.prepare('UPDATE users SET email = ?, full_name = ?, password_hash = ? WHERE id = ?').run(
        'alex@vaultledger.io',
        'Allen Kalbo',
        hashPassword('Aldub-vs-JeoLee123'),
        existing.id
      );
    }
    // Enrich historical months if older demo DB had <= 10 transactions
    const txCount = db.prepare('SELECT COUNT(*) AS c FROM transactions WHERE user_id = ?').get(existing.id).c;
    if (txCount <= 12) {
      const checking = db.prepare("SELECT id FROM accounts WHERE user_id = ? AND type = 'checking' LIMIT 1").get(existing.id);
      const credit = db.prepare("SELECT id FROM accounts WHERE user_id = ? AND type = 'credit' LIMIT 1").get(existing.id);
      if (checking && credit) {
        const insertTx = db.prepare(`
          INSERT INTO transactions (user_id, account_id, type, direction, category, merchant, amount, tx_date, status, notes)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'cleared', ?)
        `);
        const history = [
          [-2, checking.id, 'income', 1, 'Salary & Payroll', 'Apex Systems Payroll', 9200, '01', 'Monthly net salary'],
          [-2, checking.id, 'expense', -1, 'Housing & Office', 'Riverstone Properties', 2650, '02', 'Monthly lease'],
          [-2, credit.id, 'expense', -1, 'Software & Cloud', 'Cloudflare & AWS', 390.5, '06', 'Infra stack'],
          [-2, credit.id, 'expense', -1, 'Groceries & Supplies', 'Trader Joes', 540.2, '14', 'Supplies'],
          [-3, checking.id, 'income', 1, 'Salary & Payroll', 'Apex Systems Payroll', 8950, '01', 'Monthly net salary'],
          [-3, checking.id, 'income', 1, 'Consulting', 'Northstar Advisory', 2100, '12', 'Strategy sprint'],
          [-3, checking.id, 'expense', -1, 'Housing & Office', 'Riverstone Properties', 2650, '02', 'Monthly lease'],
          [-3, credit.id, 'expense', -1, 'Dining & Travel', 'United Airlines', 820, '19', 'Client onsite'],
          [-4, checking.id, 'income', 1, 'Salary & Payroll', 'Apex Systems Payroll', 8950, '01', 'Monthly net salary'],
          [-4, checking.id, 'expense', -1, 'Housing & Office', 'Riverstone Properties', 2650, '02', 'Monthly lease'],
          [-4, credit.id, 'expense', -1, 'Software & Cloud', 'AWS / Cloud Infra', 405, '08', 'Infra billing'],
          [-5, checking.id, 'income', 1, 'Salary & Payroll', 'Apex Systems Payroll', 8800, '01', 'Monthly net salary'],
          [-5, checking.id, 'expense', -1, 'Housing & Office', 'Riverstone Properties', 2650, '02', 'Monthly lease'],
          [-5, credit.id, 'expense', -1, 'Utilities & Telecom', 'FiberNet Business', 145, '09', 'Internet'],
        ];
        for (const [mOff, accId, type, dir, cat, merch, amt, day, note] of history) {
          insertTx.run(existing.id, accId, type, dir, cat, merch, amt, `${monthKeyOffset(mOff)}-${day}`, note);
        }
      }
    }
    return;
  }

  const userRes = db.prepare(`
    INSERT INTO users (full_name, email, password_hash, currency)
    VALUES (?, ?, ?, ?)
  `).run('Allen Kalbo', 'alex@vaultledger.io', hashPassword('Aldub-vs-JeoLee123'), 'USD');
  const userId = Number(userRes.lastInsertRowid);

  const insertAcc = db.prepare(`
    INSERT INTO accounts (user_id, name, institution, type, last_four, balance, apy_or_apr)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  const checkingId = Number(insertAcc.run(userId, 'Operating Checking', 'Mercury Bank', 'checking', '4821', 28450.75, 0.5).lastInsertRowid);
  const savingsId = Number(insertAcc.run(userId, 'High-Yield Reserve', 'Marcus Treasury', 'savings', '9014', 64200.00, 4.65).lastInsertRowid);
  const investId = Number(insertAcc.run(userId, 'Index & Treasury Portfolio', 'Fidelity Institutional', 'investment', '3319', 142800.50, 8.2).lastInsertRowid);
  const creditId = Number(insertAcc.run(userId, 'Corporate Sapphire Card', 'Chase Private', 'credit', '7742', -3240.25, 19.99).lastInsertRowid);

  const m0 = monthKeyOffset(0);
  const m1 = monthKeyOffset(-1);
  const m2 = monthKeyOffset(-2);
  const m3 = monthKeyOffset(-3);
  const m4 = monthKeyOffset(-4);
  const m5 = monthKeyOffset(-5);

  const insertTx = db.prepare(`
    INSERT INTO transactions (user_id, account_id, type, direction, category, merchant, amount, tx_date, status, notes)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const demoTxs = [
    [checkingId, 'income', 1, 'Salary & Payroll', 'Apex Systems Payroll', 9200.00, `${m0}-01`, 'cleared', 'Monthly net salary deposit'],
    [investId, 'income', 1, 'Dividends & Yield', 'Vanguard S&P 500 ETF', 640.50, `${m0}-03`, 'cleared', 'Quarterly dividend payout'],
    [checkingId, 'expense', -1, 'Housing & Office', 'Riverstone Properties', 2650.00, `${m0}-02`, 'cleared', 'Monthly lease'],
    [creditId, 'expense', -1, 'Software & Cloud', 'AWS / Cloud Infra', 418.25, `${m0}-05`, 'cleared', 'Production hosting & backups'],
    [creditId, 'expense', -1, 'Dining & Travel', 'Delta Air Lines', 682.00, `${m0}-07`, 'cleared', 'Client summit flight'],
    [checkingId, 'expense', -1, 'Utilities & Telecom', 'FiberNet Business', 145.00, `${m0}-08`, 'cleared', 'Gigabit internet'],
    [creditId, 'expense', -1, 'Groceries & Supplies', 'Whole Foods Market', 312.40, `${m0}-10`, 'cleared', 'Weekly groceries'],
    [savingsId, 'income', 1, 'Interest', 'Marcus Treasury Yield', 248.10, `${m1}-28`, 'cleared', 'Monthly HYSA interest'],
    [checkingId, 'income', 1, 'Salary & Payroll', 'Apex Systems Payroll', 9200.00, `${m1}-01`, 'cleared', 'Monthly net salary'],
    [checkingId, 'income', 1, 'Consulting', 'Northstar Advisory', 3400.00, `${m1}-18`, 'cleared', 'Architecture retainer'],
    [checkingId, 'expense', -1, 'Housing & Office', 'Riverstone Properties', 2650.00, `${m1}-02`, 'cleared', 'Monthly lease'],
    [creditId, 'expense', -1, 'Software & Cloud', 'Cloudflare & GitHub', 460.00, `${m1}-09`, 'cleared', 'DevOps subscriptions'],
    [creditId, 'expense', -1, 'Groceries & Supplies', 'Whole Foods Market', 615.80, `${m1}-15`, 'cleared', 'Monthly supplies'],
    [checkingId, 'income', 1, 'Salary & Payroll', 'Apex Systems Payroll', 9200.00, `${m2}-01`, 'cleared', 'Monthly net salary'],
    [checkingId, 'expense', -1, 'Housing & Office', 'Riverstone Properties', 2650.00, `${m2}-02`, 'cleared', 'Monthly lease'],
    [creditId, 'expense', -1, 'Dining & Travel', 'Marriott Executive', 910.00, `${m2}-14`, 'cleared', 'Conference hotel'],
    [checkingId, 'income', 1, 'Salary & Payroll', 'Apex Systems Payroll', 8950.00, `${m3}-01`, 'cleared', 'Monthly net salary'],
    [checkingId, 'income', 1, 'Consulting', 'Northstar Advisory', 2100.00, `${m3}-12`, 'cleared', 'Advisory sprint'],
    [checkingId, 'expense', -1, 'Housing & Office', 'Riverstone Properties', 2650.00, `${m3}-02`, 'cleared', 'Monthly lease'],
    [creditId, 'expense', -1, 'Software & Cloud', 'AWS / Cloud Infra', 395.00, `${m3}-06`, 'cleared', 'Cloud compute'],
    [checkingId, 'income', 1, 'Salary & Payroll', 'Apex Systems Payroll', 8950.00, `${m4}-01`, 'cleared', 'Monthly net salary'],
    [checkingId, 'expense', -1, 'Housing & Office', 'Riverstone Properties', 2650.00, `${m4}-02`, 'cleared', 'Monthly lease'],
    [creditId, 'expense', -1, 'Groceries & Supplies', 'Trader Joes', 580.00, `${m4}-18`, 'cleared', 'Groceries'],
    [checkingId, 'income', 1, 'Salary & Payroll', 'Apex Systems Payroll', 8800.00, `${m5}-01`, 'cleared', 'Monthly net salary'],
    [checkingId, 'expense', -1, 'Housing & Office', 'Riverstone Properties', 2650.00, `${m5}-02`, 'cleared', 'Monthly lease'],
    [creditId, 'expense', -1, 'Utilities & Telecom', 'FiberNet Business', 145.00, `${m5}-09`, 'cleared', 'Internet'],
  ];
  for (const t of demoTxs) {
    insertTx.run(userId, ...t);
  }

  const insertBudget = db.prepare('INSERT INTO budgets (user_id, category, monthly_limit) VALUES (?, ?, ?)');
  insertBudget.run(userId, 'Housing & Office', 2800);
  insertBudget.run(userId, 'Software & Cloud', 600);
  insertBudget.run(userId, 'Dining & Travel', 900);
  insertBudget.run(userId, 'Groceries & Supplies', 750);
  insertBudget.run(userId, 'Utilities & Telecom', 250);

  const insertGoal = db.prepare(`
    INSERT INTO goals (user_id, title, target_amount, current_amount, target_date, priority)
    VALUES (?, ?, ?, ?, ?, ?)
  `);
  insertGoal.run(userId, '12-Month Emergency Runway', 75000, 64200, '2027-06-01', 'high');
  insertGoal.run(userId, 'Tax Reserve Q4', 18000, 12500, '2027-04-15', 'high');
  insertGoal.run(userId, 'Equipment & Studio Upgrade', 8500, 4200, '2027-09-01', 'medium');

  const insertVault = db.prepare(`
    INSERT INTO vault_items (user_id, title, category, label_hint, encrypted_payload)
    VALUES (?, ?, ?, ?, ?)
  `);
  insertVault.run(
    userId,
    'Mercury Operating Wire Instructions',
    'bank_wire',
    'Routing •••• 0021',
    encryptSecret('Routing: 021000021 | Account: 984002314821 | SWIFT: MRCYUS33', userId)
  );
  insertVault.run(
    userId,
    'Federal Employer Tax ID (EIN)',
    'tax_id',
    'XX-XXX8841',
    encryptSecret('EIN: 84-2918841 (VaultLedger Holdings LLC)', userId)
  );
  insertVault.run(
    userId,
    'Hardware Cold-Storage Recovery',
    'recovery',
    'Vault Key #01',
    encryptSecret('Backup PIN: 894210 | Safe Deposit Box: Chase Branch #402, Box 19B', userId)
  );

  logAudit(userId, 'alex@vaultledger.io', 'ACCOUNT_SEEDED', 'Demo financial workspace initialized', '127.0.0.1');
}

// The demo account has a published password, so it is strictly opt-in (ENABLE_DEMO=1) and never seeded in production.
const DEMO_ENABLED = !IS_PRODUCTION && process.env.ENABLE_DEMO === '1';

pruneExpiredSessions();
if (DEMO_ENABLED) {
  seedDemoUser();
} else if (db.prepare('SELECT 1 FROM users WHERE email = ?').get('alex@vaultledger.io')) {
  console.warn('WARNING: alex@vaultledger.io exists in this database. Delete it: its password is public.');
}

module.exports = {
  db,
  DEMO_ENABLED,
  roundMoney,
  hashPassword,
  verifyPassword,
  validatePasswordStrength,
  encryptSecret,
  decryptSecret,
  pruneExpiredSessions,
  logAudit,
};
