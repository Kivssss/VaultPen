const assert = require('node:assert/strict');
const { server, resetRateLimits } = require('./server');
const { db } = require('./db');

async function runTests() {
  resetRateLimits();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  let cookie = '';
  let csrfToken = '';

  async function req(urlPath, opts = {}) {
    const method = (opts.method || 'GET').toUpperCase();
    const includeCsrf = opts.csrf !== false && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) && csrfToken;
    const res = await fetch(`${baseUrl}${urlPath}`, {
      ...opts,
      method,
      headers: {
        'Content-Type': 'application/json',
        ...(cookie ? { Cookie: cookie } : {}),
        ...(includeCsrf ? { 'X-CSRF-Token': csrfToken } : {}),
        ...(opts.headers || {}),
      },
    });
    const setCookie = res.headers.get('set-cookie');
    if (setCookie) {
      cookie = setCookie.split(';')[0];
    }
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch {}
    return { status: res.status, headers: res.headers, json, text };
  }

  try {
    // 1. Health & Security Headers
    const health = await req('/api/health');
    assert.equal(health.status, 200);
    assert.equal(health.json.status, 'ok');
    assert.equal(health.headers.get('x-frame-options'), 'DENY');
    assert.equal(health.headers.get('x-content-type-options'), 'nosniff');
    assert.ok(health.headers.get('content-security-policy').includes("default-src 'self'"));

    // 2. Path Traversal & Dotfile Defense
    const dotfile = await req('/.env');
    assert.equal(dotfile.status, 403);
    const traversal = await req('/..%2fserver.js');
    assert.equal(traversal.status, 403);

    // 3. Protected route blocks unauthenticated access
    const unauth = await req('/api/dashboard');
    assert.equal(unauth.status, 401);

    // 4. Weak password rejected, strong password registered
    const testEmail = `sec_${Date.now()}@vaultledger.io`;
    const weakReg = await req('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({ fullName: 'Sec User', email: testEmail, password: 'passwordonly' }),
    });
    assert.equal(weakReg.status, 400);

    const reg = await req('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        fullName: 'Security Auditor',
        email: testEmail,
        password: 'StrongPassword123!',
        currency: 'USD',
      }),
    });
    assert.equal(reg.status, 201);
    assert.ok(reg.json.csrfToken, 'Must issue CSRF token');
    csrfToken = reg.json.csrfToken;
    assert.ok(reg.headers.get('set-cookie').includes('HttpOnly'));
    assert.ok(reg.headers.get('set-cookie').includes('SameSite=Strict'));

    // 5. CSRF Enforcement: Reject mutating call without X-CSRF-Token
    const csrfBlocked = await req('/api/accounts', {
      method: 'POST',
      csrf: false,
      body: JSON.stringify({ name: 'Rogue', institution: 'Evil', type: 'checking', balance: 100 }),
    });
    assert.equal(csrfBlocked.status, 403);

    // 6. Accounts, Transactions, Edit Reconciliation & Atomic Transfer Reversal
    const accsBefore = await req('/api/accounts');
    const primaryId = accsBefore.json.accounts[0].id;

    const newAcc = await req('/api/accounts', {
      method: 'POST',
      body: JSON.stringify({
        name: 'Treasury Reserve',
        institution: 'Mercury',
        type: 'savings',
        lastFour: '9988',
        balance: 5000,
        apyOrApr: 4.5,
      }),
    });
    assert.equal(newAcc.status, 201);
    const savingsId = newAcc.json.account.id;

    // Create income (+2000.55) then edit to (+2500.55) -> primary balance should be 2500.55
    const inc = await req('/api/transactions', {
      method: 'POST',
      body: JSON.stringify({
        accountId: primaryId,
        type: 'income',
        category: 'Revenue',
        merchant: '=SUM(1,2) Formula Merchant',
        amount: 2000.55,
      }),
    });
    assert.equal(inc.status, 201);

    const editedTx = await req(`/api/transactions/${inc.json.transaction.id}`, {
      method: 'PATCH',
      body: JSON.stringify({ amount: 2500.55 }),
    });
    assert.equal(editedTx.status, 200);

    // Transfer 500.55 from primary (2500.55 -> 2000.00) to savings (5000 -> 5500.55)
    const tr = await req('/api/transfers', {
      method: 'POST',
      body: JSON.stringify({ fromAccountId: primaryId, toAccountId: savingsId, amount: 500.55 }),
    });
    assert.equal(tr.status, 201);

    const txList = await req('/api/transactions?type=transfer');
    const transferLegId = txList.json.transactions[0].id;

    // Deleting one leg of a transfer must reverse BOTH accounts back to 2500.55 and 5000.00
    const delTr = await req(`/api/transactions/${transferLegId}`, { method: 'DELETE' });
    assert.equal(delTr.status, 200);

    const accsAfter = await req('/api/accounts');
    const pBal = accsAfter.json.accounts.find((a) => a.id === primaryId).balance;
    const sBal = accsAfter.json.accounts.find((a) => a.id === savingsId).balance;
    assert.equal(pBal, 2500.55);
    assert.equal(sBal, 5000);

    // 7. CSV Formula Injection Escape Check
    const csvRes = await req('/api/export/transactions.csv');
    assert.equal(csvRes.status, 200);
    assert.ok(csvRes.text.includes("'=SUM(1,2) Formula Merchant"), 'CSV formula must be neutralized');

    // 8. Encrypted Vault Storage, Rotation & Audit Trail
    const secret1 = 'ROUTING-021000021-ACCT-99887766';
    const secret2 = 'ROTATED-WIRE-SECRET-445566';
    const vaultCreate = await req('/api/vault', {
      method: 'POST',
      body: JSON.stringify({
        title: 'Wire Secret',
        category: 'bank_wire',
        labelHint: '•••• 7766',
        secretValue: secret1,
      }),
    });
    assert.equal(vaultCreate.status, 201);
    const vaultId = vaultCreate.json.id;

    const rawDbRow = db.prepare('SELECT encrypted_payload FROM vault_items WHERE id = ?').get(vaultId);
    assert.ok(!rawDbRow.encrypted_payload.includes(secret1), 'Plaintext must never touch SQLite');

    const rotateRes = await req(`/api/vault/${vaultId}`, {
      method: 'PATCH',
      body: JSON.stringify({ secretValue: secret2 }),
    });
    assert.equal(rotateRes.status, 200);

    const revealed = await req(`/api/vault/${vaultId}/reveal`, { method: 'POST' });
    assert.equal(revealed.status, 200);
    assert.equal(revealed.json.secretValue, secret2);

    // 9. Active Sessions & Audit Log
    const sessRes = await req('/api/sessions');
    assert.equal(sessRes.status, 200);
    assert.ok(sessRes.json.sessions.some((s) => s.isCurrent));

    const logs = await req('/api/audit-logs?filter=VAULT');
    assert.equal(logs.status, 200);
    assert.ok(logs.json.logs.some((l) => l.action === 'VAULT_ITEM_REVEALED'));

    // 10. Logout & Brute-Force Rate Limit Check
    const logout = await req('/api/auth/logout', { method: 'POST' });
    assert.equal(logout.status, 200);

    let hitRateLimit = false;
    for (let i = 0; i < 10; i++) {
      const bad = await req('/api/auth/login', {
        method: 'POST',
        csrf: false,
        body: JSON.stringify({ email: testEmail, password: 'WrongPassword99!' }),
      });
      if (bad.status === 429) {
        hitRateLimit = true;
        break;
      }
    }
    assert.ok(hitRateLimit, 'Brute-force login attempts must trigger HTTP 429');

    resetRateLimits();
    console.log('ALL SECURITY & LEDGER TESTS PASSED');
  } finally {
    server.close();
  }
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
