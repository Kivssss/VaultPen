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

    // 6b. Reject direct balance inflation, overdraft expenses, and phantom-credit transfers
    const directBalEdit = await req(`/api/accounts/${primaryId}`, {
      method: 'PATCH',
      body: JSON.stringify({ balance: 100000 }),
    });
    assert.equal(directBalEdit.status, 400);

    const phantomTransfer = await req('/api/transfers', {
      method: 'POST',
      body: JSON.stringify({ fromAccountId: primaryId, toAccountId: savingsId, amount: 100000 }),
    });
    assert.equal(phantomTransfer.status, 400);

    const overdraftTx = await req('/api/transactions', {
      method: 'POST',
      body: JSON.stringify({
        accountId: primaryId,
        type: 'expense',
        category: 'Software & Cloud',
        merchant: 'Overdraft Test',
        amount: 100000,
      }),
    });
    assert.equal(overdraftTx.status, 400);

    const creditAcc = await req('/api/accounts', {
      method: 'POST',
      body: JSON.stringify({ name: 'Card', institution: 'Bank', type: 'credit', balance: -500 }),
    });
    assert.equal(creditAcc.status, 201);
    const creditTransfer = await req('/api/transfers', {
      method: 'POST',
      body: JSON.stringify({ fromAccountId: creditAcc.json.account.id, toAccountId: savingsId, amount: 100 }),
    });
    assert.equal(creditTransfer.status, 400);

    const typeFlip = await req(`/api/accounts/${primaryId}`, {
      method: 'PATCH',
      body: JSON.stringify({ type: 'credit' }),
    });
    assert.equal(typeFlip.status, 400);

    const oversizedGoal = await req('/api/goals', {
      method: 'POST',
      body: JSON.stringify({ title: 'Huge', targetAmount: 1e12 }),
    });
    assert.equal(oversizedGoal.status, 400);

    const accsAfterGuards = await req('/api/accounts');
    assert.equal(accsAfterGuards.json.accounts.find((a) => a.id === primaryId).balance, 2500.55);
    assert.equal(accsAfterGuards.json.accounts.find((a) => a.id === savingsId).balance, 5000);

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

    const lockedReveal = await req(`/api/vault/${vaultId}/reveal`, { method: 'POST' });
    assert.equal(lockedReveal.status, 403, 'Reveal must require a vault unlock');
    assert.equal(lockedReveal.json.code, 'VAULT_LOCKED');
    const badUnlock = await req('/api/vault/unlock', { method: 'POST', body: JSON.stringify({ password: 'wrong-pass-1' }) });
    assert.equal(badUnlock.status, 400);
    const unlock = await req('/api/vault/unlock', { method: 'POST', body: JSON.stringify({ password: 'StrongPassword123!' }) });
    assert.equal(unlock.status, 200);

    const revealed = await req(`/api/vault/${vaultId}/reveal`, { method: 'POST' });
    assert.equal(revealed.status, 200);
    assert.equal(revealed.json.secretValue, secret2);

    // 8b. Vault AAD binding & manual lock
    const { decryptSecret } = require('./db');
    const aadRow = db.prepare('SELECT user_id, encrypted_payload FROM vault_items WHERE id = ?').get(vaultId);
    assert.throws(() => decryptSecret(aadRow.encrypted_payload, aadRow.user_id + 999), 'Wrong AAD user_id must fail decryption');

    const lockRes = await req('/api/vault/lock', { method: 'POST' });
    assert.equal(lockRes.status, 200);
    const afterLockReveal = await req(`/api/vault/${vaultId}/reveal`, { method: 'POST' });
    assert.equal(afterLockReveal.status, 403);
    assert.equal(afterLockReveal.json.code, 'VAULT_LOCKED');

    // 8c. Account deletion reverses paired transfer legs
    const tr2 = await req('/api/transfers', {
      method: 'POST',
      body: JSON.stringify({ fromAccountId: primaryId, toAccountId: savingsId, amount: 250 }),
    });
    assert.equal(tr2.status, 201);
    const delSavings = await req(`/api/accounts/${savingsId}`, { method: 'DELETE' });
    assert.equal(delSavings.status, 200);
    const accsAfterDel = await req('/api/accounts');
    const pBalAfterDel = accsAfterDel.json.accounts.find((a) => a.id === primaryId).balance;
    assert.equal(pBalAfterDel, 2500.55, 'Deleting transfer destination account must reverse source balance');

    // 8d. Cross-user IDOR isolation
    const userBEmail = `idor_${Date.now()}@vaultledger.io`;
    const regB = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fullName: 'Other User', email: userBEmail, password: 'StrongPassword123!' }),
    });
    assert.equal(regB.status, 201);
    const cookieB = regB.headers.get('set-cookie').split(';')[0];
    const csrfB = (await regB.json()).csrfToken;
    const reqB = (path, method = 'GET', body = null) =>
      fetch(`${baseUrl}${path}`, {
        method,
        headers: { 'Content-Type': 'application/json', Cookie: cookieB, 'X-CSRF-Token': csrfB },
        ...(body ? { body: JSON.stringify(body) } : {}),
      });
    assert.equal((await reqB(`/api/accounts/${primaryId}`, 'PATCH', { name: 'Hacked' })).status, 404);
    assert.equal((await reqB(`/api/accounts/${primaryId}`, 'DELETE')).status, 404);
    assert.equal((await reqB(`/api/transactions/${inc.json.transaction.id}`, 'DELETE')).status, 404);
    assert.equal((await reqB(`/api/vault/${vaultId}`, 'PATCH', { title: 'Hacked' })).status, 404);
    assert.equal((await reqB('/api/vault/unlock', 'POST', { password: 'StrongPassword123!' })).status, 200);
    assert.equal((await reqB(`/api/vault/${vaultId}/reveal`, 'POST')).status, 404);

    // 9. Active Sessions, Per-Session Revocation & Audit Log
    const secondLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: testEmail, password: 'StrongPassword123!' }),
    });
    assert.equal(secondLogin.status, 200);
    const secondCookie = secondLogin.headers.get('set-cookie').split(';')[0];

    const sessRes = await req('/api/sessions');
    assert.equal(sessRes.status, 200);
    assert.ok(sessRes.json.sessions.some((s) => s.isCurrent));
    const otherSess = sessRes.json.sessions.find((s) => !s.isCurrent);
    assert.ok(otherSess, 'Second login should appear as non-current session');
    const revokeOne = await req(`/api/sessions/${otherSess.id}`, { method: 'DELETE' });
    assert.equal(revokeOne.status, 200);
    const afterRevokeCheck = await fetch(`${baseUrl}/api/auth/me`, { headers: { Cookie: secondCookie } });
    assert.equal(afterRevokeCheck.status, 401, 'Revoked session must be rejected');

    const logs = await req('/api/audit-logs?filter=VAULT');
    assert.equal(logs.status, 200);
    assert.ok(logs.json.logs.some((l) => l.action === 'VAULT_ITEM_REVEALED'));

    // 9b. Oversized vault secret rejected on update too
    const vaultList = await req('/api/vault');
    const someVaultId = vaultList.json.items[0].id;
    const bigPatch = await req(`/api/vault/${someVaultId}`, {
      method: 'PATCH',
      body: JSON.stringify({ secretValue: 'x'.repeat(8001) }),
    });
    assert.equal(bigPatch.status, 400);

    // 9c. Current-password guessing on change-password is rate limited
    let pwLimited = false;
    for (let i = 0; i < 7; i++) {
      const r = await req('/api/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ currentPassword: 'Nope12345!', newPassword: 'AnotherPass123!' }),
      });
      if (r.status === 429) { pwLimited = true; break; }
    }
    assert.ok(pwLimited, 'Repeated wrong current passwords must trigger HTTP 429');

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

    // 11. Production refuses to start without a real master key, and never seeds the demo account
    const { spawnSync } = require('node:child_process');
    const os = require('node:os');
    const path = require('node:path');
    const fs = require('node:fs');
    const prodDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vl-prod-'));
    const runProd = (extraEnv) =>
      spawnSync(process.execPath, ['-e', "const {db}=require('./db');console.log(db.prepare(\"SELECT COUNT(*) c FROM users WHERE email='alex@vaultledger.io'\").get().c)"], {
        cwd: __dirname,
        env: { ...process.env, NODE_ENV: 'production', DATA_DIR: prodDir, VAULT_MASTER_KEY: '', ...extraEnv },
        encoding: 'utf8',
      });
    assert.notEqual(runProd({}).status, 0, 'Production without VAULT_MASTER_KEY must fail');
    assert.notEqual(runProd({ VAULT_MASTER_KEY: 'replace-with-32-byte-random-secret-in-production' }).status, 0);
    const okRun = runProd({ VAULT_MASTER_KEY: 'a-real-long-random-test-secret' });
    assert.equal(okRun.status, 0, okRun.stderr);
    assert.equal(okRun.stdout.trim(), '0', 'Demo account must not be seeded in production');
    fs.rmSync(prodDir, { recursive: true, force: true });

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
