const state = {
  user: null,
  csrfToken: '',
  dashboard: null,
  accounts: [],
  transactions: [],
  vault: [],
  vaultCategoryFilter: '',
  auditLogs: [],
  sessions: [],
  activeView: 'overview',
  chartMode: 'area',
  privacyMode: false,
  theme: localStorage.getItem('vl_theme') || 'dark',
  vaultTimers: new Map(),
};

const VIEW_META = {
  overview: ['Financial Overview', 'Real-time net worth, interactive cash flow, and compound wealth forecasting'],
  accounts: ['Accounts & Balances', 'Manage checking, treasury savings, investment, and credit accounts'],
  transactions: ['Transactions Ledger', 'Search, filter, edit, record, and export financial activity'],
  budgets: ['Budgets & Goals', 'Track monthly spending limits and capital reserve targets'],
  vault: ['Sensitive Data Vault', 'AES-256-GCM encrypted storage with 20-second auto-lock protection'],
  audit: ['Security & Audit Center', 'Manage active sessions and inspect immutable security events'],
  settings: ['Account Settings', 'Manage your profile, display currency, and password rotation'],
};

const VAULT_LABELS = {
  bank_wire: 'Bank & Wire',
  tax_id: 'Tax ID / EIN',
  card_pin: 'Card & PIN',
  recovery: 'Recovery Key',
  legal: 'Legal & Estate',
};

const DONUT_COLORS = ['#10b981', '#06b6d4', '#3b82f6', '#8b5cf6', '#f59e0b', '#ec4899'];

function applyTheme(theme) {
  state.theme = theme === 'light' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', state.theme);
  localStorage.setItem('vl_theme', state.theme);
}
applyTheme(state.theme);

function togglePrivacyMode() {
  state.privacyMode = !state.privacyMode;
  document.body.classList.toggle('privacy-mode', state.privacyMode);
  document.getElementById('privacy-toggle-btn').classList.toggle('active', state.privacyMode);
  toast(state.privacyMode ? 'Privacy blur enabled' : 'Privacy blur disabled');
}

function esc(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtMoney(amount, compact = false) {
  const currency = state.user?.currency || 'USD';
  try {
    return new Intl.NumberFormat('en-US', {
      style: 'currency',
      currency,
      notation: compact ? 'compact' : 'standard',
      maximumFractionDigits: compact ? 1 : 2,
    }).format(Number(amount || 0));
  } catch {
    return `$${Number(amount || 0).toFixed(2)}`;
  }
}

function toast(message, isError = false) {
  const container = document.getElementById('toast-container');
  const el = document.createElement('div');
  el.className = `toast${isError ? ' error' : ''}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => el.remove(), 3400);
}

async function api(url, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) && state.csrfToken) {
    headers['X-CSRF-Token'] = state.csrfToken;
  }
  const res = await fetch(url, { ...options, method, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && state.user) {
      clearVaultTimers();
      state.user = null;
      state.csrfToken = '';
      showAuth();
    }
    const err = new Error(data.error || `Request failed (${res.status})`);
    err.code = data.code;
    throw err;
  }
  return data;
}

function clearVaultTimers() {
  for (const timer of state.vaultTimers.values()) {
    clearInterval(timer);
  }
  state.vaultTimers.clear();
}

function showAuth() {
  clearVaultTimers();
  document.getElementById('auth-view').classList.remove('hidden');
  document.getElementById('app-view').classList.add('hidden');
}

function showApp() {
  document.getElementById('auth-view').classList.add('hidden');
  document.getElementById('app-view').classList.remove('hidden');
  document.getElementById('user-name-label').textContent = state.user.full_name;
  document.getElementById('user-email-label').textContent = state.user.email;
  document.getElementById('user-avatar').textContent = state.user.full_name.charAt(0).toUpperCase();
  document.getElementById('set-name').value = state.user.full_name;
  document.getElementById('set-currency').value = state.user.currency;
}

function openModal(title, html, onMount) {
  document.getElementById('modal-title').textContent = title;
  const body = document.getElementById('modal-body');
  body.innerHTML = html;
  document.getElementById('modal-backdrop').classList.remove('hidden');
  if (onMount) onMount(body);
}

function closeModal() {
  document.getElementById('modal-backdrop').classList.add('hidden');
  document.getElementById('modal-body').innerHTML = '';
}

async function switchView(view) {
  if (!VIEW_META[view]) return;
  if (state.activeView === 'vault' && view !== 'vault') {
    clearVaultTimers();
  }
  state.activeView = view;
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.view === view);
  });
  document.querySelectorAll('.view-section').forEach((sec) => sec.classList.add('hidden'));
  document.getElementById(`view-${view}`).classList.remove('hidden');

  const [title, subtitle] = VIEW_META[view];
  document.getElementById('view-title').textContent = title;
  document.getElementById('view-subtitle').textContent = subtitle;

  await refreshCurrentView();
}

async function refreshCurrentView() {
  if (!state.user) return;
  try {
    if (state.activeView === 'overview') {
      const data = await api('/api/dashboard');
      state.dashboard = data;
      state.accounts = data.accounts;
      renderOverview(data);
    } else if (state.activeView === 'accounts') {
      const data = await api('/api/accounts');
      state.accounts = data.accounts;
      renderAccounts();
    } else if (state.activeView === 'transactions') {
      const accData = await api('/api/accounts');
      state.accounts = accData.accounts;
      populateTxAccountFilter();
      await loadTransactions();
    } else if (state.activeView === 'budgets') {
      const [bData, gData] = await Promise.all([api('/api/budgets'), api('/api/goals')]);
      renderBudgets(bData.budgets);
      renderGoals(gData.goals);
    } else if (state.activeView === 'vault') {
      clearVaultTimers();
      const data = await api('/api/vault');
      state.vault = data.items;
      renderVault();
    } else if (state.activeView === 'audit') {
      const [sData, lData] = await Promise.all([
        api('/api/sessions'),
        api(`/api/audit-logs?filter=${encodeURIComponent(document.getElementById('audit-filter-input').value.trim())}`),
      ]);
      state.sessions = sData.sessions;
      state.auditLogs = lData.logs;
      renderSessions();
      renderAuditLogs();
    }
  } catch (err) {
    toast(err.message, true);
  }
}

/* Interactive Cash Flow Chart (Area Curve + Grouped Bars + Hover Tooltip) */
function renderCashFlowChart(cashFlow) {
  const container = document.getElementById('cashflow-chart');
  if (!cashFlow || !cashFlow.length) {
    container.innerHTML = '<p class="muted">Record income or expenses to unlock interactive cash flow analytics.</p>';
    return;
  }

  const maxVal = Math.max(100, ...cashFlow.flatMap((d) => [d.income, d.expenses])) * 1.12;
  const width = 500;
  const height = 215;
  const padL = 44;
  const padR = 16;
  const padT = 18;
  const padB = 28;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const gridLines = [0, 0.5, 1]
    .map((ratio) => {
      const y = padT + plotH * (1 - ratio);
      const label = fmtMoney(maxVal * ratio, true);
      return `
        <line x1="${padL}" y1="${y}" x2="${width - padR}" y2="${y}" stroke="var(--border)" stroke-dasharray="3 3" />
        <text x="${padL - 6}" y="${y + 4}" text-anchor="end" fill="var(--muted)" font-size="10">${esc(label)}</text>
      `;
    })
    .join('');

  let contentSvg = '';

  if (state.chartMode === 'area' && cashFlow.length > 1) {
    const stepX = plotW / (cashFlow.length - 1);
    const incPts = cashFlow.map((d, i) => [padL + i * stepX, padT + plotH - (d.income / maxVal) * plotH]);
    const expPts = cashFlow.map((d, i) => [padL + i * stepX, padT + plotH - (d.expenses / maxVal) * plotH]);

    const incLine = incPts.map((p, i) => `${i === 0 ? 'M' : 'L'}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(' ');
    const expLine = expPts.map((p, i) => `${i === 0 ? 'M' : 'L'}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(' ');
    const incArea = `${incLine} L${incPts[incPts.length - 1][0].toFixed(1)},${padT + plotH} L${incPts[0][0].toFixed(1)},${padT + plotH} Z`;
    const expArea = `${expLine} L${expPts[expPts.length - 1][0].toFixed(1)},${padT + plotH} L${expPts[0][0].toFixed(1)},${padT + plotH} Z`;

    const nodes = cashFlow
      .map((d, i) => {
        const x = incPts[i][0];
        return `
          <text x="${x}" y="${height - 8}" text-anchor="middle" fill="var(--muted)" font-size="10.5">${esc(d.month.slice(5))}</text>
          <circle cx="${x}" cy="${incPts[i][1]}" r="4.5" fill="#10b981" stroke="var(--surface)" stroke-width="2" />
          <circle cx="${x}" cy="${expPts[i][1]}" r="4.5" fill="#3b82f6" stroke="var(--surface)" stroke-width="2" />
          <rect class="cf-hover-zone" data-idx="${i}" x="${x - stepX / 2}" y="${padT}" width="${stepX}" height="${plotH}" fill="transparent" style="cursor:pointer;" />
        `;
      })
      .join('');

    contentSvg = `
      <defs>
        <linearGradient id="incGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#10b981" stop-opacity="0.34" />
          <stop offset="100%" stop-color="#10b981" stop-opacity="0.01" />
        </linearGradient>
        <linearGradient id="expGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#3b82f6" stop-opacity="0.24" />
          <stop offset="100%" stop-color="#3b82f6" stop-opacity="0.01" />
        </linearGradient>
      </defs>
      <path d="${incArea}" fill="url(#incGrad)" />
      <path d="${expArea}" fill="url(#expGrad)" />
      <path d="${incLine}" fill="none" stroke="#10b981" stroke-width="2.5" stroke-linecap="round" />
      <path d="${expLine}" fill="none" stroke="#3b82f6" stroke-width="2.5" stroke-linecap="round" />
      ${nodes}
    `;
  } else {
    const groupW = plotW / cashFlow.length;
    const barW = Math.min(22, groupW * 0.28);
    contentSvg = cashFlow
      .map((d, i) => {
        const cx = padL + i * groupW + groupW / 2;
        const incH = (d.income / maxVal) * plotH;
        const expH = (d.expenses / maxVal) * plotH;
        return `
          <rect x="${cx - barW - 2}" y="${padT + plotH - incH}" width="${barW}" height="${incH}" rx="4" fill="#10b981" />
          <rect x="${cx + 2}" y="${padT + plotH - expH}" width="${barW}" height="${expH}" rx="4" fill="#3b82f6" />
          <text x="${cx}" y="${height - 8}" text-anchor="middle" fill="var(--muted)" font-size="10.5">${esc(d.month)}</text>
          <rect class="cf-hover-zone" data-idx="${i}" x="${padL + i * groupW}" y="${padT}" width="${groupW}" height="${plotH}" fill="transparent" style="cursor:pointer;" />
        `;
      })
      .join('');
  }

  container.innerHTML = `
    <div id="cf-tooltip" class="chart-tooltip hidden"></div>
    <svg viewBox="0 0 ${width} ${height}" width="100%" height="215">
      ${gridLines}
      ${contentSvg}
    </svg>
  `;

  const tip = container.querySelector('#cf-tooltip');
  container.querySelectorAll('.cf-hover-zone').forEach((zone) => {
    zone.addEventListener('mouseenter', () => {
      const d = cashFlow[Number(zone.dataset.idx)];
      const net = d.income - d.expenses;
      tip.innerHTML = `
        <strong>${esc(d.month)}</strong><br/>
        <span style="color:#10b981">Income: ${esc(fmtMoney(d.income))}</span><br/>
        <span style="color:#60a5fa">Expenses: ${esc(fmtMoney(d.expenses))}</span><br/>
        <strong>Net: ${net >= 0 ? '+' : ''}${esc(fmtMoney(net))}</strong>
      `;
      tip.classList.remove('hidden');
    });
    zone.addEventListener('mouseleave', () => tip.classList.add('hidden'));
  });
}

/* Interactive Donut Chart for Expense Allocation */
function renderExpenseDonut(categories) {
  const donutEl = document.getElementById('expense-donut');
  const bdEl = document.getElementById('category-breakdown');

  if (!categories.length) {
    donutEl.innerHTML = `
      <svg viewBox="0 0 120 120" width="145" height="145">
        <circle cx="60" cy="60" r="46" fill="none" stroke="var(--border)" stroke-width="14" />
      </svg>
      <div class="donut-center"><strong>$0</strong><span>No spend</span></div>`;
    bdEl.innerHTML = '<p class="muted">No expenses recorded for this month yet.</p>';
    return;
  }

  const totalExp = categories.reduce((sum, c) => sum + c.total, 0) || 1;
  const radius = 46;
  const circumference = 2 * Math.PI * radius;
  let offset = 0;

  const slices = categories
    .map((c, idx) => {
      const color = DONUT_COLORS[idx % DONUT_COLORS.length];
      const frac = c.total / totalExp;
      const dash = frac * circumference;
      const svg = `
        <circle
          class="donut-slice"
          data-slice-idx="${idx}"
          cx="60" cy="60" r="${radius}"
          fill="none"
          stroke="${color}"
          stroke-width="15"
          stroke-dasharray="${dash.toFixed(2)} ${(circumference - dash).toFixed(2)}"
          stroke-dashoffset="${(-offset).toFixed(2)}"
          transform="rotate(-90 60 60)"
          style="cursor:pointer; transition: stroke-width 0.15s ease;"
        />`;
      offset += dash;
      return svg;
    })
    .join('');

  donutEl.innerHTML = `
    <svg viewBox="0 0 120 120" width="160" height="160">${slices}</svg>
    <div class="donut-center">
      <strong id="donut-val" class="money-val">${esc(fmtMoney(totalExp, true))}</strong>
      <span id="donut-lbl">Total Spent</span>
    </div>
  `;

  bdEl.innerHTML = categories
    .map((c, idx) => {
      const pct = Math.round((c.total / totalExp) * 100);
      const color = DONUT_COLORS[idx % DONUT_COLORS.length];
      return `
        <div class="progress-row" data-cat-row="${idx}">
          <div class="progress-head">
            <span><span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:${color};margin-right:6px;"></span>${esc(c.category)}</span>
            <span class="money-val">${fmtMoney(c.total)} (${pct}%)</span>
          </div>
          <div class="progress-track">
            <div class="progress-fill" style="width:${pct}%; background:${color};"></div>
          </div>
        </div>`;
    })
    .join('');

  const valEl = document.getElementById('donut-val');
  const lblEl = document.getElementById('donut-lbl');

  function highlightSlice(idx) {
    donutEl.querySelectorAll('.donut-slice').forEach((s, i) => {
      s.setAttribute('stroke-width', i === idx ? '19' : '15');
    });
    bdEl.querySelectorAll('.progress-row').forEach((r, i) => {
      r.classList.toggle('active-slice', i === idx);
    });
    if (idx !== null && categories[idx]) {
      valEl.textContent = fmtMoney(categories[idx].total, true);
      lblEl.textContent = categories[idx].category.slice(0, 14);
    } else {
      valEl.textContent = fmtMoney(totalExp, true);
      lblEl.textContent = 'Total Spent';
    }
  }

  donutEl.querySelectorAll('.donut-slice').forEach((s) => {
    s.addEventListener('mouseenter', () => highlightSlice(Number(s.dataset.sliceIdx)));
    s.addEventListener('mouseleave', () => highlightSlice(null));
  });
  bdEl.querySelectorAll('.progress-row').forEach((r) => {
    r.addEventListener('mouseenter', () => highlightSlice(Number(r.dataset.catRow)));
    r.addEventListener('mouseleave', () => highlightSlice(null));
  });
}

/* Interactive Compound Wealth Simulator */
function renderSimulator() {
  const startNetWorth = Math.max(0, Number(state.dashboard?.summary?.netWorth || 0));
  const monthly = Number(document.getElementById('sim-monthly').value);
  const apy = Number(document.getElementById('sim-apy').value);
  const years = Number(document.getElementById('sim-years').value);

  document.getElementById('sim-monthly-val').textContent = fmtMoney(monthly);
  document.getElementById('sim-apy-val').textContent = `${apy.toFixed(1)}%`;
  document.getElementById('sim-years-val').textContent = `${years} Year${years === 1 ? '' : 's'}`;

  const monthlyRate = apy / 100 / 12;
  const points = [];
  let balance = startNetWorth;
  let principal = startNetWorth;
  points.push({ year: 0, balance, principal });

  for (let y = 1; y <= years; y++) {
    for (let m = 0; m < 12; m++) {
      balance = balance * (1 + monthlyRate) + monthly;
      principal += monthly;
    }
    points.push({ year: y, balance, principal });
  }

  const finalPt = points[points.length - 1];
  const gain = Math.max(0, finalPt.balance - finalPt.principal);

  document.getElementById('sim-total').textContent = fmtMoney(finalPt.balance, true);
  document.getElementById('sim-principal').textContent = fmtMoney(finalPt.principal, true);
  document.getElementById('sim-gain').textContent = `+${fmtMoney(gain, true)}`;

  const w = 460;
  const h = 140;
  const pad = 16;
  const maxY = Math.max(1000, finalPt.balance * 1.06);
  const stepX = (w - pad * 2) / Math.max(1, points.length - 1);

  const balCoords = points.map((p, i) => [pad + i * stepX, h - pad - (p.balance / maxY) * (h - pad * 2)]);
  const priCoords = points.map((p, i) => [pad + i * stepX, h - pad - (p.principal / maxY) * (h - pad * 2)]);

  const balLine = balCoords.map((c, i) => `${i === 0 ? 'M' : 'L'}${c[0].toFixed(1)},${c[1].toFixed(1)}`).join(' ');
  const priLine = priCoords.map((c, i) => `${i === 0 ? 'M' : 'L'}${c[0].toFixed(1)},${c[1].toFixed(1)}`).join(' ');
  const balArea = `${balLine} L${balCoords[balCoords.length - 1][0].toFixed(1)},${h - pad} L${pad},${h - pad} Z`;

  document.getElementById('sim-chart').innerHTML = `
    <svg viewBox="0 0 ${w} ${h}" width="100%" height="140">
      <defs>
        <linearGradient id="simGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#10b981" stop-opacity="0.32" />
          <stop offset="100%" stop-color="#10b981" stop-opacity="0.02" />
        </linearGradient>
      </defs>
      <path d="${balArea}" fill="url(#simGrad)" />
      <path d="${priLine}" fill="none" stroke="var(--muted)" stroke-width="1.8" stroke-dasharray="4 4" />
      <path d="${balLine}" fill="none" stroke="#10b981" stroke-width="2.6" />
    </svg>
  `;
}

function renderOverview(data) {
  const s = data.summary;
  document.getElementById('kpi-net-worth').textContent = fmtMoney(s.netWorth);
  document.getElementById('kpi-assets').textContent = fmtMoney(s.totalAssets);
  document.getElementById('kpi-liabilities').textContent = fmtMoney(s.totalLiabilities);
  document.getElementById('kpi-cashflow').textContent = fmtMoney(s.monthlyIncome - s.monthlyExpenses);
  document.getElementById('kpi-savings-rate').textContent = `${s.savingsRate}% savings rate this month`;
  document.getElementById('kpi-vault-badge').textContent = `${s.vaultCount} encrypted vault record${s.vaultCount === 1 ? '' : 's'}`;
  document.getElementById('kpi-runway').textContent = s.runwayMonths
    ? `${s.runwayMonths} mo liquid cash runway`
    : 'Liquid cash & portfolio';
  document.getElementById('current-month-label').textContent = s.currentMonth;

  renderCashFlowChart(data.cashFlow);
  renderExpenseDonut(data.categoryBreakdown);
  renderSimulator();

  const recentEl = document.getElementById('overview-recent-tx');
  if (!data.recentTransactions.length) {
    recentEl.innerHTML = '<p class="muted">No transactions recorded yet.</p>';
  } else {
    recentEl.innerHTML = `
      <table>
        <thead><tr><th>Date</th><th>Merchant</th><th>Category</th><th>Amount</th></tr></thead>
        <tbody>
          ${data.recentTransactions
            .map(
              (t) => `
            <tr>
              <td class="muted">${esc(t.tx_date)}</td>
              <td><strong>${esc(t.merchant)}</strong></td>
              <td><span class="badge ${esc(t.type)}">${esc(t.category)}</span></td>
              <td class="${t.direction > 0 || t.type === 'income' ? 'amt-pos' : 'amt-neg'} money-val">
                ${t.direction > 0 || t.type === 'income' ? '+' : '-'}${fmtMoney(t.amount)}
              </td>
            </tr>`
            )
            .join('')}
        </tbody>
      </table>`;
  }

  const goalsEl = document.getElementById('overview-goals');
  if (!data.goals.length) {
    goalsEl.innerHTML = '<p class="muted">No financial goals created yet.</p>';
  } else {
    goalsEl.innerHTML = data.goals
      .slice(0, 4)
      .map((g) => {
        const pct = Math.min(100, Math.round((g.current_amount / g.target_amount) * 100));
        return `
          <div class="progress-row">
            <div class="progress-head">
              <strong>${esc(g.title)}</strong>
              <span class="money-val">${fmtMoney(g.current_amount)} / ${fmtMoney(g.target_amount)} (${pct}%)</span>
            </div>
            <div class="progress-track">
              <div class="progress-fill" style="width:${pct}%"></div>
            </div>
          </div>`;
      })
      .join('');
  }
}

function renderAccounts() {
  const grid = document.getElementById('accounts-grid');
  if (!state.accounts.length) {
    grid.innerHTML = '<div class="card"><p class="muted">No accounts yet. Add your first financial account above.</p></div>';
    return;
  }
  grid.innerHTML = state.accounts
    .map(
      (a) => `
      <div class="account-card">
        <div class="account-top">
          <div>
            <strong>${esc(a.name)}</strong>
            <div class="muted">${esc(a.institution)} &bull; •••• ${esc(a.last_four)}</div>
          </div>
          <span class="badge">${esc(a.type)}</span>
        </div>
        <div class="account-balance ${a.balance < 0 ? 'amt-neg' : 'amt-pos'} money-val">${fmtMoney(a.balance)}</div>
        <div class="section-bar">
          <span class="muted">${a.type === 'credit' || a.type === 'loan' ? 'APR' : 'APY'}: ${Number(a.apy_or_apr).toFixed(2)}%</span>
          <div class="card-actions">
            <button class="btn btn-secondary btn-sm" data-edit-account="${a.id}">Edit</button>
            <button class="btn btn-danger btn-sm" data-del-account="${a.id}">Remove</button>
          </div>
        </div>
      </div>`
    )
    .join('');

  grid.querySelectorAll('[data-edit-account]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const acc = state.accounts.find((x) => x.id === Number(btn.dataset.editAccount));
      if (acc) openEditAccountModal(acc);
    });
  });

  grid.querySelectorAll('[data-del-account]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        await api(`/api/accounts/${btn.dataset.delAccount}`, { method: 'DELETE' });
        toast('Account removed');
        refreshCurrentView();
      } catch (err) {
        toast(err.message, true);
      }
    });
  });
}

function populateTxAccountFilter() {
  const sel = document.getElementById('tx-filter-account');
  const current = sel.value;
  sel.innerHTML =
    '<option value="">All Accounts</option>' +
    state.accounts.map((a) => `<option value="${a.id}">${esc(a.name)}</option>`).join('');
  sel.value = current;
}

async function loadTransactions() {
  const q = new URLSearchParams({
    search: document.getElementById('tx-search').value.trim(),
    type: document.getElementById('tx-filter-type').value,
    accountId: document.getElementById('tx-filter-account').value,
  });
  const data = await api(`/api/transactions?${q.toString()}`);
  state.transactions = data.transactions;
  const wrap = document.getElementById('transactions-table');
  if (!data.transactions.length) {
    wrap.innerHTML = '<p class="muted">No matching transactions found.</p>';
    return;
  }
  wrap.innerHTML = `
    <table>
      <thead>
        <tr><th>Date</th><th>Merchant</th><th>Category</th><th>Account</th><th>Type</th><th>Amount</th><th>Actions</th></tr>
      </thead>
      <tbody>
        ${data.transactions
          .map((t) => {
            const isPos = t.direction > 0 || t.type === 'income';
            return `
          <tr>
            <td class="muted">${esc(t.tx_date)}</td>
            <td><strong>${esc(t.merchant)}</strong>${t.notes ? `<div class="muted">${esc(t.notes)}</div>` : ''}</td>
            <td>${esc(t.category)}</td>
            <td>${esc(t.account_name)}</td>
            <td><span class="badge ${esc(t.type)}">${esc(t.type)}</span></td>
            <td class="${isPos ? 'amt-pos' : 'amt-neg'} money-val">
              ${isPos ? '+' : '-'}${fmtMoney(t.amount)}
            </td>
            <td>
              <div class="card-actions">
                ${t.type !== 'transfer' ? `<button class="btn btn-secondary btn-sm" data-edit-tx="${t.id}">Edit</button>` : ''}
                <button class="btn btn-ghost btn-sm" data-del-tx="${t.id}">Delete</button>
              </div>
            </td>
          </tr>`;
          })
          .join('')}
      </tbody>
    </table>`;

  wrap.querySelectorAll('[data-edit-tx]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const tx = state.transactions.find((x) => x.id === Number(btn.dataset.editTx));
      if (tx) openEditTransactionModal(tx);
    });
  });

  wrap.querySelectorAll('[data-del-tx]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        await api(`/api/transactions/${btn.dataset.delTx}`, { method: 'DELETE' });
        toast('Transaction deleted & account balance reconciled');
        loadTransactions();
      } catch (err) {
        toast(err.message, true);
      }
    });
  });
}

function renderBudgets(budgets) {
  const el = document.getElementById('budgets-list');
  if (!budgets.length) {
    el.innerHTML = '<p class="muted">No budgets configured yet.</p>';
    return;
  }
  el.innerHTML = budgets
    .map((b) => {
      const pct = Math.min(100, Math.round((b.spent / b.monthly_limit) * 100));
      const cls = b.spent > b.monthly_limit ? 'over' : pct > 80 ? 'warn' : '';
      return `
        <div class="progress-row">
          <div class="progress-head">
            <strong>${esc(b.category)}</strong>
            <span class="money-val">${fmtMoney(b.spent)} / ${fmtMoney(b.monthly_limit)}
              <button class="btn-link" data-del-budget="${b.id}" title="Remove budget" style="margin-left:8px;color:var(--danger);">&times;</button>
            </span>
          </div>
          <div class="progress-track"><div class="progress-fill ${cls}" style="width:${pct}%"></div></div>
        </div>`;
    })
    .join('');

  el.querySelectorAll('[data-del-budget]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await api(`/api/budgets/${btn.dataset.delBudget}`, { method: 'DELETE' });
      toast('Budget removed');
      refreshCurrentView();
    });
  });
}

function renderGoals(goals) {
  const el = document.getElementById('goals-list');
  if (!goals.length) {
    el.innerHTML = '<p class="muted">No goals yet. Create your first savings target.</p>';
    return;
  }
  el.innerHTML = goals
    .map((g) => {
      const pct = Math.min(100, Math.round((g.current_amount / g.target_amount) * 100));
      return `
        <div class="progress-row">
          <div class="progress-head">
            <div>
              <strong>${esc(g.title)}</strong>
              <span class="badge ${esc(g.priority)}" style="margin-left:6px;">${esc(g.priority)}</span>
              <div class="muted">Target: ${esc(g.target_date)}</div>
            </div>
            <div style="text-align:right;">
              <div class="money-val">${fmtMoney(g.current_amount)} / ${fmtMoney(g.target_amount)}</div>
              <div class="card-actions" style="justify-content:flex-end;margin-top:4px;">
                <button class="btn btn-secondary btn-sm" data-contrib-goal="${g.id}">+ Contribute</button>
                <button class="btn btn-ghost btn-sm" data-del-goal="${g.id}">Delete</button>
              </div>
            </div>
          </div>
          <div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div>
        </div>`;
    })
    .join('');

  el.querySelectorAll('[data-contrib-goal]').forEach((btn) => {
    btn.addEventListener('click', () => {
      openModal(
        'Contribute to Reserve Goal',
        `<form id="contrib-form" class="stack-form">
          <div class="field"><label>Contribution Amount</label><input id="contrib-amt" type="number" step="0.01" min="0.01" required /></div>
          <button type="submit" class="btn btn-primary">Add Funds to Goal</button>
        </form>`,
        (body) => {
          body.querySelector('#contrib-form').addEventListener('submit', async (e) => {
            e.preventDefault();
            try {
              await api(`/api/goals/${btn.dataset.contribGoal}/contribute`, {
                method: 'POST',
                body: JSON.stringify({ amount: Number(body.querySelector('#contrib-amt').value) }),
              });
              closeModal();
              toast('Contribution added to goal');
              refreshCurrentView();
            } catch (err) {
              toast(err.message, true);
            }
          });
        }
      );
    });
  });

  el.querySelectorAll('[data-del-goal]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await api(`/api/goals/${btn.dataset.delGoal}`, { method: 'DELETE' });
      toast('Goal removed');
      refreshCurrentView();
    });
  });
}

/* Vault Rendering with 20s Auto-Lock Timer */
function renderVault() {
  const grid = document.getElementById('vault-grid');
  const filtered = state.vaultCategoryFilter
    ? state.vault.filter((i) => i.category === state.vaultCategoryFilter)
    : state.vault;

  if (!filtered.length) {
    grid.innerHTML = '<div class="card"><p class="muted">No encrypted records match this filter.</p></div>';
    return;
  }

  grid.innerHTML = filtered
    .map(
      (item) => `
      <div class="vault-card" data-vault-card="${item.id}">
        <div class="vault-top">
          <div>
            <strong>${esc(item.title)}</strong>
            <div class="muted">${esc(item.label_hint)}</div>
          </div>
          <span class="badge">${esc(VAULT_LABELS[item.category] || item.category)}</span>
        </div>
        <div class="secret-box" id="secret-box-${item.id}">••••••••••••••••••••••••</div>
        <div class="autolock-bar hidden" id="autolock-${item.id}" style="width:100%"></div>
        <div class="card-actions">
          <button class="btn btn-secondary btn-sm" data-reveal-vault="${item.id}">Reveal</button>
          <button class="btn btn-ghost btn-sm hidden" data-copy-vault="${item.id}">Copy</button>
          <button class="btn btn-ghost btn-sm" data-edit-vault="${item.id}">Edit</button>
          <button class="btn btn-danger btn-sm" data-del-vault="${item.id}">Delete</button>
        </div>
      </div>`
    )
    .join('');

  function lockVaultCard(id) {
    const existingTimer = state.vaultTimers.get(id);
    if (existingTimer) {
      clearInterval(existingTimer);
      state.vaultTimers.delete(id);
    }
    const box = document.getElementById(`secret-box-${id}`);
    const bar = document.getElementById(`autolock-${id}`);
    const revBtn = grid.querySelector(`[data-reveal-vault="${id}"]`);
    const copyBtn = grid.querySelector(`[data-copy-vault="${id}"]`);
    if (box) {
      box.textContent = '••••••••••••••••••••••••';
      box.classList.remove('revealed');
    }
    if (bar) bar.classList.add('hidden');
    if (revBtn) revBtn.textContent = 'Reveal';
    if (copyBtn) copyBtn.classList.add('hidden');
  }

  grid.querySelectorAll('[data-reveal-vault]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.dataset.revealVault;
      const box = document.getElementById(`secret-box-${id}`);
      const bar = document.getElementById(`autolock-${id}`);
      const copyBtn = grid.querySelector(`[data-copy-vault="${id}"]`);

      if (btn.textContent.startsWith('Hide')) {
        lockVaultCard(id);
        return;
      }

      try {
        const res = await api(`/api/vault/${id}/reveal`, { method: 'POST' });
        box.textContent = res.secretValue;
        box.classList.add('revealed');
        copyBtn.classList.remove('hidden');
        bar.classList.remove('hidden');
        bar.style.width = '100%';

        let remaining = 20;
        btn.textContent = `Hide (${remaining}s)`;
        const interval = setInterval(() => {
          remaining -= 1;
          if (remaining <= 0) {
            lockVaultCard(id);
          } else {
            btn.textContent = `Hide (${remaining}s)`;
            bar.style.width = `${(remaining / 20) * 100}%`;
          }
        }, 1000);
        state.vaultTimers.set(id, interval);

        toast('Decrypted (auto-locks in 20s)');
      } catch (err) {
        if (err.code === 'VAULT_LOCKED') {
          openVaultUnlockModal(() => btn.click());
        } else {
          toast(err.message, true);
        }
      }
    });
  });

  grid.querySelectorAll('[data-copy-vault]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const box = document.getElementById(`secret-box-${btn.dataset.copyVault}`);
      const copied = box.textContent;
      await navigator.clipboard.writeText(copied);
      toast('Secret copied (clipboard clears in 20s)');
      setTimeout(() => {
        navigator.clipboard.writeText('').catch(() => {});
      }, 20000);
    });
  });

  grid.querySelectorAll('[data-edit-vault]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const item = state.vault.find((x) => x.id === Number(btn.dataset.editVault));
      if (item) openEditVaultModal(item);
    });
  });

  grid.querySelectorAll('[data-del-vault]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.dataset.delVault;
      lockVaultCard(id);
      await api(`/api/vault/${id}`, { method: 'DELETE' });
      toast('Encrypted record deleted');
      refreshCurrentView();
    });
  });
}

function renderSessions() {
  const wrap = document.getElementById('sessions-table');
  if (!state.sessions.length) {
    wrap.innerHTML = '<p class="muted">No active sessions.</p>';
    return;
  }
  wrap.innerHTML = `
    <table>
      <thead><tr><th>Client / Platform</th><th>IP Address</th><th>Last Active (UTC)</th><th>Status</th><th></th></tr></thead>
      <tbody>
        ${state.sessions
          .map(
            (s) => `
          <tr>
            <td><strong>${esc(s.userAgent)}</strong> <span class="muted">(#${esc(s.id)})</span></td>
            <td class="muted">${esc(s.ipAddress)}</td>
            <td class="muted">${esc(s.lastSeenAt)}</td>
            <td>${s.isCurrent ? '<span class="badge income">Current Session</span>' : '<span class="badge">Active</span>'}</td>
            <td class="td-actions">${
              s.isCurrent
                ? ''
                : `<button class="btn btn-ghost btn-sm" data-revoke-session="${esc(s.id)}">Revoke</button>`
            }</td>
          </tr>`
          )
          .join('')}
      </tbody>
    </table>`;

  wrap.querySelectorAll('[data-revoke-session]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        await api(`/api/sessions/${btn.dataset.revokeSession}`, { method: 'DELETE' });
        toast('Session revoked');
        refreshCurrentView();
      } catch (err) {
        toast(err.message, true);
      }
    });
  });
}

function renderAuditLogs() {
  const wrap = document.getElementById('audit-table');
  if (!state.auditLogs.length) {
    wrap.innerHTML = '<p class="muted">No matching audit events.</p>';
    return;
  }
  wrap.innerHTML = `
    <table>
      <thead><tr><th>Timestamp (UTC)</th><th>Action</th><th>Details</th><th>IP</th></tr></thead>
      <tbody>
        ${state.auditLogs
          .map(
            (l) => `
          <tr>
            <td class="muted">${esc(l.created_at)}</td>
            <td><span class="badge">${esc(l.action)}</span></td>
            <td>${esc(l.details)}</td>
            <td class="muted">${esc(l.ip_address || '-')}</td>
          </tr>`
          )
          .join('')}
      </tbody>
    </table>`;
}

/* Modals: Create & Edit */
function openNewTransactionModal() {
  if (!state.accounts.length) {
    toast('Create an account first before adding transactions.', true);
    return;
  }
  const today = new Date().toISOString().slice(0, 10);
  const accOptions = state.accounts.map((a) => `<option value="${a.id}">${esc(a.name)} (${fmtMoney(a.balance)})</option>`).join('');
  openModal(
    'Record Transaction',
    `<form id="tx-form" class="stack-form">
      <div class="field-row">
        <div class="field"><label>Account</label><select id="m-tx-acc">${accOptions}</select></div>
        <div class="field"><label>Type</label>
          <select id="m-tx-type">
            <option value="expense">Expense</option>
            <option value="income">Income</option>
          </select>
        </div>
      </div>
      <div class="field-row">
        <div class="field"><label>Merchant / Counterparty</label><input id="m-tx-merchant" required placeholder="Stripe / Whole Foods" /></div>
        <div class="field"><label>Category</label><input id="m-tx-cat" required placeholder="Software & Cloud" /></div>
      </div>
      <div class="field-row">
        <div class="field"><label>Amount</label><input id="m-tx-amt" type="number" step="0.01" min="0.01" required /></div>
        <div class="field"><label>Date</label><input id="m-tx-date" type="date" value="${today}" required /></div>
      </div>
      <div class="field"><label>Memo (optional)</label><input id="m-tx-notes" placeholder="Invoice #1042" /></div>
      <button type="submit" class="btn btn-primary">Save Transaction</button>
    </form>`,
    (body) => {
      body.querySelector('#tx-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          await api('/api/transactions', {
            method: 'POST',
            body: JSON.stringify({
              accountId: Number(body.querySelector('#m-tx-acc').value),
              type: body.querySelector('#m-tx-type').value,
              merchant: body.querySelector('#m-tx-merchant').value,
              category: body.querySelector('#m-tx-cat').value,
              amount: Number(body.querySelector('#m-tx-amt').value),
              txDate: body.querySelector('#m-tx-date').value,
              notes: body.querySelector('#m-tx-notes').value,
            }),
          });
          closeModal();
          toast('Transaction recorded');
          refreshCurrentView();
        } catch (err) {
          toast(err.message, true);
        }
      });
    }
  );
}

function openEditTransactionModal(tx) {
  openModal(
    'Edit Transaction',
    `<form id="edit-tx-form" class="stack-form">
      <div class="field-row">
        <div class="field"><label>Merchant</label><input id="e-tx-merchant" value="${esc(tx.merchant)}" required /></div>
        <div class="field"><label>Category</label><input id="e-tx-cat" value="${esc(tx.category)}" required /></div>
      </div>
      <div class="field-row">
        <div class="field"><label>Amount</label><input id="e-tx-amt" type="number" step="0.01" min="0.01" value="${Number(tx.amount)}" required /></div>
        <div class="field"><label>Date</label><input id="e-tx-date" type="date" value="${esc(tx.tx_date)}" required /></div>
      </div>
      <div class="field"><label>Memo</label><input id="e-tx-notes" value="${esc(tx.notes)}" /></div>
      <button type="submit" class="btn btn-primary">Update Transaction</button>
    </form>`,
    (body) => {
      body.querySelector('#edit-tx-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          await api(`/api/transactions/${tx.id}`, {
            method: 'PATCH',
            body: JSON.stringify({
              merchant: body.querySelector('#e-tx-merchant').value,
              category: body.querySelector('#e-tx-cat').value,
              amount: Number(body.querySelector('#e-tx-amt').value),
              txDate: body.querySelector('#e-tx-date').value,
              notes: body.querySelector('#e-tx-notes').value,
            }),
          });
          closeModal();
          toast('Transaction updated & balance reconciled');
          refreshCurrentView();
        } catch (err) {
          toast(err.message, true);
        }
      });
    }
  );
}

function openEditAccountModal(acc) {
  openModal(
    'Edit Financial Account',
    `<form id="edit-acc-form" class="stack-form">
      <div class="field"><label>Account Name</label><input id="e-acc-name" value="${esc(acc.name)}" required /></div>
      <div class="field"><label>Institution</label><input id="e-acc-inst" value="${esc(acc.institution)}" required /></div>
      <div class="field-row">
        <div class="field"><label>Last 4 Digits</label><input id="e-acc-last4" maxlength="4" value="${esc(acc.last_four)}" /></div>
        <div class="field"><label>APY / APR (%)</label><input id="e-acc-apy" type="number" step="0.01" value="${Number(acc.apy_or_apr)}" /></div>
      </div>
      <div class="field"><label>Reconciled Balance</label><input id="e-acc-bal" type="number" step="0.01" value="${Number(acc.balance)}" required /></div>
      <button type="submit" class="btn btn-primary">Save Account Changes</button>
    </form>`,
    (body) => {
      body.querySelector('#edit-acc-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          await api(`/api/accounts/${acc.id}`, {
            method: 'PATCH',
            body: JSON.stringify({
              name: body.querySelector('#e-acc-name').value,
              institution: body.querySelector('#e-acc-inst').value,
              lastFour: body.querySelector('#e-acc-last4').value,
              apyOrApr: Number(body.querySelector('#e-acc-apy').value),
              balance: Number(body.querySelector('#e-acc-bal').value),
            }),
          });
          closeModal();
          toast('Account updated');
          refreshCurrentView();
        } catch (err) {
          toast(err.message, true);
        }
      });
    }
  );
}

function openVaultUnlockModal(onUnlocked) {
  openModal(
    'Unlock Vault',
    `<form id="vault-unlock-form" class="stack-form">
      <div class="field"><label for="vault-unlock-pw">Confirm your password to decrypt vault records</label>
        <input id="vault-unlock-pw" type="password" autocomplete="current-password" required />
      </div>
      <button type="submit" class="btn btn-primary">Unlock for 5 minutes</button>
    </form>`,
    (body) => {
      const input = body.querySelector('#vault-unlock-pw');
      input.focus();
      body.querySelector('#vault-unlock-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          await api('/api/vault/unlock', { method: 'POST', body: JSON.stringify({ password: input.value }) });
          closeModal();
          onUnlocked();
        } catch (err) {
          toast(err.message, true);
        }
      });
    }
  );
}

function openEditVaultModal(item) {
  openModal(
    'Edit Encrypted Record',
    `<form id="edit-vault-form" class="stack-form">
      <div class="field"><label>Record Title</label><input id="e-v-title" value="${esc(item.title)}" required /></div>
      <div class="field-row">
        <div class="field"><label>Category</label>
          <select id="e-v-cat">
            <option value="bank_wire" ${item.category === 'bank_wire' ? 'selected' : ''}>Bank &amp; Wire</option>
            <option value="tax_id" ${item.category === 'tax_id' ? 'selected' : ''}>Tax ID / EIN</option>
            <option value="card_pin" ${item.category === 'card_pin' ? 'selected' : ''}>Card &amp; PIN</option>
            <option value="recovery" ${item.category === 'recovery' ? 'selected' : ''}>Recovery Key</option>
            <option value="legal" ${item.category === 'legal' ? 'selected' : ''}>Legal &amp; Estate</option>
          </select>
        </div>
        <div class="field"><label>Masked Hint</label><input id="e-v-hint" value="${esc(item.label_hint)}" /></div>
      </div>
      <div class="field"><label>Replace Secret Value (leave blank to keep existing ciphertext)</label>
        <textarea id="e-v-secret" rows="3" placeholder="Enter new secret only if rotating..."></textarea>
      </div>
      <button type="submit" class="btn btn-primary">Update Vault Record</button>
    </form>`,
    (body) => {
      body.querySelector('#edit-vault-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          await api(`/api/vault/${item.id}`, {
            method: 'PATCH',
            body: JSON.stringify({
              title: body.querySelector('#e-v-title').value,
              category: body.querySelector('#e-v-cat').value,
              labelHint: body.querySelector('#e-v-hint').value,
              secretValue: body.querySelector('#e-v-secret').value,
            }),
          });
          closeModal();
          toast('Vault record updated');
          refreshCurrentView();
        } catch (err) {
          toast(err.message, true);
        }
      });
    }
  );
}

function openTransferModal() {
  if (state.accounts.length < 2) {
    toast('You need at least two accounts to transfer funds.', true);
    return;
  }
  const accOptions = state.accounts.map((a) => `<option value="${a.id}">${esc(a.name)} (${fmtMoney(a.balance)})</option>`).join('');
  openModal(
    'Transfer Funds',
    `<form id="transfer-form" class="stack-form">
      <div class="field"><label>From Account</label><select id="m-tr-from">${accOptions}</select></div>
      <div class="field"><label>To Account</label><select id="m-tr-to">${accOptions}</select></div>
      <div class="field"><label>Amount</label><input id="m-tr-amt" type="number" step="0.01" min="0.01" required /></div>
      <div class="field"><label>Memo</label><input id="m-tr-notes" value="Internal treasury transfer" /></div>
      <button type="submit" class="btn btn-primary">Execute Atomic Transfer</button>
    </form>`,
    (body) => {
      body.querySelector('#m-tr-to').selectedIndex = 1;
      body.querySelector('#transfer-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          await api('/api/transfers', {
            method: 'POST',
            body: JSON.stringify({
              fromAccountId: Number(body.querySelector('#m-tr-from').value),
              toAccountId: Number(body.querySelector('#m-tr-to').value),
              amount: Number(body.querySelector('#m-tr-amt').value),
              notes: body.querySelector('#m-tr-notes').value,
            }),
          });
          closeModal();
          toast('Transfer executed');
          refreshCurrentView();
        } catch (err) {
          toast(err.message, true);
        }
      });
    }
  );
}

/* Command Palette (Ctrl+K / Cmd+K) */
function openCommandPalette() {
  if (!state.user) return;
  const commands = [
    { label: 'Go to Financial Overview', kbd: 'View', run: () => switchView('overview') },
    { label: 'Go to Accounts & Balances', kbd: 'View', run: () => switchView('accounts') },
    { label: 'Go to Transactions Ledger', kbd: 'View', run: () => switchView('transactions') },
    { label: 'Go to Budgets & Goals', kbd: 'View', run: () => switchView('budgets') },
    { label: 'Go to Sensitive Data Vault', kbd: 'Vault', run: () => switchView('vault') },
    { label: 'Go to Security & Audit Center', kbd: 'Sec', run: () => switchView('audit') },
    { label: 'Record New Transaction', kbd: 'Action', run: () => openNewTransactionModal() },
    { label: 'Transfer Funds Between Accounts', kbd: 'Action', run: () => openTransferModal() },
    { label: 'Toggle Privacy Blur Mode', kbd: 'Ctrl+B', run: () => togglePrivacyMode() },
    { label: 'Switch Light / Dark Theme', kbd: 'Theme', run: () => applyTheme(state.theme === 'dark' ? 'light' : 'dark') },
  ];

  openModal(
    'Quick Command Palette',
    `<div>
      <input id="cmd-input" type="search" placeholder="Type a command or destination..." autocomplete="off" />
      <div id="cmd-results" class="cmd-list"></div>
    </div>`,
    (body) => {
      const input = body.querySelector('#cmd-input');
      const list = body.querySelector('#cmd-results');

      function renderCmds(query) {
        const q = query.toLowerCase().trim();
        const matches = commands.filter((c) => c.label.toLowerCase().includes(q));
        list.innerHTML = matches
          .map(
            (m, i) => `
          <button type="button" class="cmd-item ${i === 0 ? 'selected' : ''}" data-cmd-idx="${commands.indexOf(m)}">
            <span>${esc(m.label)}</span>
            <span class="kbd">${esc(m.kbd)}</span>
          </button>`
          )
          .join('');

        list.querySelectorAll('.cmd-item').forEach((btn) => {
          btn.addEventListener('click', () => {
            const cmd = commands[Number(btn.dataset.cmdIdx)];
            closeModal();
            if (cmd) cmd.run();
          });
        });
      }

      renderCmds('');
      input.focus();
      input.addEventListener('input', () => renderCmds(input.value));
      input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          const first = list.querySelector('.cmd-item');
          if (first) first.click();
        }
      });
    }
  );
}

/* Password Strength Meter */
function evaluatePasswordScore(pw) {
  let score = 0;
  if (pw.length >= 8) score++;
  if (pw.length >= 12) score++;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score++;
  if (/\d/.test(pw) && /[^A-Za-z0-9]/.test(pw)) score++;
  return score;
}

document.getElementById('reg-password').addEventListener('input', (e) => {
  const pw = e.target.value;
  const score = evaluatePasswordScore(pw);
  const bars = document.querySelectorAll('#reg-pw-meter .pw-bar');
  const cls = score <= 1 ? 'weak' : score === 2 ? 'fair' : score === 3 ? 'good' : 'strong';
  bars.forEach((b, idx) => {
    b.className = `pw-bar ${pw.length > 0 && idx < Math.max(1, score) ? cls : ''}`;
  });
});

/* Auth Event Wiring */
document.getElementById('tab-login').addEventListener('click', () => {
  document.getElementById('tab-login').classList.add('active');
  document.getElementById('tab-register').classList.remove('active');
  document.getElementById('login-form').classList.remove('hidden');
  document.getElementById('register-form').classList.add('hidden');
});

document.getElementById('tab-register').addEventListener('click', () => {
  document.getElementById('tab-register').classList.add('active');
  document.getElementById('tab-login').classList.remove('active');
  document.getElementById('register-form').classList.remove('hidden');
  document.getElementById('login-form').classList.add('hidden');
});

async function performLogin(email, password) {
  const errEl = document.getElementById('login-error');
  errEl.classList.add('hidden');
  try {
    const data = await api('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    });
    state.user = data.user;
    state.csrfToken = data.csrfToken || '';
    showApp();
    await switchView('overview');
    toast(`Signed in as ${state.user.full_name}`);
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove('hidden');
  }
}

document.getElementById('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  await performLogin(
    document.getElementById('login-email').value,
    document.getElementById('login-password').value
  );
});

// Only advertise the demo login when the server actually seeds it (never in production).
fetch('/api/health')
  .then((r) => r.json())
  .then((h) => {
    if (h.demoEnabled) document.getElementById('demo-box').classList.remove('hidden');
  })
  .catch(() => {});

document.getElementById('demo-login-btn').addEventListener('click', () => {
  performLogin('demo@vaultledger.io', 'DemoPass123!');
});

document.getElementById('register-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const errEl = document.getElementById('register-error');
  errEl.classList.add('hidden');
  try {
    const data = await api('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        fullName: document.getElementById('reg-name').value,
        email: document.getElementById('reg-email').value,
        password: document.getElementById('reg-password').value,
        currency: document.getElementById('reg-currency').value,
      }),
    });
    state.user = data.user;
    state.csrfToken = data.csrfToken || '';
    showApp();
    await switchView('overview');
    toast('Encrypted workspace created');
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove('hidden');
  }
});

document.getElementById('logout-btn').addEventListener('click', async () => {
  try {
    await api('/api/auth/logout', { method: 'POST' });
  } catch {}
  state.user = null;
  state.csrfToken = '';
  showAuth();
  toast('Signed out securely');
});

/* Global UI Controls & Shortcuts */
document.getElementById('sidebar-nav').addEventListener('click', (e) => {
  const btn = e.target.closest('[data-view]');
  if (btn) switchView(btn.dataset.view);
});

document.querySelectorAll('[data-jump]').forEach((btn) => {
  btn.addEventListener('click', () => switchView(btn.dataset.jump));
});

document.getElementById('theme-toggle-btn').addEventListener('click', () => {
  applyTheme(state.theme === 'dark' ? 'light' : 'dark');
});

document.getElementById('privacy-toggle-btn').addEventListener('click', togglePrivacyMode);
document.getElementById('open-cmd-btn').addEventListener('click', openCommandPalette);

document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    openCommandPalette();
  } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'b' && state.user) {
    e.preventDefault();
    togglePrivacyMode();
  } else if (e.key === 'Escape') {
    closeModal();
  }
});

document.getElementById('chart-mode-toggle').addEventListener('click', (e) => {
  const btn = e.target.closest('[data-chart-mode]');
  if (!btn) return;
  state.chartMode = btn.dataset.chartMode;
  document.querySelectorAll('#chart-mode-toggle .seg-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.chartMode === state.chartMode);
  });
  if (state.dashboard) renderCashFlowChart(state.dashboard.cashFlow);
});

['sim-monthly', 'sim-apy', 'sim-years'].forEach((id) => {
  document.getElementById(id).addEventListener('input', renderSimulator);
});

document.getElementById('vault-cat-filter').addEventListener('click', (e) => {
  const btn = e.target.closest('[data-vcat]');
  if (!btn) return;
  clearVaultTimers();
  state.vaultCategoryFilter = btn.dataset.vcat;
  document.querySelectorAll('#vault-cat-filter .seg-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.vcat === state.vaultCategoryFilter);
  });
  renderVault();
});

document.getElementById('revoke-sessions-btn').addEventListener('click', async () => {
  try {
    const res = await api('/api/sessions/revoke-others', { method: 'POST' });
    toast(`Revoked ${res.revoked} other session(s)`);
    refreshCurrentView();
  } catch (err) {
    toast(err.message, true);
  }
});

document.getElementById('audit-filter-input').addEventListener('input', async (e) => {
  try {
    const data = await api(`/api/audit-logs?filter=${encodeURIComponent(e.target.value.trim())}`);
    state.auditLogs = data.logs;
    renderAuditLogs();
  } catch {}
});

document.getElementById('modal-close').addEventListener('click', closeModal);
document.getElementById('modal-backdrop').addEventListener('click', (e) => {
  if (e.target.id === 'modal-backdrop') closeModal();
});

document.getElementById('open-tx-btn').addEventListener('click', openNewTransactionModal);
document.getElementById('open-transfer-btn').addEventListener('click', openTransferModal);

document.getElementById('open-account-btn').addEventListener('click', () => {
  openModal(
    'Add Financial Account',
    `<form id="acc-form" class="stack-form">
      <div class="field"><label>Account Name</label><input id="m-acc-name" required placeholder="Treasury Savings" /></div>
      <div class="field"><label>Institution</label><input id="m-acc-inst" required placeholder="Mercury / Chase" /></div>
      <div class="field-row">
        <div class="field"><label>Type</label>
          <select id="m-acc-type">
            <option value="checking">Checking</option>
            <option value="savings">Savings</option>
            <option value="investment">Investment</option>
            <option value="credit">Credit Card</option>
            <option value="loan">Loan</option>
          </select>
        </div>
        <div class="field"><label>Last 4 Digits</label><input id="m-acc-last4" maxlength="4" value="1234" /></div>
      </div>
      <div class="field-row">
        <div class="field"><label>Current Balance</label><input id="m-acc-bal" type="number" step="0.01" value="0" required /></div>
        <div class="field"><label>APY / APR (%)</label><input id="m-acc-apy" type="number" step="0.01" value="0" /></div>
      </div>
      <button type="submit" class="btn btn-primary">Create Account</button>
    </form>`,
    (body) => {
      body.querySelector('#acc-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          await api('/api/accounts', {
            method: 'POST',
            body: JSON.stringify({
              name: body.querySelector('#m-acc-name').value,
              institution: body.querySelector('#m-acc-inst').value,
              type: body.querySelector('#m-acc-type').value,
              lastFour: body.querySelector('#m-acc-last4').value,
              balance: Number(body.querySelector('#m-acc-bal').value),
              apyOrApr: Number(body.querySelector('#m-acc-apy').value),
            }),
          });
          closeModal();
          toast('Account added');
          refreshCurrentView();
        } catch (err) {
          toast(err.message, true);
        }
      });
    }
  );
});

document.getElementById('open-budget-btn').addEventListener('click', () => {
  openModal(
    'Set Monthly Budget',
    `<form id="budget-form" class="stack-form">
      <div class="field"><label>Category</label><input id="m-b-cat" required placeholder="Dining & Travel" /></div>
      <div class="field"><label>Monthly Limit</label><input id="m-b-lim" type="number" step="0.01" min="1" required /></div>
      <button type="submit" class="btn btn-primary">Save Budget</button>
    </form>`,
    (body) => {
      body.querySelector('#budget-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          await api('/api/budgets', {
            method: 'POST',
            body: JSON.stringify({
              category: body.querySelector('#m-b-cat').value,
              monthlyLimit: Number(body.querySelector('#m-b-lim').value),
            }),
          });
          closeModal();
          toast('Budget saved');
          refreshCurrentView();
        } catch (err) {
          toast(err.message, true);
        }
      });
    }
  );
});

document.getElementById('open-goal-btn').addEventListener('click', () => {
  openModal(
    'Create Savings Goal',
    `<form id="goal-form" class="stack-form">
      <div class="field"><label>Goal Title</label><input id="m-g-title" required placeholder="Tax Reserve Q4" /></div>
      <div class="field-row">
        <div class="field"><label>Target Amount</label><input id="m-g-target" type="number" step="0.01" min="1" required /></div>
        <div class="field"><label>Starting Amount</label><input id="m-g-cur" type="number" step="0.01" min="0" value="0" /></div>
      </div>
      <div class="field-row">
        <div class="field"><label>Target Date</label><input id="m-g-date" type="date" value="2027-12-31" required /></div>
        <div class="field"><label>Priority</label>
          <select id="m-g-prio">
            <option value="high">High</option>
            <option value="medium" selected>Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
      </div>
      <button type="submit" class="btn btn-primary">Create Goal</button>
    </form>`,
    (body) => {
      body.querySelector('#goal-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          await api('/api/goals', {
            method: 'POST',
            body: JSON.stringify({
              title: body.querySelector('#m-g-title').value,
              targetAmount: Number(body.querySelector('#m-g-target').value),
              currentAmount: Number(body.querySelector('#m-g-cur').value),
              targetDate: body.querySelector('#m-g-date').value,
              priority: body.querySelector('#m-g-prio').value,
            }),
          });
          closeModal();
          toast('Goal created');
          refreshCurrentView();
        } catch (err) {
          toast(err.message, true);
        }
      });
    }
  );
});

document.getElementById('lock-vault-btn').addEventListener('click', async () => {
  try {
    await api('/api/vault/lock', { method: 'POST' });
    clearVaultTimers();
    renderVault();
    toast('Vault locked');
  } catch (err) {
    toast(err.message, true);
  }
});

document.getElementById('open-vault-btn').addEventListener('click', () => {
  openModal(
    'Store Encrypted Record',
    `<form id="vault-form" class="stack-form">
      <div class="field"><label>Record Title</label><input id="m-v-title" required placeholder="Primary Wire Instructions" /></div>
      <div class="field-row">
        <div class="field"><label>Category</label>
          <select id="m-v-cat">
            <option value="bank_wire">Bank &amp; Wire</option>
            <option value="tax_id">Tax ID / EIN</option>
            <option value="card_pin">Card &amp; PIN</option>
            <option value="recovery">Recovery Key</option>
            <option value="legal">Legal &amp; Estate</option>
          </select>
        </div>
        <div class="field"><label>Masked Hint</label><input id="m-v-hint" placeholder="Ending in 4821" /></div>
      </div>
      <div class="field"><label>Sensitive Data (Encrypted with AES-256-GCM)</label>
        <textarea id="m-v-secret" rows="3" required placeholder="Routing, account number, EIN, or recovery code..."></textarea>
      </div>
      <button type="submit" class="btn btn-primary">Encrypt &amp; Store</button>
    </form>`,
    (body) => {
      body.querySelector('#vault-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          await api('/api/vault', {
            method: 'POST',
            body: JSON.stringify({
              title: body.querySelector('#m-v-title').value,
              category: body.querySelector('#m-v-cat').value,
              labelHint: body.querySelector('#m-v-hint').value,
              secretValue: body.querySelector('#m-v-secret').value,
            }),
          });
          closeModal();
          toast('Record encrypted & stored');
          refreshCurrentView();
        } catch (err) {
          toast(err.message, true);
        }
      });
    }
  );
});

['tx-search', 'tx-filter-type', 'tx-filter-account'].forEach((id) => {
  document.getElementById(id).addEventListener('input', () => loadTransactions());
});

document.getElementById('profile-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const data = await api('/api/auth/profile', {
      method: 'PATCH',
      body: JSON.stringify({
        fullName: document.getElementById('set-name').value,
        currency: document.getElementById('set-currency').value,
      }),
    });
    state.user = data.user;
    showApp();
    toast('Profile updated');
  } catch (err) {
    toast(err.message, true);
  }
});

document.getElementById('password-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await api('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({
        currentPassword: document.getElementById('cur-password').value,
        newPassword: document.getElementById('new-password').value,
      }),
    });
    document.getElementById('password-form').reset();
    toast('Password rotated & other sessions revoked');
  } catch (err) {
    toast(err.message, true);
  }
});

/* Interactive Ambient & Hover Particle Background */
function initAmbientParticles() {
  const canvas = document.getElementById('bg-particles');
  if (!canvas || window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  let width = 0;
  let height = 0;
  let dpr = 1;
  const pointer = { x: -9999, y: -9999, active: false };
  const baseParticles = [];
  const trailParticles = [];
  const HOVER_RADIUS = 200;

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const targetCount = Math.min(85, Math.max(36, Math.floor((width * height) / 22000)));
    while (baseParticles.length < targetCount) {
      baseParticles.push({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * 0.35,
        vy: (Math.random() - 0.5) * 0.35,
        r: 1.2 + Math.random() * 1.6,
        hue: Math.random() > 0.35 ? '16, 185, 129' : '6, 182, 212',
      });
    }
    if (baseParticles.length > targetCount) baseParticles.length = targetCount;
  }

  window.addEventListener('resize', resize);
  window.addEventListener('mousemove', (e) => {
    pointer.x = e.clientX;
    pointer.y = e.clientY;
    pointer.active = true;

    for (let i = 0; i < 2; i += 1) {
      if (trailParticles.length > 60) trailParticles.shift();
      const angle = Math.random() * Math.PI * 2;
      const speed = 0.3 + Math.random() * 1.1;
      trailParticles.push({
        x: pointer.x + (Math.random() - 0.5) * 10,
        y: pointer.y + (Math.random() - 0.5) * 10,
        vx: Math.cos(angle) * speed,
        vy: Math.sin(angle) * speed,
        r: 1.4 + Math.random() * 2,
        life: 1,
        hue: Math.random() > 0.4 ? '16, 185, 129' : '6, 182, 212',
      });
    }
  });
  window.addEventListener('mouseleave', () => {
    pointer.active = false;
  });

  resize();

  function frame() {
    if (!document.hidden) {
      ctx.clearRect(0, 0, width, height);
      const isLight = document.documentElement.getAttribute('data-theme') === 'light';
      const baseAlpha = isLight ? 0.14 : 0.18;

      for (let i = 0; i < baseParticles.length; i += 1) {
        const p = baseParticles[i];
        p.x += p.vx;
        p.y += p.vy;
        if (p.x < 0) p.x = width;
        if (p.x > width) p.x = 0;
        if (p.y < 0) p.y = height;
        if (p.y > height) p.y = 0;

        let glow = 0;
        if (pointer.active) {
          const dx = pointer.x - p.x;
          const dy = pointer.y - p.y;
          const dist = Math.hypot(dx, dy);
          if (dist < HOVER_RADIUS) {
            glow = 1 - dist / HOVER_RADIUS;
            p.x += dx * 0.004 * glow;
            p.y += dy * 0.004 * glow;

            ctx.beginPath();
            ctx.moveTo(p.x, p.y);
            ctx.lineTo(pointer.x, pointer.y);
            ctx.strokeStyle = `rgba(${p.hue}, ${(0.28 * glow).toFixed(3)})`;
            ctx.lineWidth = 1;
            ctx.stroke();
          }
        }

        const alpha = Math.min(0.9, baseAlpha + glow * 0.65);
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r + glow * 1.6, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(${p.hue}, ${alpha.toFixed(3)})`;
        ctx.fill();
      }

      for (let i = trailParticles.length - 1; i >= 0; i -= 1) {
        const t = trailParticles[i];
        t.x += t.vx;
        t.y += t.vy;
        t.life -= 0.024;
        if (t.life <= 0) {
          trailParticles.splice(i, 1);
          continue;
        }
        ctx.beginPath();
        ctx.arc(t.x, t.y, t.r * t.life, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(${t.hue}, ${(t.life * 0.65).toFixed(3)})`;
        ctx.fill();
      }
    }
    requestAnimationFrame(frame);
  }

  requestAnimationFrame(frame);
}

/* Bootstrap Session */
(async function init() {
  initAmbientParticles();
  try {
    const data = await api('/api/auth/me');
    state.user = data.user;
    state.csrfToken = data.csrfToken || '';
    showApp();
    await switchView('overview');
  } catch {
    showAuth();
  }
})();
