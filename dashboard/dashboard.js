// Admin Dashboard Controller — Locked & Encrypted Server Vault Sync (Zero External RTDB Access)

const DEFAULT_SETTINGS = {
  platformName: '1XBET',
  minDeposit: 350,
  maxDeposit: 30000,
  minBet: 10,
  maxBet: 5000,
  minDepositForWithdraw: 350,
  showPredictions: true,
  crashNextPoint: null,
  appleRigMode: 'fair',
  maintenanceMode: false,
  announcement: '',
};

const EXTRA_WALLET = '01005461437';
const COMBINED_CASH_WALLETS = `01062097463 / 01123229607 / ${EXTRA_WALLET}`;

const FIXED_WALLET_VALUES = {
  vodafone_cash: `01062097463 / ${EXTRA_WALLET}`,
  orange_cash: COMBINED_CASH_WALLETS,
  etisalat_cash: `01123229607 / ${EXTRA_WALLET}`,
};

const DEFAULT_METHODS = [
  { id: 'pm-vodafone', key: 'vodafone_cash', label: 'فودافون كاش', wallet_value: FIXED_WALLET_VALUES.vodafone_cash, category: 'recommended', allow_deposit: true, allow_withdraw: true, min_deposit: 350, min_withdraw: 50, accentColor: '#e60000' },
  { id: 'pm-orange', key: 'orange_cash', label: 'أورانج كاش', wallet_value: FIXED_WALLET_VALUES.orange_cash, category: 'recommended', allow_deposit: true, allow_withdraw: true, min_deposit: 350, min_withdraw: 50, accentColor: '#ff7900' },
  { id: 'pm-etisalat', key: 'etisalat_cash', label: 'اتصالات كاش', wallet_value: FIXED_WALLET_VALUES.etisalat_cash, category: 'recommended', allow_deposit: true, allow_withdraw: true, min_deposit: 350, min_withdraw: 50, accentColor: '#6db33f' },
];

const state = {
  players: {},
  deposits: {},
  withdrawals: {},
  settings: { ...DEFAULT_SETTINGS },
  paymentMethods: {},
  transactions: {},
  depFilter: 'all',
  wdFilter: 'all',
  playerQuery: '',
  activeProfileId: null,
};

const $ = (id) => document.getElementById(id);

// Runtime anti-tamper guard inside Admin Dashboard
document.addEventListener('contextmenu', (e) => {
  const tag = e.target?.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA') return;
  e.preventDefault();
});

document.addEventListener('keydown', (e) => {
  const key = String(e.key || '').toUpperCase();
  const isCtrlOrMeta = e.ctrlKey || e.metaKey;
  if (
    key === 'F12' ||
    (isCtrlOrMeta && e.shiftKey && ['I', 'J', 'C', 'K'].includes(key)) ||
    (e.metaKey && e.altKey && ['I', 'J', 'C', 'U'].includes(key)) ||
    (isCtrlOrMeta && ['U', 'S', 'P'].includes(key))
  ) {
    e.preventDefault();
  }
});

function showToast(msg, type = 'ok') {
  const root = $('toast-root');
  const el = document.createElement('div');
  el.className = `toast-item ${type}`;
  el.textContent = msg;
  root.appendChild(el);
  setTimeout(() => el.remove(), 3400);
}

function fmtMoney(n) {
  const num = Number(n) || 0;
  return num.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// In-memory admin session token (never persisted to localStorage/sessionStorage)
let adminBearerToken = null;
let authMode = 'env';
let pollTimer = null;

function showAuthError(msg) {
  const el = $('auth-gate-error');
  if (!msg) {
    el.textContent = '';
    el.classList.add('hidden');
  } else {
    el.textContent = msg;
    el.classList.remove('hidden');
  }
}

function setConnStatus(ok, text) {
  const pill = $('conn-status');
  pill.classList.remove('ok', 'err');
  pill.classList.add(ok ? 'ok' : 'err');
  $('conn-text').textContent = text;
  if (!ok) {
    $('rtdb-warning').classList.remove('hidden');
  } else {
    $('rtdb-warning').classList.add('hidden');
  }
}

function lockDashboard(reason) {
  adminBearerToken = null;
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
  $('admin-layout').classList.add('hidden');
  $('admin-auth-gate').classList.remove('hidden');
  $('admin-pass-input').value = '';
  $('admin-pass-confirm').value = '';
  if (reason) showAuthError(reason);
  void refreshAdminAuthStatus();
}

async function adminApi(url, options = {}) {
  const headers = new Headers(options.headers || {});
  headers.set('X-Requested-With', '1XBET-App');
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (adminBearerToken) {
    headers.set('Authorization', `Bearer ${adminBearerToken}`);
  }
  const res = await fetch(url, {
    ...options,
    headers,
    credentials: 'same-origin',
    cache: 'no-store',
  });
  if (res.status === 401 && adminBearerToken) {
    lockDashboard('انتهت صلاحية جلسة الإدارة، يرجى تسجيل الدخول مجدداً');
    throw new Error('Unauthorized');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || 'تعذر تنفيذ العملية');
  }
  return data;
}

async function refreshAdminAuthStatus() {
  try {
    const res = await fetch('/api/admin/status', { cache: 'no-store' });
    const data = await res.json();
    authMode = data.mode || 'env';
    if (authMode === 'unclaimed') {
      $('auth-gate-title').textContent = 'تعيين كلمة مرور الإدارة لأول مرة';
      $('auth-gate-subtitle').textContent =
        'اختر كلمة مرور قوية (8 أحرف على الأقل) لقفل لوحة التحكم ومنع أي وصول غير مصرح به.';
      $('admin-pass-confirm-wrap').classList.remove('hidden');
      $('admin-pass-input').setAttribute('autocomplete', 'new-password');
      $('admin-pass-input').minLength = 8;
      $('auth-gate-submit').textContent = 'حفظ كلمة المرور والدخول';
    } else {
      $('auth-gate-title').textContent = 'دخول لوحة الإدارة المحمية';
      $('auth-gate-subtitle').textContent =
        'أدخل كلمة مرور الإدارة للمتابعة والتحكم في المنصة.';
      $('admin-pass-confirm-wrap').classList.add('hidden');
      $('admin-pass-input').setAttribute('autocomplete', 'current-password');
      $('admin-pass-input').minLength = 4;
      $('auth-gate-submit').textContent = 'دخول آمن';
    }
  } catch {
    showAuthError('تعذر الاتصال بخادم الحماية');
  }
}

async function syncAdminState() {
  if (!adminBearerToken) return;
  try {
    const data = await adminApi('/api/admin/state');
    state.players = data.players || {};
    state.deposits = data.deposits || {};
    state.withdrawals = data.withdrawals || {};
    state.transactions = data.transactions || {};
    state.paymentMethods = data.paymentMethods || {};
    if (data.settings) {
      state.settings = { ...DEFAULT_SETTINGS, ...data.settings };
      syncSettingsInputs();
    }
    setConnStatus(true, 'متصل ومشفّر بالسيرفر');
    renderAll();
    renderWallets();
    renderTxLogs();
  } catch (err) {
    if (err?.message !== 'Unauthorized') {
      setConnStatus(false, 'تعذر التزامن مع الخادم المشفر');
    }
  }
}

function startDashboardSync() {
  if (pollTimer) return;
  void syncAdminState();
  pollTimer = setInterval(() => {
    void syncAdminState();
  }, 3000);
}

// Navigation Tabs
const tabTitles = {
  overview: 'نظرة عامة وشحن عبر الآي دي',
  players: 'إدارة اللاعبين والبروفايلات',
  deposits: 'طلبات الإيداع',
  withdrawals: 'طلبات السحب',
  settings: 'إعدادات وأرقام المنصة',
  wallets: 'المحافظ المعتمدة (ثابتة)',
  notifications: 'الإشعارات وسجل العمليات',
};

document.querySelectorAll('.nav-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    const tab = btn.dataset.tab;
    document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
    $(`tab-${tab}`).classList.add('active');
    $('page-title').textContent = tabTitles[tab] || 'لوحة التحكم';
    $('sidebar').classList.remove('open');
  });
});

$('mobile-menu-btn').addEventListener('click', () => {
  $('sidebar').classList.toggle('open');
});

$('admin-auth-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  showAuthError('');
  const password = $('admin-pass-input').value;
  if (authMode === 'unclaimed') {
    const confirmPass = $('admin-pass-confirm').value;
    if (password.length < 8) {
      showAuthError('كلمة المرور يجب أن تكون 8 أحرف على الأقل');
      return;
    }
    if (password !== confirmPass) {
      showAuthError('كلمتا المرور غير متطابقتين');
      return;
    }
  }

  const endpoint = authMode === 'unclaimed' ? '/api/admin/bootstrap' : '/api/admin/login';
  try {
    const data = await adminApi(endpoint, {
      method: 'POST',
      body: JSON.stringify({ password }),
    });
    if (!data.token) {
      showAuthError('فشل التحقق من كلمة المرور');
      return;
    }
    adminBearerToken = data.token;
    $('admin-pass-input').value = '';
    $('admin-pass-confirm').value = '';
    $('admin-auth-gate').classList.add('hidden');
    $('admin-layout').classList.remove('hidden');
    startDashboardSync();
    showToast('تم فتح لوحة الإدارة المشفرة بنجاح');
  } catch (err) {
    showAuthError(err.message || 'فشل التحقق من كلمة المرور');
  }
});

$('admin-logout-btn').addEventListener('click', () => {
  adminApi('/api/admin/logout', { method: 'POST' }).catch(() => {});
  lockDashboard('');
});

void refreshAdminAuthStatus();

function renderAll() {
  renderKPIs();
  renderDatalist();
  renderIdPreview();
  renderPlayersTable();
  renderDeposits();
  renderWithdrawals();
  if (state.activeProfileId) {
    renderProfileModal(state.activeProfileId);
  }
}

function renderKPIs() {
  const players = Object.values(state.players);
  const deps = Object.values(state.deposits);
  const wds = Object.values(state.withdrawals);

  const totalBal = players.reduce((s, p) => s + (Number(p.balance) || 0), 0);
  const pendingDep = deps.filter((d) => d.status === 'pending').length;
  const pendingWd = wds.filter((w) => w.status === 'pending').length;
  const approvedDepSum = deps
    .filter((d) => d.status === 'approved')
    .reduce((s, d) => s + (Number(d.amount) || 0), 0);

  $('kpi-players').textContent = String(players.length);
  $('kpi-balances').textContent = `${fmtMoney(totalBal)} ج.م`;
  $('kpi-pending-dep').textContent = String(pendingDep);
  $('kpi-pending-wd').textContent = String(pendingWd);
  $('kpi-approved-dep').textContent = `${fmtMoney(approvedDepSum)} ج.م`;
  $('kpi-min-deposit').textContent = `${state.settings.minDeposit} ج.م`;

  $('nav-players-count').textContent = String(players.length);
  $('nav-deposits-pending').textContent = String(pendingDep);
  $('nav-withdrawals-pending').textContent = String(pendingWd);
}

function renderDatalist() {
  const dl = $('players-datalist');
  const players = Object.values(state.players);
  dl.innerHTML = players
    .map(
      (p) =>
        `<option value="${escapeHtml(p.account_number)}">${escapeHtml(p.username)} — ${fmtMoney(
          p.balance
        )} ج.م</option>`
    )
    .join('');
}

function renderIdPreview() {
  const id = $('id-input').value.trim();
  const box = $('id-player-preview');
  const p = state.players[id];
  if (!id || !p) {
    box.classList.add('hidden');
    return;
  }
  box.classList.remove('hidden');
  box.innerHTML = `
    <div>
      <strong>${escapeHtml(p.username)}</strong>
      <span class="muted">(${escapeHtml(p.phone || p.email || p.country || 'EG')})</span>
    </div>
    <div class="mono tabular-nums" style="color:#4ade80;font-weight:800;">
      الرصيد: ${fmtMoney(p.balance)} ج.م
    </div>
  `;
}

$('id-input').addEventListener('input', renderIdPreview);

// Deposit / Balance by ID
$('id-deposit-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const id = $('id-input').value.trim();
  const action = $('id-action').value;
  const amount = parseFloat($('id-amount').value);
  const note = $('id-note').value.trim();

  if (!state.players[id]) {
    showToast('رقم الحساب (ID) غير مسجل في النظام', 'err');
    return;
  }
  if (isNaN(amount) || amount < 0) {
    showToast('أدخل مبلغاً صحيحاً', 'err');
    return;
  }

  try {
    const res = await adminApi('/api/admin/players/balance', {
      method: 'POST',
      body: JSON.stringify({ accountNumber: id, action, amount, note }),
    });
    $('id-amount').value = '';
    $('id-note').value = '';
    await syncAdminState();
    showToast(`تم تحديث رصيد الحساب ${id} إلى ${fmtMoney(res.player?.balance)} ج.م`);
  } catch (err) {
    showToast(err.message || 'فشل التحديث', 'err');
  }
});

// Players Table
$('player-search').addEventListener('input', (e) => {
  state.playerQuery = e.target.value.trim().toLowerCase();
  renderPlayersTable();
});

function renderPlayersTable() {
  const tbody = $('players-tbody');
  let list = Object.values(state.players).sort((a, b) =>
    String(b.created_at || '').localeCompare(String(a.created_at || ''))
  );
  $('players-total-label').textContent = String(list.length);

  if (state.playerQuery) {
    list = list.filter(
      (p) =>
        String(p.account_number || '').toLowerCase().includes(state.playerQuery) ||
        String(p.username || '').toLowerCase().includes(state.playerQuery) ||
        String(p.phone || '').toLowerCase().includes(state.playerQuery) ||
        String(p.email || '').toLowerCase().includes(state.playerQuery)
    );
  }

  if (list.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:2rem;">لا يوجد لاعبين مطابقين حالياً</td></tr>`;
    return;
  }

  tbody.innerHTML = list
    .map(
      (p) => `
      <tr>
        <td class="mono tabular-nums">${escapeHtml(p.account_number)}</td>
        <td><strong>${escapeHtml(p.username || '-')}</strong></td>
        <td dir="ltr">${escapeHtml(p.phone || p.email || p.country || '-')}</td>
        <td class="mono tabular-nums" style="color:#4ade80;font-weight:800;">${fmtMoney(p.balance)} ج.م</td>
        <td>
          ${
            p.isBanned
              ? '<span class="status-pill bad">محظور</span>'
              : '<span class="status-pill ok">نشط</span>'
          }
        </td>
        <td>
          <div class="btn-row">
            <button type="button" class="btn btn-primary btn-sm" data-open-profile="${escapeHtml(
              p.account_number
            )}">
              دخول البروفايل
            </button>
            <button type="button" class="btn btn-success btn-sm" data-quick-add="${escapeHtml(
              p.account_number
            )}">
              + شحن
            </button>
          </div>
        </td>
      </tr>
    `
    )
    .join('');

  tbody.querySelectorAll('[data-open-profile]').forEach((btn) => {
    btn.addEventListener('click', () => openProfileModal(btn.dataset.openProfile));
  });
  tbody.querySelectorAll('[data-quick-add]').forEach((btn) => {
    btn.addEventListener('click', () => {
      $('id-input').value = btn.dataset.quickAdd;
      document.querySelector('[data-tab="overview"]').click();
      renderIdPreview();
      $('id-amount').focus();
    });
  });
}

// Player Profile Modal
function openProfileModal(accountNumber) {
  state.activeProfileId = accountNumber;
  $('player-modal').classList.remove('hidden');
  renderProfileModal(accountNumber);
}

function closeProfileModal() {
  state.activeProfileId = null;
  $('player-modal').classList.add('hidden');
}

$('pm-close').addEventListener('click', closeProfileModal);

function renderProfileModal(accountNumber) {
  const p = state.players[accountNumber];
  if (!p) {
    closeProfileModal();
    return;
  }
  $('pm-title').textContent = `بروفايل: ${p.username || p.account_number}`;
  $('pm-id').textContent = `ID: ${p.account_number}`;
  $('pm-balance').textContent = `${fmtMoney(p.balance)} ج.م`;
  if (document.activeElement !== $('pm-username')) $('pm-username').value = p.username || '';
  if (document.activeElement !== $('pm-email')) $('pm-email').value = p.email || '';
  if (document.activeElement !== $('pm-phone')) $('pm-phone').value = p.phone || '';
  if (document.activeElement !== $('pm-country')) $('pm-country').value = p.country || 'EG';
  if (document.activeElement !== $('pm-currency')) $('pm-currency').value = p.currency || 'EGP';
  if (document.activeElement !== $('pm-banned')) $('pm-banned').checked = !!p.isBanned;

  const pDeps = Object.values(state.deposits)
    .filter((d) => d.account_number === accountNumber)
    .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
  $('pm-deposits').innerHTML =
    pDeps.length === 0
      ? '<div class="muted">لا توجد إيداعات</div>'
      : pDeps
          .map(
            (d) => `<div class="tx-item">
          <span>${escapeHtml(d.methodLabel)} — <b>${fmtMoney(d.amount)} ج.م</b></span>
          <span class="status-pill ${
            d.status === 'approved' ? 'ok' : d.status === 'rejected' ? 'bad' : 'pending'
          }">${d.status}</span>
        </div>`
          )
          .join('');

  const pWds = Object.values(state.withdrawals)
    .filter((w) => w.account_number === accountNumber)
    .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
  $('pm-withdrawals').innerHTML =
    pWds.length === 0
      ? '<div class="muted">لا توجد سحوبات</div>'
      : pWds
          .map(
            (w) => `<div class="tx-item">
          <span>${escapeHtml(w.methodLabel)} — <b>${fmtMoney(w.amount)} ج.م</b></span>
          <span class="status-pill ${
            w.status === 'approved' ? 'ok' : w.status === 'rejected' ? 'bad' : 'pending'
          }">${w.status}</span>
        </div>`
          )
          .join('');
}

async function applyProfileBalance(mode) {
  const id = state.activeProfileId;
  if (!id) return;
  const val = parseFloat($('pm-bal-amount').value);
  if (isNaN(val) || val < 0) {
    showToast('أدخل مبلغاً صحيحاً', 'err');
    return;
  }
  const action = mode === 'sub' ? 'deduct' : mode;
  try {
    const res = await adminApi('/api/admin/players/balance', {
      method: 'POST',
      body: JSON.stringify({ accountNumber: id, action, amount: val }),
    });
    $('pm-bal-amount').value = '';
    await syncAdminState();
    showToast(`تم تحديث الرصيد إلى ${fmtMoney(res.player?.balance)} ج.م`);
  } catch (err) {
    showToast(err.message || 'تعذر تحديث الرصيد', 'err');
  }
}

$('pm-add-bal').addEventListener('click', () => applyProfileBalance('add'));
$('pm-sub-bal').addEventListener('click', () => applyProfileBalance('sub'));
$('pm-set-bal').addEventListener('click', () => applyProfileBalance('set'));

$('pm-edit-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const id = state.activeProfileId;
  if (!id) return;
  try {
    await adminApi('/api/admin/players/update', {
      method: 'POST',
      body: JSON.stringify({
        accountNumber: id,
        username: $('pm-username').value.trim(),
        newPassword: $('pm-password').value.trim(),
        email: $('pm-email').value.trim(),
        phone: $('pm-phone').value.trim(),
        country: $('pm-country').value.trim() || 'EG',
        currency: $('pm-currency').value.trim() || 'EGP',
        banned: $('pm-banned').checked,
      }),
    });
    $('pm-password').value = '';
    await syncAdminState();
    showToast('تم حفظ بيانات اللاعب وتشفيرها في السيرفر');
  } catch (err) {
    showToast(err.message || 'تعذر حفظ بيانات اللاعب', 'err');
  }
});

$('pm-delete-btn').addEventListener('click', async () => {
  const id = state.activeProfileId;
  if (!id) return;
  if ($('pm-delete-btn').dataset.confirm !== 'yes') {
    $('pm-delete-btn').dataset.confirm = 'yes';
    $('pm-delete-btn').textContent = 'اضغط مرة أخرى لتأكيد الحذف';
    setTimeout(() => {
      if ($('pm-delete-btn')) {
        $('pm-delete-btn').dataset.confirm = '';
        $('pm-delete-btn').textContent = 'حذف اللاعب';
      }
    }, 3000);
    return;
  }
  try {
    await adminApi('/api/admin/players/delete', {
      method: 'POST',
      body: JSON.stringify({ accountNumber: id }),
    });
    closeProfileModal();
    await syncAdminState();
    showToast('تم حذف حساب اللاعب');
  } catch (err) {
    showToast(err.message || 'تعذر حذف اللاعب', 'err');
  }
});

// Create New Player Modal
$('open-create-player-btn').addEventListener('click', () => {
  $('create-player-modal').classList.remove('hidden');
});
$('cp-close').addEventListener('click', () => {
  $('create-player-modal').classList.add('hidden');
});

$('create-player-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const res = await adminApi('/api/admin/players/create', {
      method: 'POST',
      body: JSON.stringify({
        accountNumber: $('cp-id').value.trim(),
        username: $('cp-username').value.trim(),
        phone: $('cp-phone').value.trim(),
        password: $('cp-password').value.trim() || '123456',
        balance: Math.max(0, parseFloat($('cp-balance').value) || 0),
      }),
    });
    $('create-player-form').reset();
    $('cp-balance').value = '0';
    $('create-player-modal').classList.add('hidden');
    await syncAdminState();
    showToast(`تم إنشاء الحساب ${res.player?.account_number} بنجاح`);
  } catch (err) {
    showToast(err.message || 'تعذر إنشاء الحساب', 'err');
  }
});

// Deposits Management
document.querySelectorAll('#dep-filters .chip').forEach((chip) => {
  chip.addEventListener('click', () => {
    document.querySelectorAll('#dep-filters .chip').forEach((c) => c.classList.remove('active'));
    chip.classList.add('active');
    state.depFilter = chip.dataset.filter;
    renderDeposits();
  });
});

function renderDeposits() {
  const container = $('deposits-list');
  let list = Object.values(state.deposits).sort((a, b) =>
    String(b.created_at || '').localeCompare(String(a.created_at || ''))
  );
  if (state.depFilter !== 'all') {
    list = list.filter((d) => d.status === state.depFilter);
  }
  if (list.length === 0) {
    container.innerHTML = '<div class="muted">لا توجد طلبات إيداع</div>';
    return;
  }

  container.innerHTML = list
    .map(
      (d) => `
      <div class="req-card">
        <div class="req-top">
          <span class="req-amount tabular-nums">${fmtMoney(d.amount)} ج.م</span>
          <span class="status-pill ${
            d.status === 'approved' ? 'ok' : d.status === 'rejected' ? 'bad' : 'pending'
          }">
            ${d.status === 'pending' ? 'قيد المراجعة' : d.status === 'approved' ? 'مقبول' : 'مرفوض'}
          </span>
        </div>
        <div class="req-meta">
          <span>اللاعب: <b>${escapeHtml(d.username || '-')}</b> (<span class="mono" dir="ltr">${escapeHtml(
            d.account_number || '-'
          )}</span>)</span>
          <span>الوسيلة: ${escapeHtml(d.methodLabel)} | من محفظة: <b dir="ltr">${escapeHtml(
        d.sender_wallet
      )}</b></span>
        </div>
        ${
          /^data:image\/(png|jpe?g|webp);base64,[A-Za-z0-9+/=]+$/.test(String(d.proofPreview || ''))
            ? `<img src="${escapeHtml(d.proofPreview)}" alt="إثبات التحويل" class="proof-thumb" data-proof-src="${escapeHtml(d.proofPreview)}" />`
            : ''
        }
        ${
          d.status === 'pending'
            ? `<div class="btn-row">
                <button type="button" class="btn btn-success btn-sm" data-dep-approve="${escapeHtml(
                  d.id
                )}">قبول وإضافة الرصيد</button>
                <button type="button" class="btn btn-danger btn-sm" data-dep-reject="${escapeHtml(
                  d.id
                )}">رفض</button>
              </div>`
            : ''
        }
      </div>
    `
    )
    .join('');

  container.querySelectorAll('[data-proof-src]').forEach((img) => {
    img.addEventListener('click', () => {
      $('proof-full-img').src = img.dataset.proofSrc;
      $('proof-modal').classList.remove('hidden');
    });
  });

  container.querySelectorAll('[data-dep-approve]').forEach((btn) => {
    btn.addEventListener('click', () => reviewDeposit(btn.dataset.depApprove, 'approved', btn));
  });
  container.querySelectorAll('[data-dep-reject]').forEach((btn) => {
    btn.addEventListener('click', () => reviewDeposit(btn.dataset.depReject, 'rejected', btn));
  });
}

$('proof-close').addEventListener('click', () => $('proof-modal').classList.add('hidden'));

async function reviewDeposit(depId, status, triggerBtn) {
  if (triggerBtn) triggerBtn.disabled = true;
  try {
    await adminApi('/api/admin/deposits/review', {
      method: 'POST',
      body: JSON.stringify({ depId, status }),
    });
    await syncAdminState();
    showToast(status === 'approved' ? 'تم قبول الإيداع وإضافة الرصيد للاعب' : 'تم رفض طلب الإيداع');
  } catch (err) {
    showToast(err.message || 'تعذر تحديث طلب الإيداع', 'err');
  } finally {
    if (triggerBtn) triggerBtn.disabled = false;
  }
}

// Withdrawals Management
document.querySelectorAll('#wd-filters .chip').forEach((chip) => {
  chip.addEventListener('click', () => {
    document.querySelectorAll('#wd-filters .chip').forEach((c) => c.classList.remove('active'));
    chip.classList.add('active');
    state.wdFilter = chip.dataset.filter;
    renderWithdrawals();
  });
});

function renderWithdrawals() {
  const container = $('withdrawals-list');
  let list = Object.values(state.withdrawals).sort((a, b) =>
    String(b.created_at || '').localeCompare(String(a.created_at || ''))
  );
  if (state.wdFilter !== 'all') {
    list = list.filter((w) => w.status === state.wdFilter);
  }
  if (list.length === 0) {
    container.innerHTML = '<div class="muted">لا توجد طلبات سحب</div>';
    return;
  }

  container.innerHTML = list
    .map(
      (w) => `
      <div class="req-card">
        <div class="req-top">
          <span class="req-amount tabular-nums">${fmtMoney(w.amount)} ج.م</span>
          <span class="status-pill ${
            w.status === 'approved' ? 'ok' : w.status === 'rejected' ? 'bad' : 'pending'
          }">
            ${w.status === 'pending' ? 'قيد المراجعة' : w.status === 'approved' ? 'تم التحويل' : 'مرفوض'}
          </span>
        </div>
        <div class="req-meta">
          <span>اللاعب: <b>${escapeHtml(w.username || '-')}</b> (<span class="mono" dir="ltr">${escapeHtml(
            w.account_number || '-'
          )}</span>)</span>
          <span>الوسيلة: ${escapeHtml(w.methodLabel)} | إلى محفظة: <b dir="ltr">${escapeHtml(
        w.wallet_number
      )}</b></span>
        </div>
        ${
          w.status === 'pending'
            ? `<div class="btn-row">
                <button type="button" class="btn btn-success btn-sm" data-wd-approve="${escapeHtml(
                  w.id
                )}">تأكيد التحويل</button>
                <button type="button" class="btn btn-danger btn-sm" data-wd-reject="${escapeHtml(
                  w.id
                )}">رفض وإرجاع الرصيد</button>
              </div>`
            : ''
        }
      </div>
    `
    )
    .join('');

  container.querySelectorAll('[data-wd-approve]').forEach((btn) => {
    btn.addEventListener('click', () => reviewWithdrawal(btn.dataset.wdApprove, 'approved'));
  });
  container.querySelectorAll('[data-wd-reject]').forEach((btn) => {
    btn.addEventListener('click', () => reviewWithdrawal(btn.dataset.wdReject, 'rejected'));
  });
}

async function reviewWithdrawal(wdId, status) {
  try {
    await adminApi('/api/admin/withdrawals/review', {
      method: 'POST',
      body: JSON.stringify({ wdId, status }),
    });
    await syncAdminState();
    showToast(status === 'approved' ? 'تم تأكيد تحويل السحب' : 'تم رفض السحب وإرجاع الرصيد للاعب');
  } catch (err) {
    showToast(err.message || 'تعذر تحديث طلب السحب', 'err');
  }
}

// Settings Sync
function syncSettingsInputs() {
  const s = state.settings;
  if (document.activeElement !== $('q-min-deposit')) {
    $('q-min-deposit').value = s.minDeposit;
  }
  if (document.activeElement !== $('s-platform-name')) $('s-platform-name').value = s.platformName || '1XBET';
  if (document.activeElement !== $('s-min-deposit')) $('s-min-deposit').value = s.minDeposit;
  if (document.activeElement !== $('s-max-deposit')) $('s-max-deposit').value = s.maxDeposit;
  if (document.activeElement !== $('s-min-bet')) $('s-min-bet').value = s.minBet;
  if (document.activeElement !== $('s-max-bet')) $('s-max-bet').value = s.maxBet;
  if (document.activeElement !== $('s-min-withdraw-dep')) {
    $('s-min-withdraw-dep').value = s.minDepositForWithdraw;
  }
  if (document.activeElement !== $('s-crash-next')) $('s-crash-next').value = s.crashNextPoint ?? '';
  if (document.activeElement !== $('s-apple-mode')) $('s-apple-mode').value = s.appleRigMode || 'fair';
  if (document.activeElement !== $('s-announcement')) $('s-announcement').value = s.announcement || '';
  if (document.activeElement !== $('s-predictions')) $('s-predictions').checked = !!s.showPredictions;
  if (document.activeElement !== $('s-maintenance')) $('s-maintenance').checked = !!s.maintenanceMode;
}

$('quick-settings-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const minDeposit = Math.max(1, Number($('q-min-deposit').value) || 350);
  try {
    await adminApi('/api/admin/settings', {
      method: 'POST',
      body: JSON.stringify({ minDeposit }),
    });
    await syncAdminState();
    showToast(`تم تغيير الحد الأدنى للإيداع إلى ${minDeposit} ج.م وتطبيقه فوراً`);
  } catch (err) {
    showToast(err.message || 'تعذر حفظ الإعدادات', 'err');
  }
});

$('full-settings-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const minDeposit = Math.max(1, Number($('s-min-deposit').value) || 350);
  const platformName =
    $('s-platform-name').value.trim() || state.settings.platformName || '1XBET';
  const crashVal = parseFloat($('s-crash-next').value);
  const patch = {
    platformName,
    minDeposit,
    maxDeposit: Math.max(100, Number($('s-max-deposit').value) || 30000),
    minBet: Math.max(1, Number($('s-min-bet').value) || 10),
    maxBet: Math.max(10, Number($('s-max-bet').value) || 5000),
    minDepositForWithdraw: Math.max(0, Number($('s-min-withdraw-dep').value) || 350),
    crashNextPoint: crashVal && crashVal >= 1 ? crashVal : null,
    appleRigMode: $('s-apple-mode').value,
    announcement: $('s-announcement').value.trim(),
    showPredictions: $('s-predictions').checked,
    maintenanceMode: $('s-maintenance').checked,
  };
  try {
    await adminApi('/api/admin/settings', {
      method: 'POST',
      body: JSON.stringify(patch),
    });
    await syncAdminState();
    showToast('تم حفظ كافة الإعدادات وتطبيقها على المنصة');
  } catch (err) {
    showToast(err.message || 'تعذر حفظ الإعدادات', 'err');
  }
});

// Wallets Display (Read-Only — Numbers Locked in Platform)
function renderWallets() {
  const container = $('wallets-list');
  const list = DEFAULT_METHODS.map((def) => {
    const remote = state.paymentMethods[def.id] || {};
    return {
      ...def,
      ...remote,
      wallet_value: FIXED_WALLET_VALUES[def.key] || def.wallet_value,
    };
  });
  container.innerHTML = list
    .map(
      (m) => `
      <div class="wallet-card">
        <div class="req-top">
          <strong>${escapeHtml(m.label)}</strong>
          <span class="status-pill ok">ثابت ومقفل</span>
        </div>
        <div class="field">
          <span>رقم المحفظة / الحساب الثابت</span>
          <div class="mono" style="padding:10px 12px;border-radius:10px;background:rgba(15,23,42,0.55);border:1px solid rgba(148,163,184,0.2);font-weight:800;color:#4ade80;" dir="ltr">
            ${escapeHtml(m.wallet_value)}
          </div>
        </div>
        <div class="field-row">
          <div class="field">
            <span>أقل إيداع</span>
            <div class="mono" style="padding:8px 10px;border-radius:8px;background:rgba(15,23,42,0.4);" dir="ltr">
              ${Number(state.settings.minDeposit) || 350} ج.م
            </div>
          </div>
          <div class="field">
            <span>أقل سحب</span>
            <div class="mono" style="padding:8px 10px;border-radius:8px;background:rgba(15,23,42,0.4);" dir="ltr">
              ${Number(m.min_withdraw) || 50} ج.م
            </div>
          </div>
        </div>
      </div>
    `
    )
    .join('');
}

// Notifications & Logs
$('notif-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const target = $('n-target').value.trim();
  const title = $('n-title').value.trim();
  const body = $('n-body').value.trim();
  const kind = $('n-kind').value;
  if (!title) return;
  try {
    await adminApi('/api/admin/notifications/send', {
      method: 'POST',
      body: JSON.stringify({ target, title, body, kind }),
    });
    $('notif-form').reset();
    await syncAdminState();
    showToast(target ? `تم إرسال الإشعار للحساب ${target}` : 'تم إرسال إشعار عام لجميع اللاعبين');
  } catch (err) {
    showToast(err.message || 'تعذر إرسال الإشعار', 'err');
  }
});

function renderTxLogs() {
  const container = $('tx-log-list');
  const list = Object.values(state.transactions)
    .sort((a, b) => String(b.created_at || '').localeCompare(String(a.created_at || '')))
    .slice(0, 40);
  if (list.length === 0) {
    container.innerHTML = '<div class="muted">لا توجد عمليات مسجلة بعد</div>';
    return;
  }
  container.innerHTML = list
    .map(
      (tx) => `
      <div class="tx-item">
        <div>
          <strong>${escapeHtml(tx.title)}</strong>
          <div class="muted mono">${new Date(tx.created_at).toLocaleString('ar-EG')}</div>
        </div>
        <span class="mono tabular-nums" style="font-weight:800;">${fmtMoney(tx.amount)}</span>
      </div>
    `
    )
    .join('');
}
