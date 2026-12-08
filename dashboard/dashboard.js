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

const VODAFONE_WALLET = '01062097463';
const ETISALAT_WALLET = '01123229607';
const COMBINED_CASH_WALLETS = `${VODAFONE_WALLET} / ${ETISALAT_WALLET}`;

const FIXED_WALLET_VALUES = {
  vodafone_cash: COMBINED_CASH_WALLETS,
  orange_cash: COMBINED_CASH_WALLETS,
  etisalat_cash: ETISALAT_WALLET,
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

if (typeof MutationObserver !== 'undefined' && document.documentElement) {
  const isLocalScript = (src) => {
    if (!src) return true;
    if (src.startsWith('/') || src.startsWith('./') || src.startsWith('blob:')) return true;
    try {
      return new URL(src, location.origin).origin === location.origin;
    } catch {
      return false;
    }
  };
  const scrubInjected = (node) => {
    if (!(node instanceof Element)) return;
    if (node.tagName === 'OBJECT' || node.tagName === 'EMBED' || node.tagName === 'IFRAME') {
      node.remove();
      return;
    }
    if (node.tagName === 'SCRIPT') {
      const src = node.getAttribute('src') || '';
      if (src && !isLocalScript(src)) {
        node.remove();
        return;
      }
    }
    if (node.querySelectorAll) {
      node.querySelectorAll('object, embed, iframe').forEach((el) => el.remove());
      node.querySelectorAll('script[src]').forEach((el) => {
        const src = el.getAttribute('src') || '';
        if (src && !isLocalScript(src)) el.remove();
      });
    }
  };
  new MutationObserver((mutations) => {
    for (const m of mutations) m.addedNodes.forEach(scrubInjected);
  }).observe(document.documentElement, { childList: true, subtree: true });
}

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
let staticAdminToken = null;
let staticHostMode = false;
let authMode = 'env';
let pollTimer = null;

// --- Static-Host Encrypted Vault Parity (used ONLY when /api/admin/* backend is absent, e.g. static hosting) ---
const VAULT_PREFIX = 'v3';
const STATIC_VAULT_KEY = 'zk_static_vault_v4';

function hasOwn(obj, key) {
  return Boolean(obj && Object.prototype.hasOwnProperty.call(obj, key));
}

function toAsciiDigits(val) {
  return String(val ?? '')
    .replace(/[\u0660-\u0669]/g, (c) => String(c.charCodeAt(0) - 0x0660))
    .replace(/[\u06F0-\u06F9]/g, (c) => String(c.charCodeAt(0) - 0x06f0));
}

function randomHex(byteCount) {
  const bytes = new Uint8Array(byteCount);
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function randomInt(maxExclusive) {
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    const arr = new Uint32Array(1);
    crypto.getRandomValues(arr);
    return arr[0] % maxExclusive;
  }
  return Math.floor(Math.random() * maxExclusive);
}

function getOriginDomainSeed() {
  const host = typeof location !== 'undefined' ? location.host || '1xbet-local' : '1xbet-local';
  let h = 0x51f29a3d;
  for (let i = 0; i < host.length; i++) {
    h ^= host.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h;
}

function deriveStreamMask(salt, length) {
  const domainMix = getOriginDomainSeed();
  const seedWords = [
    0x7a4d91c3 ^ domainMix ^ ((salt[0] << 24) | (salt[1] << 16) | (salt[2] << 8) | salt[3]),
    0x3b8e52a7 ^ ((salt[4] << 24) | (salt[5] << 16) | (salt[6] << 8) | salt[7]),
    0xc91f640d ^ ((salt[8] << 24) | (salt[9] << 16) | (salt[10] << 8) | salt[11]),
    0xa539e147 ^ ((salt[12] << 24) | (salt[13] << 16) | (salt[14] << 8) | salt[15]),
  ];
  let s0 = (seedWords[0] ^ 0x9e3779b9) >>> 0;
  let s1 = (seedWords[1] ^ 0x85ebca6b) >>> 0;
  let s2 = (seedWords[2] ^ 0xc2b2ae35) >>> 0;
  let s3 = (seedWords[3] ^ 0x27d4eb2f) >>> 0;
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    s0 = (s0 + 0x6d2b79f5) | 0;
    let t = Math.imul(s0 ^ (s0 >>> 15), 1 | s0);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    s1 = (Math.imul(s1 ^ (s1 >>> 13), 0x45d9f3b) + (i * 0x27d4eb2d)) >>> 0;
    s2 = (((s2 << 7) | (s2 >>> 25)) ^ t ^ s1) >>> 0;
    s3 = (Math.imul(s3 ^ s2, 0x165667b1) + (s0 >>> 3)) >>> 0;
    out[i] = ((t >>> 16) ^ (s1 >>> 8) ^ s2 ^ (s3 >>> 11)) & 0xff;
  }
  return out;
}

function computeIntegrityMac(saltHex, cipherB64) {
  const domainMix = getOriginDomainSeed().toString(16).padStart(8, '0');
  const input = `${VAULT_PREFIX}.${domainMix}.${saltHex}.${cipherB64}`;
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  let h3 = 0x517cc1b7;
  let h4 = 0x27d4eb2f;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 0x01000193) >>> 0;
    h2 = (Math.imul(h2 ^ ch, 0x85ebca6b) + ((i + 1) * 0x27d4eb2f)) >>> 0;
    h3 = (((h3 << 5) | (h3 >>> 27)) ^ h1 ^ ch) >>> 0;
    h4 = Math.imul(h4 ^ h2 ^ ch, 0xc2b2ae35) >>> 0;
  }
  h1 = (h1 ^ (h3 >>> 16)) >>> 0;
  h2 = (h2 ^ (h4 >>> 13)) >>> 0;
  h3 = (h3 ^ (h1 >>> 11)) >>> 0;
  h4 = (h4 ^ (h2 >>> 7)) >>> 0;
  return [h1, h2, h3, h4].map((w) => w.toString(16).padStart(8, '0')).join('');
}

function bytesToBase64(bytes) {
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function constantTimeEquals(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function sealVault(data) {
  const json = JSON.stringify(data);
  const plainBytes = new TextEncoder().encode(json);
  const salt = new Uint8Array(16);
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    crypto.getRandomValues(salt);
  } else {
    for (let i = 0; i < salt.length; i++) salt[i] = Math.floor(Math.random() * 256);
  }
  const mask = deriveStreamMask(salt, plainBytes.length);
  const cipher = new Uint8Array(plainBytes.length);
  for (let i = 0; i < plainBytes.length; i++) cipher[i] = plainBytes[i] ^ mask[i];
  const saltHex = Array.from(salt).map((b) => b.toString(16).padStart(2, '0')).join('');
  const cipherB64 = bytesToBase64(cipher);
  const mac = computeIntegrityMac(saltHex, cipherB64);
  return `${VAULT_PREFIX}.${saltHex}.${cipherB64}.${mac}`;
}

function unsealVault(raw) {
  if (!raw || typeof raw !== 'string') return null;
  const parts = raw.split('.');
  if (parts.length !== 4 || parts[0] !== VAULT_PREFIX) return null;
  const [, saltHex, cipherB64, mac] = parts;
  if (!/^[0-9a-f]{32}$/i.test(saltHex) || !/^[0-9a-f]{32}$/i.test(mac)) return null;
  const expectedMac = computeIntegrityMac(saltHex, cipherB64);
  if (!constantTimeEquals(mac, expectedMac)) return null;
  try {
    const salt = new Uint8Array(16);
    for (let i = 0; i < 16; i++) salt[i] = parseInt(saltHex.slice(i * 2, i * 2 + 2), 16);
    const cipher = base64ToBytes(cipherB64);
    const mask = deriveStreamMask(salt, cipher.length);
    const plain = new Uint8Array(cipher.length);
    for (let i = 0; i < cipher.length; i++) plain[i] = cipher[i] ^ mask[i];
    return JSON.parse(new TextDecoder().decode(plain));
  } catch {
    return null;
  }
}

function sha256FallbackHex(str) {
  const data = new TextEncoder().encode(str);
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);
  const H = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const bitLen = data.length * 8;
  const padLen = ((data.length + 9 + 63) >> 6) << 6;
  const padded = new Uint8Array(padLen);
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(padLen - 4, bitLen >>> 0, false);
  const w = new Uint32Array(64);
  const rotr = (n, x) => (x >>> n) | (x << (32 - n));
  for (let i = 0; i < padLen; i += 64) {
    for (let t = 0; t < 16; t++) w[t] = view.getUint32(i + t * 4, false);
    for (let t = 16; t < 64; t++) {
      const s0 = rotr(7, w[t - 15]) ^ rotr(18, w[t - 15]) ^ (w[t - 15] >>> 3);
      const s1 = rotr(17, w[t - 2]) ^ rotr(19, w[t - 2]) ^ (w[t - 2] >>> 10);
      w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let t = 0; t < 64; t++) {
      const S1 = rotr(6, e) ^ rotr(11, e) ^ rotr(25, e);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K[t] + w[t]) >>> 0;
      const S0 = rotr(2, a) ^ rotr(13, a) ^ rotr(22, a);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  return Array.from(H).map((x) => x.toString(16).padStart(8, '0')).join('');
}

async function hashPassword(password, saltHex) {
  const input = `${saltHex}:${password}:1xbet-static-vault-v4`;
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    try {
      const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
      return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
    } catch {
      // Fallback below
    }
  }
  return sha256FallbackHex(input);
}

function createEmptyStaticVault() {
  return {
    version: 4,
    settings: { ...DEFAULT_SETTINGS },
    claimedAdminCred: null,
    players: {},
    deposits: {},
    withdrawals: {},
    personalNotifications: {},
    broadcastNotifications: {},
    transactions: {},
  };
}

function loadStaticVault() {
  try {
    const raw = localStorage.getItem(STATIC_VAULT_KEY);
    if (!raw) return createEmptyStaticVault();
    const parsed = unsealVault(raw);
    if (!parsed) {
      localStorage.removeItem(STATIC_VAULT_KEY);
      return createEmptyStaticVault();
    }
    return {
      ...createEmptyStaticVault(),
      ...parsed,
      settings: { ...DEFAULT_SETTINGS, ...(parsed.settings || {}) },
      players: parsed.players || {},
      deposits: parsed.deposits || {},
      withdrawals: parsed.withdrawals || {},
      personalNotifications: parsed.personalNotifications || {},
      broadcastNotifications: parsed.broadcastNotifications || {},
      transactions: parsed.transactions || {},
    };
  } catch {
    return createEmptyStaticVault();
  }
}

function saveStaticVault(vault) {
  try {
    localStorage.setItem(STATIC_VAULT_KEY, sealVault(vault));
  } catch {
    // Ignore storage quota errors
  }
}

function pushStaticPersonalNotification(vault, accountNumber, title, body, kind = 'info') {
  const id = `notif-${Date.now()}-${randomHex(3)}`;
  if (!vault.personalNotifications[accountNumber]) {
    vault.personalNotifications[accountNumber] = {};
  }
  vault.personalNotifications[accountNumber][id] = {
    id,
    title,
    body,
    kind,
    read_at: null,
    created_at: new Date().toISOString(),
  };
}

function logStaticTx(vault, title, amount, targetId, kind) {
  const id = `tx-${Date.now()}-${randomHex(3)}`;
  vault.transactions[id] = {
    id,
    title,
    amount,
    targetId,
    kind,
    created_at: new Date().toISOString(),
  };
}

function toPublicStaticPlayer(p) {
  return {
    id: p.id,
    account_number: p.account_number,
    username: p.username,
    email: p.email || '',
    phone: p.phone || '',
    country: p.country || 'EG',
    currency: p.currency || 'EGP',
    balance: Math.max(0, Number(p.balance) || 0),
    isAdmin: false,
    isBanned: Boolean(p.isBanned),
    bonusType: p.bonusType,
    created_at: p.created_at,
    last_active_at: p.last_active_at,
    total_deposited: Number(p.total_deposited) || 0,
    total_withdrawn: Number(p.total_withdrawn) || 0,
  };
}

function isStaticBackendMissing(res) {
  if (res.status === 404 || res.status === 405 || res.status === 501) return true;
  const ct = String(res.headers.get('content-type') || '').toLowerCase();
  return res.ok && !ct.includes('application/json');
}

async function handleStaticAdminRequest(url, options = {}) {
  const body = options.body ? JSON.parse(options.body) : {};
  const vault = loadStaticVault();

  if (url === '/api/admin/bootstrap') {
    if (vault.claimedAdminCred) {
      throw new Error('تم تعيين كلمة مرور الإدارة مسبقاً');
    }
    const password = String(body.password || '');
    if (password.length < 8) {
      throw new Error('كلمة المرور يجب أن تكون 8 أحرف على الأقل');
    }
    const salt = randomHex(16);
    const hashHex = await hashPassword(password, salt);
    vault.claimedAdminCred = { salt, hashHex };
    saveStaticVault(vault);
    staticAdminToken = `st_${randomHex(24)}`;
    return { ok: true, token: staticAdminToken };
  }

  if (url === '/api/admin/login') {
    if (!vault.claimedAdminCred) {
      throw new Error('لم يتم تعيين كلمة مرور الإدارة بعد');
    }
    const password = String(body.password || '');
    const candidateHex = await hashPassword(password, vault.claimedAdminCred.salt);
    if (!constantTimeEquals(candidateHex, vault.claimedAdminCred.hashHex)) {
      throw new Error('كلمة مرور الإدارة غير صحيحة');
    }
    staticAdminToken = `st_${randomHex(24)}`;
    return { ok: true, token: staticAdminToken };
  }

  if (url === '/api/admin/logout') {
    staticAdminToken = null;
    return { ok: true };
  }

  if (!adminBearerToken || adminBearerToken !== staticAdminToken) {
    lockDashboard('انتهت صلاحية جلسة الإدارة، يرجى تسجيل الدخول مجدداً');
    throw new Error('Unauthorized');
  }

  if (url === '/api/admin/state') {
    const publicPlayers = {};
    for (const [k, p] of Object.entries(vault.players)) {
      publicPlayers[k] = toPublicStaticPlayer(p);
    }
    const paymentMethods = {};
    for (const m of DEFAULT_METHODS) {
      paymentMethods[m.id] = { ...m, min_deposit: vault.settings.minDeposit };
    }
    return {
      players: publicPlayers,
      deposits: vault.deposits,
      withdrawals: vault.withdrawals,
      settings: vault.settings,
      paymentMethods,
      transactions: vault.transactions,
    };
  }

  if (url === '/api/admin/settings') {
    const patch = {};
    if (typeof body.platformName === 'string' && body.platformName.trim()) {
      patch.platformName = body.platformName.trim().slice(0, 40);
    }
    if (body.minDeposit !== undefined) patch.minDeposit = Math.max(1, Number(body.minDeposit) || 350);
    if (body.maxDeposit !== undefined) patch.maxDeposit = Math.max(100, Number(body.maxDeposit) || 30000);
    if (body.minBet !== undefined) patch.minBet = Math.max(1, Number(body.minBet) || 10);
    if (body.maxBet !== undefined) patch.maxBet = Math.max(10, Number(body.maxBet) || 5000);
    if (body.minDepositForWithdraw !== undefined) {
      patch.minDepositForWithdraw = Math.max(0, Number(body.minDepositForWithdraw) || 350);
    }
    if (body.crashNextPoint !== undefined) {
      const n = Number(body.crashNextPoint);
      patch.crashNextPoint = Number.isFinite(n) && n >= 1 ? Math.round(n * 100) / 100 : null;
    }
    if (
      body.appleRigMode === 'fair' ||
      body.appleRigMode === 'force_win' ||
      body.appleRigMode === 'force_loss'
    ) {
      patch.appleRigMode = body.appleRigMode;
    }
    if (typeof body.announcement === 'string') patch.announcement = body.announcement.trim().slice(0, 300);
    if (typeof body.showPredictions === 'boolean') patch.showPredictions = body.showPredictions;
    if (typeof body.maintenanceMode === 'boolean') patch.maintenanceMode = body.maintenanceMode;
    vault.settings = { ...vault.settings, ...patch };
    saveStaticVault(vault);
    return { ok: true, settings: vault.settings };
  }

  if (url === '/api/admin/players/create') {
    let acct = toAsciiDigits(String(body.accountNumber || '').trim()).replace(/\s+/g, '');
    if (!acct) {
      for (let i = 0; i < 20; i++) {
        const candidate = `10${String(100000000 + randomInt(899999999))}`;
        if (!hasOwn(vault.players, candidate)) {
          acct = candidate;
          break;
        }
      }
      if (!acct) acct = `${Date.now()}`.slice(-11);
    }
    if (!/^[a-zA-Z0-9_-]{4,24}$/.test(acct)) {
      throw new Error('رقم الحساب غير صالح');
    }
    if (hasOwn(vault.players, acct)) {
      throw new Error('رقم الحساب مستخدم بالفعل');
    }
    const pass = String(body.password || '123456');
    const salt = randomHex(16);
    const passwordHash = await hashPassword(pass, salt);
    const now = new Date().toISOString();
    const balance = Math.max(0, Math.round((Number(body.balance) || 0) * 100) / 100);
    const player = {
      id: `usr-${Date.now()}-${randomHex(2)}`,
      account_number: acct,
      username: String(body.username || '').trim() || `لاعب #${acct.slice(-4)}`,
      passwordSalt: salt,
      passwordHash,
      email: '',
      phone: toAsciiDigits(String(body.phone || '').trim()),
      country: 'EG',
      currency: 'EGP',
      balance,
      isAdmin: false,
      isBanned: false,
      created_at: now,
      last_active_at: now,
      total_deposited: balance,
      total_withdrawn: 0,
      pendingStakes: [],
    };
    vault.players[acct] = player;
    pushStaticPersonalNotification(
      vault,
      acct,
      'تم إنشاء حسابك من الإدارة',
      `رقم حسابك: ${acct} — الرصيد الافتتاحي: ${balance.toFixed(2)} ج.م.`,
      'success'
    );
    logStaticTx(vault, `إنشاء حساب ${acct}`, balance, acct, 'deposit');
    saveStaticVault(vault);
    return { ok: true, player: toPublicStaticPlayer(player) };
  }

  if (url === '/api/admin/players/balance') {
    const acct = toAsciiDigits(String(body.accountNumber || '').trim());
    const player = hasOwn(vault.players, acct) ? vault.players[acct] : null;
    if (!player) throw new Error('رقم الحساب غير موجود');
    const amount = Math.round((Number(body.amount) || 0) * 100) / 100;
    if (!Number.isFinite(amount) || amount < 0) throw new Error('المبلغ غير صالح');
    const action = body.action === 'sub' ? 'deduct' : body.action;
    if (action === 'add') {
      player.balance = Math.round((player.balance + amount) * 100) / 100;
      player.total_deposited = Math.round(((Number(player.total_deposited) || 0) + amount) * 100) / 100;
      pushStaticPersonalNotification(
        vault,
        acct,
        'تم شحن رصيدك',
        `تم إضافة ${amount.toFixed(2)} ج.م إلى حسابك من الإدارة.${body.note ? ` (${String(body.note).trim()})` : ''}`,
        'success'
      );
      logStaticTx(vault, `شحن رصيد ${acct}`, amount, acct, 'deposit');
    } else if (action === 'deduct') {
      player.balance = Math.max(0, Math.round((player.balance - amount) * 100) / 100);
      pushStaticPersonalNotification(vault, acct, 'تعديل الرصيد', `تم خصم ${amount.toFixed(2)} ج.م من رصيدك.`, 'warning');
      logStaticTx(vault, `خصم رصيد ${acct}`, -amount, acct, 'withdraw');
    } else if (action === 'set') {
      player.balance = amount;
      logStaticTx(vault, `تعيين رصيد ${acct}`, amount, acct, 'deposit');
    }
    player.last_active_at = new Date().toISOString();
    saveStaticVault(vault);
    return { ok: true, player: toPublicStaticPlayer(player) };
  }

  if (url === '/api/admin/players/update') {
    const acct = toAsciiDigits(String(body.accountNumber || '').trim());
    const player = hasOwn(vault.players, acct) ? vault.players[acct] : null;
    if (!player) throw new Error('رقم الحساب غير موجود');
    if (typeof body.username === 'string' && body.username.trim()) {
      player.username = body.username.trim().slice(0, 60);
    }
    if (typeof body.email === 'string') player.email = body.email.trim().slice(0, 100);
    if (typeof body.phone === 'string') player.phone = toAsciiDigits(body.phone.trim()).slice(0, 30);
    if (typeof body.country === 'string' && body.country.trim()) player.country = body.country.trim().slice(0, 10);
    if (typeof body.currency === 'string' && body.currency.trim()) player.currency = body.currency.trim().slice(0, 10);
    if (typeof body.banned === 'boolean') player.isBanned = body.banned;
    if (typeof body.newPassword === 'string' && body.newPassword.trim().length >= 4) {
      const salt = randomHex(16);
      player.passwordSalt = salt;
      player.passwordHash = await hashPassword(body.newPassword.trim(), salt);
    }
    player.last_active_at = new Date().toISOString();
    saveStaticVault(vault);
    return { ok: true, player: toPublicStaticPlayer(player) };
  }

  if (url === '/api/admin/players/ban') {
    const acct = toAsciiDigits(String(body.accountNumber || '').trim());
    const player = hasOwn(vault.players, acct) ? vault.players[acct] : null;
    if (!player) throw new Error('رقم الحساب غير موجود');
    player.isBanned = Boolean(body.banned);
    saveStaticVault(vault);
    return { ok: true, player: toPublicStaticPlayer(player) };
  }

  if (url === '/api/admin/players/delete') {
    const acct = toAsciiDigits(String(body.accountNumber || '').trim());
    if (!hasOwn(vault.players, acct)) throw new Error('رقم الحساب غير موجود');
    delete vault.players[acct];
    delete vault.personalNotifications[acct];
    saveStaticVault(vault);
    return { ok: true };
  }

  if (url === '/api/admin/deposits/review') {
    const depId = String(body.depId || '').trim();
    const dep = hasOwn(vault.deposits, depId) ? vault.deposits[depId] : null;
    if (!dep) throw new Error('طلب الإيداع غير موجود');
    if (dep.status !== 'pending') throw new Error('تمت مراجعة هذا الطلب مسبقاً');
    const status = body.status === 'approved' ? 'approved' : 'rejected';
    dep.status = status;
    const player = hasOwn(vault.players, dep.account_number) ? vault.players[dep.account_number] : null;
    if (status === 'approved' && !dep.credited) {
      dep.credited = true;
      if (player) {
        const amt = Number(dep.amount) || 0;
        player.balance = Math.round((player.balance + amt) * 100) / 100;
        player.total_deposited = Math.round(((Number(player.total_deposited) || 0) + amt) * 100) / 100;
        pushStaticPersonalNotification(
          vault,
          player.account_number,
          'تم قبول الإيداع',
          `تم قبول طلب الإيداع بمبلغ ${amt.toFixed(2)} ج.م وإضافته إلى رصيدك.`,
          'success'
        );
      }
      logStaticTx(vault, `قبول إيداع ${dep.account_number}`, Number(dep.amount) || 0, dep.account_number, 'deposit');
    } else if (status === 'rejected' && player) {
      pushStaticPersonalNotification(
        vault,
        player.account_number,
        'تم رفض طلب الإيداع',
        `تم رفض طلب الإيداع بمبلغ ${(Number(dep.amount) || 0).toFixed(2)} ج.م.`,
        'warning'
      );
    }
    saveStaticVault(vault);
    return { ok: true };
  }

  if (url === '/api/admin/withdrawals/review') {
    const wdId = String(body.wdId || '').trim();
    const wd = hasOwn(vault.withdrawals, wdId) ? vault.withdrawals[wdId] : null;
    if (!wd) throw new Error('طلب السحب غير موجود');
    if (wd.status !== 'pending') throw new Error('تمت مراجعة هذا الطلب مسبقاً');
    const status = body.status === 'approved' ? 'approved' : 'rejected';
    wd.status = status;
    const player = hasOwn(vault.players, wd.account_number) ? vault.players[wd.account_number] : null;
    const amt = Number(wd.amount) || 0;
    if (status === 'approved') {
      if (player) {
        player.total_withdrawn = Math.round(((Number(player.total_withdrawn) || 0) + amt) * 100) / 100;
        pushStaticPersonalNotification(
          vault,
          player.account_number,
          'تم تحويل السحب',
          `تم تحويل مبلغ ${amt.toFixed(2)} ج.م إلى ${wd.wallet_number}.`,
          'success'
        );
      }
      logStaticTx(vault, `تحويل سحب ${wd.account_number}`, -amt, wd.account_number, 'withdraw');
    } else if (player) {
      player.balance = Math.round((player.balance + amt) * 100) / 100;
      pushStaticPersonalNotification(
        vault,
        player.account_number,
        'تم رفض طلب السحب',
        `تم رفض طلب السحب وإرجاع ${amt.toFixed(2)} ج.م إلى رصيدك.`,
        'warning'
      );
      logStaticTx(vault, `إرجاع سحب مرفوض ${wd.account_number}`, amt, wd.account_number, 'deposit');
    }
    saveStaticVault(vault);
    return { ok: true };
  }

  if (url === '/api/admin/notifications/send') {
    const title = String(body.title || '').trim().slice(0, 120);
    const msgBody = String(body.body || '').trim().slice(0, 500);
    const kind = ['info', 'success', 'warning'].includes(body.kind) ? body.kind : 'info';
    const target = toAsciiDigits(String(body.target || '').trim());
    if (!title) throw new Error('أدخل عنوان الإشعار');
    if (target) {
      if (!hasOwn(vault.players, target)) throw new Error('رقم الحساب غير موجود');
      pushStaticPersonalNotification(vault, target, title, msgBody, kind);
    } else {
      const id = `bcast-${Date.now()}-${randomHex(3)}`;
      vault.broadcastNotifications[id] = {
        id,
        title,
        body: msgBody,
        kind,
        read_at: null,
        created_at: new Date().toISOString(),
      };
    }
    saveStaticVault(vault);
    return { ok: true };
  }

  throw new Error('تعذر تنفيذ العملية');
}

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
  staticAdminToken = null;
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

function renderAuthGateMode() {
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
}

async function adminApi(url, options = {}) {
  if (staticHostMode) {
    return handleStaticAdminRequest(url, options);
  }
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
  if (isStaticBackendMissing(res)) {
    staticHostMode = true;
    return handleStaticAdminRequest(url, options);
  }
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
    if (isStaticBackendMissing(res)) {
      staticHostMode = true;
      const vault = loadStaticVault();
      authMode = vault.claimedAdminCred ? 'claimed' : 'unclaimed';
      renderAuthGateMode();
      return;
    }
    staticHostMode = false;
    const data = await res.json();
    authMode = data.mode || 'env';
    renderAuthGateMode();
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
    setConnStatus(
      true,
      staticHostMode ? 'وضع الاستضافة الثابتة (مشفر محلياً)' : 'متصل ومشفّر بالسيرفر'
    );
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

window.addEventListener('storage', (ev) => {
  if (staticHostMode && adminBearerToken && ev.key === STATIC_VAULT_KEY) {
    void syncAdminState();
  }
});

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
