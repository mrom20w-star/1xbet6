// Domain-bound integrity-sealed vault fallback ONLY when deployed as pure static files (without Node.js /api backend)
import {
  FIXED_WALLET_VALUES,
  PAYMENT_METHODS,
} from '../data/platformData';
import {
  AppNotification,
  DepositRequest,
  PaymentMethod,
  PlatformSettings,
  UserProfile,
  WithdrawalRequest,
} from '../types';
import { isSafeImageDataUrl, sealVault, unsealVault } from './secureVault';

export const STATIC_VAULT_KEY = 'zk_static_vault_v4';

export interface StaticPlayerRecord extends UserProfile {
  passwordSalt: string;
  passwordHash: string;
  pendingStakes?: { amount: number; gameId: string; ts: number }[];
}

export interface StaticDepositRecord extends DepositRequest {
  credited?: boolean;
}

export interface StaticVaultState {
  version: 4;
  activeAccountNumber: string | null;
  settings: PlatformSettings;
  claimedAdminCred: { salt: string; hashHex: string } | null;
  players: Record<string, StaticPlayerRecord>;
  deposits: Record<string, StaticDepositRecord>;
  withdrawals: Record<string, WithdrawalRequest>;
  personalNotifications: Record<string, Record<string, AppNotification>>;
  broadcastNotifications: Record<string, AppNotification>;
  transactions: Record<string, { id: string; title: string; amount: number; targetId: string; kind: string; created_at: string }>;
}

const DEFAULT_STATIC_SETTINGS: PlatformSettings = {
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

function createEmptyStaticVault(): StaticVaultState {
  return {
    version: 4,
    activeAccountNumber: null,
    settings: { ...DEFAULT_STATIC_SETTINGS },
    claimedAdminCred: null,
    players: {},
    deposits: {},
    withdrawals: {},
    personalNotifications: {},
    broadcastNotifications: {},
    transactions: {},
  };
}

function toAsciiDigits(val: string): string {
  return val
    .replace(/[\u0660-\u0669]/g, (c) => String(c.charCodeAt(0) - 0x0660))
    .replace(/[\u06F0-\u06F9]/g, (c) => String(c.charCodeAt(0) - 0x06f0));
}

function randomHex(byteCount: number): string {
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

function randomInt(maxExclusive: number): number {
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    const arr = new Uint32Array(1);
    crypto.getRandomValues(arr);
    return arr[0] % maxExclusive;
  }
  return Math.floor(Math.random() * maxExclusive);
}

// Pure-JS SHA-256 fallback for plain HTTP contexts where crypto.subtle is unavailable
function sha256FallbackHex(str: string): string {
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
  const rotr = (n: number, x: number) => (x >>> n) | (x << (32 - n));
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
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0;
    H[1] = (H[1] + b) >>> 0;
    H[2] = (H[2] + c) >>> 0;
    H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0;
    H[5] = (H[5] + f) >>> 0;
    H[6] = (H[6] + g) >>> 0;
    H[7] = (H[7] + h) >>> 0;
  }
  return Array.from(H)
    .map((x) => x.toString(16).padStart(8, '0'))
    .join('');
}

async function hashPassword(password: string, saltHex: string): Promise<string> {
  const input = `${saltHex}:${password}:1xbet-static-vault-v4`;
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    try {
      const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
      return Array.from(new Uint8Array(buf))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    } catch {
      // Fallback below
    }
  }
  return sha256FallbackHex(input);
}

function constantTimeHexEq(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function loadStaticVault(): StaticVaultState {
  try {
    const raw = localStorage.getItem(STATIC_VAULT_KEY);
    if (!raw) return createEmptyStaticVault();
    const parsed = unsealVault<Partial<StaticVaultState>>(raw);
    if (!parsed) {
      localStorage.removeItem(STATIC_VAULT_KEY);
      return createEmptyStaticVault();
    }
    return {
      ...createEmptyStaticVault(),
      ...parsed,
      settings: { ...DEFAULT_STATIC_SETTINGS, ...(parsed.settings ?? {}) },
      players: parsed.players ?? {},
      deposits: parsed.deposits ?? {},
      withdrawals: parsed.withdrawals ?? {},
      personalNotifications: parsed.personalNotifications ?? {},
      broadcastNotifications: parsed.broadcastNotifications ?? {},
      transactions: parsed.transactions ?? {},
    };
  } catch {
    return createEmptyStaticVault();
  }
}

export function saveStaticVault(state: StaticVaultState): void {
  try {
    localStorage.setItem(STATIC_VAULT_KEY, sealVault(state));
  } catch {
    // Ignore quota errors
  }
}

function generateUniqueAccountNumber(vault: StaticVaultState): string {
  for (let i = 0; i < 20; i++) {
    const num = `10${String(100000000 + randomInt(899999999))}`;
    if (!vault.players[num]) return num;
  }
  return `${Date.now()}`.slice(-11);
}

function generateStrongPassword(): string {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789';
  let out = '';
  for (let i = 0; i < 10; i++) {
    out += chars[randomInt(chars.length)];
  }
  return out;
}

function toPublicUser(p: StaticPlayerRecord): UserProfile {
  return {
    id: p.id,
    account_number: p.account_number,
    username: p.username,
    email: p.email,
    phone: p.phone,
    country: p.country,
    currency: p.currency,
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

function pushStaticNotification(
  vault: StaticVaultState,
  accountNumber: string,
  title: string,
  body: string,
  kind: AppNotification['kind'] = 'info'
) {
  const notif: AppNotification = {
    id: `notif-${Date.now()}-${randomHex(3)}`,
    title,
    body,
    kind,
    read_at: null,
    created_at: new Date().toISOString(),
  };
  if (!vault.personalNotifications[accountNumber]) {
    vault.personalNotifications[accountNumber] = {};
  }
  vault.personalNotifications[accountNumber][notif.id] = notif;
}

export function buildStaticSnapshot(vault: StaticVaultState, accountNumber?: string) {
  const player = accountNumber ? vault.players[accountNumber] : undefined;
  const deposits = accountNumber
    ? Object.values(vault.deposits)
        .filter((d) => d.account_number === accountNumber)
        .sort((a, b) => b.created_at.localeCompare(a.created_at))
    : [];
  const withdrawals = accountNumber
    ? Object.values(vault.withdrawals)
        .filter((w) => w.account_number === accountNumber)
        .sort((a, b) => b.created_at.localeCompare(a.created_at))
    : [];
  const personal = accountNumber
    ? Object.values(vault.personalNotifications[accountNumber] || {})
    : [];
  const broadcast = Object.values(vault.broadcastNotifications || {});
  const notifications = [...personal, ...broadcast].sort((a, b) =>
    b.created_at.localeCompare(a.created_at)
  );

  return {
    user: player ? toPublicUser(player) : undefined,
    deposits,
    withdrawals,
    notifications,
    settings: vault.settings,
  };
}

export async function staticOneClickRegister(opts: {
  country: string;
  currency: string;
  bonusType: string;
}) {
  const vault = loadStaticVault();
  const accountNumber = generateUniqueAccountNumber(vault);
  const plainPassword = generateStrongPassword();
  const salt = randomHex(16);
  const passwordHash = await hashPassword(plainPassword, salt);
  const now = new Date().toISOString();

  vault.players[accountNumber] = {
    id: `usr-${Date.now()}-${randomHex(2)}`,
    account_number: accountNumber,
    username: `لاعب #${accountNumber.slice(-4)}`,
    passwordSalt: salt,
    passwordHash,
    country: opts.country || 'EG',
    currency: opts.currency || 'EGP',
    balance: 0,
    isAdmin: false,
    isBanned: false,
    bonusType: opts.bonusType || 'رياضة',
    created_at: now,
    last_active_at: now,
    total_deposited: 0,
    total_withdrawn: 0,
    pendingStakes: [],
  };

  pushStaticNotification(
    vault,
    accountNumber,
    'تم إنشاء حسابك بنجاح',
    `رقم الحساب: ${accountNumber} — رصيدك الحالي 0.00 ج.م. قم بالإيداع (الحد الأدنى ${vault.settings.minDeposit} ج.م) لبدء اللعب.`,
    'info'
  );
  vault.activeAccountNumber = accountNumber;
  saveStaticVault(vault);
  return {
    accountNumber,
    password: plainPassword,
    snapshot: buildStaticSnapshot(vault, accountNumber),
  };
}

export async function staticRegisterEmailOrPhone(opts: {
  mode: 'email' | 'phone';
  username: string;
  emailOrPhone: string;
  password: string;
  country: string;
  currency: string;
}): Promise<{ snapshot?: ReturnType<typeof buildStaticSnapshot>; error?: string }> {
  const vault = loadStaticVault();
  const cleanContact =
    opts.mode === 'phone' ? toAsciiDigits(opts.emailOrPhone).replace(/\D/g, '') : opts.emailOrPhone.trim();
  if (!cleanContact || (opts.mode === 'phone' && cleanContact.length < 8) || opts.password.length < 6) {
    return { error: 'تحقق من البيانات (كلمة المرور 6 أحرف على الأقل)' };
  }

  const lower = cleanContact.toLowerCase();
  const dup = Object.values(vault.players).find(
    (p) =>
      (opts.mode === 'email' && p.email?.toLowerCase() === lower) ||
      (opts.mode === 'phone' && p.phone?.toLowerCase() === lower)
  );
  if (dup) {
    return { error: 'هذا البريد أو رقم الهاتف مسجل مسبقاً' };
  }

  const accountNumber = generateUniqueAccountNumber(vault);
  const salt = randomHex(16);
  const passwordHash = await hashPassword(opts.password, salt);
  const now = new Date().toISOString();

  vault.players[accountNumber] = {
    id: `usr-${Date.now()}-${randomHex(2)}`,
    account_number: accountNumber,
    username: opts.username.trim() || cleanContact,
    passwordSalt: salt,
    passwordHash,
    email: opts.mode === 'email' ? cleanContact : '',
    phone: opts.mode === 'phone' ? cleanContact : '',
    country: opts.country || 'EG',
    currency: opts.currency || 'EGP',
    balance: 0,
    isAdmin: false,
    isBanned: false,
    created_at: now,
    last_active_at: now,
    total_deposited: 0,
    total_withdrawn: 0,
    pendingStakes: [],
  };

  pushStaticNotification(
    vault,
    accountNumber,
    `مرحباً بك في ${vault.settings.platformName || '1XBET'}`,
    `رقم حسابك: ${accountNumber}. رصيدك الحالي 0.00 ج.م — قم بالإيداع (الحد الأدنى ${vault.settings.minDeposit} ج.م) لبدء اللعب.`,
    'info'
  );
  vault.activeAccountNumber = accountNumber;
  saveStaticVault(vault);
  return { snapshot: buildStaticSnapshot(vault, accountNumber) };
}

export async function staticLogin(
  identifierRaw: string,
  password: string
): Promise<{ snapshot?: ReturnType<typeof buildStaticSnapshot>; error?: string }> {
  const vault = loadStaticVault();
  const cleanId = toAsciiDigits(identifierRaw.trim());
  const lower = cleanId.toLowerCase();
  const found =
    (Object.prototype.hasOwnProperty.call(vault.players, cleanId) ? vault.players[cleanId] : undefined) ||
    Object.values(vault.players).find(
      (p) =>
        p.account_number.toLowerCase() === lower ||
        p.email?.toLowerCase() === lower ||
        p.phone?.toLowerCase() === lower ||
        p.username.toLowerCase() === lower
    );

  if (!found) {
    return { error: 'بيانات الدخول أو كلمة المرور غير صحيحة' };
  }
  const candidateHash = await hashPassword(password, found.passwordSalt);
  if (!constantTimeHexEq(candidateHash, found.passwordHash)) {
    return { error: 'بيانات الدخول أو كلمة المرور غير صحيحة' };
  }
  if (found.isBanned) {
    return { error: 'تم تعليق هذا الحساب من لوحة الإدارة' };
  }

  found.last_active_at = new Date().toISOString();
  vault.activeAccountNumber = found.account_number;
  saveStaticVault(vault);
  return { snapshot: buildStaticSnapshot(vault, found.account_number) };
}

export function staticGetActiveSnapshot(): {
  snapshot: ReturnType<typeof buildStaticSnapshot> | null;
  banned?: boolean;
} {
  const vault = loadStaticVault();
  const acct = vault.activeAccountNumber;
  if (!acct || !Object.prototype.hasOwnProperty.call(vault.players, acct)) {
    return { snapshot: null };
  }
  const player = vault.players[acct];
  if (player.isBanned) {
    vault.activeAccountNumber = null;
    saveStaticVault(vault);
    return { snapshot: null, banned: true };
  }
  return { snapshot: buildStaticSnapshot(vault, acct) };
}

export function staticClearActiveAccount(): void {
  const vault = loadStaticVault();
  if (vault.activeAccountNumber !== null) {
    vault.activeAccountNumber = null;
    saveStaticVault(vault);
  }
}

export function staticSubmitDeposit(
  accountNumber: string,
  payload: {
    method: PaymentMethod;
    amount: number;
    senderWallet: string;
    proofName?: string;
    proofPreview?: string;
  }
): { deposit?: DepositRequest; snapshot?: ReturnType<typeof buildStaticSnapshot>; error?: string } {
  const vault = loadStaticVault();
  const player = vault.players[accountNumber];
  if (!player) return { error: 'يرجى تسجيل الدخول للمتابعة' };

  const pending = Object.values(vault.deposits).find(
    (d) => d.account_number === accountNumber && d.status === 'pending'
  );
  if (pending) return { error: 'لديك طلب إيداع قيد المراجعة بالفعل' };

  const allowed = PAYMENT_METHODS.find((m) => m.key === payload.method.key);
  if (!allowed || !allowed.allow_deposit) return { error: 'وسيلة الدفع غير مدعومة' };

  const amount = Math.round((Number(payload.amount) || 0) * 100) / 100;
  if (!Number.isFinite(amount) || amount < vault.settings.minDeposit || amount > vault.settings.maxDeposit) {
    return { error: `المبلغ يجب أن يكون بين ${vault.settings.minDeposit} و ${vault.settings.maxDeposit} ج.م` };
  }

  const wallet = toAsciiDigits(payload.senderWallet.trim());
  if (!/^[0-9]{8,16}$/.test(wallet)) {
    return { error: 'رقم المحفظة المرسل منها غير صالح' };
  }

  const dep: StaticDepositRecord = {
    id: `dep-${Date.now()}-${randomHex(2)}`,
    user_id: player.id,
    account_number: accountNumber,
    username: player.username,
    methodKey: allowed.key,
    methodLabel: allowed.label,
    amount,
    sender_wallet: wallet,
    proofName: payload.proofName,
    proofPreview: isSafeImageDataUrl(payload.proofPreview) ? payload.proofPreview : undefined,
    status: 'pending',
    credited: false,
    created_at: new Date().toISOString(),
  };

  vault.deposits[dep.id] = dep;
  pushStaticNotification(
    vault,
    accountNumber,
    'تم استلام طلب الإيداع',
    `تم تسجيل طلب إيداع بمبلغ ${amount.toFixed(2)} ج.م عبر ${allowed.label}.`,
    'info'
  );
  saveStaticVault(vault);
  return { deposit: dep, snapshot: buildStaticSnapshot(vault, accountNumber) };
}

export function staticSubmitWithdrawal(
  accountNumber: string,
  payload: {
    method: PaymentMethod;
    amount: number;
    walletNumber: string;
  }
): { withdrawal?: WithdrawalRequest; snapshot?: ReturnType<typeof buildStaticSnapshot>; error?: string } {
  const vault = loadStaticVault();
  const player = vault.players[accountNumber];
  if (!player) return { error: 'يرجى تسجيل الدخول للمتابعة' };

  const pending = Object.values(vault.withdrawals).find(
    (w) => w.account_number === accountNumber && w.status === 'pending'
  );
  if (pending) return { error: 'لديك طلب سحب قيد المراجعة بالفعل' };

  const approvedSum = Object.values(vault.deposits)
    .filter((d) => d.account_number === accountNumber && d.status === 'approved')
    .reduce((s, d) => s + (Number(d.amount) || 0), 0);
  const deposited = Math.max(approvedSum, Number(player.total_deposited) || 0);
  if (deposited < vault.settings.minDepositForWithdraw) {
    return { error: `يجب إيداع ${vault.settings.minDepositForWithdraw} ج.م على الأقل قبل السحب` };
  }

  const allowed = PAYMENT_METHODS.find((m) => m.key === payload.method.key);
  if (!allowed || !allowed.allow_withdraw) return { error: 'وسيلة السحب غير مدعومة' };

  const amount = Math.round((Number(payload.amount) || 0) * 100) / 100;
  if (!Number.isFinite(amount) || amount < allowed.min_withdraw || amount > 30000) {
    return { error: `المبلغ يجب أن يكون بين ${allowed.min_withdraw} و 30000 ج.م` };
  }
  if (amount > player.balance) return { error: 'الرصيد غير كافٍ' };

  const wallet = toAsciiDigits(payload.walletNumber.trim());
  if (!/^[0-9]{8,16}$/.test(wallet)) return { error: 'رقم المحفظة المستلمة غير صالح' };

  player.balance = Math.max(0, Math.round((player.balance - amount) * 100) / 100);
  player.last_active_at = new Date().toISOString();

  const wd: WithdrawalRequest = {
    id: `wd-${Date.now()}-${randomHex(2)}`,
    user_id: player.id,
    account_number: accountNumber,
    username: player.username,
    methodLabel: allowed.label,
    amount,
    wallet_number: wallet,
    status: 'pending',
    created_at: new Date().toISOString(),
  };
  vault.withdrawals[wd.id] = wd;
  pushStaticNotification(
    vault,
    accountNumber,
    'طلب سحب قيد المراجعة',
    `تم خصم ${amount.toFixed(2)} ج.م وإرسال طلب السحب إلى ${wallet} (${allowed.label}).`,
    'info'
  );
  saveStaticVault(vault);
  return { withdrawal: wd, snapshot: buildStaticSnapshot(vault, accountNumber) };
}

export function staticApplyGameTx(accountNumber: string, delta: number, gameId: string): number | null {
  const vault = loadStaticVault();
  const player = vault.players[accountNumber];
  if (!player || vault.settings.maintenanceMode) return null;

  const rounded = Math.round(delta * 100) / 100;
  const now = Date.now();
  const stakes = (player.pendingStakes ?? []).filter((s) => now - s.ts <= 30 * 60 * 1000);

  if (rounded < 0) {
    const bet = Math.abs(rounded);
    if (bet < vault.settings.minBet || bet > vault.settings.maxBet || player.balance < bet) {
      return player.balance;
    }
    player.balance = Math.max(0, Math.round((player.balance - bet) * 100) / 100);
    stakes.push({ amount: bet, gameId, ts: now });
    player.pendingStakes = stakes.slice(-10);
  } else if (rounded > 0) {
    if (stakes.length === 0) return player.balance;
    const matched = stakes.shift()!;
    if (rounded > Math.round(matched.amount * 1000 * 100) / 100) return player.balance;
    player.pendingStakes = stakes;
    player.balance = Math.max(0, Math.round((player.balance + rounded) * 100) / 100);
  }
  player.last_active_at = new Date().toISOString();
  saveStaticVault(vault);
  return player.balance;
}

export function staticMarkNotificationsRead(accountNumber: string) {
  const vault = loadStaticVault();
  const map = vault.personalNotifications[accountNumber];
  if (!map) return;
  const now = new Date().toISOString();
  for (const n of Object.values(map)) {
    if (!n.read_at) n.read_at = now;
  }
  saveStaticVault(vault);
}

export function staticConsumeCrashTarget() {
  const vault = loadStaticVault();
  if (vault.settings.crashNextPoint !== null) {
    vault.settings.crashNextPoint = null;
    saveStaticVault(vault);
  }
}

export { FIXED_WALLET_VALUES };
