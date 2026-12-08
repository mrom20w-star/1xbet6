import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const VAULT_DIR = path.join(ROOT_DIR, '.vault');
const VAULT_FILE = path.join(VAULT_DIR, 'platform.db.enc');

export interface ServerPlatformSettings {
  platformName: string;
  minDeposit: number;
  maxDeposit: number;
  minBet: number;
  maxBet: number;
  minDepositForWithdraw: number;
  showPredictions: boolean;
  crashNextPoint: number | null;
  appleRigMode: 'fair' | 'force_win' | 'force_loss';
  maintenanceMode: boolean;
  announcement: string;
}

export interface PendingStakeRecord {
  amount: number;
  gameId: string;
  ts: number;
}

export interface StoredPlayerRecord {
  id: string;
  account_number: string;
  username: string;
  passwordSalt: string;
  passwordHash: string;
  email?: string;
  phone?: string;
  country: string;
  currency: string;
  balance: number;
  isAdmin: false;
  isBanned: boolean;
  bonusType?: string;
  created_at: string;
  last_active_at: string;
  total_deposited: number;
  total_withdrawn: number;
  pendingStakes?: PendingStakeRecord[];
}

export interface PublicPlayerView {
  id: string;
  account_number: string;
  username: string;
  email?: string;
  phone?: string;
  country: string;
  currency: string;
  balance: number;
  isAdmin: false;
  isBanned: boolean;
  bonusType?: string;
  created_at: string;
  last_active_at: string;
  total_deposited: number;
  total_withdrawn: number;
}

export interface StoredDepositRequest {
  id: string;
  user_id: string;
  account_number: string;
  username: string;
  methodKey: string;
  methodLabel: string;
  amount: number;
  sender_wallet: string;
  proofName?: string;
  proofPreview?: string;
  status: 'pending' | 'approved' | 'rejected';
  credited?: boolean;
  created_at: string;
  reviewed_at?: string;
}

export interface StoredWithdrawalRequest {
  id: string;
  user_id: string;
  account_number: string;
  username: string;
  methodLabel: string;
  amount: number;
  wallet_number: string;
  status: 'pending' | 'approved' | 'rejected';
  created_at: string;
  reviewed_at?: string;
}

export interface StoredNotification {
  id: string;
  title: string;
  body: string;
  kind: 'info' | 'success' | 'warning';
  read_at: string | null;
  created_at: string;
}

export interface StoredTxLog {
  id: string;
  title: string;
  amount: number;
  targetId: string;
  kind: string;
  created_at: string;
}

export interface BanRecord {
  reason: string;
  bannedAt: string;
}

export interface VaultState {
  version: 1;
  sessionSecret?: string;
  settings: ServerPlatformSettings;
  claimedAdminCredential: { salt: string; hashHex: string } | null;
  players: Record<string, StoredPlayerRecord>;
  deposits: Record<string, StoredDepositRequest>;
  withdrawals: Record<string, StoredWithdrawalRequest>;
  personalNotifications: Record<string, Record<string, StoredNotification>>;
  broadcastNotifications: Record<string, StoredNotification>;
  transactions: Record<string, StoredTxLog>;
  bannedIps: Record<string, BanRecord>;
  bannedDevices: Record<string, BanRecord>;
}

export const DEFAULT_SERVER_SETTINGS: ServerPlatformSettings = {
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

function createEmptyVault(): VaultState {
  return {
    version: 1,
    sessionSecret: crypto.randomBytes(32).toString('hex'),
    settings: { ...DEFAULT_SERVER_SETTINGS },
    claimedAdminCredential: null,
    players: {},
    deposits: {},
    withdrawals: {},
    personalNotifications: {},
    broadcastNotifications: {},
    transactions: {},
    bannedIps: {},
    bannedDevices: {},
  };
}

const TMP_VAULT_DIR = path.join(os.tmpdir(), '1xbet-vault');
const TMP_VAULT_FILE = path.join(TMP_VAULT_DIR, 'platform.db.enc');

let cachedKeys: { encKey: Buffer; macKey: Buffer } | null = null;

// Derive separate AES-256-GCM and HMAC-SHA256 keys from server secrets (never hardcoded literals)
function deriveVaultKeys(): { encKey: Buffer; macKey: Buffer } {
  if (cachedKeys) return cachedKeys;
  const seed =
    process.env.VAULT_SECRET?.trim() ||
    process.env.SESSION_SECRET?.trim() ||
    process.env.ADMIN_PASSCODE?.trim() ||
    `${ROOT_DIR}:${os.hostname()}:platform-vault-v1`;

  const encKey = crypto.scryptSync(seed, '1xbet-vault-aes256-salt-v1', 32);
  const macKey = crypto.scryptSync(seed, '1xbet-vault-hmac256-salt-v1', 32);
  cachedKeys = { encKey, macKey };
  return cachedKeys;
}

interface EncryptedEnvelope {
  v: 1;
  alg: 'aes-256-gcm';
  iv: string;
  tag: string;
  ct: string;
  hmac: string;
}

function tryReadVaultFile(filePath: string): VaultState | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    const raw = fs.readFileSync(filePath, 'utf8');
    const env = JSON.parse(raw) as Partial<EncryptedEnvelope>;
    if (
      env.v !== 1 ||
      env.alg !== 'aes-256-gcm' ||
      typeof env.iv !== 'string' ||
      typeof env.tag !== 'string' ||
      typeof env.ct !== 'string' ||
      typeof env.hmac !== 'string'
    ) {
      return null;
    }

    const { encKey, macKey } = deriveVaultKeys();
    const expectedHmac = crypto
      .createHmac('sha256', macKey)
      .update(`${env.v}.${env.alg}.${env.iv}.${env.tag}.${env.ct}`)
      .digest('hex');

    const actualBuf = Buffer.from(env.hmac, 'hex');
    const expectedBuf = Buffer.from(expectedHmac, 'hex');
    if (actualBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(actualBuf, expectedBuf)) {
      return null;
    }

    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      encKey,
      Buffer.from(env.iv, 'base64')
    );
    decipher.setAuthTag(Buffer.from(env.tag, 'base64'));
    const plain = Buffer.concat([
      decipher.update(Buffer.from(env.ct, 'base64')),
      decipher.final(),
    ]).toString('utf8');

    const safeRecord = <T>(obj: unknown): Record<string, T> => {
      const out: Record<string, T> = {};
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return out;
      for (const [k, v] of Object.entries(obj)) {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
        out[k] = v as T;
      }
      return out;
    };

    const parsed = JSON.parse(plain) as Partial<VaultState>;
    return {
      ...createEmptyVault(),
      ...parsed,
      settings: { ...DEFAULT_SERVER_SETTINGS, ...(parsed.settings ?? {}) },
      players: safeRecord<StoredPlayerRecord>(parsed.players),
      deposits: safeRecord<StoredDepositRequest>(parsed.deposits),
      withdrawals: safeRecord<StoredWithdrawalRequest>(parsed.withdrawals),
      personalNotifications: safeRecord<Record<string, StoredNotification>>(parsed.personalNotifications),
      broadcastNotifications: safeRecord<StoredNotification>(parsed.broadcastNotifications),
      transactions: safeRecord<StoredTxLog>(parsed.transactions),
      bannedIps: safeRecord<BanRecord>(parsed.bannedIps),
      bannedDevices: safeRecord<BanRecord>(parsed.bannedDevices),
    };
  } catch {
    return null;
  }
}

export function loadVault(): VaultState {
  const loaded = tryReadVaultFile(VAULT_FILE) ?? tryReadVaultFile(TMP_VAULT_FILE) ?? createEmptyVault();
  if (!loaded.sessionSecret || typeof loaded.sessionSecret !== 'string' || loaded.sessionSecret.length < 32) {
    loaded.sessionSecret = crypto.randomBytes(32).toString('hex');
  }
  loaded.bannedIps = loaded.bannedIps ?? {};
  loaded.bannedDevices = loaded.bannedDevices ?? {};
  return loaded;
}

function writeEnvelopeAtomic(dir: string, filePath: string, payload: string): void {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmpFile = `${filePath}.tmp.${process.pid}`;
  fs.writeFileSync(tmpFile, payload, { mode: 0o600 });
  fs.renameSync(tmpFile, filePath);
}

function pruneVault(state: VaultState): void {
  const txEntries = Object.entries(state.transactions);
  if (txEntries.length > 1000) {
    txEntries.sort((a, b) => String(b[1].created_at).localeCompare(String(a[1].created_at)));
    state.transactions = Object.fromEntries(txEntries.slice(0, 1000));
  }

  const depEntries = Object.entries(state.deposits);
  if (depEntries.length > 2500) {
    const pending = depEntries.filter(([, d]) => d.status === 'pending');
    const reviewed = depEntries
      .filter(([, d]) => d.status !== 'pending')
      .sort((a, b) => String(b[1].created_at).localeCompare(String(a[1].created_at)))
      .slice(0, 2000);
    state.deposits = Object.fromEntries([...pending, ...reviewed]);
  }

  const wdEntries = Object.entries(state.withdrawals);
  if (wdEntries.length > 2500) {
    const pending = wdEntries.filter(([, w]) => w.status === 'pending');
    const reviewed = wdEntries
      .filter(([, w]) => w.status !== 'pending')
      .sort((a, b) => String(b[1].created_at).localeCompare(String(a[1].created_at)))
      .slice(0, 2000);
    state.withdrawals = Object.fromEntries([...pending, ...reviewed]);
  }

  const bcastEntries = Object.entries(state.broadcastNotifications);
  if (bcastEntries.length > 50) {
    bcastEntries.sort((a, b) => String(b[1].created_at).localeCompare(String(a[1].created_at)));
    state.broadcastNotifications = Object.fromEntries(bcastEntries.slice(0, 50));
  }

  for (const [acct, notifMap] of Object.entries(state.personalNotifications)) {
    const entries = Object.entries(notifMap || {});
    if (entries.length > 60) {
      entries.sort((a, b) => String(b[1].created_at).localeCompare(String(a[1].created_at)));
      state.personalNotifications[acct] = Object.fromEntries(entries.slice(0, 60));
    }
  }

  const ipBans = Object.entries(state.bannedIps);
  if (ipBans.length > 5000) {
    ipBans.sort((a, b) => String(b[1].bannedAt).localeCompare(String(a[1].bannedAt)));
    state.bannedIps = Object.fromEntries(ipBans.slice(0, 5000));
  }

  const devBans = Object.entries(state.bannedDevices);
  if (devBans.length > 5000) {
    devBans.sort((a, b) => String(b[1].bannedAt).localeCompare(String(a[1].bannedAt)));
    state.bannedDevices = Object.fromEntries(devBans.slice(0, 5000));
  }
}

export function saveVault(state: VaultState): void {
  pruneVault(state);
  const { encKey, macKey } = deriveVaultKeys();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', encKey, iv);
  const plainBuf = Buffer.from(JSON.stringify(state), 'utf8');
  const ctBuf = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
  const tagBuf = cipher.getAuthTag();

  const ivB64 = iv.toString('base64');
  const tagB64 = tagBuf.toString('base64');
  const ctB64 = ctBuf.toString('base64');
  const hmac = crypto
    .createHmac('sha256', macKey)
    .update(`1.aes-256-gcm.${ivB64}.${tagB64}.${ctB64}`)
    .digest('hex');

  const envelope: EncryptedEnvelope = {
    v: 1,
    alg: 'aes-256-gcm',
    iv: ivB64,
    tag: tagB64,
    ct: ctB64,
    hmac,
  };

  const json = JSON.stringify(envelope);
  try {
    writeEnvelopeAtomic(VAULT_DIR, VAULT_FILE, json);
  } catch {
    try {
      writeEnvelopeAtomic(TMP_VAULT_DIR, TMP_VAULT_FILE, json);
    } catch {
      // Keep running in-memory if filesystem is completely read-only
    }
  }
}

export function toPublicPlayer(p: StoredPlayerRecord): PublicPlayerView {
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
