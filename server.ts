/// <reference types="node" />
import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express, { type NextFunction, type Request, type Response } from 'express';
import {
  DEFAULT_SERVER_SETTINGS,
  loadVault,
  saveVault,
  toPublicPlayer,
  type ServerPlatformSettings,
  type StoredDepositRequest,
  type StoredNotification,
  type StoredPlayerRecord,
  type StoredWithdrawalRequest,
  type VaultState,
} from './server/vault.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

// Server-only signing secret (never exposed to browser clients)
const SESSION_SECRET =
  process.env.SESSION_SECRET?.trim() || crypto.randomBytes(32).toString('hex');

const EXTRA_WALLET = '01005461437';
const COMBINED_WALLETS = `01062097463 / 01123229607 / ${EXTRA_WALLET}`;

const LOCKED_PAYMENT_METHODS = Object.freeze([
  Object.freeze({
    id: 'pm-vodafone',
    key: 'vodafone_cash',
    label: 'فودافون كاش',
    wallet_value: `01062097463 / ${EXTRA_WALLET}`,
    category: 'recommended',
    allow_deposit: true,
    allow_withdraw: true,
    min_deposit: 350,
    min_withdraw: 50,
    accentColor: '#e60000',
  }),
  Object.freeze({
    id: 'pm-orange',
    key: 'orange_cash',
    label: 'أورانج كاش',
    wallet_value: COMBINED_WALLETS,
    category: 'recommended',
    allow_deposit: true,
    allow_withdraw: true,
    min_deposit: 350,
    min_withdraw: 50,
    accentColor: '#ff7900',
  }),
  Object.freeze({
    id: 'pm-etisalat',
    key: 'etisalat_cash',
    label: 'اتصالات كاش',
    wallet_value: `01123229607 / ${EXTRA_WALLET}`,
    category: 'recommended',
    allow_deposit: true,
    allow_withdraw: true,
    min_deposit: 350,
    min_withdraw: 50,
    accentColor: '#6db33f',
  }),
]);

const ALLOWED_METHOD_MAP = new Map(LOCKED_PAYMENT_METHODS.map((m) => [m.key, m]));
const SAFE_DATA_IMAGE_RE = /^data:image\/(png|jpe?g|webp);base64,[A-Za-z0-9+/=]+$/;
const PLAYER_COOKIE_NAME = 'zk_psess';

// Load AES-256-GCM encrypted vault from disk
const vault: VaultState = loadVault();

function persistVault(): void {
  saveVault(vault);
}

// Brute-force protection per IP
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const MAX_FAILED_ATTEMPTS = 8;
const loginAttempts = new Map<string, { count: number; resetAt: number }>();

// General API rate-limiter per IP (sliding 1-minute window)
const apiRateMap = new Map<string, { count: number; resetAt: number }>();
const MAX_API_PER_MINUTE = 300;

// Active SSE subscribers
const sseClients = new Set<Response>();
const playerStreams = new Map<string, Set<Response>>();

function getEnvPasscode(): string {
  return process.env.ADMIN_PASSCODE?.trim() || '';
}

function sha256Digest(val: string): Buffer {
  return crypto.createHash('sha256').update(val, 'utf8').digest();
}

function verifyPasswordAgainstEnv(candidate: string, expected: string): boolean {
  const a = sha256Digest(candidate);
  const b = sha256Digest(expected);
  return crypto.timingSafeEqual(a, b);
}

function hashWithScrypt(password: string, saltHex: string): string {
  return crypto.scryptSync(password, saltHex, 64).toString('hex');
}

function verifyScrypt(password: string, cred: { salt: string; hashHex: string }): boolean {
  const computed = Buffer.from(hashWithScrypt(password, cred.salt), 'hex');
  const expected = Buffer.from(cred.hashHex, 'hex');
  if (computed.length !== expected.length) return false;
  return crypto.timingSafeEqual(computed, expected);
}

function signToken(payloadObj: Record<string, unknown>): string {
  const payload = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  return `${payload}.${sig}`;
}

function verifySignedToken<T extends { role?: string; exp?: number }>(token: string): T | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payloadB64, sigB64] = parts;
  if (!payloadB64 || !sigB64) return null;

  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payloadB64)
    .digest('base64url');

  const actualBuf = Buffer.from(sigB64, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (actualBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(actualBuf, expectedBuf)) {
    return null;
  }

  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as T;
    if (typeof parsed.exp !== 'number' || parsed.exp <= Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
}

function issueAdminToken(): string {
  return signToken({
    role: 'admin',
    iat: Date.now(),
    exp: Date.now() + 4 * 60 * 60 * 1000,
    nonce: crypto.randomBytes(8).toString('hex'),
  });
}

function verifyAdminToken(token: string): boolean {
  const parsed = verifySignedToken<{ role?: string; exp?: number }>(token);
  return Boolean(parsed && parsed.role === 'admin');
}

function issuePlayerToken(accountNumber: string): string {
  return signToken({
    role: 'player',
    sub: accountNumber,
    iat: Date.now(),
    exp: Date.now() + 7 * 24 * 60 * 60 * 1000,
    nonce: crypto.randomBytes(8).toString('hex'),
  });
}

function verifyPlayerToken(token: string): string | null {
  const parsed = verifySignedToken<{ role?: string; sub?: string; exp?: number }>(token);
  if (!parsed || parsed.role !== 'player' || typeof parsed.sub !== 'string' || !parsed.sub) {
    return null;
  }
  return parsed.sub;
}

function parseCookies(req: Request): Record<string, string> {
  const header = req.headers.cookie;
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    try {
      out[k] = decodeURIComponent(v);
    } catch {
      out[k] = v;
    }
  }
  return out;
}

function isRequestHttps(req: Request): boolean {
  const proto = String(req.headers['x-forwarded-proto'] || '')
    .split(',')[0]
    .trim()
    .toLowerCase();
  return req.secure || proto === 'https';
}

function setPlayerSessionCookie(req: Request, res: Response, token: string): void {
  const isHttps = isRequestHttps(req);
  const parts = [
    `${PLAYER_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${7 * 24 * 60 * 60}`,
    ...(isHttps ? ['Secure', 'SameSite=None', 'Partitioned'] : ['SameSite=Lax']),
  ];
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearPlayerSessionCookie(req: Request, res: Response): void {
  const isHttps = isRequestHttps(req);
  const parts = [
    `${PLAYER_COOKIE_NAME}=`,
    'Path=/',
    'HttpOnly',
    'Max-Age=0',
    ...(isHttps ? ['Secure', 'SameSite=None', 'Partitioned'] : ['SameSite=Lax']),
  ];
  res.setHeader('Set-Cookie', parts.join('; '));
}

function getAuthenticatedPlayerAccount(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (authHeader?.startsWith('Bearer ')) {
    const sub = verifyPlayerToken(authHeader.slice(7).trim());
    if (sub && vault.players[sub]) return sub;
  }
  const cookies = parseCookies(req);
  const cookieToken = cookies[PLAYER_COOKIE_NAME];
  if (cookieToken) {
    const sub = verifyPlayerToken(cookieToken);
    if (sub && vault.players[sub]) return sub;
  }
  return null;
}

function getClientIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return req.socket.remoteAddress || 'unknown';
}

function isRateLimited(ip: string): boolean {
  const entry = loginAttempts.get(ip);
  if (!entry) return false;
  if (Date.now() > entry.resetAt) {
    loginAttempts.delete(ip);
    return false;
  }
  return entry.count >= MAX_FAILED_ATTEMPTS;
}

function recordFailedAttempt(ip: string): void {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || now > entry.resetAt) {
    loginAttempts.set(ip, { count: 1, resetAt: now + LOGIN_WINDOW_MS });
  } else {
    entry.count += 1;
  }
}

function clearFailedAttempts(ip: string): void {
  loginAttempts.delete(ip);
}

function normalizeHost(host: string): string {
  return host.trim().toLowerCase().replace(/:(80|443)$/, '');
}

function isTrustedOriginHost(originHostRaw: string, req: Request): boolean {
  const originHost = normalizeHost(originHostRaw);
  if (!originHost) return false;

  const candidates = new Set<string>();
  const rawFwd = String(req.headers['x-forwarded-host'] || '');
  for (const part of rawFwd.split(',')) {
    const clean = normalizeHost(part);
    if (clean) candidates.add(clean);
  }
  const rawHost = String(req.headers.host || '');
  const cleanHost = normalizeHost(rawHost);
  if (cleanHost) candidates.add(cleanHost);

  const appUrl = process.env.APP_URL?.trim();
  if (appUrl) {
    try {
      candidates.add(normalizeHost(new URL(appUrl).host));
    } catch {
      // ignore invalid APP_URL
    }
  }

  if (candidates.has(originHost)) return true;

  // Behind Cloud Run / reverse proxies where Host is rewritten to loopback without X-Forwarded-Host
  const isLoopbackUpstream =
    !cleanHost ||
    cleanHost.startsWith('localhost') ||
    cleanHost.startsWith('127.0.0.1') ||
    cleanHost.startsWith('0.0.0.0');
  if (isLoopbackUpstream && originHost.endsWith('.run.app')) {
    return true;
  }

  return false;
}

function verifySameOrigin(req: Request, res: Response, next: NextFunction): void {
  const secFetchSite = String(req.headers['sec-fetch-site'] || '').toLowerCase();
  const origin = req.headers.origin;
  if (origin) {
    try {
      const originHost = new URL(origin).host;
      if (!isTrustedOriginHost(originHost, req)) {
        res.status(403).json({ error: 'Cross-origin request blocked' });
        return;
      }
      next();
      return;
    } catch {
      res.status(403).json({ error: 'Invalid origin header' });
      return;
    }
  }

  if (req.headers.referer) {
    try {
      const refHost = new URL(req.headers.referer).host;
      if (!isTrustedOriginHost(refHost, req)) {
        res.status(403).json({ error: 'Cross-origin referer blocked' });
        return;
      }
      next();
      return;
    } catch {
      res.status(403).json({ error: 'Invalid referer header' });
      return;
    }
  }

  if (secFetchSite === 'cross-site') {
    res.status(403).json({ error: 'Cross-site request blocked' });
    return;
  }
  next();
}

function requireCustomHeader(req: Request, res: Response, next: NextFunction): void {
  const marker = String(req.headers['x-requested-with'] || '');
  if (marker !== '1XBET-App') {
    res.status(403).json({ error: 'Missing application integrity header' });
    return;
  }
  next();
}

function requireAdminBearer(req: Request, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required' });
    return;
  }
  const token = authHeader.slice(7).trim();
  if (!verifyAdminToken(token)) {
    res.status(401).json({ error: 'Invalid or expired admin session' });
    return;
  }
  next();
}

function requirePlayerAuth(req: Request, res: Response, next: NextFunction): void {
  const account = getAuthenticatedPlayerAccount(req);
  if (!account) {
    res.status(401).json({ error: 'يرجى تسجيل الدخول للمتابعة' });
    return;
  }
  const player = vault.players[account];
  if (!player) {
    res.status(401).json({ error: 'الحساب غير موجود' });
    return;
  }
  if (player.isBanned) {
    clearPlayerSessionCookie(req, res);
    res.status(403).json({ error: 'تم تعليق هذا الحساب من لوحة الإدارة', banned: true });
    return;
  }
  (req as Request & { playerAccount?: string }).playerAccount = account;
  next();
}

function sanitizeSettingsPatch(
  raw: Record<string, unknown>,
  base: ServerPlatformSettings
): ServerPlatformSettings {
  const platformName =
    typeof raw.platformName === 'string' && raw.platformName.trim().length > 0
      ? raw.platformName.trim().slice(0, 32)
      : base.platformName;

  const num = (val: unknown, fallback: number, min: number, max: number): number => {
    const n = Number(val);
    if (!Number.isFinite(n)) return fallback;
    return Math.min(max, Math.max(min, Math.round(n * 100) / 100));
  };

  const minDeposit = num(raw.minDeposit, base.minDeposit, 1, 100000);
  const maxDeposit = Math.max(minDeposit, num(raw.maxDeposit, base.maxDeposit, 100, 1000000));
  const minBet = num(raw.minBet, base.minBet, 1, 100000);
  const maxBet = Math.max(minBet, num(raw.maxBet, base.maxBet, 10, 1000000));
  const minDepositForWithdraw = num(
    raw.minDepositForWithdraw,
    base.minDepositForWithdraw,
    0,
    100000
  );

  let crashNextPoint: number | null = base.crashNextPoint;
  if (raw.crashNextPoint === null || raw.crashNextPoint === '') {
    crashNextPoint = null;
  } else if (raw.crashNextPoint !== undefined) {
    const c = Number(raw.crashNextPoint);
    crashNextPoint = Number.isFinite(c) && c >= 1 && c <= 1000 ? Math.round(c * 100) / 100 : null;
  }

  const appleRigMode: ServerPlatformSettings['appleRigMode'] =
    raw.appleRigMode === 'force_win' ||
    raw.appleRigMode === 'force_loss' ||
    raw.appleRigMode === 'fair'
      ? raw.appleRigMode
      : base.appleRigMode;

  const showPredictions =
    typeof raw.showPredictions === 'boolean' ? raw.showPredictions : base.showPredictions;

  const maintenanceMode =
    typeof raw.maintenanceMode === 'boolean' ? raw.maintenanceMode : base.maintenanceMode;

  const announcement =
    typeof raw.announcement === 'string'
      ? raw.announcement.trim().slice(0, 300)
      : base.announcement;

  return {
    platformName,
    minDeposit,
    maxDeposit,
    minBet,
    maxBet,
    minDepositForWithdraw,
    showPredictions,
    crashNextPoint,
    appleRigMode,
    maintenanceMode,
    announcement,
  };
}

function getLockedPaymentMethods() {
  return LOCKED_PAYMENT_METHODS.map((m) => ({
    ...m,
    min_deposit: vault.settings.minDeposit,
  }));
}

function buildPlayerSnapshot(accountNumber: string) {
  const player = vault.players[accountNumber];
  if (!player) return null;

  const deposits = Object.values(vault.deposits)
    .filter((d) => d.account_number === accountNumber)
    .sort((a, b) => b.created_at.localeCompare(a.created_at));

  const withdrawals = Object.values(vault.withdrawals)
    .filter((w) => w.account_number === accountNumber)
    .sort((a, b) => b.created_at.localeCompare(a.created_at));

  const personal = Object.values(vault.personalNotifications[accountNumber] || {});
  const broadcast = Object.values(vault.broadcastNotifications || {});
  const notifications = [...personal, ...broadcast].sort((a, b) =>
    b.created_at.localeCompare(a.created_at)
  );

  return {
    user: toPublicPlayer(player),
    deposits,
    withdrawals,
    notifications,
    settings: vault.settings,
    paymentMethods: getLockedPaymentMethods(),
  };
}

function pushPlayerStream(accountNumber: string): void {
  const clients = playerStreams.get(accountNumber);
  if (!clients || clients.size === 0) return;
  const snap = buildPlayerSnapshot(accountNumber);
  if (!snap) return;
  const payload = `data: ${JSON.stringify(snap)}\n\n`;
  for (const res of clients) {
    try {
      res.write(payload);
    } catch {
      clients.delete(res);
    }
  }
}

function broadcastPlatformUpdate(): void {
  const payload = `data: ${JSON.stringify({
    settings: vault.settings,
    paymentMethods: getLockedPaymentMethods(),
  })}\n\n`;
  for (const client of sseClients) {
    try {
      client.write(payload);
    } catch {
      sseClients.delete(client);
    }
  }
  for (const accountNumber of playerStreams.keys()) {
    pushPlayerStream(accountNumber);
  }
}

function pushNotificationToVault(
  accountNumber: string | null,
  title: string,
  body: string,
  kind: 'info' | 'success' | 'warning' = 'info'
): StoredNotification {
  const notif: StoredNotification = {
    id: `notif-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
    title: title.slice(0, 120),
    body: body.slice(0, 600),
    kind,
    read_at: null,
    created_at: new Date().toISOString(),
  };
  if (accountNumber) {
    if (!vault.personalNotifications[accountNumber]) {
      vault.personalNotifications[accountNumber] = {};
    }
    vault.personalNotifications[accountNumber][notif.id] = notif;
  } else {
    vault.broadcastNotifications[notif.id] = notif;
  }
  return notif;
}

function logAdminTx(title: string, amount: number, targetId: string, kind: string): void {
  const txId = `tx-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
  vault.transactions[txId] = {
    id: txId,
    title: title.slice(0, 160),
    amount: Number(amount) || 0,
    targetId: targetId || '-',
    kind: kind || 'info',
    created_at: new Date().toISOString(),
  };
}

function generateUniqueAccountNumber(): string {
  for (let i = 0; i < 20; i++) {
    const candidate = String(10000000000 + crypto.randomInt(0, 89999999999));
    if (!vault.players[candidate]) return candidate;
  }
  return `${Date.now()}`.slice(-11);
}

function generateStrongPassword(): string {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789';
  let out = '';
  for (let i = 0; i < 10; i++) {
    out += chars[crypto.randomInt(0, chars.length)];
  }
  return out;
}

async function createServer(): Promise<void> {
  const app = express();
  const httpServer = http.createServer(app);
  httpServer.requestTimeout = 15000;
  httpServer.headersTimeout = 10000;

  app.disable('x-powered-by');
  app.set('trust proxy', true);
  app.use(express.json({ limit: '4mb' }));

  // Block direct download/inspection of sensitive server files, env files, encrypted vault, and source maps
  app.use((req: Request, res: Response, next: NextFunction) => {
    const p = req.path.toLowerCase();
    if (
      p.startsWith('/.vault') ||
      p.startsWith('/server') ||
      p.startsWith('/.git') ||
      p.startsWith('/.env') ||
      p === '/package.json' ||
      p === '/package-lock.json' ||
      p === '/tsconfig.json' ||
      p.endsWith('.map')
    ) {
      res.status(403).json({ error: 'Access denied' });
      return;
    }

    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');

    if (req.path.startsWith('/api/')) {
      res.setHeader('Cache-Control', 'no-store');
      if (req.path !== '/api/platform/stream' && req.path !== '/api/player/stream') {
        const ip = getClientIp(req);
        const now = Date.now();
        const entry = apiRateMap.get(ip);
        if (!entry || now > entry.resetAt) {
          apiRateMap.set(ip, { count: 1, resetAt: now + 60_000 });
        } else {
          entry.count += 1;
          if (entry.count > MAX_API_PER_MINUTE) {
            res.status(429).json({ error: 'Too many requests' });
            return;
          }
        }
      }
    }
    next();
  });

  // ── Public Read-Only Platform Config & Stream ───────────────────────────────────
  app.get('/api/platform/config', (_req: Request, res: Response) => {
    res.json({
      settings: vault.settings,
      paymentMethods: getLockedPaymentMethods(),
    });
  });

  app.get('/api/platform/stream', (req: Request, res: Response) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    res.write(
      `data: ${JSON.stringify({
        settings: vault.settings,
        paymentMethods: getLockedPaymentMethods(),
      })}\n\n`
    );
    sseClients.add(res);

    const keepAlive = setInterval(() => {
      try {
        res.write(': ping\n\n');
      } catch {
        clearInterval(keepAlive);
        sseClients.delete(res);
      }
    }, 25000);

    req.on('close', () => {
      clearInterval(keepAlive);
      sseClients.delete(res);
    });
  });

  // Consume single-use scheduled Crash point (requires authenticated player or admin + same-origin)
  app.post(
    '/api/platform/consume-crash-target',
    verifySameOrigin,
    requireCustomHeader,
    (req: Request, res: Response) => {
      const playerAcct = getAuthenticatedPlayerAccount(req);
      const authHeader = req.headers.authorization;
      const isAdmin = Boolean(
        authHeader?.startsWith('Bearer ') && verifyAdminToken(authHeader.slice(7).trim())
      );
      if (!playerAcct && !isAdmin) {
        res.status(401).json({ error: 'Authentication required' });
        return;
      }

      if (vault.settings.crashNextPoint !== null) {
        vault.settings = {
          ...vault.settings,
          crashNextPoint: null,
        };
        persistVault();
        broadcastPlatformUpdate();
      }
      res.json({ ok: true });
    }
  );

  // ── Player Authentication & Session APIs ────────────────────────────────────────
  app.post(
    '/api/auth/one-click',
    verifySameOrigin,
    requireCustomHeader,
    (req: Request, res: Response) => {
      const ip = getClientIp(req);
      if (isRateLimited(ip)) {
        res.status(429).json({ error: 'محاولات كثيرة، حاول لاحقاً' });
        return;
      }

      const country =
        typeof req.body?.country === 'string' && req.body.country.trim()
          ? req.body.country.trim().slice(0, 8)
          : 'EG';
      const currency =
        typeof req.body?.currency === 'string' && req.body.currency.trim()
          ? req.body.currency.trim().slice(0, 8)
          : 'EGP';
      const bonusType =
        typeof req.body?.bonusType === 'string' && req.body.bonusType.trim()
          ? req.body.bonusType.trim().slice(0, 24)
          : 'رياضة';

      const accountNumber = generateUniqueAccountNumber();
      const plainPassword = generateStrongPassword();
      const salt = crypto.randomBytes(16).toString('hex');
      const passwordHash = hashWithScrypt(plainPassword, salt);
      const now = new Date().toISOString();

      const record: StoredPlayerRecord = {
        id: `usr-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
        account_number: accountNumber,
        username: `لاعب #${accountNumber.slice(-4)}`,
        passwordSalt: salt,
        passwordHash,
        country,
        currency,
        balance: 0,
        isAdmin: false,
        isBanned: false,
        bonusType,
        created_at: now,
        last_active_at: now,
        total_deposited: 0,
        total_withdrawn: 0,
        pendingStakes: [],
      };

      vault.players[accountNumber] = record;
      pushNotificationToVault(
        accountNumber,
        'تم إنشاء حسابك بنجاح',
        `رقم الحساب: ${accountNumber} — رصيدك الحالي 0.00 ج.م. قم بالإيداع (الحد الأدنى ${vault.settings.minDeposit} ج.م) لبدء اللعب.`,
        'info'
      );
      persistVault();

      const token = issuePlayerToken(accountNumber);
      setPlayerSessionCookie(req, res, token);

      res.status(201).json({
        token,
        accountNumber,
        password: plainPassword,
        snapshot: buildPlayerSnapshot(accountNumber),
      });
    }
  );

  app.post(
    '/api/auth/register',
    verifySameOrigin,
    requireCustomHeader,
    (req: Request, res: Response) => {
      const ip = getClientIp(req);
      if (isRateLimited(ip)) {
        res.status(429).json({ error: 'محاولات كثيرة، حاول لاحقاً' });
        return;
      }

      const mode = req.body?.mode === 'phone' ? 'phone' : 'email';
      const username = typeof req.body?.username === 'string' ? req.body.username.trim().slice(0, 64) : '';
      const emailOrPhone =
        typeof req.body?.emailOrPhone === 'string' ? req.body.emailOrPhone.trim().slice(0, 120) : '';
      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      const country =
        typeof req.body?.country === 'string' && req.body.country.trim()
          ? req.body.country.trim().slice(0, 8)
          : 'EG';
      const currency =
        typeof req.body?.currency === 'string' && req.body.currency.trim()
          ? req.body.currency.trim().slice(0, 8)
          : 'EGP';

      if (!emailOrPhone || password.length < 6 || password.length > 128) {
        res.status(400).json({ error: 'تحقق من البيانات (كلمة المرور 6 أحرف على الأقل)' });
        return;
      }

      const cleanId = emailOrPhone.toLowerCase();
      const duplicate = Object.values(vault.players).find(
        (p) =>
          (mode === 'email' && p.email?.toLowerCase() === cleanId) ||
          (mode === 'phone' && p.phone?.toLowerCase() === cleanId)
      );
      if (duplicate) {
        res.status(409).json({ error: 'هذا البريد أو رقم الهاتف مسجل مسبقاً' });
        return;
      }

      const accountNumber = generateUniqueAccountNumber();
      const salt = crypto.randomBytes(16).toString('hex');
      const passwordHash = hashWithScrypt(password, salt);
      const now = new Date().toISOString();

      const record: StoredPlayerRecord = {
        id: `usr-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
        account_number: accountNumber,
        username: username || emailOrPhone,
        passwordSalt: salt,
        passwordHash,
        email: mode === 'email' ? emailOrPhone : '',
        phone: mode === 'phone' ? emailOrPhone : '',
        country,
        currency,
        balance: 0,
        isAdmin: false,
        isBanned: false,
        created_at: now,
        last_active_at: now,
        total_deposited: 0,
        total_withdrawn: 0,
        pendingStakes: [],
      };

      vault.players[accountNumber] = record;
      pushNotificationToVault(
        accountNumber,
        `مرحباً بك في ${vault.settings.platformName || '1XBET'}`,
        `رقم حسابك: ${accountNumber}. رصيدك الحالي 0.00 ج.م — قم بالإيداع (الحد الأدنى ${vault.settings.minDeposit} ج.م) لبدء اللعب.`,
        'info'
      );
      persistVault();

      const token = issuePlayerToken(accountNumber);
      setPlayerSessionCookie(req, res, token);

      res.status(201).json({
        token,
        snapshot: buildPlayerSnapshot(accountNumber),
      });
    }
  );

  app.post(
    '/api/auth/login',
    verifySameOrigin,
    requireCustomHeader,
    (req: Request, res: Response) => {
      const ip = getClientIp(req);
      if (isRateLimited(ip)) {
        res.status(429).json({ error: 'تم حظر المحاولات مؤقتاً لكثرة المحاولات الخاطئة' });
        return;
      }

      const identifier =
        typeof req.body?.identifier === 'string' ? req.body.identifier.trim().toLowerCase() : '';
      const password = typeof req.body?.password === 'string' ? req.body.password : '';

      if (!identifier || !password) {
        res.status(400).json({ error: 'أدخل بيانات الدخول وكلمة المرور' });
        return;
      }

      const found =
        vault.players[req.body.identifier.trim()] ||
        Object.values(vault.players).find(
          (p) =>
            p.account_number.toLowerCase() === identifier ||
            p.email?.toLowerCase() === identifier ||
            p.phone?.toLowerCase() === identifier ||
            p.username.toLowerCase() === identifier
        );

      if (
        !found ||
        !verifyScrypt(password, { salt: found.passwordSalt, hashHex: found.passwordHash })
      ) {
        recordFailedAttempt(ip);
        res.status(401).json({ error: 'بيانات الدخول أو كلمة المرور غير صحيحة' });
        return;
      }

      if (found.isBanned) {
        res.status(403).json({ error: 'تم تعليق هذا الحساب من لوحة الإدارة' });
        return;
      }

      clearFailedAttempts(ip);
      found.last_active_at = new Date().toISOString();
      persistVault();

      const token = issuePlayerToken(found.account_number);
      setPlayerSessionCookie(req, res, token);

      res.json({
        token,
        snapshot: buildPlayerSnapshot(found.account_number),
      });
    }
  );

  app.post('/api/auth/logout', verifySameOrigin, requireCustomHeader, (req: Request, res: Response) => {
    clearPlayerSessionCookie(req, res);
    res.json({ ok: true });
  });

  // ── Authenticated Player State & Transactions ────────────────────────────────────
  app.get('/api/player/state', (req: Request, res: Response) => {
    const account = getAuthenticatedPlayerAccount(req);
    if (!account) {
      res.status(200).json({ authenticated: false });
      return;
    }
    const player = vault.players[account];
    if (!player || player.isBanned) {
      clearPlayerSessionCookie(req, res);
      res.status(200).json({ authenticated: false, banned: Boolean(player?.isBanned) });
      return;
    }

    const token = issuePlayerToken(account);
    res.json({
      authenticated: true,
      token,
      snapshot: buildPlayerSnapshot(account),
    });
  });

  app.get('/api/player/stream', (req: Request, res: Response) => {
    const account = getAuthenticatedPlayerAccount(req);
    if (!account) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    const snap = buildPlayerSnapshot(account);
    if (snap) {
      res.write(`data: ${JSON.stringify(snap)}\n\n`);
    }

    let setRef = playerStreams.get(account);
    if (!setRef) {
      setRef = new Set();
      playerStreams.set(account, setRef);
    }
    setRef.add(res);

    const keepAlive = setInterval(() => {
      try {
        res.write(': ping\n\n');
      } catch {
        clearInterval(keepAlive);
        setRef?.delete(res);
      }
    }, 25000);

    req.on('close', () => {
      clearInterval(keepAlive);
      setRef?.delete(res);
      if (setRef && setRef.size === 0) {
        playerStreams.delete(account);
      }
    });
  });

  app.post(
    '/api/player/deposit',
    verifySameOrigin,
    requireCustomHeader,
    requirePlayerAuth,
    (req: Request, res: Response) => {
      const acct = (req as Request & { playerAccount: string }).playerAccount;
      const player = vault.players[acct];

      const pending = Object.values(vault.deposits).find(
        (d) => d.account_number === acct && d.status === 'pending'
      );
      if (pending) {
        res.status(409).json({ error: 'لديك طلب إيداع قيد المراجعة بالفعل' });
        return;
      }

      const methodKey = typeof req.body?.methodKey === 'string' ? req.body.methodKey.trim() : '';
      const method = ALLOWED_METHOD_MAP.get(methodKey);
      if (!method || !method.allow_deposit) {
        res.status(400).json({ error: 'وسيلة الدفع غير مدعومة' });
        return;
      }

      const amount = Math.round((Number(req.body?.amount) || 0) * 100) / 100;
      if (!Number.isFinite(amount) || amount < vault.settings.minDeposit || amount > vault.settings.maxDeposit) {
        res.status(400).json({
          error: `المبلغ يجب أن يكون بين ${vault.settings.minDeposit} و ${vault.settings.maxDeposit} ج.م`,
        });
        return;
      }

      const senderWallet =
        typeof req.body?.senderWallet === 'string' ? req.body.senderWallet.trim() : '';
      if (!/^[0-9]{8,16}$/.test(senderWallet)) {
        res.status(400).json({ error: 'رقم المحفظة المرسل منها غير صالح' });
        return;
      }

      const rawProof = req.body?.proofPreview;
      const safeProof =
        typeof rawProof === 'string' && rawProof.length <= 2_500_000 && SAFE_DATA_IMAGE_RE.test(rawProof)
          ? rawProof
          : undefined;
      const proofName =
        typeof req.body?.proofName === 'string' ? req.body.proofName.trim().slice(0, 120) : undefined;

      const dep: StoredDepositRequest = {
        id: `dep-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
        user_id: player.id,
        account_number: acct,
        username: player.username,
        methodKey: method.key,
        methodLabel: method.label,
        amount,
        sender_wallet: senderWallet,
        proofName,
        proofPreview: safeProof,
        status: 'pending',
        credited: false,
        created_at: new Date().toISOString(),
      };

      vault.deposits[dep.id] = dep;
      pushNotificationToVault(
        acct,
        'تم استلام طلب الإيداع',
        `تم تسجيل طلب إيداع بمبلغ ${amount.toFixed(2)} ج.م عبر ${method.label}.`,
        'info'
      );
      persistVault();
      pushPlayerStream(acct);

      res.status(201).json({ deposit: dep, snapshot: buildPlayerSnapshot(acct) });
    }
  );

  app.post(
    '/api/player/withdraw',
    verifySameOrigin,
    requireCustomHeader,
    requirePlayerAuth,
    (req: Request, res: Response) => {
      const acct = (req as Request & { playerAccount: string }).playerAccount;
      const player = vault.players[acct];

      const pending = Object.values(vault.withdrawals).find(
        (w) => w.account_number === acct && w.status === 'pending'
      );
      if (pending) {
        res.status(409).json({ error: 'لديك طلب سحب قيد المراجعة بالفعل' });
        return;
      }

      const approvedDepositSum = Object.values(vault.deposits)
        .filter((d) => d.account_number === acct && d.status === 'approved')
        .reduce((s, d) => s + (Number(d.amount) || 0), 0);
      const effectiveDeposited = Math.max(approvedDepositSum, Number(player.total_deposited) || 0);
      if (effectiveDeposited < vault.settings.minDepositForWithdraw) {
        res.status(403).json({
          error: `يجب إيداع ${vault.settings.minDepositForWithdraw} ج.م على الأقل قبل السحب`,
        });
        return;
      }

      const methodKey = typeof req.body?.methodKey === 'string' ? req.body.methodKey.trim() : '';
      const method = ALLOWED_METHOD_MAP.get(methodKey);
      if (!method || !method.allow_withdraw) {
        res.status(400).json({ error: 'وسيلة السحب غير مدعومة' });
        return;
      }

      const amount = Math.round((Number(req.body?.amount) || 0) * 100) / 100;
      if (!Number.isFinite(amount) || amount < method.min_withdraw || amount > 30000) {
        res.status(400).json({ error: `المبلغ يجب أن يكون بين ${method.min_withdraw} و 30000 ج.م` });
        return;
      }
      if (amount > player.balance) {
        res.status(400).json({ error: 'الرصيد غير كافٍ' });
        return;
      }

      const walletNumber =
        typeof req.body?.walletNumber === 'string' ? req.body.walletNumber.trim() : '';
      if (!/^[0-9]{8,16}$/.test(walletNumber)) {
        res.status(400).json({ error: 'رقم المحفظة المستلمة غير صالح' });
        return;
      }

      player.balance = Math.max(0, Math.round((player.balance - amount) * 100) / 100);
      player.last_active_at = new Date().toISOString();

      const wd: StoredWithdrawalRequest = {
        id: `wd-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
        user_id: player.id,
        account_number: acct,
        username: player.username,
        methodLabel: method.label,
        amount,
        wallet_number: walletNumber,
        status: 'pending',
        created_at: new Date().toISOString(),
      };
      vault.withdrawals[wd.id] = wd;

      pushNotificationToVault(
        acct,
        'طلب سحب قيد المراجعة',
        `تم خصم ${amount.toFixed(2)} ج.م وإرسال طلب السحب إلى ${walletNumber} (${method.label}).`,
        'info'
      );
      persistVault();
      pushPlayerStream(acct);

      res.status(201).json({ withdrawal: wd, snapshot: buildPlayerSnapshot(acct) });
    }
  );

  // Server-authoritative game bet / cashout ledger
  app.post(
    '/api/player/game-tx',
    verifySameOrigin,
    requireCustomHeader,
    requirePlayerAuth,
    (req: Request, res: Response) => {
      if (vault.settings.maintenanceMode) {
        res.status(403).json({ error: 'المنصة في وضع الصيانة حالياً' });
        return;
      }
      const acct = (req as Request & { playerAccount: string }).playerAccount;
      const player = vault.players[acct];
      const delta = Math.round((Number(req.body?.delta) || 0) * 100) / 100;
      const gameId =
        typeof req.body?.gameId === 'string' && req.body.gameId.trim()
          ? req.body.gameId.trim().slice(0, 24)
          : 'game';

      if (!Number.isFinite(delta) || delta === 0 || Math.abs(delta) > 5_000_000) {
        res.status(400).json({ error: 'قيمة العملية غير صالحة' });
        return;
      }

      const now = Date.now();
      const stakes = (player.pendingStakes ?? []).filter((s) => now - s.ts <= 30 * 60 * 1000);

      if (delta < 0) {
        const bet = Math.abs(delta);
        if (bet < vault.settings.minBet || bet > vault.settings.maxBet) {
          res.status(400).json({
            error: `قيمة الرهان يجب أن تكون بين ${vault.settings.minBet} و ${vault.settings.maxBet}`,
          });
          return;
        }
        if (player.balance < bet) {
          res.status(400).json({ error: 'الرصيد غير كافٍ' });
          return;
        }
        player.balance = Math.max(0, Math.round((player.balance - bet) * 100) / 100);
        stakes.push({ amount: bet, gameId, ts: now });
        player.pendingStakes = stakes.slice(-10);
      } else {
        if (stakes.length === 0) {
          res.status(403).json({ error: 'لا يوجد رهان نشط لهذا المكسب' });
          return;
        }
        const matchedStake = stakes.shift()!;
        const maxAllowedWin = Math.round(matchedStake.amount * 1000 * 100) / 100;
        if (delta > maxAllowedWin) {
          res.status(403).json({ error: 'قيمة الربح تتجاوز الحد المسموح للجولة' });
          return;
        }
        player.pendingStakes = stakes;
        player.balance = Math.max(0, Math.round((player.balance + delta) * 100) / 100);
      }

      player.last_active_at = new Date().toISOString();
      persistVault();
      res.json({ balance: player.balance });
    }
  );

  app.post(
    '/api/player/notifications/read',
    verifySameOrigin,
    requireCustomHeader,
    requirePlayerAuth,
    (req: Request, res: Response) => {
      const acct = (req as Request & { playerAccount: string }).playerAccount;
      const now = new Date().toISOString();
      const map = vault.personalNotifications[acct];
      if (map) {
        for (const n of Object.values(map)) {
          if (!n.read_at) n.read_at = now;
        }
        persistVault();
      }
      res.json({ ok: true });
    }
  );

  // ── Admin Auth & Protected Dashboard APIs ──────────────────────────────────────
  app.get('/api/admin/status', (_req: Request, res: Response) => {
    const envPass = getEnvPasscode();
    const mode = envPass
      ? 'env'
      : vault.claimedAdminCredential
        ? 'claimed'
        : 'unclaimed';
    res.json({ configured: mode !== 'unclaimed', mode });
  });

  app.post(
    '/api/admin/bootstrap',
    verifySameOrigin,
    requireCustomHeader,
    (req: Request, res: Response) => {
      const ip = getClientIp(req);
      if (isRateLimited(ip)) {
        res.status(429).json({ error: 'محاولات كثيرة، حاول لاحقاً' });
        return;
      }

      if (getEnvPasscode() || vault.claimedAdminCredential) {
        res.status(409).json({ error: 'تم تأمين كلمة مرور الإدارة مسبقاً' });
        return;
      }

      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      if (password.length < 8 || password.length > 128) {
        res.status(400).json({ error: 'كلمة المرور يجب أن تكون 8 أحرف على الأقل' });
        return;
      }

      const salt = crypto.randomBytes(16).toString('hex');
      const hashHex = hashWithScrypt(password, salt);
      vault.claimedAdminCredential = { salt, hashHex };
      persistVault();
      clearFailedAttempts(ip);

      const token = issueAdminToken();
      res.status(201).json({ token, mode: 'claimed' });
    }
  );

  app.post(
    '/api/admin/login',
    verifySameOrigin,
    requireCustomHeader,
    (req: Request, res: Response) => {
      const ip = getClientIp(req);
      if (isRateLimited(ip)) {
        res.status(429).json({ error: 'تم حظر المحاولات مؤقتاً لكثرة المحاولات الخاطئة' });
        return;
      }

      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      if (!password) {
        res.status(400).json({ error: 'أدخل كلمة مرور الإدارة' });
        return;
      }

      const envPass = getEnvPasscode();
      let valid = false;
      if (envPass) {
        valid = verifyPasswordAgainstEnv(password, envPass);
      } else if (vault.claimedAdminCredential) {
        valid = verifyScrypt(password, vault.claimedAdminCredential);
      } else {
        res.status(409).json({ error: 'قم بتعيين كلمة مرور الإدارة أولاً' });
        return;
      }

      if (!valid) {
        recordFailedAttempt(ip);
        res.status(401).json({ error: 'كلمة المرور غير صحيحة' });
        return;
      }

      clearFailedAttempts(ip);
      const token = issueAdminToken();
      res.json({ token });
    }
  );

  app.post('/api/admin/logout', verifySameOrigin, requireCustomHeader, (_req: Request, res: Response) => {
    res.json({ ok: true });
  });

  app.get('/api/admin/verify', requireAdminBearer, (_req: Request, res: Response) => {
    res.json({ ok: true, settings: vault.settings });
  });

  app.get('/api/admin/state', requireAdminBearer, (_req: Request, res: Response) => {
    const publicPlayers: Record<string, ReturnType<typeof toPublicPlayer>> = {};
    for (const [acct, p] of Object.entries(vault.players)) {
      publicPlayers[acct] = toPublicPlayer(p);
    }
    const paymentMethodsMap: Record<string, unknown> = {};
    for (const m of getLockedPaymentMethods()) {
      paymentMethodsMap[m.id] = m;
    }
    res.json({
      settings: vault.settings,
      paymentMethods: paymentMethodsMap,
      players: publicPlayers,
      deposits: vault.deposits,
      withdrawals: vault.withdrawals,
      transactions: vault.transactions,
    });
  });

  app.post(
    '/api/admin/settings',
    verifySameOrigin,
    requireCustomHeader,
    requireAdminBearer,
    (req: Request, res: Response) => {
      const body = req.body;
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        res.status(400).json({ error: 'بيانات الإعدادات غير صالحة' });
        return;
      }
      vault.settings = sanitizeSettingsPatch(body as Record<string, unknown>, vault.settings);
      logAdminTx(
        `تحديث الإعدادات (أقل إيداع: ${vault.settings.minDeposit} ج.م)`,
        vault.settings.minDeposit,
        'settings',
        'settings'
      );
      persistVault();
      broadcastPlatformUpdate();
      res.json({ ok: true, settings: vault.settings });
    }
  );

  app.post(
    '/api/admin/players/create',
    verifySameOrigin,
    requireCustomHeader,
    requireAdminBearer,
    (req: Request, res: Response) => {
      const username = typeof req.body?.username === 'string' ? req.body.username.trim().slice(0, 64) : '';
      if (!username) {
        res.status(400).json({ error: 'اسم المستخدم مطلوب' });
        return;
      }
      const requestedId = typeof req.body?.accountNumber === 'string' ? req.body.accountNumber.trim() : '';
      if (requestedId && (!/^[A-Za-z0-9_-]{4,24}$/.test(requestedId) || vault.players[requestedId])) {
        res.status(400).json({ error: 'رقم الحساب غير صالح أو مستخدم مسبقاً' });
        return;
      }
      const accountNumber = requestedId || generateUniqueAccountNumber();
      const rawPassword = typeof req.body?.password === 'string' && req.body.password.trim()
        ? req.body.password.trim()
        : generateStrongPassword();
      const salt = crypto.randomBytes(16).toString('hex');
      const passwordHash = hashWithScrypt(rawPassword, salt);
      const balance = Math.max(0, Math.round((Number(req.body?.balance) || 0) * 100) / 100);
      const phone = typeof req.body?.phone === 'string' ? req.body.phone.trim().slice(0, 32) : '';
      const now = new Date().toISOString();

      const record: StoredPlayerRecord = {
        id: `usr-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
        account_number: accountNumber,
        username,
        passwordSalt: salt,
        passwordHash,
        phone,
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
      vault.players[accountNumber] = record;
      logAdminTx(`إنشاء حساب لاعب (${accountNumber})`, balance, accountNumber, 'create');
      persistVault();
      res.status(201).json({ ok: true, player: toPublicPlayer(record), generatedPassword: rawPassword });
    }
  );

  app.post(
    '/api/admin/players/balance',
    verifySameOrigin,
    requireCustomHeader,
    requireAdminBearer,
    (req: Request, res: Response) => {
      const accountNumber =
        typeof req.body?.accountNumber === 'string' ? req.body.accountNumber.trim() : '';
      const action = req.body?.action;
      const amount = Number(req.body?.amount);
      const note = typeof req.body?.note === 'string' ? req.body.note.trim().slice(0, 200) : '';

      const player = vault.players[accountNumber];
      if (!player) {
        res.status(404).json({ error: 'رقم الحساب (ID) غير مسجل في النظام' });
        return;
      }
      if (!Number.isFinite(amount) || amount < 0 || amount > 10_000_000) {
        res.status(400).json({ error: 'المبلغ غير صالح' });
        return;
      }

      const oldBal = Number(player.balance) || 0;
      let newBal = oldBal;
      if (action === 'add') {
        newBal = Math.round((oldBal + amount) * 100) / 100;
        player.total_deposited = Math.round(((player.total_deposited || 0) + amount) * 100) / 100;
        pushNotificationToVault(
          accountNumber,
          'تم شحن رصيدك بنجاح',
          note || `تمت إضافة ${amount.toFixed(2)} ج.م إلى حسابك بواسطة الإدارة.`,
          'success'
        );
        logAdminTx(`إيداع عبر الـ ID (${accountNumber})`, amount, accountNumber, 'deposit');
      } else if (action === 'deduct') {
        newBal = Math.max(0, Math.round((oldBal - amount) * 100) / 100);
        pushNotificationToVault(
          accountNumber,
          'تعديل في الرصيد',
          note || `تم خصم ${amount.toFixed(2)} ج.م من رصيدك.`,
          'warning'
        );
        logAdminTx(`خصم عبر الـ ID (${accountNumber})`, -amount, accountNumber, 'deduct');
      } else if (action === 'set') {
        newBal = Math.round(amount * 100) / 100;
        logAdminTx(`تعيين رصيد (${accountNumber}) إلى ${newBal.toFixed(2)}`, newBal, accountNumber, 'set');
      } else {
        res.status(400).json({ error: 'نوع العملية غير صالح' });
        return;
      }

      player.balance = newBal;
      player.last_active_at = new Date().toISOString();
      persistVault();
      pushPlayerStream(accountNumber);
      res.json({ ok: true, player: toPublicPlayer(player) });
    }
  );

  app.post(
    '/api/admin/players/update',
    verifySameOrigin,
    requireCustomHeader,
    requireAdminBearer,
    (req: Request, res: Response) => {
      const accountNumber =
        typeof req.body?.accountNumber === 'string' ? req.body.accountNumber.trim() : '';
      const player = vault.players[accountNumber];
      if (!player) {
        res.status(404).json({ error: 'اللاعب غير موجود' });
        return;
      }

      if (typeof req.body?.username === 'string' && req.body.username.trim()) {
        player.username = req.body.username.trim().slice(0, 64);
      }
      if (typeof req.body?.email === 'string') {
        player.email = req.body.email.trim().slice(0, 120);
      }
      if (typeof req.body?.phone === 'string') {
        player.phone = req.body.phone.trim().slice(0, 32);
      }
      if (typeof req.body?.country === 'string' && req.body.country.trim()) {
        player.country = req.body.country.trim().slice(0, 8);
      }
      if (typeof req.body?.currency === 'string' && req.body.currency.trim()) {
        player.currency = req.body.currency.trim().slice(0, 8);
      }
      if (typeof req.body?.newPassword === 'string' && req.body.newPassword.trim()) {
        const pw = req.body.newPassword.trim();
        if (pw.length < 4 || pw.length > 128) {
          res.status(400).json({ error: 'كلمة المرور الجديدة يجب أن تكون 4 أحرف على الأقل' });
          return;
        }
        const salt = crypto.randomBytes(16).toString('hex');
        player.passwordSalt = salt;
        player.passwordHash = hashWithScrypt(pw, salt);
      }
      if (typeof req.body?.banned === 'boolean') {
        player.isBanned = req.body.banned;
      }

      player.last_active_at = new Date().toISOString();
      logAdminTx(`تحديث بيانات البروفايل ${accountNumber}`, 0, accountNumber, 'profile');
      persistVault();
      pushPlayerStream(accountNumber);
      res.json({ ok: true, player: toPublicPlayer(player) });
    }
  );

  app.post(
    '/api/admin/players/ban',
    verifySameOrigin,
    requireCustomHeader,
    requireAdminBearer,
    (req: Request, res: Response) => {
      const account = typeof req.body?.accountNumber === 'string' ? req.body.accountNumber.trim() : '';
      const banned = Boolean(req.body?.banned);
      const player = vault.players[account];
      if (!player) {
        res.status(404).json({ error: 'رقم الحساب غير موجود' });
        return;
      }
      player.isBanned = banned;
      logAdminTx(`${banned ? 'حظر' : 'فك حظر'} الحساب ${account}`, 0, account, 'ban');
      persistVault();
      pushPlayerStream(account);
      res.json({ ok: true, banned });
    }
  );

  app.post(
    '/api/admin/players/delete',
    verifySameOrigin,
    requireCustomHeader,
    requireAdminBearer,
    (req: Request, res: Response) => {
      const accountNumber =
        typeof req.body?.accountNumber === 'string' ? req.body.accountNumber.trim() : '';
      if (!vault.players[accountNumber]) {
        res.status(404).json({ error: 'اللاعب غير موجود' });
        return;
      }
      delete vault.players[accountNumber];
      delete vault.personalNotifications[accountNumber];
      logAdminTx(`حذف حساب اللاعب ${accountNumber}`, 0, accountNumber, 'delete');
      persistVault();
      res.json({ ok: true });
    }
  );

  app.post(
    '/api/admin/deposits/review',
    verifySameOrigin,
    requireCustomHeader,
    requireAdminBearer,
    (req: Request, res: Response) => {
      const depId = typeof req.body?.depId === 'string' ? req.body.depId.trim() : '';
      const status = req.body?.status === 'approved' ? 'approved' : req.body?.status === 'rejected' ? 'rejected' : '';
      const dep = vault.deposits[depId];
      if (!dep || !status) {
        res.status(404).json({ error: 'طلب الإيداع غير موجود' });
        return;
      }
      if (dep.status !== 'pending') {
        res.status(409).json({ error: 'تمت مراجعة هذا الطلب مسبقاً' });
        return;
      }

      const now = new Date().toISOString();
      const acct = dep.account_number;
      const amount = Math.max(0, Number(dep.amount) || 0);

      if (status === 'approved') {
        if (dep.credited) {
          res.status(409).json({ error: 'تمت إضافة هذا الإيداع مسبقاً' });
          return;
        }
        const player = vault.players[acct];
        if (!player) {
          res.status(404).json({ error: 'حساب اللاعب غير موجود' });
          return;
        }
        player.balance = Math.round(((Number(player.balance) || 0) + amount) * 100) / 100;
        player.total_deposited = Math.round(((Number(player.total_deposited) || 0) + amount) * 100) / 100;
        player.last_active_at = now;
        dep.status = 'approved';
        dep.credited = true;
        dep.reviewed_at = now;

        pushNotificationToVault(
          acct,
          'تم قبول الإيداع',
          `تمت إضافة ${amount.toFixed(2)} ج.م إلى رصيدك عبر ${dep.methodLabel}.`,
          'success'
        );
        logAdminTx(`اعتماد إيداع ${acct}`, amount, acct, 'deposit-approve');
      } else {
        dep.status = 'rejected';
        dep.credited = false;
        dep.reviewed_at = now;
        pushNotificationToVault(
          acct,
          'تم رفض طلب الإيداع',
          `تم رفض طلب الإيداع بمبلغ ${amount.toFixed(2)} ج.م عبر ${dep.methodLabel} ولم يُضف أي رصيد.`,
          'warning'
        );
        logAdminTx(`رفض إيداع ${acct || depId}`, 0, acct || depId, 'deposit-reject');
      }

      persistVault();
      pushPlayerStream(acct);
      res.json({ ok: true, deposit: dep });
    }
  );

  app.post(
    '/api/admin/withdrawals/review',
    verifySameOrigin,
    requireCustomHeader,
    requireAdminBearer,
    (req: Request, res: Response) => {
      const wdId = typeof req.body?.wdId === 'string' ? req.body.wdId.trim() : '';
      const status = req.body?.status === 'approved' ? 'approved' : req.body?.status === 'rejected' ? 'rejected' : '';
      const wd = vault.withdrawals[wdId];
      if (!wd || !status) {
        res.status(404).json({ error: 'طلب السحب غير موجود' });
        return;
      }
      if (wd.status !== 'pending') {
        res.status(409).json({ error: 'تمت مراجعة هذا الطلب مسبقاً' });
        return;
      }

      const now = new Date().toISOString();
      const acct = wd.account_number;
      const player = vault.players[acct];
      wd.status = status;
      wd.reviewed_at = now;

      if (status === 'rejected' && player) {
        player.balance = Math.round(((Number(player.balance) || 0) + Number(wd.amount)) * 100) / 100;
        pushNotificationToVault(
          acct,
          'تم رفض السحب وإرجاع الرصيد',
          `تم رفض طلب السحب وإرجاع ${Number(wd.amount).toFixed(2)} ج.م إلى رصيدك.`,
          'warning'
        );
        logAdminTx(`رفض سحب وإرجاع رصيد ${acct}`, wd.amount, acct, 'withdraw-reject');
      } else if (status === 'approved') {
        if (player) {
          player.total_withdrawn =
            Math.round(((Number(player.total_withdrawn) || 0) + Number(wd.amount)) * 100) / 100;
        }
        pushNotificationToVault(
          acct,
          'تم تحويل السحب بنجاح',
          `تم إرسال مبلغ ${Number(wd.amount).toFixed(2)} ج.م إلى ${wd.wallet_number}.`,
          'success'
        );
        logAdminTx(`تأكيد سحب ${acct || ''}`, wd.amount, acct, 'withdraw-approve');
      }

      persistVault();
      if (acct) pushPlayerStream(acct);
      res.json({ ok: true, withdrawal: wd });
    }
  );

  app.post(
    '/api/admin/notifications/send',
    verifySameOrigin,
    requireCustomHeader,
    requireAdminBearer,
    (req: Request, res: Response) => {
      const target = typeof req.body?.target === 'string' ? req.body.target.trim() : '';
      const title = typeof req.body?.title === 'string' ? req.body.title.trim() : '';
      const body = typeof req.body?.body === 'string' ? req.body.body.trim() : '';
      const kind =
        req.body?.kind === 'success' || req.body?.kind === 'warning' ? req.body.kind : 'info';

      if (!title) {
        res.status(400).json({ error: 'عنوان الإشعار مطلوب' });
        return;
      }
      if (target && !vault.players[target]) {
        res.status(404).json({ error: 'رقم حساب اللاعب المستهدف غير موجود' });
        return;
      }

      const notif = pushNotificationToVault(target || null, title, body, kind);
      logAdminTx(
        target ? `إشعار للحساب ${target}: ${title}` : `إشعار عام: ${title}`,
        0,
        target || 'broadcast',
        'notif'
      );
      persistVault();
      if (target) {
        pushPlayerStream(target);
      } else {
        broadcastPlatformUpdate();
      }
      res.status(201).json({ ok: true, notification: notif });
    }
  );

  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'API endpoint not found' });
  });

  app.use((err: unknown, req: Request, res: Response, next: NextFunction) => {
    if (req.path.startsWith('/api/')) {
      const message = err instanceof Error ? err.message : 'Server error';
      res.status(500).json({ error: message });
      return;
    }
    next(err);
  });

  // Serve standalone Admin Dashboard (protected by in-app Bearer auth gate)
  const dashboardDir = path.resolve(__dirname, 'dashboard');
  const distDashboardDir = path.resolve(__dirname, 'dist', 'dashboard');
  const activeDashboardDir =
    IS_PROD && fs.existsSync(distDashboardDir) ? distDashboardDir : dashboardDir;

  app.use('/dashboard', express.static(activeDashboardDir, { index: 'index.html' }));
  app.get('/dashboard', (_req: Request, res: Response) => {
    res.sendFile(path.join(activeDashboardDir, 'index.html'));
  });

  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        ws: { server: httpServer },
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (req: Request, res: Response, next: NextFunction) => {
      if (req.path.startsWith('/api/') || req.path.startsWith('/dashboard')) {
        next();
        return;
      }
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  // Ensure initial vault file exists encrypted on disk
  if (!vault.settings) {
    vault.settings = { ...DEFAULT_SERVER_SETTINGS };
  }
  persistVault();

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`Server listening on http://0.0.0.0:${PORT}`);
  });
}

void createServer();
