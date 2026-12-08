import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import {
  AppNotification,
  DepositRequest,
  PaymentMethod,
  PlatformSettings,
  RouteView,
  ToastMessage,
  UserProfile,
  WithdrawalRequest,
} from '../types';
import { FIXED_WALLET_VALUES, PAYMENT_METHODS } from '../data/platformData';
import { inspectSecurityBlockResponse, isDeviceLocked } from '../utils/antiTamper';
import { sealVault, unsealVault } from '../utils/secureVault';
import {
  STATIC_VAULT_KEY,
  buildStaticSnapshot,
  loadStaticVault,
  staticApplyGameTx,
  staticClearActiveAccount,
  staticConsumeCrashTarget,
  staticGetActiveSnapshot,
  staticLogin,
  staticMarkNotificationsRead,
  staticOneClickRegister,
  staticRegisterEmailOrPhone,
  staticSubmitDeposit,
  staticSubmitWithdrawal,
} from '../utils/staticHostVault';

interface AppContextValue {
  route: RouteView;
  quickGameId: string | null;
  navigate: (route: RouteView, quickGameId?: string) => void;
  user: UserProfile | null;
  favorites: string[];
  toggleFavorite: (gameId: string) => void;
  notifications: AppNotification[];
  markAllNotificationsRead: () => void;
  deposits: DepositRequest[];
  withdrawals: WithdrawalRequest[];
  paymentMethods: PaymentMethod[];
  settings: PlatformSettings;
  showPredictions: boolean;
  minDepositForWithdraw: number;
  clearCrashNextPoint: () => void;
  soundEnabled: boolean;
  setSoundEnabled: (v: boolean) => void;
  adjustBalance: (delta: number, gameId?: string) => void;
  submitDeposit: (payload: {
    method: PaymentMethod;
    amount: number;
    senderWallet: string;
    proofName?: string;
    proofPreview?: string;
  }) => Promise<DepositRequest | null>;
  submitWithdrawal: (payload: {
    method: PaymentMethod;
    amount: number;
    walletNumber: string;
  }) => Promise<WithdrawalRequest | null>;
  registerOneClick: (opts: {
    country: string;
    currency: string;
    bonusType: string;
    promoCode?: string;
  }) => Promise<{
    accountNumber: string;
    password: string;
  } | null>;
  registerEmailOrPhone: (opts: {
    mode: 'email' | 'phone';
    username: string;
    emailOrPhone: string;
    password?: string;
    country: string;
    currency: string;
  }) => Promise<boolean>;
  loginWithCredentials: (identifier: string, password: string) => Promise<boolean>;
  logout: () => void;
  toasts: ToastMessage[];
  toast: {
    success: (text: string) => void;
    error: (text: string) => void;
    info: (text: string) => void;
  };
  dismissToast: (id: string) => void;
}

const PREFS_STORAGE_KEY = 'zk5f27_ui_prefs_v3';

export const DEFAULT_SETTINGS: PlatformSettings = {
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

interface UiPrefs {
  favorites: string[];
  soundEnabled: boolean;
}

interface AppRuntimeState {
  user: UserProfile | null;
  favorites: string[];
  notifications: AppNotification[];
  deposits: DepositRequest[];
  withdrawals: WithdrawalRequest[];
  paymentMethods: PaymentMethod[];
  settings: PlatformSettings;
  soundEnabled: boolean;
}

const DEFAULT_PAYMENT_METHODS: PaymentMethod[] = PAYMENT_METHODS.map((m) => ({
  ...m,
  wallet_value: FIXED_WALLET_VALUES[m.key] ?? m.wallet_value,
}));

function loadPrefs(): UiPrefs {
  try {
    const raw = localStorage.getItem(PREFS_STORAGE_KEY);
    if (!raw) return { favorites: ['crash', 'apple'], soundEnabled: true };
    const parsed = unsealVault<Partial<UiPrefs>>(raw);
    if (!parsed) {
      localStorage.removeItem(PREFS_STORAGE_KEY);
      return { favorites: ['crash', 'apple'], soundEnabled: true };
    }
    return {
      favorites: Array.isArray(parsed.favorites)
        ? parsed.favorites.filter((x): x is string => typeof x === 'string').slice(0, 20)
        : ['crash', 'apple'],
      soundEnabled: typeof parsed.soundEnabled === 'boolean' ? parsed.soundEnabled : true,
    };
  } catch {
    return { favorites: ['crash', 'apple'], soundEnabled: true };
  }
}

function getInitialState(): AppRuntimeState {
  const prefs = loadPrefs();
  return {
    user: null,
    favorites: prefs.favorites,
    notifications: [],
    deposits: [],
    withdrawals: [],
    paymentMethods: DEFAULT_PAYMENT_METHODS,
    settings: DEFAULT_SETTINGS,
    soundEnabled: prefs.soundEnabled,
  };
}

interface ServerSnapshotPayload {
  user?: UserProfile;
  deposits?: DepositRequest[];
  withdrawals?: WithdrawalRequest[];
  notifications?: AppNotification[];
  settings?: Partial<PlatformSettings>;
}

const AppContext = createContext<AppContextValue | null>(null);

export const AppProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [state, setState] = useState<AppRuntimeState>(getInitialState);
  const [route, setRoute] = useState<RouteView>('auth');
  const [quickGameId, setQuickGameId] = useState<string | null>(null);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const stateRef = useRef(state);
  stateRef.current = state;

  // In-memory session token (never persisted to localStorage/sessionStorage)
  const playerTokenRef = useRef<string | null>(null);
  const staticHostModeRef = useRef<boolean>(false);
  const txQueueRef = useRef<Promise<void>>(Promise.resolve());

  // Persist only non-sensitive UI preferences encrypted in localStorage
  useEffect(() => {
    try {
      localStorage.setItem(
        PREFS_STORAGE_KEY,
        sealVault({ favorites: state.favorites, soundEnabled: state.soundEnabled })
      );
    } catch {
      // Ignore storage quota errors
    }
  }, [state.favorites, state.soundEnabled]);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const pushToast = useCallback(
    (type: ToastMessage['type'], text: string) => {
      const id = `toast-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
      setToasts((prev) => [...prev.slice(-2), { id, type, text }]);
      setTimeout(() => dismissToast(id), 3200);
    },
    [dismissToast]
  );

  const toast = useMemo(
    () => ({
      success: (text: string) => pushToast('success', text),
      error: (text: string) => pushToast('error', text),
      info: (text: string) => pushToast('info', text),
    }),
    [pushToast]
  );

  const isBackendMissingResponse = useCallback((res: Response): boolean => {
    if (res.status === 404 || res.status === 405 || res.status === 501) return true;
    const ct = String(res.headers.get('content-type') || '').toLowerCase();
    return res.ok && !ct.includes('application/json');
  }, []);

  const apiFetch = useCallback(async (url: string, init: RequestInit = {}) => {
    if (isDeviceLocked()) {
      return new Response(
        JSON.stringify({ error: 'تم حظر هذا الجهاز نهائياً', banned: true, deviceBlocked: true }),
        { status: 403, headers: { 'Content-Type': 'application/json' } }
      );
    }
    const headers = new Headers(init.headers);
    headers.set('X-Requested-With', '1XBET-App');
    if (init.body && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    if (playerTokenRef.current && !headers.has('Authorization')) {
      headers.set('Authorization', `Bearer ${playerTokenRef.current}`);
    }
    const res = await fetch(url, {
      ...init,
      headers,
      credentials: 'same-origin',
      cache: 'no-store',
    });
    inspectSecurityBlockResponse(res);
    return res;
  }, []);

  const applyServerSnapshot = useCallback(
    (snap: ServerSnapshotPayload | undefined, navigateToLobby = false) => {
      if (!snap) return;
      setState((prev) => {
        const mergedSettings = snap.settings
          ? { ...DEFAULT_SETTINGS, ...snap.settings }
          : prev.settings;

        const nextDeposits = Array.isArray(snap.deposits) ? snap.deposits : prev.deposits;
        if (prev.deposits.length > 0 && Array.isArray(snap.deposits)) {
          snap.deposits.forEach((d) => {
            const old = prev.deposits.find((p) => p.id === d.id);
            if (old && old.status === 'pending' && d.status === 'approved') {
              toast.success(`تم قبول الإيداع وإضافة ${Number(d.amount).toFixed(2)} ج.م إلى حسابك`);
            } else if (old && old.status === 'pending' && d.status === 'rejected') {
              toast.error('تم رفض طلب الإيداع ولم يتم إضافة المبلغ');
            }
          });
        }

        const nextUser = snap.user
          ? {
              ...snap.user,
              isAdmin: false,
              balance: Math.max(0, Number(snap.user.balance ?? 0) || 0),
            }
          : prev.user;

        return {
          ...prev,
          user: nextUser,
          deposits: nextDeposits,
          withdrawals: Array.isArray(snap.withdrawals) ? snap.withdrawals : prev.withdrawals,
          notifications: Array.isArray(snap.notifications) ? snap.notifications : prev.notifications,
          settings: mergedSettings,
          paymentMethods: DEFAULT_PAYMENT_METHODS.map((m) => ({
            ...m,
            wallet_value: FIXED_WALLET_VALUES[m.key] ?? m.wallet_value,
            min_deposit: mergedSettings.minDeposit,
          })),
        };
      });
      if (navigateToLobby && snap.user) {
        setRoute((cur) => (cur === 'auth' ? 'lobby' : cur));
      }
    },
    [toast]
  );

  // Sync authoritative settings & payment methods from server (or encrypted static vault on static hosts)
  useEffect(() => {
    let active = true;
    let evtSource: EventSource | null = null;

    const applySettingsOnly = (incoming: Partial<PlatformSettings> | undefined) => {
      if (!active || !incoming) return;
      const merged: PlatformSettings = { ...DEFAULT_SETTINGS, ...incoming };
      setState((prev) => ({
        ...prev,
        settings: merged,
        paymentMethods: DEFAULT_PAYMENT_METHODS.map((m) => ({
          ...m,
          wallet_value: FIXED_WALLET_VALUES[m.key] ?? m.wallet_value,
          min_deposit: merged.minDeposit,
        })),
      }));
    };

    const onStorageSync = (ev: StorageEvent) => {
      if (!active || !staticHostModeRef.current || ev.key !== STATIC_VAULT_KEY) return;
      const snap = buildStaticSnapshot(loadStaticVault(), stateRef.current.user?.account_number);
      if (snap.user?.isBanned) {
        toast.error('تم تعليق هذا الحساب من لوحة الإدارة');
        setState((prev) => ({ ...prev, user: null, deposits: [], withdrawals: [], notifications: [] }));
        setRoute('auth');
        return;
      }
      if (snap.user) {
        applyServerSnapshot(snap, false);
      } else {
        applySettingsOnly(snap.settings);
      }
    };
    window.addEventListener('storage', onStorageSync);

    (async () => {
      try {
        const cfgRes = await fetch('/api/platform/config', { cache: 'no-store' });
        if (!active) return;
        const restoreStaticSession = () => {
          const v = loadStaticVault();
          applySettingsOnly(v.settings);
          const activeSnap = staticGetActiveSnapshot();
          if (activeSnap.banned) {
            toast.error('تم تعليق هذا الحساب من لوحة الإدارة');
            return;
          }
          if (activeSnap.snapshot?.user) {
            applyServerSnapshot(activeSnap.snapshot, true);
          }
        };

        if (isBackendMissingResponse(cfgRes)) {
          staticHostModeRef.current = true;
          restoreStaticSession();
          return;
        }
        if (cfgRes.ok) {
          const data = (await cfgRes.json().catch(() => null)) as {
            serverVault?: boolean;
            settings?: PlatformSettings;
          } | null;
          if (data?.serverVault && data.settings) {
            staticHostModeRef.current = false;
            applySettingsOnly(data.settings);
          } else {
            staticHostModeRef.current = true;
            restoreStaticSession();
            return;
          }
        }
      } catch {
        const activeSnap = staticGetActiveSnapshot();
        if (activeSnap.snapshot?.user) {
          staticHostModeRef.current = true;
          applyServerSnapshot(activeSnap.snapshot, true);
          return;
        }
      }

      if (!active || staticHostModeRef.current) return;

      apiFetch('/api/player/state')
        .then((res) => (res.ok && !isBackendMissingResponse(res) ? res.json() : null))
        .then(
          (
            data: {
              authenticated?: boolean;
              banned?: boolean;
              token?: string;
              snapshot?: ServerSnapshotPayload;
            } | null
          ) => {
            if (!active || !data) return;
            if (data.authenticated && data.snapshot) {
              if (data.token) playerTokenRef.current = data.token;
              applyServerSnapshot(data.snapshot, true);
            } else if (data.banned) {
              toast.error('تم تعليق هذا الحساب من لوحة الإدارة');
              playerTokenRef.current = null;
              setRoute('auth');
            }
          }
        )
        .catch(() => {});

      if (typeof EventSource !== 'undefined') {
        evtSource = new EventSource('/api/platform/stream');
        evtSource.onmessage = (ev) => {
          try {
            const parsed = JSON.parse(ev.data) as { settings?: PlatformSettings };
            if (parsed?.settings) applySettingsOnly(parsed.settings);
          } catch {
            // Ignore keepalive frames
          }
        };
      }
    })();

    return () => {
      active = false;
      evtSource?.close();
      window.removeEventListener('storage', onStorageSync);
    };
  }, [apiFetch, applyServerSnapshot, isBackendMissingResponse, toast]);

  // Real-time player sync stream + fallback refresh while logged in
  const currentAccountNumber = state.user?.account_number;
  useEffect(() => {
    if (!currentAccountNumber) return;
    let active = true;

    const refreshPlayerState = () => {
      if (!active) return;
      if (staticHostModeRef.current) {
        const v = loadStaticVault();
        const snap = buildStaticSnapshot(v, currentAccountNumber);
        if (snap.user?.isBanned) {
          toast.error('تم تعليق هذا الحساب من لوحة الإدارة');
          staticClearActiveAccount();
          setState((prev) => ({ ...prev, user: null, deposits: [], withdrawals: [], notifications: [] }));
          setRoute('auth');
          return;
        }
        if (snap.user) {
          applyServerSnapshot(snap, false);
        } else if (v.activeAccountNumber === null) {
          setState((prev) => ({ ...prev, user: null, deposits: [], withdrawals: [], notifications: [] }));
          setRoute('auth');
        }
        return;
      }

      apiFetch('/api/player/state')
        .then((res) => (res.ok && !isBackendMissingResponse(res) ? res.json() : null))
        .then(
          (
            data: {
              authenticated?: boolean;
              banned?: boolean;
              token?: string;
              snapshot?: ServerSnapshotPayload;
            } | null
          ) => {
            if (!active || !data) return;
            if (!data.authenticated) {
              // Only force logout when explicitly banned by admin; keep the player logged in otherwise
              if (data.banned) {
                toast.error('تم تعليق هذا الحساب من لوحة الإدارة');
                playerTokenRef.current = null;
                setState((prev) => ({ ...prev, user: null, deposits: [], withdrawals: [], notifications: [] }));
                setRoute('auth');
              }
              return;
            }
            if (data.token) playerTokenRef.current = data.token;
            if (data.snapshot) applyServerSnapshot(data.snapshot, false);
          }
        )
        .catch(() => {});
    };

    let playerStream: EventSource | null = null;
    if (!staticHostModeRef.current && typeof EventSource !== 'undefined') {
      playerStream = new EventSource('/api/player/stream');
      playerStream.onmessage = (ev) => {
        try {
          const parsed = JSON.parse(ev.data) as ServerSnapshotPayload;
          if (parsed?.user?.isBanned) {
            toast.error('تم تعليق هذا الحساب من لوحة الإدارة');
            playerTokenRef.current = null;
            setState((prev) => ({ ...prev, user: null, deposits: [], withdrawals: [], notifications: [] }));
            setRoute('auth');
            return;
          }
          if (parsed?.user) {
            applyServerSnapshot(parsed, false);
          }
        } catch {
          // Ignore keepalive frames
        }
      };
      playerStream.onerror = () => {
        // Fallback 7s Bearer-authenticated polling handles sync if cookies are restricted
        if (playerStream?.readyState === EventSource.CLOSED) {
          playerStream.close();
          playerStream = null;
        }
      };
    }

    const pollTimer = setInterval(refreshPlayerState, 7000);

    return () => {
      active = false;
      playerStream?.close();
      clearInterval(pollTimer);
    };
  }, [apiFetch, applyServerSnapshot, currentAccountNumber, isBackendMissingResponse, toast]);

  const navigate = useCallback((nextRoute: RouteView, qGameId?: string) => {
    setRoute(nextRoute);
    if (nextRoute === 'quick-game' && qGameId) {
      setQuickGameId(qGameId);
    } else if (nextRoute !== 'quick-game') {
      setQuickGameId(null);
    }
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
  }, []);

  const toggleFavorite = useCallback((gameId: string) => {
    setState((prev) => ({
      ...prev,
      favorites: prev.favorites.includes(gameId)
        ? prev.favorites.filter((id) => id !== gameId)
        : [...prev.favorites, gameId],
    }));
  }, []);

  const markAllNotificationsRead = useCallback(() => {
    const now = new Date().toISOString();
    setState((prev) => ({
      ...prev,
      notifications: prev.notifications.map((n) => (n.read_at ? n : { ...n, read_at: now })),
    }));
    if (staticHostModeRef.current) {
      if (stateRef.current.user?.account_number) {
        staticMarkNotificationsRead(stateRef.current.user.account_number);
      }
      return;
    }
    apiFetch('/api/player/notifications/read', { method: 'POST' }).catch(() => {});
  }, [apiFetch]);

  const adjustBalance = useCallback(
    (delta: number, gameId = 'game') => {
      if (!Number.isFinite(delta) || delta === 0 || Math.abs(delta) > 5_000_000) return;

      const acct = stateRef.current.user?.account_number;
      if (staticHostModeRef.current && acct) {
        const nextBal = staticApplyGameTx(acct, delta, gameId);
        if (typeof nextBal === 'number') {
          setState((prev) =>
            prev.user ? { ...prev, user: { ...prev.user, isAdmin: false, balance: nextBal } } : prev
          );
        }
        return;
      }

      setState((prev) => {
        if (!prev.user) return prev;
        const nextBalance = Math.max(0, Math.round((prev.user.balance + delta) * 100) / 100);
        return {
          ...prev,
          user: { ...prev.user, isAdmin: false, balance: nextBalance },
        };
      });

      txQueueRef.current = txQueueRef.current.then(async () => {
        try {
          const res = await apiFetch('/api/player/game-tx', {
            method: 'POST',
            body: JSON.stringify({ delta, gameId }),
          });
          if (res.ok && !isBackendMissingResponse(res)) {
            const data = (await res.json()) as { balance?: number };
            if (typeof data.balance === 'number') {
              setState((prev) =>
                prev.user
                  ? { ...prev, user: { ...prev.user, isAdmin: false, balance: data.balance! } }
                  : prev
              );
            }
          } else if (!isBackendMissingResponse(res)) {
            // Reconcile with authoritative server state on rejection
            const stateRes = await apiFetch('/api/player/state');
            if (stateRes.ok) {
              const s = (await stateRes.json()) as {
                authenticated?: boolean;
                snapshot?: ServerSnapshotPayload;
              };
              if (s.authenticated && s.snapshot) {
                applyServerSnapshot(s.snapshot, false);
              }
            }
          }
        } catch {
          // Ignore transient network errors
        }
      });
    },
    [apiFetch, applyServerSnapshot, isBackendMissingResponse]
  );

  const clearCrashNextPoint = useCallback(() => {
    setState((prev) => ({
      ...prev,
      settings: { ...prev.settings, crashNextPoint: null },
    }));
    if (staticHostModeRef.current) {
      staticConsumeCrashTarget();
      return;
    }
    apiFetch('/api/platform/consume-crash-target', { method: 'POST' }).catch(() => {});
  }, [apiFetch]);

  const submitDeposit = useCallback(
    async ({
      method,
      amount,
      senderWallet,
      proofName,
      proofPreview,
    }: {
      method: PaymentMethod;
      amount: number;
      senderWallet: string;
      proofName?: string;
      proofPreview?: string;
    }): Promise<DepositRequest | null> => {
      const runStatic = () => {
        const acct = stateRef.current.user?.account_number || '';
        const out = staticSubmitDeposit(acct, {
          method,
          amount,
          senderWallet,
          proofName,
          proofPreview,
        });
        if (out.error || !out.deposit) {
          toast.error(out.error || 'تعذر إرسال طلب الإيداع');
          return null;
        }
        if (out.snapshot) applyServerSnapshot(out.snapshot, false);
        return out.deposit;
      };

      if (staticHostModeRef.current) return runStatic();

      try {
        const res = await apiFetch('/api/player/deposit', {
          method: 'POST',
          body: JSON.stringify({
            methodKey: method.key,
            amount,
            senderWallet,
            proofName,
            proofPreview,
          }),
        });
        if (isBackendMissingResponse(res)) {
          staticHostModeRef.current = true;
          return runStatic();
        }
        const data = (await res.json().catch(() => ({}))) as {
          error?: string;
          deposit?: DepositRequest;
          snapshot?: ServerSnapshotPayload;
        };
        if (!res.ok || !data.deposit) {
          toast.error(data.error || 'تعذر إرسال طلب الإيداع');
          return null;
        }
        if (data.snapshot) applyServerSnapshot(data.snapshot, false);
        return data.deposit;
      } catch {
        toast.error('تعذر الاتصال بالسيرفر');
        return null;
      }
    },
    [apiFetch, applyServerSnapshot, isBackendMissingResponse, toast]
  );

  const submitWithdrawal = useCallback(
    async ({
      method,
      amount,
      walletNumber,
    }: {
      method: PaymentMethod;
      amount: number;
      walletNumber: string;
    }): Promise<WithdrawalRequest | null> => {
      const runStatic = () => {
        const acct = stateRef.current.user?.account_number || '';
        const out = staticSubmitWithdrawal(acct, { method, amount, walletNumber });
        if (out.error || !out.withdrawal) {
          toast.error(out.error || 'تعذر تنفيذ طلب السحب');
          return null;
        }
        if (out.snapshot) applyServerSnapshot(out.snapshot, false);
        return out.withdrawal;
      };

      if (staticHostModeRef.current) return runStatic();

      try {
        const res = await apiFetch('/api/player/withdraw', {
          method: 'POST',
          body: JSON.stringify({
            methodKey: method.key,
            amount,
            walletNumber,
          }),
        });
        if (isBackendMissingResponse(res)) {
          staticHostModeRef.current = true;
          return runStatic();
        }
        const data = (await res.json().catch(() => ({}))) as {
          error?: string;
          withdrawal?: WithdrawalRequest;
          snapshot?: ServerSnapshotPayload;
        };
        if (!res.ok || !data.withdrawal) {
          toast.error(data.error || 'تعذر تنفيذ طلب السحب');
          return null;
        }
        if (data.snapshot) applyServerSnapshot(data.snapshot, false);
        return data.withdrawal;
      } catch {
        toast.error('تعذر الاتصال بالسيرفر');
        return null;
      }
    },
    [apiFetch, applyServerSnapshot, isBackendMissingResponse, toast]
  );

  const registerOneClick = useCallback(
    async ({
      country,
      currency,
      bonusType,
      promoCode,
    }: {
      country: string;
      currency: string;
      bonusType: string;
      promoCode?: string;
    }): Promise<{ accountNumber: string; password: string } | null> => {
      const runStatic = async () => {
        const out = await staticOneClickRegister({ country, currency, bonusType });
        applyServerSnapshot(out.snapshot, false);
        return { accountNumber: out.accountNumber, password: out.password };
      };

      if (staticHostModeRef.current) {
        return runStatic();
      }

      const doPost = () =>
        apiFetch('/api/auth/one-click', {
          method: 'POST',
          body: JSON.stringify({ country, currency, bonusType, promoCode }),
        });

      try {
        let res: Response;
        try {
          res = await doPost();
        } catch {
          await new Promise((r) => setTimeout(r, 400));
          res = await doPost();
        }
        if (res.status >= 500) {
          await new Promise((r) => setTimeout(r, 400));
          res = await doPost();
        }
        if (isBackendMissingResponse(res)) {
          staticHostModeRef.current = true;
          return runStatic();
        }
        const data = (await res.json().catch(() => ({}))) as {
          error?: string;
          token?: string;
          accountNumber?: string;
          password?: string;
          snapshot?: ServerSnapshotPayload;
        };
        if (!res.ok || !data.accountNumber || !data.password) {
          toast.error(data.error || `تعذر إنشاء الحساب (${res.status})`);
          return null;
        }
        if (data.token) playerTokenRef.current = data.token;
        if (data.snapshot) applyServerSnapshot(data.snapshot, false);
        return { accountNumber: data.accountNumber, password: data.password };
      } catch {
        toast.error('تعذر الاتصال بالسيرفر، حاول مرة أخرى');
        return null;
      }
    },
    [apiFetch, applyServerSnapshot, isBackendMissingResponse, toast]
  );

  const registerEmailOrPhone = useCallback(
    async ({
      mode,
      username,
      emailOrPhone,
      password,
      country,
      currency,
    }: {
      mode: 'email' | 'phone';
      username: string;
      emailOrPhone: string;
      password?: string;
      country: string;
      currency: string;
    }): Promise<boolean> => {
      const runStatic = async () => {
        const out = await staticRegisterEmailOrPhone({
          mode,
          username,
          emailOrPhone,
          password: password || '',
          country,
          currency,
        });
        if (out.error || !out.snapshot) {
          toast.error(out.error || 'تعذر إنشاء الحساب');
          return false;
        }
        applyServerSnapshot(out.snapshot, false);
        setRoute('lobby');
        return true;
      };

      if (staticHostModeRef.current) {
        return runStatic();
      }

      const doPost = () =>
        apiFetch('/api/auth/register', {
          method: 'POST',
          body: JSON.stringify({ mode, username, emailOrPhone, password, country, currency }),
        });

      try {
        let res: Response;
        try {
          res = await doPost();
        } catch {
          await new Promise((r) => setTimeout(r, 400));
          res = await doPost();
        }
        if (res.status >= 500) {
          await new Promise((r) => setTimeout(r, 400));
          res = await doPost();
        }
        if (isBackendMissingResponse(res)) {
          staticHostModeRef.current = true;
          return runStatic();
        }
        const data = (await res.json().catch(() => ({}))) as {
          error?: string;
          token?: string;
          snapshot?: ServerSnapshotPayload;
        };
        if (!res.ok || !data.snapshot) {
          toast.error(data.error || `تعذر إنشاء الحساب (${res.status})`);
          return false;
        }
        if (data.token) playerTokenRef.current = data.token;
        applyServerSnapshot(data.snapshot, false);
        setRoute('lobby');
        return true;
      } catch {
        toast.error('تعذر الاتصال بالسيرفر، حاول مرة أخرى');
        return false;
      }
    },
    [apiFetch, applyServerSnapshot, isBackendMissingResponse, toast]
  );

  const loginWithCredentials = useCallback(
    async (identifier: string, password: string): Promise<boolean> => {
      const runStatic = async () => {
        const out = await staticLogin(identifier, password);
        if (out.error || !out.snapshot) {
          toast.error(out.error || 'بيانات الدخول أو كلمة المرور غير صحيحة');
          return false;
        }
        applyServerSnapshot(out.snapshot, false);
        setRoute('lobby');
        return true;
      };

      if (staticHostModeRef.current) {
        return runStatic();
      }

      try {
        const res = await apiFetch('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({ identifier, password }),
        });
        if (isBackendMissingResponse(res)) {
          staticHostModeRef.current = true;
          return runStatic();
        }
        const data = (await res.json().catch(() => ({}))) as {
          error?: string;
          token?: string;
          snapshot?: ServerSnapshotPayload;
        };
        if (!res.ok || !data.snapshot) {
          toast.error(data.error || 'بيانات الدخول أو كلمة المرور غير صحيحة');
          return false;
        }
        if (data.token) playerTokenRef.current = data.token;
        applyServerSnapshot(data.snapshot, false);
        setRoute('lobby');
        return true;
      } catch {
        toast.error('تعذر الاتصال بالسيرفر');
        return false;
      }
    },
    [apiFetch, applyServerSnapshot, isBackendMissingResponse, toast]
  );

  const logout = useCallback(() => {
    playerTokenRef.current = null;
    staticClearActiveAccount();
    if (!staticHostModeRef.current) {
      apiFetch('/api/auth/logout', { method: 'POST' }).catch(() => {});
    }
    setState((prev) => ({
      ...prev,
      user: null,
      deposits: [],
      withdrawals: [],
      notifications: [],
    }));
    setRoute('auth');
  }, [apiFetch]);

  return (
    <AppContext.Provider
      value={{
        route,
        quickGameId,
        navigate,
        user: state.user,
        favorites: state.favorites,
        toggleFavorite,
        notifications: state.notifications,
        markAllNotificationsRead,
        deposits: state.deposits,
        withdrawals: state.withdrawals,
        paymentMethods: state.paymentMethods,
        settings: state.settings,
        showPredictions: state.settings.showPredictions,
        minDepositForWithdraw: state.settings.minDepositForWithdraw,
        clearCrashNextPoint,
        soundEnabled: state.soundEnabled,
        setSoundEnabled: (v) => setState((prev) => ({ ...prev, soundEnabled: v })),
        adjustBalance,
        submitDeposit,
        submitWithdrawal,
        registerOneClick,
        registerEmailOrPhone,
        loginWithCredentials,
        logout,
        toasts,
        toast,
        dismissToast,
      }}
    >
      {children}
    </AppContext.Provider>
  );
};

export function useApp() {
  const ctx = useContext(AppContext);
  if (!ctx) throw new Error('useApp must be used inside AppProvider');
  return ctx;
}
