// Runtime anti-tamper & inspection guard for the player platform
import {
  APPLE_MULTIPLIERS,
  FIXED_WALLET_NUMBERS,
  FIXED_WALLET_VALUES,
  PAYMENT_METHODS,
} from '../data/platformData';
import { sealVault, unsealVault } from './secureVault';

let initialized = false;
let deviceLocked = false;
const LEGACY_KEYS = ['ziko_5fa27_platform_state_v1'];
const PREFS_KEY = 'zk5f27_ui_prefs_v3';
const STATIC_VAULT_KEY = 'zk_static_vault_v4';
const DEVICE_PERM_LOCK_KEY = 'zk_dev_perm_v1';

function isAuthorizedScriptSrc(src: string): boolean {
  if (!src) return true;
  if (src.startsWith('/') || src.startsWith('./') || src.startsWith('blob:')) return true;
  try {
    return new URL(src, location.origin).origin === location.origin;
  } catch {
    return false;
  }
}

function renderPermanentDeviceBlockScreen(): void {
  if (typeof document === 'undefined' || !document.body) return;
  if (document.getElementById('zk-perm-ban-screen')) return;

  const overlay = document.createElement('div');
  overlay.id = 'zk-perm-ban-screen';
  overlay.setAttribute('dir', 'rtl');
  overlay.className =
    'fixed inset-0 z-[99999] flex items-center justify-center bg-[#081018] text-white p-6 text-center font-sans';

  const card = document.createElement('div');
  card.className =
    'max-w-md w-full rounded-2xl border border-red-500 bg-[#111d2b] p-7 shadow-2xl';

  const title = document.createElement('h1');
  title.className = 'text-xl font-extrabold text-red-400 mb-3';
  title.textContent = 'تم حظر هذا الجهاز نهائياً';

  const body = document.createElement('p');
  body.className = 'text-sm text-slate-300 leading-7';
  body.textContent =
    'تم رصد محاولة عبث أو استخدام أدوات غير مصرح بها، وتم حظر جهازك نهائياً من الدخول إلى المنصة.';

  card.appendChild(title);
  card.appendChild(body);
  overlay.appendChild(card);

  const root = document.getElementById('root');
  if (root) {
    root.replaceChildren();
  }
  document.body.appendChild(overlay);
}

function persistDeviceLockRecord(reason: string): void {
  try {
    localStorage.setItem(
      DEVICE_PERM_LOCK_KEY,
      sealVault({ locked: true, reason, ts: Date.now() })
    );
  } catch {
    // Ignore restricted storage
  }
}

function lockDevicePermanently(reason: string): void {
  deviceLocked = true;
  persistDeviceLockRecord(reason);
  try {
    localStorage.removeItem(PREFS_KEY);
  } catch {
    // ignore
  }
  if (document.body) {
    renderPermanentDeviceBlockScreen();
  } else {
    document.addEventListener('DOMContentLoaded', () => renderPermanentDeviceBlockScreen(), {
      once: true,
    });
  }
}

function checkExistingDeviceLock(): boolean {
  try {
    const raw = localStorage.getItem(DEVICE_PERM_LOCK_KEY);
    if (!raw) return false;
    const parsed = unsealVault<{ locked?: boolean }>(raw);
    if (!parsed || parsed.locked === true) {
      lockDevicePermanently('persisted_device_lock');
      return true;
    }
  } catch {
    // ignore
  }
  return false;
}

export function isDeviceLocked(): boolean {
  return deviceLocked;
}

export function inspectSecurityBlockResponse(res: Response): void {
  if (res.status !== 403) return;
  const ct = String(res.headers.get('content-type') || '').toLowerCase();
  if (!ct.includes('application/json')) return;
  res
    .clone()
    .json()
    .then((data: unknown) => {
      if (data && typeof data === 'object' && (data as { deviceBlocked?: boolean }).deviceBlocked === true) {
        lockDevicePermanently('server_device_ban');
      }
    })
    .catch(() => {});
}

export function initAntiTamper(): void {
  if (initialized || typeof window === 'undefined' || typeof document === 'undefined') {
    return;
  }
  initialized = true;

  if (checkExistingDeviceLock()) {
    return;
  }

  // Purge any legacy client-side state keys so balances/accounts live strictly in encrypted vaults
  try {
    for (const k of LEGACY_KEYS) {
      localStorage.removeItem(k);
    }
  } catch {
    // Ignore restricted storage
  }

  // Re-assert deep freeze on immutable payment & multiplier constants
  try {
    Object.freeze(FIXED_WALLET_NUMBERS);
    Object.freeze(FIXED_WALLET_VALUES);
    Object.freeze(APPLE_MULTIPLIERS);
    PAYMENT_METHODS.forEach((m) => Object.freeze(m));
    Object.freeze(PAYMENT_METHODS);
  } catch {
    // Already frozen
  }

  // Detect and lock permanently on tampered encrypted client storage values
  window.addEventListener('storage', (ev) => {
    if (ev.key === DEVICE_PERM_LOCK_KEY) {
      if (deviceLocked || !ev.newValue || !unsealVault(ev.newValue)) {
        lockDevicePermanently('lock_tamper');
      }
      return;
    }
    if ((ev.key === PREFS_KEY || ev.key === STATIC_VAULT_KEY) && ev.newValue) {
      if (!unsealVault(ev.newValue)) {
        try {
          localStorage.removeItem(ev.key);
        } catch {
          // ignore
        }
        lockDevicePermanently('storage_tamper');
      }
    }
  });

  // DOM Integrity Guard: strip unauthorized third-party scripts/iframes/embeds injected at runtime
  if (typeof MutationObserver !== 'undefined' && document.documentElement) {
    const scrubNode = (node: Node) => {
      if (!(node instanceof Element)) return;
      if (node.id === 'zk-perm-ban-screen') return;
      const tag = node.tagName;
      if (tag === 'OBJECT' || tag === 'EMBED' || tag === 'IFRAME') {
        node.remove();
        return;
      }
      if (tag === 'SCRIPT') {
        const src = node.getAttribute('src') || '';
        if (src && !isAuthorizedScriptSrc(src)) {
          node.remove();
          lockDevicePermanently('dom_script_injection');
          return;
        }
      }
      if (node.querySelectorAll) {
        node.querySelectorAll('object, embed, iframe').forEach((el) => el.remove());
        node.querySelectorAll('script[src]').forEach((el) => {
          const src = el.getAttribute('src') || '';
          if (src && !isAuthorizedScriptSrc(src)) {
            el.remove();
            lockDevicePermanently('dom_script_injection');
          }
        });
      }
    };

    const observer = new MutationObserver((mutations) => {
      for (const m of mutations) {
        m.addedNodes.forEach(scrubNode);
      }
    });
    observer.observe(document.documentElement, { childList: true, subtree: true });
  }

  // Block context menu outside form inputs
  document.addEventListener(
    'contextmenu',
    (e) => {
      const target = e.target as HTMLElement | null;
      const tag = target?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA') return;
      e.preventDefault();
    },
    { passive: false }
  );

  // Block common DevTools & source-view shortcuts
  document.addEventListener(
    'keydown',
    (e) => {
      const key = String(e.key || '').toUpperCase();
      const isCtrlOrMeta = e.ctrlKey || e.metaKey;

      if (key === 'F12') {
        e.preventDefault();
        return;
      }
      if (isCtrlOrMeta && e.shiftKey && (key === 'I' || key === 'J' || key === 'C' || key === 'K')) {
        e.preventDefault();
        return;
      }
      if (e.metaKey && e.altKey && (key === 'I' || key === 'J' || key === 'C' || key === 'U')) {
        e.preventDefault();
        return;
      }
      if (isCtrlOrMeta && (key === 'U' || key === 'S' || key === 'P')) {
        e.preventDefault();
      }
    },
    { passive: false }
  );

  // Block accidental drag-save of images/assets
  document.addEventListener(
    'dragstart',
    (e) => {
      const target = e.target as HTMLElement | null;
      if (target?.tagName === 'IMG' || target?.tagName === 'SVG') {
        e.preventDefault();
      }
    },
    { passive: false }
  );

  // Neutralize React DevTools inspection hook if present
  try {
    const win = window as unknown as Record<string, unknown>;
    const hook = win.__REACT_DEVTOOLS_GLOBAL_HOOK__ as
      | { inject?: unknown; onCommitFiberRoot?: unknown }
      | undefined;
    if (hook && typeof hook === 'object') {
      hook.inject = () => {};
      hook.onCommitFiberRoot = () => {};
    }
  } catch {
    // Ignore read-only hooks
  }

  // Silence verbose console output in production builds
  if (import.meta.env.PROD) {
    const noop = () => {};
    try {
      console.log = noop;
      console.info = noop;
      console.debug = noop;
      console.warn = noop;
      console.table = noop;
    } catch {
      // Ignore frozen console
    }
  }
}
