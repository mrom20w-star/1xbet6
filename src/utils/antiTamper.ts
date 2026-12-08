// Runtime anti-tamper & inspection guard for the player platform
import {
  APPLE_MULTIPLIERS,
  FIXED_WALLET_NUMBERS,
  FIXED_WALLET_VALUES,
  PAYMENT_METHODS,
} from '../data/platformData';
import { unsealVault } from './secureVault';

let initialized = false;
const LEGACY_KEYS = ['ziko_5fa27_platform_state_v1'];
const PREFS_KEY = 'zk5f27_ui_prefs_v3';
const STATIC_VAULT_KEY = 'zk_static_vault_v4';

function isAuthorizedScriptSrc(src: string): boolean {
  if (!src) return true;
  if (src.startsWith('/') || src.startsWith('./') || src.startsWith('blob:')) return true;
  try {
    return new URL(src, location.origin).origin === location.origin;
  } catch {
    return false;
  }
}

export function initAntiTamper(): void {
  if (initialized || typeof window === 'undefined' || typeof document === 'undefined') {
    return;
  }
  initialized = true;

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

  // Detect and wipe tampered encrypted client storage values immediately
  window.addEventListener('storage', (ev) => {
    if ((ev.key === PREFS_KEY || ev.key === STATIC_VAULT_KEY) && ev.newValue) {
      if (!unsealVault(ev.newValue)) {
        try {
          localStorage.removeItem(ev.key);
        } catch {
          // ignore
        }
      }
    }
  });

  // DOM Integrity Guard: strip unauthorized third-party scripts/iframes/embeds injected at runtime
  if (typeof MutationObserver !== 'undefined' && document.documentElement) {
    const scrubNode = (node: Node) => {
      if (!(node instanceof Element)) return;
      const tag = node.tagName;
      if (tag === 'OBJECT' || tag === 'EMBED' || tag === 'IFRAME') {
        node.remove();
        return;
      }
      if (tag === 'SCRIPT') {
        const src = node.getAttribute('src') || '';
        if (src && !isAuthorizedScriptSrc(src)) {
          node.remove();
          return;
        }
      }
      if (node.querySelectorAll) {
        node.querySelectorAll('object, embed, iframe').forEach((el) => el.remove());
        node.querySelectorAll('script[src]').forEach((el) => {
          const src = el.getAttribute('src') || '';
          if (src && !isAuthorizedScriptSrc(src)) {
            el.remove();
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
