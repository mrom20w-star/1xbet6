// Encrypted & domain-bound integrity-sealed vault for non-sensitive client UI preferences

const VAULT_PREFIX = 'v3';

function getOriginDomainSeed(): number {
  const host = typeof location !== 'undefined' ? location.host || '1xbet-local' : '1xbet-local';
  let h = 0x51f29a3d;
  for (let i = 0; i < host.length; i++) {
    h ^= host.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h;
}

function deriveStreamMask(salt: Uint8Array, length: number): Uint8Array {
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

function computeIntegrityMac(saltHex: string, cipherB64: string): string {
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

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function constantTimeEquals(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function sealVault(data: unknown): string {
  const json = JSON.stringify(data);
  const plainBytes = new TextEncoder().encode(json);
  const salt = new Uint8Array(16);
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    crypto.getRandomValues(salt);
  } else {
    for (let i = 0; i < salt.length; i++) {
      salt[i] = Math.floor(Math.random() * 256);
    }
  }

  const mask = deriveStreamMask(salt, plainBytes.length);
  const cipher = new Uint8Array(plainBytes.length);
  for (let i = 0; i < plainBytes.length; i++) {
    cipher[i] = plainBytes[i] ^ mask[i];
  }

  const saltHex = Array.from(salt)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  const cipherB64 = bytesToBase64(cipher);
  const mac = computeIntegrityMac(saltHex, cipherB64);
  return `${VAULT_PREFIX}.${saltHex}.${cipherB64}.${mac}`;
}

export function unsealVault<T>(raw: string | null): T | null {
  if (!raw || typeof raw !== 'string') return null;
  const parts = raw.split('.');
  if (parts.length !== 4 || parts[0] !== VAULT_PREFIX) {
    return null;
  }

  const [, saltHex, cipherB64, mac] = parts;
  if (!/^[0-9a-f]{32}$/i.test(saltHex) || !/^[0-9a-f]{32}$/i.test(mac)) {
    return null;
  }

  const expectedMac = computeIntegrityMac(saltHex, cipherB64);
  if (!constantTimeEquals(mac, expectedMac)) {
    return null;
  }

  try {
    const salt = new Uint8Array(16);
    for (let i = 0; i < 16; i++) {
      salt[i] = parseInt(saltHex.slice(i * 2, i * 2 + 2), 16);
    }
    const cipher = base64ToBytes(cipherB64);
    const mask = deriveStreamMask(salt, cipher.length);
    const plain = new Uint8Array(cipher.length);
    for (let i = 0; i < cipher.length; i++) {
      plain[i] = cipher[i] ^ mask[i];
    }
    const json = new TextDecoder().decode(plain);
    return JSON.parse(json) as T;
  } catch {
    return null;
  }
}

const SAFE_DATA_IMAGE_RE = /^data:image\/(png|jpe?g|webp);base64,[A-Za-z0-9+/=]+$/;

export function isSafeImageDataUrl(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 2_500_000 && SAFE_DATA_IMAGE_RE.test(value);
}
