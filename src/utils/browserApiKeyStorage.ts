const LOCAL_STORAGE_KEY = 'traceops_etherscan_v2_key';
const COOKIE_NAME_SECURE = '__Host-traceops_etherscan_v2_key';
const COOKIE_NAME_FALLBACK = 'traceops_etherscan_v2_key';
const ONE_YEAR_SECONDS = 60 * 60 * 24 * 365;

function readCookieValue(targetName: string): string | null {
  if (typeof document === 'undefined' || !document.cookie) return null;
  const pairs = document.cookie.split(';');
  for (const rawPair of pairs) {
    const trimmed = rawPair.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx < 0) continue;
    const name = trimmed.slice(0, eqIdx).trim();
    if (name === targetName) {
      try {
        return decodeURIComponent(trimmed.slice(eqIdx + 1));
      } catch {
        return trimmed.slice(eqIdx + 1);
      }
    }
  }
  return null;
}

function writeApiKeyCookie(value: string): void {
  if (typeof document === 'undefined' || typeof window === 'undefined') return;
  const isHttps = window.location.protocol === 'https:';
  const encoded = encodeURIComponent(value);

  if (isHttps) {
    document.cookie = `${COOKIE_NAME_SECURE}=${encoded}; Path=/; Max-Age=${ONE_YEAR_SECONDS}; SameSite=Lax; Secure`;
  } else {
    document.cookie = `${COOKIE_NAME_FALLBACK}=${encoded}; Path=/; Max-Age=${ONE_YEAR_SECONDS}; SameSite=Lax`;
  }
}

function clearApiKeyCookies(): void {
  if (typeof document === 'undefined' || typeof window === 'undefined') return;
  const isHttps = window.location.protocol === 'https:';
  if (isHttps) {
    document.cookie = `${COOKIE_NAME_SECURE}=; Path=/; Max-Age=0; SameSite=Lax; Secure`;
  }
  document.cookie = `${COOKIE_NAME_FALLBACK}=; Path=/; Max-Age=0; SameSite=Lax`;
}

/**
 * Reads the Etherscan V2 API Key stored in the user's personal browser
 * (Cookie primary + localStorage sync fallback).
 */
export function loadBrowserApiKey(): string {
  const fromSecureCookie = readCookieValue(COOKIE_NAME_SECURE);
  if (fromSecureCookie) return fromSecureCookie.trim();

  const fromFallbackCookie = readCookieValue(COOKIE_NAME_FALLBACK);
  if (fromFallbackCookie) return fromFallbackCookie.trim();

  try {
    const fromStorage = localStorage.getItem(LOCAL_STORAGE_KEY)?.trim() ?? '';
    if (fromStorage) {
      // Migrate existing localStorage key into first-party cookie as well
      writeApiKeyCookie(fromStorage);
      return fromStorage;
    }
  } catch {
    // ignore storage access restrictions
  }
  return '';
}

/**
 * Saves or clears the Etherscan V2 API Key in the user's personal browser
 * using both first-party Cookie and localStorage.
 */
export function saveBrowserApiKey(rawKey: string): string {
  const cleaned = rawKey.trim();
  if (!cleaned) {
    clearApiKeyCookies();
    try {
      localStorage.removeItem(LOCAL_STORAGE_KEY);
    } catch {
      // ignore storage restriction
    }
    return '';
  }

  writeApiKeyCookie(cleaned);
  try {
    localStorage.setItem(LOCAL_STORAGE_KEY, cleaned);
  } catch {
    // ignore storage restriction
  }
  return cleaned;
}

export function maskApiKeyPreview(key: string): string {
  const trimmed = key.trim();
  if (!trimmed) return '';
  if (trimmed.length <= 8) {
    return `${trimmed.slice(0, 2)}${'•'.repeat(Math.max(2, trimmed.length - 2))}`;
  }
  return `${trimmed.slice(0, 4)}${'•'.repeat(6)}${trimmed.slice(-3)}`;
}
