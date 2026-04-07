import { execFileSync } from 'node:child_process';
import { existsSync, unlinkSync, copyFileSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir, platform } from 'node:os';
import { pbkdf2Sync, createDecipheriv, randomUUID } from 'node:crypto';
// node:sqlite is built-in from Node 22+. It handles WAL-mode SQLite correctly,
// unlike sql.js which reads a raw buffer and cannot see data in the WAL file.
import { DatabaseSync } from 'node:sqlite';

export interface ChromeCookieResult {
  csrfToken: string;
  cookieHeader: string;
}

// ── macOS: Keychain key derivation ───────────────────────────────────────

function getMacOSChromeKey(): Buffer {
  const candidates = [
    { service: 'Chrome Safe Storage', account: 'Chrome' },
    { service: 'Chrome Safe Storage', account: 'Google Chrome' },
    { service: 'Google Chrome Safe Storage', account: 'Chrome' },
    { service: 'Google Chrome Safe Storage', account: 'Google Chrome' },
    { service: 'Chromium Safe Storage', account: 'Chromium' },
    { service: 'Brave Safe Storage', account: 'Brave' },
    { service: 'Brave Browser Safe Storage', account: 'Brave Browser' },
  ];

  for (const candidate of candidates) {
    try {
      const password = execFileSync(
        'security',
        ['find-generic-password', '-w', '-s', candidate.service, '-a', candidate.account],
        { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] }
      ).trim();
      if (password) {
        return pbkdf2Sync(password, 'saltysalt', 1003, 16, 'sha1');
      }
    } catch {
      // Try the next known browser/keychain naming pair.
    }
  }

  throw new Error(
    'Could not read a browser Safe Storage password from the macOS Keychain.\n' +
    'This is needed to decrypt Chrome-family cookies.\n' +
    'Fix: open the browser profile that is logged into X, then retry.\n' +
    'If you already use the API flow, prefer: ft sync --api'
  );
}

// ── macOS: AES-128-CBC decryption ────────────────────────────────────────

export function decryptCookieValue(encryptedValue: Buffer, key: Buffer, dbVersion = 0): string {
  if (encryptedValue.length === 0) return '';

  // "v10" prefix signals AES-128-CBC encrypted value
  if (encryptedValue[0] === 0x76 && encryptedValue[1] === 0x31 && encryptedValue[2] === 0x30) {
    const iv = Buffer.alloc(16, 0x20); // 16 spaces
    const ciphertext = encryptedValue.subarray(3);
    const decipher = createDecipheriv('aes-128-cbc', key, iv);
    let decrypted = decipher.update(ciphertext);
    decrypted = Buffer.concat([decrypted, decipher.final()]);

    // Chrome DB version >= 24 (Chrome ~130+) prepends SHA256(host_key) to the plaintext
    if (dbVersion >= 24 && decrypted.length > 32) {
      decrypted = decrypted.subarray(32);
    }

    return decrypted.toString('utf8');
  }

  return encryptedValue.toString('utf8');
}

// ── Windows: DPAPI key unwrapping ────────────────────────────────────────

function getWindowsChromeKey(chromeUserDataDir: string): Buffer {
  const localStatePath = join(chromeUserDataDir, 'Local State');
  if (!existsSync(localStatePath)) {
    throw new Error(
      `Chrome "Local State" file not found at: ${localStatePath}\n` +
      'Fix: Make sure Google Chrome is installed and has been opened at least once.'
    );
  }

  let localState: Record<string, any>;
  try {
    localState = JSON.parse(readFileSync(localStatePath, 'utf8'));
  } catch (e: any) {
    throw new Error(`Could not parse Chrome Local State: ${e.message}`);
  }

  const encryptedKeyB64: string | undefined = localState?.os_crypt?.encrypted_key;
  if (!encryptedKeyB64) {
    throw new Error(
      'Could not find os_crypt.encrypted_key in Chrome Local State.\n' +
      'Your Chrome version may not use DPAPI encryption.'
    );
  }

  // The stored value is base64-encoded and prefixed with the literal string "DPAPI" (5 bytes).
  const encryptedKeyWithPrefix = Buffer.from(encryptedKeyB64, 'base64');
  if (encryptedKeyWithPrefix.subarray(0, 5).toString('ascii') !== 'DPAPI') {
    throw new Error(
      'Chrome Local State encrypted_key does not have the expected "DPAPI" prefix.\n' +
      'This version of Chrome may use a different encryption scheme.'
    );
  }
  const encryptedKey = encryptedKeyWithPrefix.subarray(5);

  // Use PowerShell to call Windows DPAPI — no native addon required.
  const keyB64Input = encryptedKey.toString('base64');
  const psCommand =
    `[Convert]::ToBase64String(` +
    `[System.Security.Cryptography.ProtectedData]::Unprotect(` +
    `[Convert]::FromBase64String('${keyB64Input}'),` +
    `$null,` +
    `[System.Security.Cryptography.DataProtectionScope]::CurrentUser` +
    `))`;

  try {
    const result = execFileSync(
      'powershell',
      ['-NoProfile', '-NonInteractive', '-Command', psCommand],
      { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], timeout: 10_000 }
    ).trim();
    return Buffer.from(result, 'base64');
  } catch (e: any) {
    throw new Error(
      'Failed to decrypt Chrome encryption key using Windows DPAPI.\n' +
      `Error: ${e.message}\n` +
      'Make sure you are running as the same Windows user that owns the Chrome profile.'
    );
  }
}

// ── Windows: AES-256-GCM decryption ─────────────────────────────────────

function decryptCookieValueWindows(encryptedValue: Buffer, key: Buffer): string {
  if (encryptedValue.length === 0) return '';

  const prefix = encryptedValue.subarray(0, 3).toString('ascii');
  if (prefix !== 'v10' && prefix !== 'v20') {
    // Unencrypted / legacy plaintext cookie
    return encryptedValue.toString('utf8');
  }

  // Layout after prefix: [12-byte nonce] [ciphertext...] [16-byte GCM auth tag]
  const nonce = encryptedValue.subarray(3, 15);
  const ciphertextWithTag = encryptedValue.subarray(15);
  const tag = ciphertextWithTag.subarray(ciphertextWithTag.length - 16);
  const ciphertext = ciphertextWithTag.subarray(0, ciphertextWithTag.length - 16);

  const decipher = createDecipheriv('aes-256-gcm', key, nonce);
  (decipher as import('node:crypto').DecipherGCM).setAuthTag(tag);
  let decrypted = decipher.update(ciphertext);
  decrypted = Buffer.concat([decrypted, decipher.final()]);
  return decrypted.toString('utf8');
}

// ── Cookie value validation ──────────────────────────────────────────────

function sanitizeCookieValue(name: string, value: string): string {
  const cleaned = value.replace(/\0+$/g, '').trim();
  if (!cleaned) {
    throw new Error(
      `Cookie ${name} was empty after decryption.\n\n` +
      'This usually happens when Chrome is open. Try:\n' +
      '  1. Close Chrome completely and run ft sync again\n' +
      '  2. If that doesn\'t work, try a different profile:\n' +
      '     ft sync --chrome-profile-directory "Profile 1"\n' +
      '  3. Or use the API method instead:\n' +
      '     ft auth && ft sync --api'
    );
  }
  if (!/^[\x21-\x7E]+$/.test(cleaned)) {
    throw new Error(
      `Could not decrypt the ${name} cookie.\n\n` +
      'This usually happens when Chrome is open or the wrong profile is selected.\n\n' +
      'Try:\n' +
      '  1. Close Chrome completely and run ft sync again\n' +
      '  2. Try a different profile:\n' +
      '     ft sync --chrome-profile-directory "Profile 1"\n' +
      '  3. Or use the API method instead:\n' +
      '     ft auth && ft sync --api'
    );
  }
  return cleaned;
}

// ── File copy ────────────────────────────────────────────────────────────
//
// On Windows, Chrome holds mandatory SQLite byte-range locks on the Cookies
// file while running. Node's copyFileSync (which calls CopyFileEx) can hit
// EBUSY when those locks are active.  PowerShell's FileStream opened with
// FileShare.ReadWrite sidesteps this because it doesn't request exclusive
// access to the locked byte ranges.

function copyFileForReading(src: string, dest: string): void {
  if (platform() !== 'win32') {
    copyFileSync(src, dest);
    return;
  }

  const ps =
    `$src = New-Object System.IO.FileStream('${src.replace(/'/g, "''")}', ` +
    `[System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite); ` +
    `$dst = New-Object System.IO.FileStream('${dest.replace(/'/g, "''")}', ` +
    `[System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None); ` +
    `$src.CopyTo($dst); $src.Close(); $dst.Close()`;

  try {
    execFileSync('powershell', ['-NoProfile', '-NonInteractive', '-Command', ps], {
      stdio: ['pipe', 'pipe', 'pipe'],
      timeout: 10_000,
    });
  } catch (e: any) {
    throw new Error(
      `Could not copy Chrome Cookies database.\n` +
      `Path: ${src}\n` +
      `Error: ${e.message}\n` +
      'Fix: Close Chrome completely and run ft sync again.'
    );
  }
}

// ── SQLite cookie query ───────────────────────────────────────────────────
//
// We use node:sqlite (built-in, Node 22+) instead of sql.js because Chrome
// runs its Cookies database in WAL mode.  sql.js reads a raw file buffer and
// sees an empty database when all live pages are in the WAL file.  node:sqlite
// is a native binding that applies the WAL automatically, just like the
// sqlite3 CLI would.
//
// We copy both the main file and the WAL file to a temp directory so that
// node:sqlite can find the WAL at the expected sibling path ("<main>-wal").

interface RawCookie {
  name: string;
  host_key: string;
  encrypted_value: Buffer;
  value: string;
}

interface CookieQueryResult {
  cookies: RawCookie[];
  dbVersion: number;
}

function queryCookiesFromDb(
  dbPath: string,
  domain: string,
  names: string[],
): CookieQueryResult {
  if (!existsSync(dbPath)) {
    throw new Error(
      `Chrome Cookies database not found at: ${dbPath}\n` +
      'Fix: Make sure Google Chrome is installed and has been opened at least once.\n' +
      'If you use a non-default Chrome profile, pass --chrome-profile-directory <name>.'
    );
  }

  // Copy the main db to a temp path.
  const tmpDb = join(tmpdir(), `ft-cookies-${randomUUID()}.db`);
  copyFileForReading(dbPath, tmpDb);

  // Copy the WAL file if it exists — node:sqlite looks for "<tmpDb>-wal".
  const walSrc = dbPath + '-wal';
  const walDst = tmpDb + '-wal';
  if (existsSync(walSrc)) {
    try { copyFileForReading(walSrc, walDst); } catch { /* best-effort */ }
  }

  const toDelete = [tmpDb, walDst, tmpDb + '-shm'];

  try {
    const db = new DatabaseSync(tmpDb, { readOnly: true } as any);
    try {
      // Read schema version (used for macOS Chrome 130+ plaintext-prefix stripping).
      let dbVersion = 0;
      try {
        const row = db.prepare("SELECT value FROM meta WHERE key='version'").get() as any;
        dbVersion = parseInt(String(row?.value ?? '0'), 10) || 0;
      } catch { /* meta table may not exist in older Chrome versions */ }

      const safeDomain = domain.replace(/'/g, "''");
      const nameList = names.map((n) => `'${n.replace(/'/g, "''")}'`).join(',');
      const sql = `SELECT name, host_key, encrypted_value, value FROM cookies WHERE host_key LIKE '%${safeDomain}' AND name IN (${nameList})`;

      const rows = db.prepare(sql).all() as any[];
      const cookies: RawCookie[] = rows.map((row) => {
        const rawEnc = row.encrypted_value;
        const encBuf = rawEnc instanceof Uint8Array
          ? Buffer.from(rawEnc)
          : Buffer.isBuffer(rawEnc)
            ? rawEnc
            : Buffer.alloc(0);
        return {
          name: String(row.name ?? ''),
          host_key: String(row.host_key ?? ''),
          encrypted_value: encBuf,
          value: String(row.value ?? ''),
        };
      });

      return { cookies, dbVersion };
    } finally {
      db.close();
    }
  } finally {
    for (const f of toDelete) {
      try { unlinkSync(f); } catch { /* best-effort cleanup */ }
    }
  }
}

// ── Cookies DB path ──────────────────────────────────────────────────────
// Chrome 96+ on Windows moved the Cookies file to Network/Cookies.

function resolveCookiesDbPath(chromeUserDataDir: string, profileDirectory: string): string {
  const networkPath = join(chromeUserDataDir, profileDirectory, 'Network', 'Cookies');
  const legacyPath = join(chromeUserDataDir, profileDirectory, 'Cookies');
  return existsSync(networkPath) ? networkPath : legacyPath;
}

// ── Main entry point ─────────────────────────────────────────────────────

export async function extractChromeXCookies(
  chromeUserDataDir: string,
  profileDirectory = 'Default',
): Promise<ChromeCookieResult> {
  const os = platform();
  const dbPath = resolveCookiesDbPath(chromeUserDataDir, profileDirectory);

  let cookieResult = queryCookiesFromDb(dbPath, '.x.com', ['ct0', 'auth_token']);
  if (cookieResult.cookies.length === 0) {
    cookieResult = queryCookiesFromDb(dbPath, '.twitter.com', ['ct0', 'auth_token']);
  }

  const decrypted = new Map<string, string>();

  if (os === 'darwin') {
    const key = getMacOSChromeKey();
    for (const cookie of cookieResult.cookies) {
      if (cookie.encrypted_value.length > 0) {
        decrypted.set(cookie.name, decryptCookieValue(cookie.encrypted_value, key, cookieResult.dbVersion));
      } else if (cookie.value) {
        decrypted.set(cookie.name, cookie.value);
      }
    }
  } else if (os === 'win32') {
    const key = getWindowsChromeKey(chromeUserDataDir);
    for (const cookie of cookieResult.cookies) {
      if (cookie.encrypted_value.length > 0) {
        decrypted.set(cookie.name, decryptCookieValueWindows(cookie.encrypted_value, key));
      } else if (cookie.value) {
        decrypted.set(cookie.name, cookie.value);
      }
    }
  } else {
    throw new Error(
      `Direct cookie extraction is not supported on platform: ${os}\n` +
      'Fix: Pass --csrf-token and --cookie-header directly, or contribute support for your platform.'
    );
  }

  const ct0 = decrypted.get('ct0');
  const authToken = decrypted.get('auth_token');

  if (!ct0) {
    throw new Error(
      'No ct0 CSRF cookie found for x.com in Chrome.\n' +
      'This means you are not logged into X in Chrome.\n\n' +
      'Fix:\n' +
      '  1. Open Google Chrome\n' +
      '  2. Go to https://x.com and log in\n' +
      '  3. Re-run this command\n\n' +
      (profileDirectory !== 'Default'
        ? `Using Chrome profile: "${profileDirectory}"\n`
        : 'Using the Default Chrome profile. If your X login is in a different profile,\n' +
          'pass --chrome-profile-directory <name> (e.g., "Profile 1").\n')
    );
  }

  const cookieParts = [`ct0=${sanitizeCookieValue('ct0', ct0)}`];
  if (authToken) cookieParts.push(`auth_token=${sanitizeCookieValue('auth_token', authToken)}`);

  return {
    csrfToken: sanitizeCookieValue('ct0', ct0),
    cookieHeader: cookieParts.join('; '),
  };
}
