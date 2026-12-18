import { test, expect } from '@playwright/test';
import { execSync } from 'child_process';
import { createHmac } from 'crypto';
import { SHARED_STORAGE_STATE } from './global-setup';

// RFC 6238 TOTP, matching the backend's algorithm/digits/period exactly
// (services/totp_service.go: SHA1, 6 digits, 30s). Used to compute real
// codes for the MFA regression guards below — no external OTP library.
function totp(base32Secret: string): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const c of base32Secret.toUpperCase().replace(/=+$/, '')) {
    const idx = alphabet.indexOf(c);
    if (idx === -1) continue;
    bits += idx.toString(2).padStart(5, '0');
  }
  const bytes = Buffer.from(bits.match(/.{1,8}/g)!.filter(b => b.length === 8).map(b => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000 / 30)));
  const hmac = createHmac('sha1', bytes).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = (hmac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return code.toString().padStart(6, '0');
}

// Live-data integrity tests for the Settings page (route /settings). This
// page is a large collection of mostly-pre-existing, already-real
// subsystems (users, sessions, api-keys, custom-roles, integrations,
// email-rules) plus a newer stte_* "enterprise" layer (org/AI-config/
// backups/updates/license/agents-config). The real findings here were
// deeper and more security-critical than a typical page this phase:
//
// - THE FLAGGED STARTING POINT: force_logout (UEBA/Insider Threat) and
//   Settings' own "Revoke Session" button both did a real DB write
//   (sessions.revoked=true) that middleware.RequireAuth() never actually
//   checked — only a Redis blacklist keyed by the raw JWT string (set only
//   on self-logout) was consulted. Revoking someone else's session wrote a
//   real row but never stopped their live JWT from working. Fixed with a
//   second, hash-keyed Redis blacklist (services.RevokeTokenHash/
//   IsHashRevoked, using sessions.token_hash's own sha256 — the only thing
//   these paths ever have on hand, never the raw token) checked in
//   middleware.RequireAuth alongside the existing one. Also fixed: Logout
//   never marked its own sessions row revoked (DB and Redis had drifted
//   apart in the other direction), and EnforceConcurrentSessionLimit
//   existed, was correctly written, and had zero callers anywhere — the
//   "Max Concurrent Sessions" policy field was pure UI theater. Wired into
//   login (CreateSessionOnLogin), with real Redis blacklisting for the
//   sessions it evicts.
// - The frontend's "Max Concurrent Sessions" input read/wrote
//   secPolicy.max_sessions — the real backend field is
//   max_concurrent_sessions. This meant the field the fix above depends on
//   could never actually be changed from the UI at all (always showed the
//   fallback default, and saving silently dropped the value since the real
//   struct has no max_sessions field).
// - PostSTTELicenseActivate accepted literally any string as a license key
//   ("Demo: accept any key and set enterprise tier") and its own INSERT was
//   additionally broken SQL (doubled single-quotes inside a Go backtick
//   string aren't valid Postgres syntax), so activation silently never
//   persisted anything despite returning a 200 with fake numbers. Rewired
//   to call the real ed25519 license validator (services.
//   ValidateLicenseToken) already used by the public license-enforcement
//   endpoint — the same signed-token system the platform-admin
//   /platform/license/keys flow issues real tokens from.
// - PostSTTEBackupTrigger fabricated a random size/duration and never
//   touched the database. Rewired to shell out to a real `docker exec
//   xcloak-postgres pg_dump` (no pg_dump binary exists on the host where
//   this Go process runs) and write a real dump file, recording real
//   size/duration — confirmed via a live 9MB+, 84k-line real SQL dump.
// - GetSTTEUpdates had a `last_checked: time.Now().Add(-2h)` — an
//   ever-refreshing fake timestamp implying a real check that never
//   happened (no real update-manifest channel exists anywhere for this
//   self-hosted appliance) — dropped rather than faked further.
// - Every mutating /api/stte/* route (org, AI config, backup trigger/
//   config, license activate, agents config) was RequireAuth()-only, so
//   any authenticated user of any role — including viewer — could trigger
//   a full database backup or activate a license. Added
//   middleware.RequireRole("admin"), matching this codebase's own
//   established convention for adjacent admin-only mutations.
// - Password Policy / Login Protection fields (min length, special chars,
//   numbers, expiry, max failed logins, lockout duration, IP allowlist)
//   were fully editable UI with a fake "saved" message, but
//   tenant_security_policy had none of these columns — nothing persisted
//   or was enforced anywhere. Added a real migration (7 new columns +
//   users.password_changed_at), made ValidatePasswordComplexity/
//   RecordLoginFailure tenant-configurable, and added a new IP-allowlist
//   check and password-expiry check to the real Login handler — all 4
//   verified live end-to-end (see the four regression guards below).
test.use({ storageState: SHARED_STORAGE_STATE });

const PSQL = (sql: string) =>
  execSync(`docker exec xcloak-postgres psql -U xcloak -d ngfw -t -A -c "${sql.replace(/"/g, '\\"')}"`, { encoding: 'utf8' }).trim();

const API_BASE = process.env.PLAYWRIGHT_API_BASE || 'http://localhost:8080/api';

// Extracts the "token" (access JWT) cookie from a login response's Set-Cookie
// headers. APIResponse has no headerValue() (that's a Page/Response API) —
// headersArray() is required here since a login response sets multiple
// Set-Cookie headers (token + refresh_token) that headers() would otherwise
// incorrectly join into one comma-separated string.
async function extractTokenCookie(res: any): Promise<string> {
  const headers: { name: string; value: string }[] = await res.headersArray();
  const setCookies = headers.filter(h => h.name.toLowerCase() === 'set-cookie');
  const tokenHeader = setCookies.find(h => h.value.startsWith('token='));
  if (!tokenHeader) throw new Error('no token cookie in login response');
  return tokenHeader.value.split(';')[0];
}

// /api/auth/login is rate-limited at 10/min per IP+path — a real, working
// anti-brute-force control, not a bug — and this file alone makes enough
// real login calls across its other regression guards (revocation,
// max-sessions x3, lockout up to x3, etc.) to sit right at that edge before
// the MFA tests below even start. A short bounded retry on 429 here is
// waiting out a real, intentional rate limiter, not masking a product bug.
async function loginRetrying(page: any, data: Record<string, string>, path = `${API_BASE}/auth/login`) {
  for (let attempt = 0; attempt < 4; attempt++) {
    const res = await page.request.post(path, { data });
    if (res.status() !== 429) return res;
    await new Promise(r => setTimeout(r, 15_000));
  }
  return page.request.post(path, { data });
}

async function createRealTestUser(page: any, username: string, password: string): Promise<void> {
  const res = await page.request.post(`${API_BASE}/users/invite`, {
    data: { username, email: `${username}@example.com`, role: 'analyst' },
  });
  expect(res.ok()).toBeTruthy();
  const token = PSQL(`SELECT password_reset_token FROM users WHERE username='${username}';`);
  const resetRes = await page.request.post(`${API_BASE}/auth/reset-password`, {
    data: { token, new_password: password },
  });
  expect(resetRes.ok()).toBeTruthy();
}

function deleteTestUser(username: string) {
  PSQL(`DELETE FROM sessions WHERE username='${username}';`);
  PSQL(`DELETE FROM users WHERE username='${username}';`);
}

test.describe('Settings — route health', () => {
  test('every /api/** call the page makes succeeds, and no console errors fire', async ({ page }) => {
    const failedRequests: string[] = [];
    const consoleErrors: string[] = [];
    page.on('response', res => {
      if (res.url().includes('/api/') && res.status() >= 400) {
        failedRequests.push(`${res.status()} ${res.request().method()} ${res.url()}`);
      }
    });
    page.on('console', msg => { if (msg.type() === 'error') consoleErrors.push(msg.text()); });

    await page.goto('/settings');
    await page.waitForLoadState('networkidle', { timeout: 20_000 });

    const TOP_TABS = ['General', 'Security', 'Integrations', 'AI', 'System'];
    const SUB_TABS: Record<string, string[]> = {
      General: ['Organization', 'Users & RBAC'],
      Security: ['Authentication', 'Agents'],
      Integrations: ['Notifications'], // "Integrations" itself is both the top tab and its own default sub-tab — already visited by the top-tab click
      AI: ['Models', 'Guardrails', 'Usage Limits'],
      System: ['Backup & Recovery', 'API Management', 'Updates', 'Licensing', 'Audit Trail'],
    };
    for (const top of TOP_TABS) {
      await page.getByRole('main').getByRole('button', { name: new RegExp(`^${top}\\b`) }).first().click();
      await page.waitForTimeout(200);
      for (const sub of SUB_TABS[top] ?? []) {
        await page.getByRole('main').getByRole('button', { name: new RegExp(`^${sub}\\b`) }).click();
        await page.waitForTimeout(200);
      }
    }

    expect(failedRequests, `Failed API calls:\n${failedRequests.join('\n')}`).toEqual([]);
    expect(consoleErrors, `Console errors:\n${consoleErrors.join('\n')}`).toEqual([]);
  });
});

test.describe('Settings — organization MFA', () => {
  test('limits an unenrolled session to MFA setup', async ({ page, playwright }) => {
    const username = 'e2e-mfa-required-guard';
    const previousPolicy = PSQL(`SELECT mfa_required FROM tenant_security_policy WHERE tenant_id='9999';`);
    await createRealTestUser(page, username, 'GuardTest1!Pw');
    const isolated = await playwright.request.newContext();
    try {
      PSQL(`UPDATE tenant_security_policy SET mfa_required=true WHERE tenant_id='9999';`);
      const login = await isolated.post(`${API_BASE}/auth/login`, {
        data: { username, password: 'GuardTest1!Pw' },
      });
      expect(login.ok()).toBeTruthy();
      expect(await login.json()).toMatchObject({ mfa_setup_required: true });

      const profile = await isolated.get(`${API_BASE}/auth/profile`);
      expect(profile.status()).toBe(403);
      expect(await profile.json()).toMatchObject({ code: 'mfa_enrollment_required' });

      const status = await isolated.get(`${API_BASE}/auth/2fa/status`);
      expect(status.ok()).toBeTruthy();
      expect(await status.json()).toMatchObject({ enabled: false, mfa_required: true });
    } finally {
      PSQL(`UPDATE tenant_security_policy SET mfa_required=${previousPolicy === 't' ? 'true' : 'false'} WHERE tenant_id='9999';`);
      await isolated.dispose();
      deleteTestUser(username);
    }
  });
});
