import RAW from './data.json';

const SAMPLE_ANCHOR_MS = Date.parse('2026-07-09T08:05:00Z');
const DATE_ANCHOR_MS = Date.parse('2026-07-17T00:00:00Z');
const TIME_KEYS = [
  'created_at', 'updated_at', 'last_seen', 'last_sync', 'detected_at',
  'executed_at', 'timestamp', 'reported_at', 'first_seen', 'started_at', 'finished_at',
] as const;

const ISO_STALE_RE = /^2026-0[1-9]-\d{2}T\d{2}:\d{2}/;
const DATE_ONLY_STALE_RE = /^2026-0[1-9]-\d{2}$/;
const INLINE_JULY_DATE_RE = /\b2026-07-(\d{2})\b/g;
const SHORT_JULY_MD_RE = /^07-(0\d|1\d|2\d)$/;

function shiftDateOnly(yyyyMmDd: string, nowMs: number): string {
  const parsed = Date.parse(yyyyMmDd + 'T00:00:00Z');
  if (Number.isNaN(parsed)) return yyyyMmDd;
  const shifted = Math.min(parsed + (nowMs - DATE_ANCHOR_MS), nowMs);
  return new Date(shifted).toISOString().slice(0, 10);
}

function formatMonthYear(nowMs: number): string {
  return new Date(nowMs).toLocaleString('en-US', { month: 'long', year: 'numeric', timeZone: 'UTC' });
}

function formatYearDotMonth(nowMs: number): string {
  const d = new Date(nowMs);
  return `${d.getUTCFullYear()}.${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
}

/**
 * Recursively refreshes stale Jan–Jul 2026 demo timestamps, chart dates, and
 * report month labels while leaving historical OS EOL (2020) and CVE IDs intact.
 */
export function freshenDemoPayload<T>(value: T, nowMs = Date.now(), key?: string): T {
  if (typeof value === 'string') {
    if (ISO_STALE_RE.test(value)) {
      return (shiftISO(value, nowMs) ?? value) as unknown as T;
    }
    if (DATE_ONLY_STALE_RE.test(value)) {
      return shiftDateOnly(value, nowMs) as unknown as T;
    }
    if (key === 'date' && SHORT_JULY_MD_RE.test(value)) {
      const shifted = shiftDateOnly(`2026-${value}`, nowMs);
      return shifted.slice(5) as unknown as T;
    }
    let out: string = value;
    if (out.includes('July 2026')) {
      out = out.replaceAll('July 2026', formatMonthYear(nowMs));
    }
    if (out.includes('2026.07')) {
      out = out.replaceAll('2026.07', formatYearDotMonth(nowMs));
    }
    if (out.includes('2026-07-')) {
      out = out.replace(INLINE_JULY_DATE_RE, (m) => shiftDateOnly(m, nowMs));
    }
    return out as unknown as T;
  }
  if (Array.isArray(value)) {
    return value.map(item => freshenDemoPayload(item, nowMs)) as unknown as T;
  }
  if (value && typeof value === 'object') {
    const src = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(src)) {
      out[k] = freshenDemoPayload(src[k], nowMs, k);
    }
    return out as T;
  }
  return value;
}

function parseUTC(value: string): number {
  return Date.parse(/(?:Z|[+-]\d{2}:\d{2})$/.test(value) ? value : value + 'Z');
}

/**
 * Shifts a static July-2026 demo timestamp forward so it is always relative
 * to Date.now() — keeping suite.xcloak.tech permanently fresh with zero manual resets.
 */
export function shiftISO(value: string | null | undefined, nowMs = Date.now()): string | null {
  if (!value) return null;
  const parsed = parseUTC(value);
  if (Number.isNaN(parsed)) return value;
  const shifted = parsed + (nowMs - SAMPLE_ANCHOR_MS);
  // Clamp any future drift to 15 seconds ago so timestamps always read as recent past.
  const clamped = Math.min(shifted, nowMs - 15_000);
  return new Date(clamped).toISOString();
}

export function shiftFields<T extends Record<string, any>>(row: T, nowMs = Date.now()): T {
  const out: Record<string, any> = { ...row };
  for (const key of TIME_KEYS) {
    if (typeof out[key] === 'string' && out[key]) {
      out[key] = shiftISO(out[key], nowMs);
    }
  }
  return out as T;
}

export function recentDate(daysAgo: number): string {
  return new Date(Date.now() - daysAgo * 86_400_000).toISOString().slice(0, 10);
}

export function demoAgentsLive(nowMs = Date.now()): any[] {
  const baseAgents: any[] = Array.isArray((RAW as any).agents) ? (RAW as any).agents : [];
  const offsetsSec = [12, 24, 18, 35];
  const enriched = baseAgents.map((a: any, i: number) => ({
    ...a,
    status: 'online',
    version: a.os === 'android' ? '1.2.0' : 'v1.2.0',
    last_seen: new Date(nowMs - (offsetsSec[i] ?? 20) * 1000).toISOString(),
  }));

  // Include a live Apple Silicon macOS workstation alongside Linux, Windows, and Android.
  if (!enriched.some((a: any) => a.os === 'darwin' || a.os === 'macos')) {
    enriched.push({
      id: 5,
      hostname: 'mac-eng-01',
      machine_id: 'darwin-arm64-m3pro-01',
      ip_address: '10.10.2.41',
      os: 'darwin',
      os_version: 'macOS 15.3 Sequoia (arm64)',
      arch: 'arm64',
      status: 'online',
      version: 'v1.2.0',
      risk_score: 22,
      cpu_usage: 14.2,
      memory_usage: 48.6,
      last_seen: new Date(nowMs - 16 * 1000).toISOString(),
      created_at: new Date(nowMs - 14 * 86_400_000).toISOString(),
    });
  }
  return enriched;
}

export function demoSecurityPosture(agent: any) {
  const os = String(agent?.os || '').toLowerCase();
  const now = new Date().toISOString();
  if (os === 'darwin' || os === 'macos') {
    return {
      platform: 'darwin',
      sensor_health: 'current',
      last_seen: agent.last_seen ?? now,
      posture_state: 'assessed',
      checks: [
        { key: 'filevault', label: 'FileVault Disk Encryption', status: 'pass', detail: 'FileVault is On (APFS encrypted)' },
        { key: 'gatekeeper', label: 'Gatekeeper Assessments', status: 'pass', detail: 'assessments enabled' },
        { key: 'sip', label: 'System Integrity Protection', status: 'pass', detail: 'System Integrity Protection status: enabled' },
        { key: 'firewall', label: 'macOS Application Firewall', status: 'pass', detail: 'Firewall enabled (Stealth Mode on)' },
      ],
      isolation_request: null,
    };
  }
  if (os === 'windows') {
    return {
      platform: 'windows',
      sensor_health: 'current',
      last_seen: agent.last_seen ?? now,
      posture_state: 'assessed',
      checks: [
        { key: 'defender', label: 'Microsoft Defender Real-Time Protection', status: 'pass', detail: 'Active · definitions updated today' },
        { key: 'bitlocker', label: 'BitLocker Volume Encryption', status: 'pass', detail: 'C: fully encrypted (AES-256)' },
        { key: 'firewall', label: 'Windows Defender Firewall', status: 'pass', detail: 'Domain, Private, and Public profiles enabled' },
        { key: 'uac', label: 'User Account Control (UAC)', status: 'pass', detail: 'EnableLUA=1 (ConsentPromptBehaviorAdmin=2)' },
      ],
      isolation_request: null,
    };
  }
  return {
    platform: os || 'linux',
    sensor_health: 'current',
    last_seen: agent.last_seen ?? now,
    posture_state: 'assessed',
    checks: [
      { key: 'firewall', label: 'Host Firewall (ufw / nftables)', status: 'pass', detail: 'Active · default deny incoming' },
      { key: 'ssh', label: 'SSH Root Login Disabled', status: 'pass', detail: 'PermitRootLogin no · PasswordAuthentication no' },
      { key: 'apparmor', label: 'MAC Enforcement (AppArmor / SELinux)', status: 'pass', detail: 'Enforcing mode active' },
      { key: 'updates', label: 'Unattended Security Upgrades', status: 'warn', detail: '2 security packages pending update' },
    ],
    isolation_request: null,
  };
}
