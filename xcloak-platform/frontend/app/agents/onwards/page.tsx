'use client';

import { useState, useEffect, useCallback } from 'react';
import Link from 'next/link';
import QRCode from 'qrcode';
import { RootLayout } from '@/components/layout/RootLayout';
import { integrationsAPI, mdmAPI } from '@/lib/api';
import { safeExternalUrl } from '@/lib/safe-url';
import { AlertTriangle, ArrowLeft, Check, CheckCircle, ChevronDown, ChevronRight, Copy, Cpu, Download, FileText, Key, Play, QrCode, RefreshCw, Shield, Smartphone, Terminal } from 'lucide-react';

const shellQuote = (value: string) => `'${value.replace(/'/g, `'\\''`)}'`;
const psSingleQuote = (value: string) => `'${value.replace(/'/g, `''`)}'`;

const STEPS = [
  { id: 1, label: 'Generate Token', icon: Key      },
  { id: 2, label: 'Configure',      icon: FileText },
  { id: 3, label: 'Run',            icon: Play     },
  { id: 4, label: 'Verify',         icon: Shield   },
];

type Platform = 'desktop' | 'mobile';
type DesktopOS = 'linux' | 'windows' | 'macos';

export default function OnboardPage() {
  const [platform, setPlatform]     = useState<Platform>('desktop');
  const [desktopOS, setDesktopOS]   = useState<DesktopOS>('linux');
  const [step, setStep]             = useState(1);
  const [token, setToken]           = useState('');
  const [label, setLabel]           = useState('');
  const [serverURL, setServerURL]   = useState('http://localhost:8080');
  const [releaseURL, setReleaseURL] = useState('');
  const [qrDataUrl, setQrDataUrl]   = useState('');

  const mobileEnrollURI = platform === 'mobile' && token
    ? `xcloak://enroll?server=${encodeURIComponent(serverURL)}&token=${encodeURIComponent(token)}`
    : '';

  useEffect(() => {
    if (!mobileEnrollURI) {
      setQrDataUrl('');
      return;
    }
    let active = true;
    QRCode.toDataURL(mobileEnrollURI, { width: 184, margin: 2, color: { dark: '#0f172a', light: '#ffffff' } })
      .then(url => { if (active) setQrDataUrl(url); })
      .catch(() => { if (active) setQrDataUrl(''); });
    return () => { active = false; };
  }, [mobileEnrollURI]);

  useEffect(() => {
    setServerURL(window.location.origin);
    const request = new AbortController();
    fetch('/api/auth/setup', { cache: 'no-store', signal: request.signal })
      .then(async response => {
        if (response.ok) {
          const status = await response.json();
          if (status.enabled) setReleaseURL(status.release_url || '');
        }
      })
      .catch(() => {});
    return () => request.abort();
  }, []);
  const defaultReleaseBase = 'https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/releases/latest/download';
  const safeReleaseURL = safeExternalUrl(releaseURL);
  const downloadBase = safeReleaseURL
    ? safeExternalUrl(safeReleaseURL.replace('/releases/tag/', '/releases/download/'), defaultReleaseBase).replace(/\/+$/, '')
    : defaultReleaseBase;
  const assetUrl = (filename: string) => safeExternalUrl(`${downloadBase}/${filename}`, `${defaultReleaseBase}/${filename}`);
  const [generating, setGenerating] = useState(false);
  const [copied, setCopied]         = useState<string | null>(null);
  const [checking, setChecking]     = useState(false);
  const [found, setFound] = useState(false);
  const [showManualMobile, setShowManualMobile] = useState(false);
  const [enrollmentId, setEnrollmentId] = useState<number | null>(null);
  const [verification, setVerification] = useState('');
  const [endpoint, setEndpoint] = useState<{
    id: number; hostname: string; heartbeat: string; heartbeatReceived: boolean; processesReceived: boolean;
  } | null>(null);

  const switchPlatform = (p: Platform) => {
    setPlatform(p);
    setStep(1);
    setToken('');
    setFound(false);
    setEnrollmentId(null);
    setVerification('');
    setEndpoint(null);
  };

  const copyText = async (text: string, key: string) => {
    setVerification('');
    try {
      await navigator.clipboard.writeText(text);
      setCopied(key);
      setTimeout(() => setCopied(null), 2000);
    } catch {
      setVerification('Clipboard unavailable. Select and copy the text manually.');
    }
  };

  const generate = async () => {
    setGenerating(true);
    setVerification('');
    setFound(false);
    setEndpoint(null);
    try {
      // Mobile devices enroll against a completely separate token system
      // (POST /api/mdm/enrollment-tokens, "xck-enroll-…") from desktop
      // agents (POST /api/integrations/install-tokens) — the mobile app's
      // Setup screen only accepts the former.
      const r = platform === 'mobile'
        ? await mdmAPI.createToken(label, 'android', undefined, 86400)
        : await integrationsAPI.createInstallToken(label);
      if (!r.data?.id || !r.data?.token) throw new Error('Enrollment token response is incomplete.');
      setToken(r.data.token);
      setEnrollmentId(r.data.id);
      setStep(2);
    } catch {
      setVerification('Unable to generate an enrollment token. Confirm your enrollment permissions and retry.');
    } finally {
      setGenerating(false);
    }
  };

  const checkForAgent = useCallback(async (silent = false) => {
    if (enrollmentId === null) return;
    if (!silent) {
      setVerification('');
      setChecking(true);
    }
    try {
      if (platform === 'mobile') {
        const { data } = await mdmAPI.getTokenStatus(enrollmentId);
        const enrolled = (data?.used_count ?? 0) > 0;
        setFound(enrolled);
        if (!enrolled && !silent) {
          setVerification(data.expired ? 'This token expired. Generate a new one to continue.' : 'No enrollment has been recorded for this token.');
        }
        return;
      }
      const { data } = await integrationsAPI.getInstallTokenStatus(enrollmentId);
      setFound(Boolean(data.agent_id));
      setEndpoint(data.agent_id ? {
        id: data.agent_id, hostname: data.hostname, heartbeat: data.heartbeat_state,
        heartbeatReceived: data.heartbeat_received, processesReceived: data.process_inventory_received,
      } : null);
      if (!data.agent_id && !silent) setVerification(
        data.expired ? 'This token expired. Generate a new one to continue.' :
        data.used ? 'The server has no endpoint linked to this token. Check the agent registration log.' :
        'This token is waiting to be used.',
      );
    } catch {
      if (!silent) setVerification('Unable to check enrollment. Retry after confirming the server is reachable.');
    } finally {
      if (!silent) setChecking(false);
    }
  }, [enrollmentId, platform]);

  // Auto-poll every 3s while on Step 4 so the wizard flips green automatically once enrolled.
  useEffect(() => {
    if (step !== 4 || found || enrollmentId === null) return;
    const timer = window.setInterval(() => {
      void checkForAgent(true);
    }, 3000);
    return () => window.clearInterval(timer);
  }, [step, found, enrollmentId, checkForAgent]);

  function CodeBlock({ code, copyKey }: { code: string; copyKey: string }) {
    return (
      <div className="relative rounded-xl overflow-hidden"
        style={{ background: 'var(--bg-0)', border: '1px solid var(--border)' }}>
        <button
          onClick={() => copyText(code, copyKey)}
          className="absolute top-2 right-2 flex items-center gap-1 text-[10px] px-2 py-1 rounded-lg"
          style={{ background: 'var(--glass-bg)', border: '1px solid var(--border)', color: 'var(--text-2)' }}>
          {copied === copyKey
            ? <><Check className="h-3 w-3" style={{ color: 'var(--green)' }} /> Copied</>
            : <><Copy className="h-3 w-3" /> Copy</>}
        </button>
        <pre className="p-4 pt-8 text-[11px] font-mono overflow-x-auto leading-relaxed"
          style={{ color: 'var(--text-1)' }}>
          {code.trim()}
        </pre>
      </div>
    );
  }

  return (
    <RootLayout title="Agent Onboarding" subtitle="Deploy a new Xcloak agent"
      actions={
        <Link href="/agents" className="g-btn g-btn-ghost text-xs flex items-center gap-1.5">
          <ArrowLeft className="h-3.5 w-3.5" /> Back to Agents
        </Link>
      }>
      <div className="max-w-2xl space-y-6">

        {/* Platform toggle */}
        <div className="xc-tabs" role="tablist" aria-label="Agent platform">
          <button aria-pressed={platform === 'desktop'} disabled={generating || checking} onClick={() => switchPlatform('desktop')}
            className={`xc-tab ${platform === 'desktop' ? 'xc-tab-active' : ''}`}>
            <Cpu className="h-3.5 w-3.5" /> Desktop (Linux / Windows / macOS)
          </button>
          <button aria-pressed={platform === 'mobile'} disabled={generating || checking} onClick={() => switchPlatform('mobile')}
            className={`xc-tab ${platform === 'mobile' ? 'xc-tab-active' : ''}`}>
            <Smartphone className="h-3.5 w-3.5" /> Mobile (Android)
          </button>
        </div>

        {/* Step indicator */}
        <div className="flex items-center">
          {STEPS.map((s, i) => {
            const done   = step > s.id;
            const active = step === s.id;
            const Icon   = s.icon;
            return (
              <div key={s.id} className="flex items-center flex-1 last:flex-none">
                <div className="flex flex-col items-center gap-1.5 shrink-0">
                  <div className="flex h-8 w-8 items-center justify-center rounded-full transition-all"
                    style={{
                      background: done ? 'var(--green)' : active ? 'var(--accent-glow)' : 'var(--glass-bg)',
                      border: `2px solid ${done ? 'var(--green)' : active ? 'var(--accent)' : 'var(--border)'}`,
                    }}>
                    {done
                      ? <Check className="h-4 w-4" style={{ color: 'white' }} />
                      : <Icon className="h-4 w-4" style={{ color: active ? 'var(--accent)' : 'var(--text-3)' }} />}
                  </div>
                  <p className="text-[9px] font-medium whitespace-nowrap"
                    style={{ color: active ? 'var(--accent)' : done ? 'var(--green)' : 'var(--text-3)' }}>
                    {s.label}
                  </p>
                </div>
                {i < STEPS.length - 1 && (
                  <div className="flex-1 h-0.5 mb-4 mx-2"
                    style={{ background: step > s.id ? 'var(--green)' : 'var(--border)' }} />
                )}
              </div>
            );
          })}
        </div>

        {verification && <p role="status" className="g-card p-3 text-sm">{verification}</p>}

        {/* ── Step 1: Generate token ────────────────────────── */}
        {step === 1 && (
          <div className="g-card p-6 space-y-4">
            <div>
              <p className="text-sm font-semibold mb-1" style={{ color: 'var(--text-1)' }}>
                {platform === 'mobile' ? 'Generate an enrollment token' : 'Generate an install token'}
              </p>
              <p className="text-xs" style={{ color: 'var(--text-3)' }}>
                {platform === 'mobile'
                  ? 'Use this token to enroll a new Android device. It can be used once and expires in 24 hours.'
                  : 'A one-time token that lets the agent register securely. Expires in 24 hours and can only be used once.'}
              </p>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-xs mb-1 block" style={{ color: 'var(--text-3)' }}>
                  {platform === 'mobile' ? 'Device / batch label' : 'Agent label'}
                </label>
                <input value={label} onChange={e => setLabel(e.target.value)}
                  placeholder={platform === 'mobile' ? 'e.g. sales-team-phones' : 'e.g. prod-web-01'}
                  className="g-input w-full" />
              </div>
              <div>
                <label className="text-xs mb-1 block" style={{ color: 'var(--text-3)' }}>Xcloak server URL</label>
                <input value={serverURL} onChange={e => setServerURL(e.target.value)}
                  className="g-input w-full mono" />
                {platform === 'mobile' && (
                  <p className="text-[10px] mt-1" style={{ color: 'var(--text-3)' }}>
                    Must be reachable from the phone — not <code className="mono">localhost</code>.
                  </p>
                )}
              </div>
            </div>

            <button onClick={generate} disabled={generating}
              className="g-btn g-btn-primary w-full justify-center">
              <Key className="h-4 w-4" />
              {generating ? 'Generating…' : platform === 'mobile' ? 'Generate Enrollment Token' : 'Generate Install Token'}
            </button>
          </div>
        )}

        {/* ── Step 2: Configure ─────────────────────────────── */}
        {step === 2 && (
          <div className="g-card p-6 space-y-4">
            {platform === 'mobile' ? (
              <>
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <p className="text-sm font-semibold mb-1" style={{ color: 'var(--text-1)' }}>
                      Scan QR code from the Xcloak Android app
                    </p>
                    <p className="text-xs" style={{ color: 'var(--text-3)' }}>
                      Open Xcloak on the phone, tap <strong>Scan QR Code</strong> on the Setup screen, and point at the QR below.
                      Server URL and enrollment token fill automatically.
                    </p>
                  </div>
                  <a className="g-btn g-btn-ghost text-xs shrink-0" href={assetUrl('app-release.apk')}>
                    <Download className="h-3.5 w-3.5" /> Download APK
                  </a>
                </div>

                {(serverURL.includes('localhost') || serverURL.includes('127.0.0.1')) && (
                  <div className="rounded-lg p-3 flex items-start gap-2.5 text-xs"
                    style={{ background: 'var(--orange-bg)', border: '1px solid var(--orange-border)', color: 'var(--orange)' }}>
                    <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                    <div>
                      <span className="font-semibold">Localhost URL detected:</span> A phone over Wi-Fi cannot reach{' '}
                      <code className="mono">localhost</code>. Go back and enter your server&apos;s LAN IP or domain
                      (unless connected via USB with <code className="mono">adb reverse</code>).
                    </div>
                  </div>
                )}

                <div className="grid grid-cols-1 md:grid-cols-[216px_1fr] gap-5 items-center rounded-lg p-4"
                  style={{ background: 'var(--bg-1)', border: '1px solid var(--border)' }}>
                  <div className="flex flex-col items-center gap-2">
                    {qrDataUrl ? (
                      <div className="rounded-lg p-2 bg-white border" style={{ borderColor: 'var(--border)' }}>
                        <img src={qrDataUrl} alt="Mobile enrollment QR code"
                          style={{ width: 184, height: 184, display: 'block' }} />
                      </div>
                    ) : (
                      <div className="flex items-center justify-center rounded-lg border" style={{ width: 200, height: 200, borderColor: 'var(--border)' }}>
                        <QrCode className="h-10 w-10" style={{ color: 'var(--text-3)' }} />
                      </div>
                    )}
                    <span className="text-[11px] font-medium" style={{ color: 'var(--text-2)' }}>Scan with Xcloak Agent</span>
                    <span className="text-[10px]" style={{ color: 'var(--text-3)' }}>One-time · expires in 24h</span>
                  </div>

                  <div className="space-y-3 min-w-0">
                    <ol className="space-y-2 text-xs" style={{ color: 'var(--text-2)' }}>
                      <li className="flex items-start gap-2">
                        <span className="flex h-4 w-4 shrink-0 items-center justify-center rounded-full text-[10px] font-semibold mt-0.5"
                          style={{ background: 'var(--accent-glow)', color: 'var(--accent)', border: '1px solid var(--accent-border)' }}>1</span>
                        <span>Install <strong>Xcloak Agent</strong> (<code className="mono">app-release.apk</code>) on the Android device.</span>
                      </li>
                      <li className="flex items-start gap-2">
                        <span className="flex h-4 w-4 shrink-0 items-center justify-center rounded-full text-[10px] font-semibold mt-0.5"
                          style={{ background: 'var(--accent-glow)', color: 'var(--accent)', border: '1px solid var(--accent-border)' }}>2</span>
                        <span>Open the app and tap <strong>Scan QR Code</strong> on the Setup screen.</span>
                      </li>
                      <li className="flex items-start gap-2">
                        <span className="flex h-4 w-4 shrink-0 items-center justify-center rounded-full text-[10px] font-semibold mt-0.5"
                          style={{ background: 'var(--accent-glow)', color: 'var(--accent)', border: '1px solid var(--accent-border)' }}>3</span>
                        <span>Tap <strong>Enroll Device</strong> — then click <strong>Next</strong> to verify connection.</span>
                      </li>
                    </ol>

                    <div className="pt-2" style={{ borderTop: '1px solid var(--border)' }}>
                      <p className="text-[11px] font-medium mb-1.5" style={{ color: 'var(--text-3)' }}>
                        Or copy quick-enroll link (paste in app)
                      </p>
                      <CodeBlock code={mobileEnrollURI} copyKey="mobile-uri" />
                    </div>
                  </div>
                </div>

                {/* Collapsible manual entry fallback */}
                <div className="rounded-lg overflow-hidden" style={{ border: '1px solid var(--border)', background: 'var(--bg-1)' }}>
                  <button
                    type="button"
                    onClick={() => setShowManualMobile(v => !v)}
                    className="w-full flex items-center justify-between px-3.5 py-2.5 text-xs font-medium transition-colors hover:bg-[var(--bg-3)]"
                    style={{ color: 'var(--text-2)' }}>
                    <span>Manual entry fallback (Server URL &amp; Enrollment Token)</span>
                    <ChevronDown className={`h-3.5 w-3.5 transition-transform ${showManualMobile ? 'rotate-180' : ''}`} />
                  </button>
                  {showManualMobile && (
                    <div className="px-3.5 pb-3.5 pt-2 space-y-3" style={{ borderTop: '1px solid var(--border)' }}>
                      <div>
                        <p className="text-xs font-medium mb-1.5" style={{ color: 'var(--text-2)' }}>Server URL</p>
                        <CodeBlock code={serverURL} copyKey="mobile-url" />
                      </div>
                      <div>
                        <p className="text-xs font-medium mb-1.5" style={{ color: 'var(--text-2)' }}>Enrollment Token (shown once)</p>
                        <CodeBlock code={token} copyKey="mobile-token" />
                      </div>
                    </div>
                  )}
                </div>

                <div className="rounded-lg p-3 text-xs space-y-1"
                  style={{ background: 'var(--bg-1)', border: '1px solid var(--border)' }}>
                  <p className="font-semibold" style={{ color: 'var(--text-1)' }}>How device credentials work:</p>
                  <p style={{ color: 'var(--text-3)' }}>
                    On enroll, the app submits initial posture to <code className="mono">/api/mdm/self-enroll</code> and
                    stores its persistent device token in Android Keystore. You won&apos;t need this token again unless the app is reinstalled.
                  </p>
                </div>
              </>
            ) : (
              <>
                <div>
                  <p className="text-sm font-semibold mb-1" style={{ color: 'var(--text-1)' }}>
                    Configure the agent
                  </p>
                  <p className="text-xs" style={{ color: 'var(--text-3)' }}>
                    {releaseURL ? 'Copy the server URL and the one-time token for the installer.' :
                      <>Create a <code className="mono">.env</code> file in the agent directory. The agent reads it on startup.</>}
                  </p>
                </div>

                <div className="rounded-xl p-3 flex items-start gap-2"
                  style={{ background: 'var(--accent-glow)', border: '1px solid var(--accent-border)' }}>
                  <Key className="h-4 w-4 shrink-0 mt-0.5" style={{ color: 'var(--accent)' }} />
                  <div className="flex-1 min-w-0">
                    <p className="text-[10px] font-semibold mb-1" style={{ color: 'var(--accent)' }}>
                      Your install token — shown once, copy it now
                    </p>
                    <div className="flex items-center gap-2">
                      <code className="flex-1 text-[11px] font-mono break-all" style={{ color: 'var(--text-1)' }}>
                        {token}
                      </code>
                      <button onClick={() => copyText(token, 'token-raw')}
                        className="shrink-0" style={{ color: 'var(--accent)' }}>
                        {copied === 'token-raw'
                          ? <Check className="h-4 w-4" />
                          : <Copy className="h-4 w-4" />}
                      </button>
                    </div>
                  </div>
                </div>

                <div>
                  <p className="text-xs font-medium mb-2" style={{ color: 'var(--text-2)' }}>
                    {releaseURL ? 'Server URL for the installer' : '1. Create xcloak-agent-desktop/.env'}
                  </p>
                  <CodeBlock
                    code={releaseURL ? serverURL : `XCLOAK_INSTALL_TOKEN=${token}\nSERVER_URL=${serverURL}`}
                    copyKey="dotenv"
                  />
                </div>

                <div className="rounded-xl p-3 text-xs space-y-1"
                  style={{ background: 'var(--glass-bg)', border: '1px solid var(--border)' }}>
                  <p className="font-semibold" style={{ color: 'var(--text-1)' }}>How token persistence works:</p>
                  <p style={{ color: 'var(--text-3)' }}>
                    On first run the agent reads <code className="mono">XCLOAK_INSTALL_TOKEN</code> from <code className="mono">.env</code>,
                    registers with the server, then saves a permanent session token to{' '}
                    <code className="mono">~/.config/xcloak-agent-desktop/token</code>.
                    On every subsequent restart it loads the saved token automatically —
                    no <code className="mono">.env</code> or shell exports needed again.
                  </p>
                </div>
              </>
            )}

            <div className="flex gap-3">
              <button onClick={() => setStep(1)} className="g-btn g-btn-ghost flex-1 justify-center">Back</button>
              <button onClick={() => setStep(3)} className="g-btn g-btn-primary flex-1 justify-center">
                Next <ChevronRight className="h-4 w-4" />
              </button>
            </div>
          </div>
        )}

        {/* ── Step 3: Run ────────────────────────────────────── */}
        {step === 3 && (
          <div className="g-card p-6 space-y-4">
            {platform === 'mobile' ? (
              <>
                <p className="text-sm font-semibold" style={{ color: 'var(--text-1)' }}>
                  Install and enroll on Android
                </p>

                <div className="grid grid-cols-1 md:grid-cols-[172px_1fr] gap-4 items-center rounded-lg p-4"
                  style={{ background: 'var(--bg-1)', border: '1px solid var(--border)' }}>
                  <div className="flex flex-col items-center gap-1.5">
                    {qrDataUrl && (
                      <div className="rounded-lg p-1.5 bg-white border" style={{ borderColor: 'var(--border)' }}>
                        <img src={qrDataUrl} alt="Mobile enrollment QR code"
                          style={{ width: 148, height: 148, display: 'block' }} />
                      </div>
                    )}
                    <span className="text-[10px]" style={{ color: 'var(--text-3)' }}>Scan in Xcloak app</span>
                  </div>
                  <div className="space-y-3 text-xs">
                    <div>
                      <p className="font-medium mb-1.5" style={{ color: 'var(--text-1)' }}>1. Install the signed APK</p>
                      <a className="g-btn g-btn-primary text-xs" href={assetUrl('app-release.apk')}>
                        <Download className="h-3.5 w-3.5" /> Download app-release.apk
                      </a>
                    </div>
                    <div>
                      <p className="font-semibold mb-1" style={{ color: 'var(--text-1)' }}>2. Enroll in the app</p>
                      <ol className="list-decimal ml-4 space-y-1" style={{ color: 'var(--text-2)' }}>
                        <li>Open Xcloak and tap <strong>Scan QR Code</strong> (or tap <strong>Paste</strong> if you copied the link)</li>
                        <li>Optionally enter the device owner&apos;s email</li>
                        <li>Tap <strong>Enroll Device</strong> and grant notification permission when prompted</li>
                      </ol>
                    </div>
                  </div>
                </div>

                <div className="rounded-lg p-3 text-xs space-y-1"
                  style={{ background: 'var(--bg-1)', border: '1px solid var(--border)' }}>
                  <p className="font-semibold" style={{ color: 'var(--text-1)' }}>Private / self-signed TLS certificate?</p>
                  <p style={{ color: 'var(--text-3)' }}>
                    If your self-hosted server uses an internal CA (<code className="mono">/opt/xcloak/ca.crt</code>), install it once on the phone under{' '}
                    <strong>Settings → Security → Encryption &amp; credentials → Install a certificate → CA certificate</strong>.
                  </p>
                </div>

                <div className="rounded-lg p-3 text-xs space-y-1"
                  style={{ background: 'var(--bg-1)', border: '1px solid var(--border)' }}>
                  <p className="font-semibold" style={{ color: 'var(--text-1)' }}>iOS</p>
                  <p style={{ color: 'var(--text-3)' }}>
                    Not supported yet. Android 10–16 is supported today.
                  </p>
                </div>

                <div className="rounded-lg p-3 text-xs space-y-1"
                  style={{ background: 'var(--bg-1)', border: '1px solid var(--border)' }}>
                  <p className="font-semibold" style={{ color: 'var(--text-1)' }}>Expected result</p>
                  <p style={{ color: 'var(--text-3)' }}>
                    The app switches to <strong>Agent Mode / Admin Console</strong> selection and the phone appears immediately under <strong>Mobile (MDM)</strong>.
                  </p>
                </div>
              </>
            ) : (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-sm font-semibold" style={{ color: 'var(--text-1)' }}>Choose your endpoint OS &amp; install</p>
                  <a
                    href="https://docs.xcloak.tech/security-suite/agent/"
                    target="_blank"
                    rel="noreferrer"
                    className="text-xs underline"
                    style={{ color: 'var(--accent)' }}
                  >
                    Full enrollment guide →
                  </a>
                </div>

                <div className="xc-tabs" role="tablist" aria-label="Desktop operating system">
                  <button
                    type="button"
                    role="tab"
                    aria-selected={desktopOS === 'linux'}
                    onClick={() => setDesktopOS('linux')}
                    className={`xc-tab ${desktopOS === 'linux' ? 'xc-tab-active' : ''}`}
                  >
                    Linux (systemd)
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={desktopOS === 'windows'}
                    onClick={() => setDesktopOS('windows')}
                    className={`xc-tab ${desktopOS === 'windows' ? 'xc-tab-active' : ''}`}
                  >
                    Windows (PowerShell)
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={desktopOS === 'macos'}
                    onClick={() => setDesktopOS('macos')}
                    className={`xc-tab ${desktopOS === 'macos' ? 'xc-tab-active' : ''}`}
                  >
                    macOS (Apple Silicon / Intel)
                  </button>
                </div>

                {desktopOS === 'linux' && (
                  <div className="space-y-3 text-xs" style={{ color: 'var(--text-2)' }}>
                    <ol className="list-decimal ml-4 space-y-1">
                      <li>SSH into your Linux host (<code className="mono">x86_64</code> or <code className="mono">arm64</code>).</li>
                      <li>Run the one-line installer below. It verifies the Ed25519 signature, enrolls with your one-time token, scrubs the token from disk, and starts <code className="mono">xcloak-agent.service</code>.</li>
                      <li>Click <strong>Next</strong> below to verify the agent appears online.</li>
                    </ol>
                    <CodeBlock
                      code={`tmp=$(mktemp) && curl -fsSL ${shellQuote(assetUrl('xcloak-agent-install'))} -o "$tmp" && printf '%s\\n' ${shellQuote(token)} | sudo bash "$tmp" --server ${shellQuote(serverURL)}${serverURL.includes('localhost') ? ' --ca /opt/xcloak/ca.crt' : ''} --mode active --auth-log-source journal; rm -f "$tmp"`}
                      copyKey="linux-install"
                    />
                    <div className="flex flex-wrap items-center gap-2">
                      <a className="g-btn g-btn-ghost" href={assetUrl('xcloak-agent-install')}>
                        <Download className="h-3.5 w-3.5" /> Download installer script
                      </a>
                      <span className="text-[11px]" style={{ color: 'var(--text-3)' }}>
                        Private CA? Add <code className="mono">--ca /path/to/ca.crt</code>. Check logs: <code className="mono">sudo journalctl -u xcloak-agent -n 50</code>.
                      </span>
                    </div>
                  </div>
                )}

                {desktopOS === 'windows' && (
                  <div className="space-y-3 text-xs" style={{ color: 'var(--text-2)' }}>
                    <ol className="list-decimal ml-4 space-y-1">
                      <li>Open <strong>PowerShell as Administrator</strong> on the target Windows host (<code className="mono">amd64</code> or <code className="mono">arm64</code>).</li>
                      <li>Run the one-line installer below. It auto-detects CPU architecture, downloads the matching <code className="mono">windows-amd64.exe</code> or <code className="mono">windows-arm64.exe</code> binary, verifies its SHA-256 checksum, registers a persistent <code className="mono">SYSTEM</code> Scheduled Task, enrolls, and removes the one-time token.</li>
                      <li>Click <strong>Next</strong> below to verify the agent appears online.</li>
                    </ol>
                    <CodeBlock
                      code={`$s = Join-Path $env:TEMP ("xcloak-agent-install-" + [guid]::NewGuid().ToString("N") + ".ps1"); $env:XCLOAK_INSTALL_TOKEN = ${psSingleQuote(token)}; try { irm ${psSingleQuote(assetUrl('xcloak-agent-install.ps1'))} -OutFile $s; & $s -ServerUrl ${psSingleQuote(serverURL)} -Mode active } finally { Remove-Item Env:XCLOAK_INSTALL_TOKEN -ErrorAction SilentlyContinue; Remove-Item -Force $s -ErrorAction SilentlyContinue }`}
                      copyKey="windows-ps1-install"
                    />
                    <div className="flex flex-wrap items-center gap-2">
                      <a className="g-btn g-btn-ghost" href={assetUrl('xcloak-agent-install.ps1')}>
                        <Download className="h-3.5 w-3.5" /> Download PowerShell installer
                      </a>
                      <a className="g-btn g-btn-ghost" href={assetUrl('xcloak-agent-windows-amd64.exe')}>
                        <Download className="h-3.5 w-3.5" /> Windows x64 (.exe)
                      </a>
                      <a className="g-btn g-btn-ghost" href={assetUrl('xcloak-agent-windows-arm64.exe')}>
                        <Download className="h-3.5 w-3.5" /> Windows ARM64 (.exe)
                      </a>
                    </div>
                    <p className="text-[11px]" style={{ color: 'var(--text-3)' }}>
                      Private CA? Append <code className="mono">-CaCertPath C:\path\to\ca.crt</code>. Verify task: <code className="mono">Get-ScheduledTask XcloakSecurityAgent</code>.
                    </p>
                  </div>
                )}

                {desktopOS === 'macos' && (
                  <div className="space-y-3 text-xs" style={{ color: 'var(--text-2)' }}>
                    <ol className="list-decimal ml-4 space-y-1">
                      <li>Open <strong>Terminal</strong> on the target Mac (Apple Silicon <code className="mono">arm64</code> or Intel <code className="mono">x86_64</code>).</li>
                      <li>Run the one-line installer below. It downloads the matching Darwin binary, verifies SHA-256 (plus Ed25519 when OpenSSL 3 is present), installs <code className="mono">com.xcloak.agent</code> LaunchDaemon, enrolls, and scrubs the one-time token.</li>
                      <li>Click <strong>Next</strong> below to verify the agent appears online.</li>
                    </ol>
                    <CodeBlock
                      code={`tmp=$(mktemp) && curl -fsSL ${shellQuote(assetUrl('xcloak-agent-install-macos.sh'))} -o "$tmp" && printf '%s\\n' ${shellQuote(token)} | sudo bash "$tmp" --server ${shellQuote(serverURL)}${serverURL.includes('localhost') ? ' --ca /opt/xcloak/ca.crt' : ''} --mode active; rm -f "$tmp"`}
                      copyKey="macos-install"
                    />
                    <div className="flex flex-wrap items-center gap-2">
                      <a className="g-btn g-btn-ghost" href={assetUrl('xcloak-agent-install-macos.sh')}>
                        <Download className="h-3.5 w-3.5" /> Download macOS installer
                      </a>
                      <a className="g-btn g-btn-ghost" href={assetUrl('xcloak-agent-darwin-arm64')}>
                        <Download className="h-3.5 w-3.5" /> Apple Silicon
                      </a>
                      <a className="g-btn g-btn-ghost" href={assetUrl('xcloak-agent-darwin-amd64')}>
                        <Download className="h-3.5 w-3.5" /> Intel
                      </a>
                    </div>
                    <p className="text-[11px]" style={{ color: 'var(--text-3)' }}>
                      Private CA? Add <code className="mono">--ca /path/to/ca.crt</code>. Check logs: <code className="mono">tail -f /Library/Logs/Xcloak/agent.log</code>.
                    </p>
                  </div>
                )}
              </>
            )}

            <div className="flex gap-3">
              <button onClick={() => setStep(2)} className="g-btn g-btn-ghost flex-1 justify-center">Back</button>
              <button onClick={() => setStep(4)} className="g-btn g-btn-primary flex-1 justify-center">
                Next <ChevronRight className="h-4 w-4" />
              </button>
            </div>
          </div>
        )}

        {/* ── Step 4: Verify ────────────────────────────────── */}
        {step === 4 && (
          <div className="g-card p-6 space-y-4">
            <p className="text-sm font-semibold" style={{ color: 'var(--text-1)' }}>
              {platform === 'mobile' ? 'Verify the device is enrolled' : 'Verify the agent is connected'}
            </p>

            <div className="rounded-xl p-5 text-center"
              style={{ background: found ? 'rgba(52,211,153,0.08)' : 'var(--accent-glow)', border: `1px solid ${found ? 'var(--green)' : 'var(--accent-border)'}` }}>
              {found
                ? <><CheckCircle className="h-10 w-10 mx-auto mb-2" style={{ color: 'var(--green)' }} />
                    <p className="text-sm font-semibold" style={{ color: 'var(--green)' }}>
                      {platform === 'mobile' ? 'Device detected!' : 'Agent detected!'}
                    </p>
                    <p className="text-xs mt-1" style={{ color: 'var(--text-3)' }}>
                      {platform === 'mobile' ? 'This token was used to enroll a device.' :
                        <><a className="underline" href={`/agents/${endpoint?.id}`}>{endpoint?.hostname}</a> · {endpoint?.heartbeat === 'awaiting_reconnect' ? 'Awaiting reconnect' : endpoint?.heartbeatReceived ? `Heartbeat ${endpoint.heartbeat}` : 'Waiting for first heartbeat'} · {endpoint?.processesReceived ? 'Process inventory received' : 'Waiting for process inventory'}</>}
                    </p>
                  </>
                : <>{platform === 'mobile'
                      ? <Smartphone className="h-10 w-10 mx-auto mb-2" style={{ color: 'var(--accent)' }} />
                      : <Terminal className="h-10 w-10 mx-auto mb-2" style={{ color: 'var(--accent)' }} />}
                    <p className="text-sm font-semibold" style={{ color: 'var(--text-1)' }}>
                      {platform === 'mobile' ? 'Waiting for device…' : 'Waiting for agent…'}
                    </p>
                    <p className="text-xs mt-1" style={{ color: 'var(--text-3)' }}>
                      {platform === 'mobile'
                        ? 'Complete enrollment on the device, then select Check Now.'
                        : 'Run the agent using this token, then select Check Now.'}
                    </p>
                  </>
              }
            </div>

            <button onClick={() => void checkForAgent(false)} disabled={checking}
              className="g-btn g-btn-ghost w-full justify-center">
              {checking
                ? <><RefreshCw className="h-4 w-4 animate-spin" /> Checking…</>
                : <><RefreshCw className="h-4 w-4" /> Check Now</>}
            </button>

            <div className="space-y-1.5 text-xs" style={{ color: 'var(--text-2)' }}>
              <p className="font-semibold" style={{ color: 'var(--text-1)' }}>
                {platform === 'mobile' ? 'What this device reports at enrollment and check-in:' : 'Telemetry the agent can report:'}
              </p>
              {(platform === 'mobile'
                ? [
                    ['Device posture', 'Model, OS version, security patch level, manufacturer'],
                    ['Security state', 'Root status, encryption, passcode, developer mode, USB debugging'],
                    ['Storage & battery', 'Total/free storage, RAM, battery level, network type'],
                    ['Apps', 'Installed app inventory, sideload + dangerous-permission flags'],
                  ]
                : [
                    ['Processes', 'Running process list with PIDs'],
                    ['Connections', 'Active network connections + remote IPs'],
                    ['Packages', 'Installed packages and versions (for CVE scanning)'],
                    ['Users', 'Local user accounts and shells'],
                    ['Auth logs', '/var/log/auth.log — login attempts, sudo usage'],
                    ['File hashes', 'SHA256/MD5 of watched files (FIM)'],
                  ]
              ).map(([title, desc]) => (
                <div key={title} className="flex items-start gap-2">
                  <Check className="h-3 w-3 shrink-0 mt-0.5" style={{ color: 'var(--green)' }} />
                  <span><span className="font-medium" style={{ color: 'var(--text-1)' }}>{title}</span> — {desc}</span>
                </div>
              ))}
            </div>

            <Link href={platform === 'mobile' ? '/mdm' : '/agents'} className="g-btn g-btn-primary w-full justify-center">
              {platform === 'mobile' ? <><Smartphone className="h-4 w-4" /> Go to MDM Devices →</> : <><Cpu className="h-4 w-4" /> Go to Agents →</>}
            </Link>
          </div>
        )}
      </div>
    </RootLayout>
  );
}
