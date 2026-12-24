'use client';

import { useEffect, useState, useCallback, useRef, CSSProperties } from 'react';
import { usePathname, useRouter } from 'next/navigation';
import { X, ChevronRight, ChevronLeft, ShieldCheck } from 'lucide-react';

interface Step {
  title: string;
  body: string;
  path?: string;
  selector?: string;
  side?: 'right' | 'bottom' | 'left';
}

type TourMode = 'demo' | 'onboarding';

const ONBOARDING_DONE_KEY = 'xcloak-onboarding-tour-done';
const DEMO_DONE_KEY = 'xcloak-demo-tour-done';
const DEMO_ONLY = process.env.NEXT_PUBLIC_DEMO_ONLY === 'true';

function isDemoSession(): boolean {
  if (DEMO_ONLY) return true;
  if (typeof document === 'undefined') return false;
  return document.cookie.split(';').some(c => c.trim().startsWith('demo_mode='));
}

const ONBOARDING_STEPS: Step[] = [
  {
    title: 'Welcome to your Xcloak SOC',
    body: 'This 1-minute walkthrough shows how Xcloak is organized so you know exactly where to enroll your first endpoint, where preloaded rules live, and how to understand any page. Click Next or Skip anytime.',
  },
  {
    title: '1. Deploy Your First Endpoint',
    body: 'Start in Deploy Agent to enroll a Linux, Windows, macOS, or Android device with a single copy-paste command. Enrolling 1 endpoint automatically populates Agents, Assets, Vulnerabilities, Live Logs, Network Map, and Compliance.',
    path: '/agents/onboard', selector: '[data-tour="agents/onboard"]', side: 'right',
  },
  {
    title: '2. Preloaded Detection & Response Rules',
    body: 'Xcloak ships with 102 Sigma rules, YARA malware signatures, correlation rules, MITRE threat actors, and public threat feeds. SOAR Playbooks and Firewall baselines are seeded disabled for safety — review and enable them whenever you are ready.',
    path: '/sigma-rules', selector: '[data-tour="sigma-rules"]', side: 'right',
  },
  {
    title: '3. Alerts, Incidents & Approval Queue',
    body: 'Incoming endpoint and log detections appear in Alerts and escalate into Incidents. High-impact automated playbook actions (like host isolation or IP blocking) pause in the Approval Queue for human sign-off.',
    path: '/alerts', selector: '[data-tour="alerts"]', side: 'right',
  },
  {
    title: '4. SMTP Relay, AI Copilot & Settings',
    body: 'Configure your own SMTP server in Settings -> Notifications for alert emails and forgot-password links (or use sudo xcloak-setup reset-password <user> offline). You can also connect Ollama/OpenAI/Anthropic/Gemini and manage licenses here.',
    path: '/settings', selector: '[data-tour="settings"]', side: 'right',
  },
  {
    title: '5. Search Anything (⌘K) & Page Help (?)',
    body: 'Press ⌘K to jump to any module instantly, and click the ? button in the top bar on any page to see what it does, where its data comes from, or replay this tour anytime.',
    path: '/dashboard', selector: '[data-tour="page-help"]', side: 'bottom',
  },
];

const DEMO_STEPS: Step[] = [
  {
    title: 'Welcome to Xcloak Security Suite',
    body: 'This 2-minute guided tour walks you through a live demo loaded with realistic threat data. Everything is read-only — no real systems are affected. Click Next to begin.',
  },
  {
    title: 'Security Command Center',
    body: 'Your mission control. Real-time overview of active threats, alert severity distribution, agent health scores, and compliance posture — all live via WebSocket.',
    path: '/dashboard', selector: '[data-tour="dashboard"]', side: 'right',
  },
  {
    title: 'SIEM Alerts — Live Triage',
    body: 'Every security event is processed through a Sigma-compatible rule engine, MITRE ATT&CK mapped, and AI-triaged. Critical alerts like C2 beaconing and credential dumps are prioritized at the top.',
    path: '/alerts', selector: '[data-tour="alerts"]', side: 'right',
  },
  {
    title: 'Active Incidents',
    body: 'Multi-stage incidents are in progress — including a Cobalt Strike C2 implant, a credential dump + lateral movement chain, and a contained ransomware attack. Click any to see the full timeline.',
    path: '/incidents', selector: '[data-tour="incidents"]', side: 'right',
  },
  {
    title: 'Enrolled Endpoints',
    body: '5 live demo endpoints report real-time processes, network connections, packages, and security posture across Linux, Windows, macOS (Apple Silicon), and Android.',
    path: '/agents', selector: '[data-tour="agents"]', side: 'right',
  },
  {
    title: 'SOAR — Automated Response',
    body: 'Two actions are waiting for human approval right now: isolating web-prod-01 and blocking an attacker IP. Playbooks automate response — destructive actions always need a human green-light.',
    path: '/soar-approvals', selector: '[data-tour="soar-approvals"]', side: 'right',
  },
  {
    title: 'NGFW — Firewall Rules',
    body: 'Dynamic rules enforce policy across all agents via iptables (Linux), netsh (Windows), and pfctl (macOS). Rules propagate in under 500ms.',
    path: '/firewall', selector: '[data-tour="firewall"]', side: 'right',
  },
  {
    title: 'Mobile MDM',
    body: 'The Android agent reports 24 posture metrics per check-in — battery, storage, VPN, USB debugging, Magisk detection, app inventory. Remote commands dispatch in real time.',
    path: '/mdm', selector: '[data-tour="mdm"]', side: 'right',
  },
  {
    title: 'Compliance Scoring',
    body: 'Live scores against CIS Benchmarks, NIST CSF, SOC 2, and PCI-DSS. Drill into any failing control to see affected endpoints and step-by-step remediation.',
    path: '/compliance', selector: '[data-tour="compliance"]', side: 'right',
  },
  {
    title: 'Ready to deploy?',
    body: 'Xcloak is open-core and self-hostable. One command installs the server with Docker Compose or Helm, and deploys agents across Linux, Windows, macOS, and Android.',
  },
];

interface SpotRect { top: number; left: number; width: number; height: number }

function calcTooltipStyle(
  spotRect: SpotRect,
  side: Step['side'],
  vw: number,
  vh: number,
): CSSProperties {
  const TW = Math.min(340, vw - 24);
  const TH = 250;
  const PAD = 12;

  let top = 0;
  let left = 0;

  if (side === 'right') {
    left = spotRect.left + spotRect.width + 16;
    top  = spotRect.top + spotRect.height / 2 - TH / 2;
    if (left + TW > vw - PAD) {
      left = spotRect.left - TW - 16;
    }
    if (left < PAD) {
      left = Math.max(PAD, (vw - TW) / 2);
      top  = spotRect.top + spotRect.height + 12;
    }
  } else if (side === 'left') {
    left = spotRect.left - TW - 16;
    top  = spotRect.top + spotRect.height / 2 - TH / 2;
    if (left < PAD) {
      left = spotRect.left + spotRect.width + 16;
    }
  } else {
    top  = spotRect.top + spotRect.height + 12;
    left = spotRect.left + spotRect.width - TW;
  }

  top = Math.max(PAD, Math.min(top, vh - TH - PAD));
  left = Math.max(PAD, Math.min(left, vw - TW - PAD));

  return { position: 'fixed', top, left, width: TW };
}

const CENTER_STYLE: CSSProperties = {
  position: 'fixed',
  top: '50%',
  left: '50%',
  transform: 'translate(-50%,-50%)',
  width: 'min(400px, calc(100vw - 24px))',
};

export default function Tour() {
  const router = useRouter();
  const pathname = usePathname();
  const [active, setActive]             = useState(false);
  const [mode, setMode]                 = useState<TourMode>('onboarding');
  const [step, setStep]                 = useState(0);
  const [spotRect, setSpotRect]         = useState<SpotRect | null>(null);
  const [tooltipStyle, setTooltipStyle] = useState<CSSProperties>(CENTER_STYLE);
  const navigating                      = useRef(false);

  const steps = mode === 'demo' ? DEMO_STEPS : ONBOARDING_STEPS;

  // Trigger demo tour in demo_mode (either via /demo redirect OR first visit to /dashboard),
  // or self-hosted onboarding tour once on first arrival at /dashboard?welcome=1.
  useEffect(() => {
    const isDemo = isDemoSession();
    if (isDemo && !active) {
      const pending = sessionStorage.getItem('xcloak-tour-pending') === '1';
      const firstDashboardVisit = pathname === '/dashboard' && localStorage.getItem(DEMO_DONE_KEY) !== '1';
      if (pending || firstDashboardVisit) {
        if (pending) sessionStorage.removeItem('xcloak-tour-pending');
        setMode('demo');
        setStep(0);
        const t = setTimeout(() => setActive(true), 700);
        return () => clearTimeout(t);
      }
      return;
    }
    if (!isDemo && pathname === '/dashboard' && !active) {
      const params = new URLSearchParams(window.location.search);
      if (params.get('welcome') === '1' && localStorage.getItem(ONBOARDING_DONE_KEY) !== '1') {
        setMode('onboarding');
        setStep(0);
        const t = setTimeout(() => setActive(true), 600);
        return () => clearTimeout(t);
      }
    }
  }, [pathname, active]);

  useEffect(() => {
    const onStartOnboarding = () => {
      setMode(isDemoSession() ? 'demo' : 'onboarding');
      setStep(0);
      setActive(true);
    };
    const onStartDemo = () => {
      setMode('demo');
      setStep(0);
      setActive(true);
    };
    window.addEventListener('xcloak:start-onboarding-tour', onStartOnboarding);
    window.addEventListener('xcloak:start-demo-tour', onStartDemo);
    return () => {
      window.removeEventListener('xcloak:start-onboarding-tour', onStartOnboarding);
      window.removeEventListener('xcloak:start-demo-tour', onStartDemo);
    };
  }, []);

  // Measure target element + compute clamped tooltip position
  useEffect(() => {
    if (!active) return;
    const { selector, side } = steps[step];
    if (!selector) {
      setSpotRect(null);
      setTooltipStyle(CENTER_STYLE);
      return;
    }

    const measure = () => {
      const vw = window.innerWidth;
      const vh = window.innerHeight;
      const el = document.querySelector(selector);
      if (!el) {
        setSpotRect(null);
        setTooltipStyle(CENTER_STYLE);
        return;
      }

      const r = el.getBoundingClientRect();
      if (r.width < 4 || r.height < 4) {
        setSpotRect(null);
        setTooltipStyle(CENTER_STYLE);
        return;
      }

      const spot: SpotRect = {
        top:    r.top    - 6,
        left:   r.left   - 8,
        width:  r.width  + 16,
        height: r.height + 12,
      };
      setSpotRect(spot);
      setTooltipStyle(calcTooltipStyle(spot, side ?? 'right', vw, vh));
    };

    const t = setTimeout(measure, 380);
    window.addEventListener('resize', measure, { passive: true });
    return () => {
      clearTimeout(t);
      window.removeEventListener('resize', measure);
    };
  }, [active, step, steps]);

  const close = useCallback(() => {
    if (mode === 'onboarding') {
      localStorage.setItem(ONBOARDING_DONE_KEY, '1');
    } else if (mode === 'demo') {
      localStorage.setItem(DEMO_DONE_KEY, '1');
    }
    setActive(false);
    setSpotRect(null);
    setTooltipStyle(CENTER_STYLE);
  }, [mode]);

  const goTo = useCallback(async (idx: number) => {
    if (idx >= steps.length) { close(); return; }
    if (navigating.current) return;
    const target = steps[idx];
    if (target.path) {
      navigating.current = true;
      router.push(target.path);
      await new Promise(r => setTimeout(r, 320));
      navigating.current = false;
    }
    setStep(idx);
  }, [router, close, steps]);

  if (!active) return null;

  const current  = steps[step];
  const isLast   = step === steps.length - 1;
  const hasSpot  = !!spotRect;

  return (
    <>
      <div
        className="fixed inset-0 z-[9998]"
        style={{ cursor: 'not-allowed' }}
        onClick={e => e.stopPropagation()}
        onMouseDown={e => e.stopPropagation()}
      />

      {!hasSpot && (
        <div
          className="fixed inset-0 z-[9999]"
          style={{ background: 'rgba(0,0,0,0.68)' }}
        />
      )}

      {hasSpot && (
        <div
          className="fixed z-[9999] rounded-md pointer-events-none"
          style={{
            top:       spotRect.top,
            left:      spotRect.left,
            width:     spotRect.width,
            height:    spotRect.height,
            boxShadow: '0 0 0 9999px rgba(0,0,0,0.72)',
            border:    '2px solid var(--accent)',
            transition: 'top 0.25s ease, left 0.25s ease, width 0.25s ease, height 0.25s ease',
          }}
        />
      )}

      {hasSpot && current.side === 'right' && typeof tooltipStyle.left === 'number' && (
        <div
          className="fixed z-[10000] pointer-events-none"
          style={{
            top:   spotRect.top + spotRect.height / 2 - 6,
            left:  spotRect.left + spotRect.width,
            width: Math.max(0, (tooltipStyle.left as number) - spotRect.left - spotRect.width),
            height: 12,
            display: 'flex',
            alignItems: 'center',
          }}
        >
          <div style={{ flex: 1, height: 1, borderTop: '1px dashed var(--accent)', opacity: 0.5 }} />
          <div style={{
            width: 6, height: 6, borderRadius: '50%',
            background: 'var(--accent)', flexShrink: 0,
          }} />
        </div>
      )}

      <div
        className="fixed z-[10000] rounded-xl p-5"
        style={{
          ...tooltipStyle,
          background:  'var(--bg-2, #1e293b)',
          border:      '1px solid var(--accent)',
          boxShadow:   '0 4px 6px -1px rgba(0,0,0,.3), 0 20px 60px rgba(0,0,0,.55)',
        }}
      >
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 shrink-0" style={{ color: 'var(--accent)' }} />
            <span className="text-[11px] font-semibold uppercase tracking-wider" style={{ color: 'var(--accent)' }}>
              {mode === 'onboarding' ? 'Quickstart' : 'Demo Tour'} · {step + 1} / {steps.length}
            </span>
          </div>
          <button
            onClick={close}
            aria-label="Close tour"
            className="flex items-center justify-center rounded opacity-40 hover:opacity-80 transition-opacity"
            style={{ width: 24, height: 24, cursor: 'pointer', pointerEvents: 'all' }}
          >
            <X className="h-4 w-4" style={{ color: 'var(--text-1)' }} />
          </button>
        </div>

        <h3 className="text-sm font-bold mb-1.5 leading-snug" style={{ color: 'var(--text-1)' }}>
          {current.title}
        </h3>
        <p className="text-xs leading-relaxed mb-4" style={{ color: 'var(--text-2)' }}>
          {current.body}
        </p>

        <div className="flex items-center gap-1 mb-4">
          {steps.map((_, i) => (
            <div
              key={i}
              className="rounded-full transition-all duration-300"
              style={{
                width:      i === step ? '18px' : '5px',
                height:     '5px',
                background: i <= step ? 'var(--accent)' : 'var(--border)',
                opacity:    i < step ? 0.45 : 1,
              }}
            />
          ))}
        </div>

        <div className="flex items-center justify-between" style={{ pointerEvents: 'all' }}>
          <button
            onClick={() => goTo(step - 1)}
            disabled={step === 0}
            className="flex items-center gap-1 text-xs px-2.5 py-1.5 rounded-lg transition-opacity disabled:opacity-20"
            style={{ color: 'var(--text-2)', background: 'var(--bg-3)', cursor: 'pointer' }}
          >
            <ChevronLeft className="h-3.5 w-3.5" /> Back
          </button>

          <div className="flex items-center gap-1.5">
            <button
              onClick={close}
              className="text-xs px-2.5 py-1.5 rounded-lg transition-opacity opacity-50 hover:opacity-80"
              style={{ color: 'var(--text-3)', cursor: 'pointer' }}
            >
              Skip
            </button>
            <button
              onClick={() => isLast ? close() : goTo(step + 1)}
              className="flex items-center gap-1 text-xs px-3.5 py-1.5 rounded-lg font-semibold hover:opacity-90 transition-opacity"
              style={{ background: 'var(--accent)', color: 'var(--primary-foreground)', cursor: 'pointer' }}
            >
              {isLast ? 'Done' : 'Next'} <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>
    </>
  );
}
