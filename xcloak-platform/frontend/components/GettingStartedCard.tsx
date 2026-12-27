'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import {
  CheckCircle2, Circle, Compass, X, ArrowRight, Sparkles, Loader2,
} from 'lucide-react';
import { onboardingAPI, type OnboardingChecklistStatus } from '@/lib/api';
import { useUser } from '@/context/UserContext';

const DISMISS_KEY = 'xcloak-getting-started-dismissed';
const DEMO_ONLY = process.env.NEXT_PUBLIC_DEMO_ONLY === 'true';

export function GettingStartedCard() {
  const { profile } = useUser();
  const isAdmin = profile?.role === 'admin';
  const [status, setStatus] = useState<OnboardingChecklistStatus | null>(null);
  const [dismissed, setDismissed] = useState(true);
  const [seeding, setSeeding] = useState(false);
  const [seedMsg, setSeedMsg] = useState('');
  const [seedErr, setSeedErr] = useState('');

  const refresh = useCallback(() => {
    onboardingAPI.getStatus().then(r => setStatus(r.data)).catch(() => null);
  }, []);

  useEffect(() => {
    const isDemo = DEMO_ONLY || document.cookie.split(';').some(c => c.trim().startsWith('demo_mode='));
    if (isDemo) return;
    setDismissed(localStorage.getItem(DISMISS_KEY) === '1');
    refresh();

    const onShow = () => {
      localStorage.removeItem(DISMISS_KEY);
      setDismissed(false);
      refresh();
    };
    window.addEventListener('xcloak:show-getting-started', onShow);
    return () => window.removeEventListener('xcloak:show-getting-started', onShow);
  }, [refresh]);

  if (dismissed || !status) return null;

  const steps = [
    {
      id: 'setup',
      done: true,
      title: 'Server initialized & administrator created',
      detail: 'Your self-hosted Xcloak console is running with PostgreSQL.',
    },
    {
      id: 'agent',
      done: status.agents_count > 0,
      title: status.agents_count > 0
        ? `First endpoint enrolled (${status.agents_count} enrolled)`
        : 'Enroll your first endpoint',
      detail: 'Populates Agents, Assets, Vulnerabilities, Live Logs, Network Map, and Compliance automatically.',
      ctaLabel: status.agents_count > 0 ? 'Add another' : 'Deploy Agent',
      ctaHref: '/agents/onboard',
    },
    {
      id: 'starter',
      done: status.starter_loaded,
      title: status.starter_loaded
        ? `Starter security packs ready (${status.counts.sigma_rules} Sigma, ${status.counts.yara_rules} YARA, ${status.counts.playbooks} Playbooks)`
        : 'Load built-in starter security packs',
      detail: 'Includes Sigma, YARA, Correlation, Threat Actors, Public Feeds, Hunt Templates, plus disabled draft Playbooks & Firewall baselines.',
      ctaLabel: status.starter_loaded ? 'Review Rules' : (isAdmin ? 'Load Starter Pack' : undefined),
      ctaHref: status.starter_loaded ? '/sigma-rules' : undefined,
      onAction: status.starter_loaded || !isAdmin ? undefined : async () => {
        setSeeding(true);
        setSeedMsg('');
        setSeedErr('');
        try {
          const r = await onboardingAPI.loadStarterPack();
          if (r.data?.status) setStatus(r.data.status);
          else refresh();
          setSeedMsg('Starter security packs loaded (playbooks & firewall templates start disabled).');
        } catch (err: unknown) {
          const msg = (err as { response?: { data?: { error?: string } } })?.response?.data?.error;
          setSeedErr(msg || 'Failed to load starter security packs. Please try again.');
        } finally {
          setSeeding(false);
        }
      },
    },
    {
      id: 'smtp',
      done: status.smtp_configured,
      title: status.smtp_configured ? 'SMTP email relay configured' : 'Configure SMTP relay (optional)',
      detail: 'Enables alert emails and self-service password resets. Without SMTP, use sudo xcloak-setup reset-password <username> on your server.',
      ctaLabel: status.smtp_configured ? 'Email Settings' : 'Configure SMTP',
      ctaHref: '/settings?tab=notifications',
    },
    {
      id: 'optional',
      done: status.ai_configured,
      title: status.ai_configured ? 'AI SOC Copilot connected' : 'Connect AI Copilot or external log sources (optional)',
      detail: 'Add Ollama / OpenAI / Anthropic / Gemini for AI triage, or forward Syslog / cloud logs.',
      ctaLabel: 'AI Assistant',
      ctaHref: '/ai-assistant',
      secondaryLabel: 'Log Sources',
      secondaryHref: '/log-sources',
    },
  ];

  const completed = steps.filter(s => s.done).length;
  const pct = Math.round((completed / steps.length) * 100);

  const dismiss = () => {
    localStorage.setItem(DISMISS_KEY, '1');
    setDismissed(true);
  };

  return (
    <section
      aria-label="Getting started checklist"
      className="rounded-xl p-4 sm:p-5 space-y-3.5"
      style={{
        background: 'var(--bg-1)',
        border: '1px solid var(--accent-border)',
      }}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <div
            className="flex h-8 w-8 items-center justify-center rounded-lg shrink-0"
            style={{ background: 'var(--accent-glow)', border: '1px solid var(--accent-border)', color: 'var(--accent)' }}
          >
            <Sparkles className="h-4 w-4" />
          </div>
          <div>
            <h2 className="text-sm font-semibold" style={{ color: 'var(--text-1)' }}>
              Getting Started with Xcloak
            </h2>
            <p className="text-xs" style={{ color: 'var(--text-3)' }}>
              {completed} of {steps.length} setup milestones complete · Click <strong style={{ color: 'var(--text-2)' }}>?</strong> on any page to see what it does
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => window.dispatchEvent(new CustomEvent('xcloak:start-onboarding-tour'))}
            className="g-btn g-btn-ghost text-xs py-1.5 px-2.5"
          >
            <Compass className="h-3.5 w-3.5" style={{ color: 'var(--accent)' }} /> Take 1-Minute Tour
          </button>
          <button
            type="button"
            onClick={dismiss}
            aria-label="Dismiss getting started checklist"
            title="Dismiss (re-open anytime from the ? menu)"
            className="flex h-7 w-7 items-center justify-center rounded-md hover:bg-[var(--bg-3)]"
            style={{ color: 'var(--text-3)' }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      </div>

      {/* Progress bar */}
      <div className="h-1.5 w-full rounded-full overflow-hidden" style={{ background: 'var(--bg-3)' }}>
        <div
          className="h-full rounded-full transition-all duration-300"
          style={{ width: `${pct}%`, background: 'var(--accent)' }}
        />
      </div>

      {seedMsg && (
        <p className="text-xs rounded-md px-3 py-2" style={{ background: 'var(--green-bg)', color: 'var(--green)', border: '1px solid var(--green-border)' }}>
          {seedMsg}
        </p>
      )}
      {seedErr && (
        <p role="alert" className="text-xs rounded-md px-3 py-2" style={{ background: 'var(--red-bg)', color: 'var(--red)', border: '1px solid var(--red-border)' }}>
          {seedErr}
        </p>
      )}

      <ul className="divide-y" style={{ borderColor: 'var(--border)' }}>
        {steps.map(step => (
          <li key={step.id} className="py-2.5 first:pt-1 last:pb-0 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-start gap-2.5 min-w-0 flex-1">
              {step.done ? (
                <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" style={{ color: 'var(--green)' }} />
              ) : (
                <Circle className="h-4 w-4 shrink-0 mt-0.5" style={{ color: 'var(--text-3)' }} />
              )}
              <div className="min-w-0">
                <p
                  className="text-xs font-medium"
                  style={{ color: step.done ? 'var(--text-2)' : 'var(--text-1)' }}
                >
                  {step.title}
                </p>
                <p className="text-[11px] leading-snug mt-0.5" style={{ color: 'var(--text-3)' }}>
                  {step.detail}
                </p>
              </div>
            </div>

            <div className="flex items-center gap-1.5 shrink-0">
              {step.onAction && step.ctaLabel && (
                <button
                  type="button"
                  disabled={seeding}
                  onClick={step.onAction}
                  className="g-btn g-btn-primary text-[11px] py-1 px-2.5"
                >
                  {seeding ? <Loader2 className="h-3 w-3 animate-spin" /> : null}
                  {step.ctaLabel}
                </button>
              )}
              {!step.onAction && step.ctaHref && step.ctaLabel && (
                <Link
                  href={step.ctaHref}
                  className={`g-btn text-[11px] py-1 px-2.5 ${step.done ? 'g-btn-ghost' : 'g-btn-primary'}`}
                >
                  {step.ctaLabel} <ArrowRight className="h-3 w-3" />
                </Link>
              )}
              {step.secondaryHref && step.secondaryLabel && (
                <Link href={step.secondaryHref} className="g-btn g-btn-ghost text-[11px] py-1 px-2.5">
                  {step.secondaryLabel}
                </Link>
              )}
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}
