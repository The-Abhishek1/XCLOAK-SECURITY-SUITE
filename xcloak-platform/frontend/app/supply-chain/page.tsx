'use client';

import { useState, useEffect, useCallback } from 'react';
import { RootLayout } from '@/components/layout/RootLayout';
import { supplyChainAPI } from '@/lib/api';
import { timeAgo } from '@/lib/utils';
import { MetricCard, SectionCard, DataTable, TabBar, ActionButton, Modal } from '@/components/design-system';
import { useUser } from '@/context/UserContext';
import {
  LayoutDashboard, GitBranch, Workflow, Package, KeyRound, Radar,
  ClipboardCheck, BarChart3, Siren, Check, X, AlertTriangle, Plus, RefreshCw, Upload, Copy,
} from 'lucide-react';

type Tab = 'overview' | 'repos' | 'pipelines' | 'sbom' | 'secrets' | 'intelligence' | 'compliance' | 'analytics' | 'response';

const TAB_LABELS: Record<Tab, string> = {
  overview:     'Overview',
  repos:        'Repositories',
  pipelines:    'Pipelines & Artifacts',
  sbom:         'SBOM & Vulnerabilities',
  secrets:      'Secrets & Integrity',
  intelligence: 'Threat Intelligence',
  compliance:   'Compliance & Policies',
  analytics:    'Analytics',
  response:     'Response & Reports',
};

const TAB_ICONS: Record<Tab, any> = {
  overview: LayoutDashboard, repos: GitBranch, pipelines: Workflow, sbom: Package,
  secrets: KeyRound, intelligence: Radar, compliance: ClipboardCheck, analytics: BarChart3, response: Siren,
};

const SEV_COLOR: Record<string, string> = {
  critical: '#ef4444',
  high:     '#f97316',
  medium:   '#eab308',
  low:      '#22c55e',
  info:     '#3b82f6',
};

const RISK_COLOR = (score: number) =>
  score >= 80 ? '#ef4444' : score >= 60 ? '#f97316' : score >= 40 ? '#eab308' : '#22c55e';

function ScoreBar({ score, color }: { score: number; color?: string }) {
  const c = color ?? RISK_COLOR(score);
  return (
    <div style={{ background: 'var(--border)', borderRadius: 4, height: 6, width: '100%', overflow: 'hidden' }}>
      <div style={{ width: `${Math.min(score, 100)}%`, height: '100%', background: c, borderRadius: 4 }} />
    </div>
  );
}

function Badge({ label, color }: { label: string; color?: string }) {
  return (
    <span style={{
      display: 'inline-block', padding: '2px 8px', borderRadius: 4,
      fontSize: 11, fontWeight: 600, background: (color ?? '#64748b') + '22',
      color: color ?? '#64748b', textTransform: 'uppercase', letterSpacing: '0.06em',
    }}>{label}</span>
  );
}

function YesNo({ ok, warn }: { ok: boolean; warn?: boolean }) {
  if (ok) return <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, color: '#22c55e' }}><Check style={{ width: 13, height: 13 }} /> Yes</span>;
  if (warn) return <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, color: '#ef4444' }}><AlertTriangle style={{ width: 12, height: 12 }} /> Yes</span>;
  return <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, color: '#f97316' }}><X style={{ width: 13, height: 13 }} /> No</span>;
}

function Dot({ on }: { on: boolean }) {
  return <span style={{ display: 'inline-block', width: 6, height: 6, borderRadius: '50%', marginRight: 6, background: on ? '#22c55e' : '#ef4444' }} />;
}

function EmptyNote({ text }: { text: string }) {
  return <div style={{ fontSize: 12, color: 'var(--text-3)', padding: '12px 0' }}>{text}</div>;
}

function buildPushSnippet(token: string, origin: string) {
  const base = origin || 'https://your-xcloak-host';
  return `curl -X POST "${base}/api/supply-chain/ingest/push" \\
  -H "Content-Type: application/json" \\
  -H "X-SupplyChain-Token: ${token}" \\
  -d '{
    "code_integrity": {"branch_protected": true, "signed_commits_rate": 95, "signed_tags_rate": 100},
    "pipelines": [{"name": "build-release", "platform": "github_actions", "status": "passing", "has_pinned_versions": true}],
    "artifacts": [{"name": "api-server", "artifact_type": "container", "version": "1.2.0", "is_signed": true, "has_sbom": true, "provenance_available": true, "artifact_hash": "sha256:...", "source_commit": "abc1234", "slsa_level": 3}],
    "sbom_document": <paste CycloneDX or SPDX JSON from syft/trivy>
  }'`;
}

// ─── Connect Repository / CI-CD Modal ────────────────────────────────────────
function ConnectRepoModal({
  open, onClose, onCreated,
}: {
  open: boolean;
  onClose: () => void;
  onCreated: () => void;
}) {
  const [mode, setMode] = useState<'api' | 'push'>('api');
  const [platform, setPlatform] = useState('github');
  const [owner, setOwner] = useState('');
  const [name, setName] = useState('');
  const [defaultBranch, setDefaultBranch] = useState('main');
  const [apiBaseURL, setApiBaseURL] = useState('');
  const [accessToken, setAccessToken] = useState('');
  const [insecureSkipVerify, setInsecureSkipVerify] = useState(false);
  const [testFirst, setTestFirst] = useState(true);
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [createdToken, setCreatedToken] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const reset = () => {
    setErr(null);
    setCreatedToken(null);
    setCopied(false);
    setOwner('');
    setName('');
    setAccessToken('');
    setApiBaseURL('');
    setDefaultBranch('main');
    setInsecureSkipVerify(false);
  };

  const handleClose = () => {
    reset();
    onClose();
  };

  const submit = async () => {
    setErr(null);
    if (!name.trim()) {
      setErr('Repository name is required.');
      return;
    }
    if (mode === 'api' && !owner.trim() && !name.includes('/')) {
      setErr('Owner / organization is required for GitHub/GitLab API sync.');
      return;
    }
    setSaving(true);
    try {
      const res = await supplyChainAPI.createRepository({
        name: name.trim(),
        owner: owner.trim(),
        platform,
        default_branch: defaultBranch.trim() || 'main',
        connection_mode: mode,
        api_base_url: mode === 'api' ? apiBaseURL.trim() : '',
        access_token: mode === 'api' ? accessToken.trim() : '',
        insecure_skip_verify: mode === 'api' ? insecureSkipVerify : false,
        test_first: mode === 'api' ? testFirst : false,
      });
      setCreatedToken(res.data?.ingest_token || null);
      onCreated();
    } catch (e: any) {
      setErr(e?.response?.data?.error || 'Failed to connect repository');
    } finally {
      setSaving(false);
    }
  };

  const copyText = (text: string) => {
    navigator.clipboard?.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const origin = typeof window !== 'undefined' ? window.location.origin : '';

  return (
    <Modal
      open={open}
      onClose={handleClose}
      title="Connect Supply Chain Repository / CI-CD"
      subtitle="Link GitHub or GitLab via read-only API token, or generate a zero-credential CI/CD Push-Ingest token"
      footer={
        createdToken ? (
          <ActionButton variant="primary" onClick={handleClose}>Done</ActionButton>
        ) : (
          <>
            <ActionButton variant="ghost" onClick={handleClose}>Cancel</ActionButton>
            <ActionButton variant="primary" onClick={submit} loading={saving}>
              {saving ? 'Connecting…' : mode === 'api' ? 'Test & Connect Repo' : 'Create Push Collector'}
            </ActionButton>
          </>
        )
      }
    >
      {createdToken ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div style={{ padding: 12, borderRadius: 6, background: '#22c55e22', borderLeft: '3px solid #22c55e', fontSize: 13 }}>
            Repository connected. Copy your one-time <code>X-SupplyChain-Token</code> now — it will not be shown again.
          </div>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <code style={{ flex: 1, padding: '8px 10px', background: 'var(--bg-2)', border: '1px solid var(--border)', borderRadius: 6, fontSize: 12, wordBreak: 'break-all' }}>
              {createdToken}
            </code>
            <ActionButton variant="ghost" onClick={() => copyText(createdToken)}>
              <Copy style={{ width: 13, height: 13 }} /> {copied ? 'Copied' : 'Copy'}
            </ActionButton>
          </div>
          <div>
            <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 6 }}>CI/CD Push-Ingest Snippet (GitHub Actions / GitLab CI / Syft / Trivy)</div>
            <pre style={{ margin: 0, padding: 12, background: 'var(--bg-2)', border: '1px solid var(--border)', borderRadius: 6, fontSize: 11, overflowX: 'auto', whiteSpace: 'pre-wrap' }}>
              {buildPushSnippet(createdToken, origin)}
            </pre>
          </div>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div style={{ display: 'flex', gap: 8 }}>
            <ActionButton variant={mode === 'api' ? 'primary' : 'ghost'} onClick={() => setMode('api')}>
              Mode A: GitHub / GitLab Read-Only API
            </ActionButton>
            <ActionButton variant={mode === 'push' ? 'primary' : 'ghost'} onClick={() => setMode('push')}>
              Mode B: Zero-Credential CI/CD Push
            </ActionButton>
          </div>

          {err && (
            <div style={{ padding: 10, borderRadius: 6, background: '#ef444422', borderLeft: '3px solid #ef4444', fontSize: 12, color: '#ef4444' }}>
              {err}
            </div>
          )}

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
            <div>
              <label style={{ fontSize: 11, color: 'var(--text-3)', display: 'block', marginBottom: 4 }}>Platform</label>
              <select className="g-select" value={platform} onChange={e => setPlatform(e.target.value)}>
                <option value="github">GitHub</option>
                <option value="gitlab">GitLab</option>
                {mode === 'push' && <option value="bitbucket">Bitbucket</option>}
                {mode === 'push' && <option value="jenkins">Jenkins / Generic CI</option>}
              </select>
            </div>
            <div>
              <label style={{ fontSize: 11, color: 'var(--text-3)', display: 'block', marginBottom: 4 }}>Default Branch</label>
              <input className="g-input" value={defaultBranch} onChange={e => setDefaultBranch(e.target.value)} placeholder="main" />
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
            <div>
              <label style={{ fontSize: 11, color: 'var(--text-3)', display: 'block', marginBottom: 4 }}>Owner / Organization</label>
              <input className="g-input" value={owner} onChange={e => setOwner(e.target.value)} placeholder="acme-org" />
            </div>
            <div>
              <label style={{ fontSize: 11, color: 'var(--text-3)', display: 'block', marginBottom: 4 }}>Repository Name*</label>
              <input className="g-input" value={name} onChange={e => setName(e.target.value)} placeholder="payment-api" />
            </div>
          </div>

          {mode === 'api' && (
            <>
              <div>
                <label style={{ fontSize: 11, color: 'var(--text-3)', display: 'block', marginBottom: 4 }}>
                  Read-Only Personal Access Token (encrypted with AES-256-GCM at rest)
                </label>
                <input
                  className="g-input"
                  type="password"
                  value={accessToken}
                  onChange={e => setAccessToken(e.target.value)}
                  placeholder={platform === 'gitlab' ? 'glpat-... (read_api)' : 'github_pat_... (Metadata, Actions, Contents read-only)'}
                />
              </div>
              <div>
                <label style={{ fontSize: 11, color: 'var(--text-3)', display: 'block', marginBottom: 4 }}>
                  API Base URL (optional — leave blank for {platform === 'gitlab' ? 'https://gitlab.com/api/v4' : 'https://api.github.com'})
                </label>
                <input className="g-input" value={apiBaseURL} onChange={e => setApiBaseURL(e.target.value)} placeholder={platform === 'gitlab' ? 'https://gitlab.internal/api/v4' : 'https://api.github.com'} />
              </div>
              <div style={{ display: 'flex', gap: 16, fontSize: 12 }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <input type="checkbox" checked={testFirst} onChange={e => setTestFirst(e.target.checked)} />
                  Verify live API connection before saving
                </label>
                <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <input type="checkbox" checked={insecureSkipVerify} onChange={e => setInsecureSkipVerify(e.target.checked)} />
                  Skip TLS verification (self-hosted CA)
                </label>
              </div>
            </>
          )}
          {mode === 'push' && (
            <div style={{ fontSize: 12, color: 'var(--text-3)', lineHeight: 1.5 }}>
              Creates a repository entry with a dedicated <code>X-SupplyChain-Token</code> so GitHub Actions, GitLab CI, Jenkins, Syft, Trivy, or Gitleaks can push SBOMs, pipelines, artifacts, CVEs, and secrets without granting Xcloak outbound credentials.
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}

// ─── Overview Tab ────────────────────────────────────────────────────────────
function OverviewTab({
  dash, canConnect, onOpenConnect,
}: {
  dash: any;
  canConnect: boolean;
  onOpenConnect: () => void;
}) {
  if (!dash) return <div style={{ color: 'var(--text-3)', padding: 32 }}>Loading dashboard…</div>;
  const hasData = Boolean(dash.has_data || dash.repositories > 0 || dash.dependencies > 0 || dash.sboms > 0 || dash.build_pipelines > 0);
  const evalSLSA = Boolean(dash.evaluated_slsa || dash.total_artifacts > 0);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
      {!hasData && (
        <div className="g-card" style={{ padding: 20, borderLeft: '3px solid var(--accent)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 16 }}>
          <div>
            <div style={{ fontWeight: 700, fontSize: 15, marginBottom: 4 }}>No repositories or CI/CD pipelines connected yet</div>
            <div style={{ fontSize: 13, color: 'var(--text-3)' }}>
              Connect a GitHub/GitLab repository via Read-Only API token, configure a CI/CD Push-Ingest token, or import a CycloneDX/SPDX SBOM to start tracking supply chain posture.
            </div>
          </div>
          {canConnect && (
            <ActionButton variant="primary" onClick={onOpenConnect}>
              <Plus style={{ width: 14, height: 14 }} /> Connect Repository / CI-CD
            </ActionButton>
          )}
        </div>
      )}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12 }}>
        <MetricCard label="Repositories" value={dash.repositories} sub={dash.connected_repos ? `${dash.connected_repos} synced` : undefined} />
        <MetricCard label="Dependencies" value={dash.dependencies} />
        <MetricCard label="Critical CVEs" value={dash.critical_cves} color="#ef4444" />
        <MetricCard label="High-Risk Pkgs" value={dash.high_risk_packages} color="#f97316" />
        <MetricCard
          label="Risk Score"
          value={hasData ? `${dash.risk_score}%` : '—'}
          color={hasData ? RISK_COLOR(dash.risk_score) : 'var(--text-3)'}
          sub={hasData ? undefined : 'Not evaluated'}
        />
      </div>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12 }}>
        <MetricCard label="SBOMs" value={dash.sboms} color="var(--accent)" sub="Generated" />
        <MetricCard label="Pipelines" value={dash.build_pipelines} sub="Monitored" />
        <MetricCard label="Signed Artifacts" value={`${dash.signed_artifacts}/${dash.total_artifacts}`} color="#22c55e" />
        <MetricCard label="Open Secrets" value={dash.secret_findings} color="#ef4444" sub="Detected in code" />
        <MetricCard
          label="SLSA Level"
          value={evalSLSA ? `L${dash.slsa_level ?? 0}` : '—'}
          color={!evalSLSA ? 'var(--text-3)' : (dash.slsa_level ?? 0) >= 2 ? '#22c55e' : '#f97316'}
          sub={evalSLSA ? 'Target: L3' : 'No artifacts yet'}
        />
      </div>
      <SectionCard title="Overall Risk Score">
        <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
          <div style={{ fontSize: 48, fontWeight: 800, color: hasData ? RISK_COLOR(dash.risk_score) : 'var(--text-3)' }}>
            {hasData ? dash.risk_score : '—'}
          </div>
          <div style={{ flex: 1 }}>
            <ScoreBar score={hasData ? dash.risk_score : 0} color={hasData ? RISK_COLOR(dash.risk_score) : 'var(--border)'} />
            <div style={{ fontSize: 12, color: 'var(--text-3)', marginTop: 8 }}>
              {hasData
                ? 'Score considers CVE severity, open secret exposure, CI/CD pipeline posture, branch protection, and commit signing.'
                : 'Connect a repository or push CI/CD telemetry to evaluate your supply chain risk score.'}
            </div>
          </div>
        </div>
      </SectionCard>
    </div>
  );
}

// ─── Repositories Tab ────────────────────────────────────────────────────────
function ReposTab({
  refreshKey, canConnect, onOpenConnect, onMutated,
}: {
  refreshKey: number;
  canConnect: boolean;
  onOpenConnect: () => void;
  onMutated: () => void;
}) {
  const [repos, setRepos] = useState<any[]>([]);
  const [deps, setDeps] = useState<any[]>([]);
  const [sub, setSub] = useState<'repos' | 'deps'>('repos');
  const [repoSearch, setRepoSearch] = useState('');
  const [depSearch, setDepSearch] = useState('');
  const [ecosystem, setEcosystem] = useState('');
  const [hasCVEs, setHasCVEs] = useState(false);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [feedback, setFeedback] = useState<{ ok: boolean; msg: string } | null>(null);
  const [rotatedToken, setRotatedToken] = useState<{ repo: string; token: string } | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<any>(null);

  const loadRepos = useCallback(() => {
    supplyChainAPI.getRepositories({ search: repoSearch.trim() || undefined }).then(r => setRepos(r.data ?? []));
  }, [repoSearch]);

  useEffect(() => { loadRepos(); }, [loadRepos, refreshKey]);

  useEffect(() => {
    if (sub === 'deps') {
      supplyChainAPI.getDependencies({
        ecosystem: ecosystem || undefined,
        has_cves: hasCVEs || undefined,
        search: depSearch.trim() || undefined,
      }).then(r => setDeps(r.data ?? []));
    }
  }, [sub, ecosystem, hasCVEs, depSearch, refreshKey]);

  const handleTest = async (repo: any) => {
    setBusyId(repo.id);
    setFeedback(null);
    try {
      const r = await supplyChainAPI.testRepository(repo.id);
      setFeedback({ ok: true, msg: r.data?.message || 'Connection verified' });
      loadRepos();
    } catch (e: any) {
      setFeedback({ ok: false, msg: e?.response?.data?.error || 'Connection test failed' });
      loadRepos();
    } finally { setBusyId(null); }
  };

  const handleSync = async (repo: any) => {
    setBusyId(repo.id);
    setFeedback(null);
    try {
      const r = await supplyChainAPI.syncRepository(repo.id);
      const d = r.data;
      const warn = d?.warnings?.length ? ` (Warnings: ${d.warnings.join('; ')})` : '';
      setFeedback({
        ok: true,
        msg: `Synced ${repo.owner ? repo.owner + '/' : ''}${repo.name}: ${d?.pipelines ?? 0} pipelines, ${d?.dependencies ?? 0} dependencies, ${d?.signed_commits_rate ?? 0}% signed commits${warn}`,
      });
      loadRepos();
      onMutated();
    } catch (e: any) {
      setFeedback({ ok: false, msg: e?.response?.data?.error || 'Sync failed' });
      loadRepos();
    } finally { setBusyId(null); }
  };

  const handleRotate = async (repo: any) => {
    setBusyId(repo.id);
    setFeedback(null);
    try {
      const r = await supplyChainAPI.rotateRepositoryToken(repo.id);
      setRotatedToken({ repo: repo.owner ? `${repo.owner}/${repo.name}` : repo.name, token: r.data?.ingest_token });
      loadRepos();
    } catch (e: any) {
      setFeedback({ ok: false, msg: e?.response?.data?.error || 'Token rotation failed' });
    } finally { setBusyId(null); }
  };

  const handleDelete = async (id: number) => {
    setBusyId(id);
    setFeedback(null);
    try {
      await supplyChainAPI.deleteRepository(id);
      setFeedback({ ok: true, msg: 'Repository connector removed' });
      loadRepos();
      onMutated();
    } catch (e: any) {
      setFeedback({ ok: false, msg: e?.response?.data?.error || 'Delete failed' });
    } finally { setBusyId(null); }
  };

  const statusColor = (st: string) =>
    st === 'connected' ? '#22c55e' : st === 'error' ? '#ef4444' : '#eab308';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
        <div style={{ display: 'flex', gap: 8 }}>
          {(['repos', 'deps'] as const).map(s => (
            <ActionButton key={s} variant={sub === s ? 'primary' : 'ghost'} onClick={() => setSub(s)}>
              {s === 'repos' ? 'Repository Inventory' : 'Dependency Management'}
            </ActionButton>
          ))}
        </div>
        {canConnect && (
          <ActionButton variant="primary" onClick={onOpenConnect}>
            <Plus style={{ width: 14, height: 14 }} /> Connect Repository / CI-CD
          </ActionButton>
        )}
      </div>

      {feedback && (
        <div style={{
          padding: 12, borderRadius: 6, fontSize: 12,
          background: feedback.ok ? '#22c55e22' : '#ef444422',
          borderLeft: `3px solid ${feedback.ok ? '#22c55e' : '#ef4444'}`,
        }}>
          {feedback.msg}
        </div>
      )}

      {sub === 'repos' && (
        <>
          <div style={{ display: 'flex', gap: 10 }}>
            <input
              className="g-input"
              style={{ maxWidth: 320 }}
              placeholder="Search repository, owner, platform, language…"
              value={repoSearch}
              onChange={e => setRepoSearch(e.target.value)}
            />
          </div>
          <DataTable<any>
            rows={repos}
            rowKey={(r: any) => r.id}
            columns={[
              { key: 'repo', header: 'Repository', render: (r: any) => (
                <div>
                  <div style={{ fontWeight: 600 }}>{r.owner ? `${r.owner}/${r.name}` : r.name}</div>
                  {r.last_error && <div style={{ fontSize: 11, color: '#ef4444' }}>{r.last_error}</div>}
                </div>
              ) },
              { key: 'platform', header: 'Platform', render: (r: any) => <Badge label={r.platform} color="#3b82f6" /> },
              { key: 'mode', header: 'Mode', render: (r: any) => <Badge label={r.connection_mode || 'push'} color={r.connection_mode === 'api' ? '#6366f1' : '#64748b'} /> },
              { key: 'status', header: 'Status', render: (r: any) => <Badge label={(r.status || 'pending_ingest').replace(/_/g, ' ')} color={statusColor(r.status)} /> },
              { key: 'branch', header: 'Branch', render: (r: any) => (
                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <code style={{ fontSize: 12 }}>{r.default_branch}</code>
                  {r.integrity_checked && <Badge label={r.branch_protected ? 'protected' : 'unprotected'} color={r.branch_protected ? '#22c55e' : '#f97316'} />}
                </div>
              ) },
              { key: 'deps', header: 'Deps', render: (r: any) => <span>{r.dep_count}</span> },
              { key: 'risk', header: 'Risk', render: (r: any) => (
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span style={{ color: RISK_COLOR(r.risk_score), fontWeight: 700, fontSize: 13, width: 30 }}>{r.risk_score}</span>
                  <div style={{ width: 52 }}><ScoreBar score={r.risk_score} /></div>
                </div>
              ) },
              { key: 'last_sync', header: 'Last Sync', render: (r: any) => <span style={{ color: 'var(--text-3)' }}>{r.last_sync ? timeAgo(r.last_sync) : timeAgo(r.last_commit)}</span> },
              ...(canConnect ? [{
                key: 'actions',
                header: 'Actions',
                render: (r: any) => (
                  <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                    {r.connection_mode === 'api' && (
                      <>
                        <button className="g-btn g-btn-ghost" disabled={busyId === r.id} onClick={() => handleTest(r)} style={{ fontSize: 11, padding: '2px 8px' }}>Test</button>
                        <button className="g-btn g-btn-ghost" disabled={busyId === r.id} onClick={() => handleSync(r)} style={{ fontSize: 11, padding: '2px 8px', color: 'var(--accent)' }}>
                          <RefreshCw style={{ width: 11, height: 11, marginRight: 3 }} />Sync
                        </button>
                      </>
                    )}
                    <button className="g-btn g-btn-ghost" disabled={busyId === r.id} onClick={() => handleRotate(r)} style={{ fontSize: 11, padding: '2px 8px' }}>Token</button>
                    <button className="g-btn g-btn-ghost" disabled={busyId === r.id} onClick={() => setDeleteTarget(r)} style={{ fontSize: 11, padding: '2px 8px', color: '#ef4444' }}>Delete</button>
                  </div>
                ),
              }] : []),
            ]}
          />
        </>
      )}

      {sub === 'deps' && (
        <>
          <div style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
            <input
              className="g-input"
              style={{ maxWidth: 260 }}
              placeholder="Search package, version, license…"
              value={depSearch}
              onChange={e => setDepSearch(e.target.value)}
            />
            <select className="g-select" style={{ width: 160, flexShrink: 0 }} value={ecosystem} onChange={e => setEcosystem(e.target.value)}>
              <option value="">All Ecosystems</option>
              {['npm', 'pypi', 'pip', 'maven', 'go', 'cargo', 'gradle', 'nuget', 'rubygems', 'composer', 'container'].map(e => (
                <option key={e} value={e}>{e}</option>
              ))}
            </select>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 13 }}>
              <input type="checkbox" checked={hasCVEs} onChange={e => setHasCVEs(e.target.checked)} />
              Has CVEs only
            </label>
          </div>
          <DataTable<any>
            rows={deps}
            rowKey={(d: any) => d.id}
            columns={[
              { key: 'package_name', header: 'Package', render: (d: any) => <span style={{ fontWeight: 600 }}>{d.package_name}</span> },
              { key: 'ecosystem', header: 'Ecosystem', render: (d: any) => <Badge label={d.ecosystem} color="#6366f1" /> },
              { key: 'version', header: 'Version', render: (d: any) => <code style={{ fontSize: 12 }}>{d.version}</code> },
              { key: 'latest', header: 'Latest', render: (d: any) => (
                <span>
                  <code style={{ fontSize: 12, color: d.is_outdated ? '#f97316' : 'var(--text-2)' }}>{d.latest_version || '—'}</code>
                  {d.is_outdated && <span style={{ fontSize: 10, color: '#f97316', marginLeft: 4 }}>outdated</span>}
                </span>
              ) },
              { key: 'license', header: 'License', render: (d: any) => <span style={{ fontSize: 12, color: 'var(--text-3)' }}>{d.license || '—'}</span> },
              { key: 'cves', header: 'CVEs', render: (d: any) => d.cve_count > 0
                ? <span style={{ color: '#ef4444', fontWeight: 700 }}>{d.cve_count}</span>
                : <span style={{ color: 'var(--text-3)' }}>0</span> },
              { key: 'type', header: 'Type', render: (d: any) => <Badge label={d.is_direct ? 'direct' : 'transitive'} color={d.is_direct ? '#22c55e' : '#64748b'} /> },
              { key: 'risk', header: 'Risk', render: (d: any) => <span style={{ color: RISK_COLOR(d.risk_score), fontWeight: 700 }}>{d.risk_score}</span> },
            ]}
          />
        </>
      )}

      <Modal
        open={Boolean(rotatedToken)}
        onClose={() => setRotatedToken(null)}
        title="Rotated Supply Chain Push-Ingest Token"
        subtitle={rotatedToken?.repo}
        footer={<ActionButton variant="primary" onClick={() => setRotatedToken(null)}>Close</ActionButton>}
      >
        {rotatedToken && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ fontSize: 12, color: 'var(--text-2)' }}>
              Previous tokens for <strong>{rotatedToken.repo}</strong> have been invalidated. Copy this new token once:
            </div>
            <code style={{ padding: 10, background: 'var(--bg-2)', border: '1px solid var(--border)', borderRadius: 6, fontSize: 12, wordBreak: 'break-all' }}>
              {rotatedToken.token}
            </code>
            <pre style={{ margin: 0, padding: 10, background: 'var(--bg-2)', border: '1px solid var(--border)', borderRadius: 6, fontSize: 11, overflowX: 'auto', whiteSpace: 'pre-wrap' }}>
              {buildPushSnippet(rotatedToken.token, typeof window !== 'undefined' ? window.location.origin : '')}
            </pre>
          </div>
        )}
      </Modal>

      <Modal
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        title="Remove Repository Connector"
        subtitle={deleteTarget?.owner ? `${deleteTarget.owner}/${deleteTarget.name}` : deleteTarget?.name}
        footer={
          <>
            <ActionButton variant="ghost" onClick={() => setDeleteTarget(null)}>Cancel</ActionButton>
            <ActionButton
              variant="danger"
              onClick={async () => {
                const id = deleteTarget?.id;
                setDeleteTarget(null);
                if (id != null) await handleDelete(id);
              }}
            >
              Remove Repository
            </ActionButton>
          </>
        }
      >
        <p style={{ fontSize: 12, color: 'var(--text-2)', lineHeight: 1.6 }}>
          Remove repository <strong style={{ color: 'var(--text-1)' }}>{deleteTarget?.owner ? `${deleteTarget.owner}/${deleteTarget.name}` : deleteTarget?.name}</strong> and its associated dependencies, SBOMs, pipelines, and secrets?
        </p>
      </Modal>
    </div>
  );
}

// ─── Pipelines & Artifacts Tab ───────────────────────────────────────────────
function PipelinesTab({ refreshKey }: { refreshKey: number }) {
  const [pipelines, setPipelines] = useState<any[]>([]);
  const [artifacts, setArtifacts] = useState<any[]>([]);
  const [provenance, setProvenance] = useState<any>(null);
  const [sub, setSub] = useState<'pipelines' | 'artifacts' | 'provenance'>('pipelines');

  useEffect(() => {
    supplyChainAPI.getPipelines().then(r => setPipelines(r.data ?? []));
    supplyChainAPI.getArtifacts().then(r => setArtifacts(r.data ?? []));
    supplyChainAPI.getProvenance().then(r => setProvenance(r.data));
  }, [refreshKey]);

  const PLATFORM_COLORS: Record<string, string> = {
    github_actions: '#3b82f6', jenkins: '#f97316', gitlab_ci: '#f97316',
    azure_pipelines: '#0ea5e9', circleci: '#22c55e', argocd: '#a855f7',
  };

  const hasBuilds = (provenance?.builds?.length ?? 0) > 0;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div style={{ display: 'flex', gap: 8 }}>
        {(['pipelines', 'artifacts', 'provenance'] as const).map(s => (
          <ActionButton key={s} variant={sub === s ? 'primary' : 'ghost'} onClick={() => setSub(s)}>
            {s === 'pipelines' ? 'Build Pipelines' : s === 'artifacts' ? 'Artifact Security' : 'Build Provenance'}
          </ActionButton>
        ))}
      </div>

      {sub === 'pipelines' && (
        <DataTable<any>
          rows={pipelines}
          rowKey={(p: any) => p.id}
          columns={[
            { key: 'name', header: 'Pipeline', render: (p: any) => <span style={{ fontWeight: 600 }}>{p.name}</span> },
            { key: 'platform', header: 'Platform', render: (p: any) => <Badge label={p.platform} color={PLATFORM_COLORS[p.platform] ?? '#64748b'} /> },
            { key: 'status', header: 'Status', render: (p: any) => <Badge label={p.status} color={p.status === 'passing' || p.status === 'success' ? '#22c55e' : '#ef4444'} /> },
            { key: 'secrets', header: 'Secrets in CI', render: (p: any) => p.has_secrets
              ? <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, color: '#ef4444' }}><AlertTriangle style={{ width: 12, height: 12 }} /> Yes</span>
              : <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, color: '#22c55e' }}><Check style={{ width: 13, height: 13 }} /> No</span> },
            { key: 'untrusted', header: 'Untrusted Actions', render: (p: any) => p.has_untrusted_actions
              ? <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, color: '#ef4444' }}><AlertTriangle style={{ width: 12, height: 12 }} /> Yes</span>
              : <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, color: '#22c55e' }}><Check style={{ width: 13, height: 13 }} /> No</span> },
            { key: 'pinned', header: 'Pinned Versions', render: (p: any) => <YesNo ok={p.has_pinned_versions} /> },
            { key: 'risk', header: 'Risk', render: (p: any) => <span style={{ color: RISK_COLOR(p.risk_score), fontWeight: 700 }}>{p.risk_score}</span> },
            { key: 'last_run', header: 'Last Run', render: (p: any) => <span style={{ color: 'var(--text-3)' }}>{timeAgo(p.last_run)}</span> },
          ]}
        />
      )}

      {sub === 'artifacts' && (
        <DataTable<any>
          rows={artifacts}
          rowKey={(a: any) => a.id}
          columns={[
            { key: 'name', header: 'Artifact', render: (a: any) => (
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span style={{ fontWeight: 600 }}>{a.name}</span>
                {a.quarantined && <Badge label="Quarantined" color="#ef4444" />}
              </div>
            ) },
            { key: 'type', header: 'Type', render: (a: any) => <Badge label={a.artifact_type} color="#6366f1" /> },
            { key: 'version', header: 'Version', render: (a: any) => <code style={{ fontSize: 12 }}>{a.version}</code> },
            { key: 'signed', header: 'Signed', render: (a: any) => <YesNo ok={a.is_signed} /> },
            { key: 'sbom', header: 'SBOM', render: (a: any) => <YesNo ok={a.has_sbom} /> },
            { key: 'provenance', header: 'Provenance', render: (a: any) => <YesNo ok={a.provenance_available} /> },
            { key: 'hash', header: 'Hash', render: (a: any) => <code style={{ fontSize: 10, color: 'var(--text-3)' }}>{a.artifact_hash ? a.artifact_hash.slice(0, 20) + '…' : '—'}</code> },
            { key: 'risk', header: 'Risk', render: (a: any) => <span style={{ color: RISK_COLOR(a.risk_score), fontWeight: 700 }}>{a.risk_score}</span> },
          ]}
        />
      )}

      {sub === 'provenance' && provenance && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12 }}>
            <MetricCard
              label="SLSA Level"
              value={hasBuilds ? `L${provenance.slsa_level}` : '—'}
              color={!hasBuilds ? 'var(--text-3)' : provenance.slsa_level >= 2 ? '#22c55e' : '#f97316'}
              sub={hasBuilds ? 'Target: L3' : 'No builds ingested'}
            />
            <MetricCard
              label="Provenance Coverage"
              value={hasBuilds ? `${provenance.provenance_rate}%` : '—'}
              color={!hasBuilds ? 'var(--text-3)' : provenance.provenance_rate > 70 ? '#22c55e' : '#f97316'}
            />
            <MetricCard label="Total Builds" value={provenance.builds?.length ?? 0} />
          </div>
          <DataTable<any>
            rows={provenance.builds ?? []}
            rowKey={(b: any, i: number) => i}
            columns={[
              { key: 'artifact', header: 'Artifact', render: (b: any) => <span style={{ fontWeight: 600 }}>{b.artifact}</span> },
              { key: 'builder', header: 'Builder', render: (b: any) => <Badge label={b.builder} color="#3b82f6" /> },
              { key: 'source_commit', header: 'Source Commit', render: (b: any) => <code style={{ fontSize: 12 }}>{b.source_commit || '—'}</code> },
              { key: 'signed', header: 'Signed', render: (b: any) => <YesNo ok={b.signed} /> },
              { key: 'slsa_level', header: 'SLSA Level', render: (b: any) => <Badge label={`L${b.slsa_level}`} color={b.slsa_level >= 2 ? '#22c55e' : '#ef4444'} /> },
              { key: 'attestation', header: 'Attestation', render: (b: any) => <span style={{ color: 'var(--text-3)' }}>{b.attestation || '—'}</span> },
              { key: 'built', header: 'Built', render: (b: any) => <span style={{ color: 'var(--text-3)' }}>{timeAgo(b.build_time)}</span> },
            ]}
          />
        </div>
      )}
    </div>
  );
}

// ─── SBOM & Vulnerabilities Tab ──────────────────────────────────────────────
function SBOMTab({ refreshKey, onMutated }: { refreshKey: number; onMutated: () => void }) {
  const { profile } = useUser();
  const canWrite = Boolean(profile && profile.role !== 'viewer');
  const [sboms, setSBOMs] = useState<any[]>([]);
  const [repos, setRepos] = useState<any[]>([]);
  const [vulnData, setVulnData] = useState<any>(null);
  const [severity, setSeverity] = useState('');
  const [kevOnly, setKevOnly] = useState(false);
  const [sub, setSub] = useState<'sboms' | 'vulns'>('sboms');
  const [importOpen, setImportOpen] = useState(false);
  const [sbomJSON, setSbomJSON] = useState('');
  const [sbomRepoID, setSbomRepoID] = useState<string>('');
  const [importing, setImporting] = useState(false);
  const [importErr, setImportErr] = useState<string | null>(null);
  const [importOk, setImportOk] = useState<string | null>(null);

  const loadSBOMs = useCallback(() => {
    supplyChainAPI.getSBOMs().then(r => setSBOMs(r.data ?? []));
    supplyChainAPI.getRepositories().then(r => setRepos(r.data ?? []));
  }, []);

  useEffect(() => { loadSBOMs(); }, [loadSBOMs, refreshKey]);

  useEffect(() => {
    if (sub === 'vulns') {
      supplyChainAPI.getVulnerabilities({ severity: severity || undefined, kev: kevOnly || undefined })
        .then(r => setVulnData(r.data));
    }
  }, [sub, severity, kevOnly, refreshKey]);

  const handleFileRead = (file: File | undefined) => {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => setSbomJSON(String(reader.result || ''));
    reader.readAsText(file);
  };

  const handleImportSBOM = async () => {
    setImportErr(null);
    let parsedDoc: any;
    try {
      parsedDoc = JSON.parse(sbomJSON);
    } catch {
      setImportErr('Invalid JSON — paste or upload a valid CycloneDX or SPDX JSON document.');
      return;
    }
    setImporting(true);
    try {
      const r = await supplyChainAPI.importSBOM({
        repo_id: sbomRepoID ? Number(sbomRepoID) : 0,
        document: parsedDoc,
      });
      setImportOk(`Imported ${r.data?.format?.toUpperCase() || 'SBOM'} "${r.data?.artifact_name}" (${r.data?.component_count ?? 0} components)`);
      setImportOpen(false);
      setSbomJSON('');
      loadSBOMs();
      onMutated();
    } catch (e: any) {
      setImportErr(e?.response?.data?.error || 'SBOM import failed');
    } finally {
      setImporting(false);
    }
  };

  const truncateDesc = (s?: string) => {
    if (!s) return '—';
    return s.length > 60 ? s.slice(0, 60) + '…' : s;
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
        <div style={{ display: 'flex', gap: 8 }}>
          {(['sboms', 'vulns'] as const).map(s => (
            <ActionButton key={s} variant={sub === s ? 'primary' : 'ghost'} onClick={() => setSub(s)}>
              {s === 'sboms' ? 'SBOM Management' : 'Vulnerability Management'}
            </ActionButton>
          ))}
        </div>
        {canWrite && sub === 'sboms' && (
          <ActionButton variant="primary" onClick={() => { setImportErr(null); setImportOpen(true); }}>
            <Upload style={{ width: 14, height: 14 }} /> Import CycloneDX / SPDX SBOM
          </ActionButton>
        )}
      </div>

      {importOk && (
        <div style={{ padding: 12, borderRadius: 6, background: '#22c55e22', borderLeft: '3px solid #22c55e', fontSize: 12 }}>
          {importOk}
        </div>
      )}

      {sub === 'sboms' && (
        <DataTable<any>
          rows={sboms}
          rowKey={(s: any) => s.id}
          columns={[
            { key: 'artifact_name', header: 'Artifact', render: (s: any) => <span style={{ fontWeight: 600 }}>{s.artifact_name}</span> },
            { key: 'format', header: 'Format', render: (s: any) => <Badge label={s.format} color="#6366f1" /> },
            { key: 'components', header: 'Components', render: (s: any) => <span>{s.component_count}</span> },
            { key: 'licenses', header: 'Licenses', render: (s: any) => <span>{s.license_count}</span> },
            { key: 'suppliers', header: 'Suppliers', render: (s: any) => <span>{s.supplier_count}</span> },
            { key: 'has_vulns', header: 'Has Vulns', render: (s: any) => s.has_vulnerabilities
              ? <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, color: '#ef4444' }}><AlertTriangle style={{ width: 12, height: 12 }} /> Yes</span>
              : <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, color: '#22c55e' }}><Check style={{ width: 13, height: 13 }} /> Clean</span> },
            { key: 'generated', header: 'Generated', render: (s: any) => <span style={{ color: 'var(--text-3)' }}>{timeAgo(s.generated_at)}</span> },
          ]}
        />
      )}

      {sub === 'vulns' && (
        <>
          {vulnData && (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12 }}>
              <MetricCard label="Critical" value={vulnData.critical} color="#ef4444" />
              <MetricCard label="High" value={vulnData.high} color="#f97316" />
              <MetricCard label="KEV (CISA)" value={vulnData.kev} color="#dc2626" sub="Known exploited" />
              <MetricCard label="Exploited" value={vulnData.exploited} color="#f97316" sub="Active exploitation" />
            </div>
          )}
          <div style={{ display: 'flex', gap: 12, alignItems: 'center' }}>
            <select className="g-select" style={{ width: 160, flexShrink: 0 }} value={severity} onChange={e => setSeverity(e.target.value)}>
              <option value="">All Severities</option>
              {['critical', 'high', 'medium', 'low'].map(s => (
                <option key={s} value={s}>{s.charAt(0).toUpperCase() + s.slice(1)}</option>
              ))}
            </select>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 13 }}>
              <input type="checkbox" checked={kevOnly} onChange={e => setKevOnly(e.target.checked)} />
              KEV only
            </label>
          </div>
          <DataTable<any>
            rows={vulnData?.vulns ?? []}
            rowKey={(v: any) => v.id}
            columns={[
              { key: 'cve_id', header: 'CVE', render: (v: any) => <code style={{ fontSize: 12, color: 'var(--accent)' }}>{v.cve_id}</code> },
              { key: 'description', header: 'Description', render: (v: any) => <span style={{ fontSize: 12 }} title={v.description}>{truncateDesc(v.description)}</span> },
              { key: 'cvss', header: 'CVSS', render: (v: any) => <span style={{ color: v.cvss >= 9 ? '#ef4444' : v.cvss >= 7 ? '#f97316' : '#eab308', fontWeight: 700 }}>{v.cvss.toFixed(1)}</span> },
              { key: 'epss', header: 'EPSS', render: (v: any) => <span style={{ fontSize: 12 }}>{(v.epss * 100).toFixed(1)}%</span> },
              { key: 'kev', header: 'KEV', render: (v: any) => v.is_kev ? <Badge label="KEV" color="#dc2626" /> : null },
              { key: 'exploit', header: 'Has Exploit', render: (v: any) => v.has_exploit
                ? <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, color: '#ef4444' }}><AlertTriangle style={{ width: 12, height: 12 }} /> Yes</span>
                : <span style={{ color: 'var(--text-3)' }}>—</span> },
              { key: 'fix', header: 'Fix', render: (v: any) => <code style={{ fontSize: 11 }}>{v.fix_version || '—'}</code> },
              { key: 'severity', header: 'Severity', render: (v: any) => <Badge label={v.severity} color={SEV_COLOR[v.severity]} /> },
              { key: 'affected', header: 'Affected', render: (v: any) => <span style={{ fontSize: 11, color: 'var(--text-3)' }}>{v.affected_projects}</span> },
            ]}
          />
        </>
      )}

      <Modal
        open={importOpen}
        onClose={() => setImportOpen(false)}
        title="Import CycloneDX / SPDX SBOM"
        subtitle="Upload or paste JSON output from Syft, Trivy, CycloneDX CLI, or GitHub Dependency Graph"
        footer={
          <>
            <ActionButton variant="ghost" onClick={() => setImportOpen(false)}>Cancel</ActionButton>
            <ActionButton variant="primary" loading={importing} disabled={!sbomJSON.trim()} onClick={handleImportSBOM}>
              {importing ? 'Importing…' : 'Import SBOM'}
            </ActionButton>
          </>
        }
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {importErr && (
            <div style={{ padding: 10, borderRadius: 6, background: '#ef444422', borderLeft: '3px solid #ef4444', fontSize: 12, color: '#ef4444' }}>
              {importErr}
            </div>
          )}
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
            <div>
              <label style={{ fontSize: 11, color: 'var(--text-3)', display: 'block', marginBottom: 4 }}>Associate Repository (optional)</label>
              <select className="g-select" value={sbomRepoID} onChange={e => setSbomRepoID(e.target.value)}>
                <option value="">Unlinked / Standalone Artifact</option>
                {repos.map(r => (
                  <option key={r.id} value={r.id}>{r.owner ? `${r.owner}/${r.name}` : r.name}</option>
                ))}
              </select>
            </div>
            <div>
              <label style={{ fontSize: 11, color: 'var(--text-3)', display: 'block', marginBottom: 4 }}>Upload .json file</label>
              <input type="file" accept=".json,application/json" onChange={e => handleFileRead(e.target.files?.[0])} style={{ fontSize: 12 }} />
            </div>
          </div>
          <textarea
            className="g-input"
            rows={8}
            style={{ fontFamily: 'monospace', fontSize: 12 }}
            placeholder='{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [...]}'
            value={sbomJSON}
            onChange={e => setSbomJSON(e.target.value)}
          />
        </div>
      </Modal>
    </div>
  );
}

// ─── Secrets & Integrity Tab ─────────────────────────────────────────────────
function SecretsTab({ refreshKey, onMutated }: { refreshKey: number; onMutated: () => void }) {
  const { profile } = useUser();
  const canWrite = Boolean(profile && profile.role !== 'viewer');
  const [secretData, setSecretData] = useState<any>(null);
  const [integrity, setIntegrity] = useState<any>(null);
  const [sub, setSub] = useState<'secrets' | 'integrity'>('secrets');
  const [triageErr, setTriageErr] = useState<string | null>(null);

  const load = useCallback(() => {
    supplyChainAPI.getSecrets().then(r => setSecretData(r.data));
    supplyChainAPI.getCodeIntegrity().then(r => setIntegrity(r.data));
  }, []);

  useEffect(() => { load(); }, [load, refreshKey]);

  const updateStatus = async (id: number, status: string) => {
    setTriageErr(null);
    try {
      await supplyChainAPI.updateSecret(id, { status });
      load();
      onMutated();
    } catch (e: any) {
      setTriageErr(e?.response?.data?.error || 'Failed to update secret status');
    }
  };

  const evalRepos = integrity?.evaluated_repositories ?? 0;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div style={{ display: 'flex', gap: 8 }}>
        {(['secrets', 'integrity'] as const).map(s => (
          <ActionButton key={s} variant={sub === s ? 'primary' : 'ghost'} onClick={() => setSub(s)}>
            {s === 'secrets' ? 'Secret Detection' : 'Code Integrity'}
          </ActionButton>
        ))}
      </div>

      {triageErr && (
        <div style={{ padding: 10, borderRadius: 6, background: '#ef444422', borderLeft: '3px solid #ef4444', fontSize: 12, color: '#ef4444' }}>
          {triageErr}
        </div>
      )}

      {sub === 'secrets' && secretData && (
        <>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12 }}>
            <MetricCard label="Total Findings" value={secretData.total} />
            <MetricCard label="Open" value={secretData.open} color="#ef4444" />
            <MetricCard label="AWS Keys" value={secretData.aws_keys} color="#f97316" />
            <MetricCard label="API Keys" value={secretData.api_keys} color="#eab308" />
          </div>
          <DataTable<any>
            rows={secretData.secrets ?? []}
            rowKey={(s: any) => s.id}
            columns={[
              { key: 'type', header: 'Type', render: (s: any) => <Badge label={s.secret_type.replace(/_/g, ' ')} color="#ef4444" /> },
              { key: 'file_path', header: 'File Path', render: (s: any) => <code style={{ fontSize: 12 }}>{s.file_path}</code> },
              { key: 'commit', header: 'Commit', render: (s: any) => <code style={{ fontSize: 11, color: 'var(--text-3)' }}>{s.commit_hash || '—'}</code> },
              { key: 'severity', header: 'Severity', render: (s: any) => <Badge label={s.severity} color={SEV_COLOR[s.severity]} /> },
              { key: 'status', header: 'Status', render: (s: any) => canWrite ? (
                <select
                  className="g-select"
                  style={{ width: 140, fontSize: 11, padding: '2px 6px' }}
                  value={s.status}
                  onChange={e => updateStatus(s.id, e.target.value)}
                >
                  <option value="open">Open</option>
                  <option value="revoked">Revoked</option>
                  <option value="resolved">Resolved</option>
                  <option value="false_positive">False Positive</option>
                </select>
              ) : (
                <Badge label={s.status.replace(/_/g, ' ')} color={s.status === 'open' ? '#ef4444' : '#22c55e'} />
              ) },
              { key: 'found', header: 'Found', render: (s: any) => <span style={{ color: 'var(--text-3)' }}>{timeAgo(s.created_at)}</span> },
            ]}
          />
        </>
      )}

      {sub === 'integrity' && integrity && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12 }}>
            <MetricCard
              label="Signed Commits"
              value={evalRepos > 0 ? `${integrity.signed_commits_rate}%` : '—'}
              color={evalRepos === 0 ? 'var(--text-3)' : integrity.signed_commits_rate >= 80 ? '#22c55e' : '#f97316'}
              sub={evalRepos > 0 ? `${evalRepos} repos checked` : 'Sync a repo via API or push code_integrity'}
            />
            <MetricCard
              label="Signed Tags"
              value={evalRepos > 0 ? `${integrity.signed_tags_rate}%` : '—'}
              color={evalRepos === 0 ? 'var(--text-3)' : integrity.signed_tags_rate >= 80 ? '#22c55e' : '#f97316'}
            />
            <MetricCard
              label="Protected Branches"
              value={evalRepos > 0 ? `${integrity.protected_branches}/${evalRepos}` : '—'}
              color={evalRepos === 0 ? 'var(--text-3)' : '#22c55e'}
            />
            <MetricCard
              label="Unsigned Commit Repos"
              value={evalRepos > 0 ? integrity.unsigned_commit_repos : '—'}
              color={evalRepos === 0 ? 'var(--text-3)' : integrity.unsigned_commit_repos > 0 ? '#ef4444' : '#22c55e'}
            />
          </div>
          <DataTable<any>
            rows={integrity.findings ?? []}
            rowKey={(f: any, i: number) => i}
            columns={[
              { key: 'repo', header: 'Repository', render: (f: any) => <span style={{ fontWeight: 600 }}>{f.repo}</span> },
              { key: 'branch', header: 'Branch', render: (f: any) => <code style={{ fontSize: 12 }}>{f.branch || '—'}</code> },
              { key: 'type', header: 'Check', render: (f: any) => <Badge label={(f.type || 'integrity').replace(/_/g, ' ')} color="#6366f1" /> },
              { key: 'detail', header: 'Finding', render: (f: any) => <span style={{ fontSize: 12 }}>{f.detail || f.finding}</span> },
              { key: 'severity', header: 'Severity', render: (f: any) => <Badge label={f.severity} color={SEV_COLOR[f.severity]} /> },
            ]}
          />
        </div>
      )}
    </div>
  );
}

// ─── Intelligence Tab ────────────────────────────────────────────────────────
function IntelligenceTab({ refreshKey }: { refreshKey: number }) {
  const { profile } = useUser();
  const canWrite = Boolean(profile && profile.role !== 'viewer');
  const [intel, setIntel] = useState<any>(null);
  const [thirdParty, setThirdParty] = useState<any>(null);
  const [timeline, setTimeline] = useState<any[]>([]);
  const [sub, setSub] = useState<'intel' | 'third-party' | 'timeline' | 'ai'>('intel');
  const [aiMode, setAIMode] = useState<'dependency' | 'pipeline' | 'ask'>('ask');
  const [aiInput, setAIInput] = useState('');
  const [aiResult, setAIResult] = useState<any>(null);
  const [aiLoading, setAILoading] = useState(false);

  useEffect(() => {
    supplyChainAPI.getThreatIntel().then(r => setIntel(r.data));
    supplyChainAPI.getThirdParty().then(r => setThirdParty(r.data));
    supplyChainAPI.getTimeline().then(r => setTimeline(r.data ?? []));
  }, [refreshKey]);

  const runAI = async () => {
    if (!aiInput.trim()) return;
    setAILoading(true);
    try {
      const r = await supplyChainAPI.analyzeAI({ mode: aiMode, content: aiInput, dep: aiInput, build: aiInput });
      setAIResult(r.data);
    } catch (e: any) {
      setAIResult({ error: e?.response?.data?.error || 'AI analysis failed' });
    } finally { setAILoading(false); }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div style={{ display: 'flex', gap: 8 }}>
        {(['intel', 'third-party', 'timeline', 'ai'] as const).map(s => (
          <ActionButton key={s} variant={sub === s ? 'primary' : 'ghost'} onClick={() => setSub(s)}>
            {s === 'intel' ? 'Threat Intelligence' : s === 'third-party' ? 'Third-Party Risk' : s === 'timeline' ? 'Timeline' : 'AI Analysis'}
          </ActionButton>
        ))}
      </div>

      {sub === 'intel' && intel && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <SectionCard title={<span style={{ color: '#ef4444' }}>Actively Exploited &amp; CISA KEV CVEs</span>}>
            {(intel.exploited_cves ?? []).length === 0 ? (
              <EmptyNote text="No KEV or actively exploited CVEs detected across ingested dependencies." />
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {(intel.exploited_cves ?? []).map((v: any, i: number) => (
                  <div key={i} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '10px 12px', background: 'var(--border)', borderRadius: 6, borderLeft: '3px solid #dc2626' }}>
                    <div>
                      <code style={{ fontWeight: 700, color: '#ef4444', fontSize: 13 }}>{v.cve}</code>
                      {v.package && <span style={{ marginLeft: 10, fontSize: 12, color: 'var(--text-2)' }}>{v.package}</span>}
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <span style={{ fontWeight: 700, color: '#ef4444', fontSize: 12 }}>CVSS {Number(v.cvss ?? 0).toFixed(1)}</span>
                      {v.kev && <Badge label="CISA KEV" color="#dc2626" />}
                      {v.exploits_in_wild && <Badge label="Exploited" color="#f97316" />}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </SectionCard>

          <SectionCard title={<span style={{ color: '#ef4444' }}>Malicious Packages Detected</span>}>
            {(intel.malicious_packages ?? []).length === 0 ? (
              <EmptyNote text="No ingested packages currently match enabled tenant IOC indicators." />
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                {(intel.malicious_packages ?? []).map((p: any, i: number) => (
                  <div key={i} style={{ padding: 12, background: 'var(--border)', borderRadius: 6, borderLeft: '3px solid #ef4444' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                      <span style={{ fontWeight: 700, color: '#ef4444' }}>{p.name}@{p.version}</span>
                      <Badge label={p.ecosystem} color="#6366f1" />
                    </div>
                    <div style={{ fontSize: 12, color: 'var(--text-2)' }}>{p.threat}</div>
                    <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 4 }}>Discovered: {p.discovered || '—'}{p.downloads ? ` · ${Number(p.downloads).toLocaleString()} downloads` : ''}</div>
                  </div>
                ))}
              </div>
            )}
          </SectionCard>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
            <SectionCard title="Active Campaigns">
              {(intel.campaigns ?? []).length === 0 ? (
                <EmptyNote text="No active supply-chain threat campaigns matched." />
              ) : (intel.campaigns ?? []).map((c: any, i: number) => (
                <div key={i} style={{ padding: 10, background: 'var(--border)', borderRadius: 6, marginBottom: 8 }}>
                  <div style={{ fontWeight: 600 }}>{c.name}</div>
                  <div style={{ fontSize: 12, color: 'var(--text-3)' }}>{c.packages_affected} packages · {c.ecosystems} · Since {c.first_seen}</div>
                </div>
              ))}
            </SectionCard>
            <SectionCard title="IOC Matches in Dependencies">
              {(intel.ioc_matches ?? []).length === 0 ? (
                <EmptyNote text="No dependency names matched your tenant IOC blocklist." />
              ) : (intel.ioc_matches ?? []).map((m: any, i: number) => (
                <div key={i} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 0', borderBottom: '1px solid var(--border)' }}>
                  <div>
                    <Badge label={m.type} color="#f97316" />
                    <span style={{ marginLeft: 8, fontSize: 12, fontFamily: 'monospace' }}>{m.value}</span>
                  </div>
                  <span style={{ fontSize: 12, color: '#ef4444' }}>{m.hits} hits</span>
                </div>
              ))}
            </SectionCard>
          </div>
        </div>
      )}

      {sub === 'third-party' && thirdParty && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <SectionCard title="Third-Party Package Risk">
            <DataTable<any>
              rows={thirdParty.packages ?? []}
              rowKey={(p: any, i: number) => i}
              columns={[
                { key: 'name', header: 'Package', render: (p: any) => <span style={{ fontWeight: 600 }}>{p.name}</span> },
                { key: 'ecosystem', header: 'Ecosystem', render: (p: any) => <Badge label={p.ecosystem} color="#6366f1" /> },
                { key: 'version', header: 'Version', render: (p: any) => <code style={{ fontSize: 12 }}>{p.version}</code> },
                { key: 'trust', header: 'Trust Score', render: (p: any) => (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span style={{ color: RISK_COLOR(100 - p.trust_score), fontWeight: 700, width: 28 }}>{p.trust_score}</span>
                    <div style={{ width: 60 }}><ScoreBar score={p.trust_score} color={p.trust_score >= 70 ? '#22c55e' : p.trust_score >= 40 ? '#f97316' : '#ef4444'} /></div>
                  </div>
                ) },
                { key: 'license', header: 'License', render: (p: any) => <Badge label={p.license || 'Unknown'} color={p.license ? '#6366f1' : '#94a3b8'} /> },
                { key: 'advisories', header: 'Advisories', render: (p: any) => p.advisories > 0 ? <span style={{ color: '#ef4444', fontWeight: 700 }}>{p.advisories}</span> : <span style={{ color: '#22c55e' }}>0</span> },
                { key: 'status', header: 'Status', render: (p: any) => <Badge label={p.is_outdated ? 'Outdated' : 'Up to date'} color={p.is_outdated ? '#f97316' : '#22c55e'} /> },
              ]}
            />
          </SectionCard>
          <SectionCard title="CI/CD Plugin Assessment">
            <DataTable<any>
              rows={thirdParty.ci_plugins ?? []}
              rowKey={(p: any, i: number) => i}
              columns={[
                { key: 'name', header: 'Action / Plugin', render: (p: any) => <span style={{ fontWeight: 600, fontFamily: 'monospace', fontSize: 13 }}>{p.name}</span> },
                { key: 'pipeline', header: 'Pipeline', render: (p: any) => <span>{p.pipeline || '—'}</span> },
                { key: 'platform', header: 'Platform', render: (p: any) => <Badge label={p.platform || 'ci'} color="#3b82f6" /> },
                { key: 'pinned', header: 'Pinned to SHA', render: (p: any) => <YesNo ok={Boolean(p.pinned)} /> },
                { key: 'risk', header: 'Risk', render: (p: any) => <Badge label={p.risk || 'medium'} color={SEV_COLOR[p.risk] ?? '#f97316'} /> },
              ]}
            />
          </SectionCard>
        </div>
      )}

      {sub === 'timeline' && (
        <DataTable<any>
          rows={timeline}
          rowKey={(e: any, i: number) => `${e.event_type}-${e.id}-${i}`}
          columns={[
            { key: 'event_type', header: 'Event', render: (e: any) => <Badge label={e.event_type.replace(/_/g, ' ')} color="#6366f1" /> },
            { key: 'target', header: 'Target', render: (e: any) => <code style={{ fontSize: 12 }}>{e.target}</code> },
            { key: 'severity', header: 'Severity', render: (e: any) => <Badge label={e.severity} color={SEV_COLOR[e.severity]} /> },
            { key: 'detail', header: 'Detail', render: (e: any) => <span style={{ fontSize: 12 }}>{e.detail}</span> },
            { key: 'time', header: 'Time', render: (e: any) => <span style={{ color: 'var(--text-3)' }}>{timeAgo(e.created_at)}</span> },
          ]}
        />
      )}

      {sub === 'ai' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div style={{ display: 'flex', gap: 8 }}>
            {(['dependency', 'pipeline', 'ask'] as const).map(m => (
              <ActionButton key={m} variant={aiMode === m ? 'primary' : 'ghost'} onClick={() => setAIMode(m)}>
                {m === 'dependency' ? 'Analyze Dependency' : m === 'pipeline' ? 'Analyze Pipeline' : 'Ask AI'}
              </ActionButton>
            ))}
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <textarea
              className="g-input"
              rows={4}
              style={{ flex: 1, resize: 'vertical', fontFamily: 'monospace', fontSize: 13 }}
              placeholder={aiMode === 'dependency' ? 'Enter dependency name/version (e.g. log4j-core:2.14.1)' : aiMode === 'pipeline' ? 'Paste pipeline YAML configuration' : 'Ask about supply chain security…'}
              value={aiInput}
              onChange={e => setAIInput(e.target.value)}
            />
            {canWrite ? (
              <ActionButton variant="primary" onClick={runAI} loading={aiLoading} disabled={!aiInput.trim()} style={{ alignSelf: 'flex-start' }}>
                {aiLoading ? 'Analyzing…' : 'Analyze'}
              </ActionButton>
            ) : (
              <div style={{ fontSize: 12, color: 'var(--text-3)', alignSelf: 'center' }}>Read-only role</div>
            )}
          </div>
          {aiResult && (
            <div className="g-card" style={{ padding: 20 }}>
              {aiResult.error && (
                <div style={{ padding: 12, background: '#ef444422', borderLeft: '3px solid #ef4444', borderRadius: 6, color: '#ef4444', fontSize: 13 }}>
                  {aiResult.error}
                </div>
              )}
              {(aiResult.verdict || aiResult.risk) && (
                <div style={{ marginBottom: 12 }}>
                  <span style={{
                    fontWeight: 700, fontSize: 18,
                    color: (aiResult.verdict === 'malicious' || aiResult.verdict === 'risky' || aiResult.risk === 'critical' || aiResult.risk === 'high') ? '#ef4444' : '#22c55e',
                  }}>
                    {(aiResult.verdict || aiResult.risk)?.toUpperCase()}
                  </span>
                  {aiResult.confidence && <span style={{ marginLeft: 8, color: 'var(--text-3)', fontSize: 13 }}>Confidence: {aiResult.confidence}%</span>}
                </div>
              )}
              {aiResult.explanation && <p style={{ fontSize: 14, lineHeight: 1.6, marginBottom: 12 }}>{aiResult.explanation}</p>}
              {aiResult.risk_factors && (
                <div style={{ marginBottom: 12 }}>
                  <div style={{ fontWeight: 600, marginBottom: 6, fontSize: 13 }}>Risk Factors</div>
                  <ul style={{ margin: 0, paddingLeft: 20 }}>
                    {aiResult.risk_factors.map((f: string, i: number) => <li key={i} style={{ fontSize: 13, color: '#ef4444', marginBottom: 4 }}>{f}</li>)}
                  </ul>
                </div>
              )}
              {aiResult.issues && (
                <div style={{ marginBottom: 12 }}>
                  <div style={{ fontWeight: 600, marginBottom: 6, fontSize: 13 }}>Pipeline Issues</div>
                  <ul style={{ margin: 0, paddingLeft: 20 }}>
                    {aiResult.issues.map((f: string, i: number) => <li key={i} style={{ fontSize: 13, color: '#f97316', marginBottom: 4 }}>{f}</li>)}
                  </ul>
                </div>
              )}
              {aiResult.recommended_actions && (
                <div>
                  <div style={{ fontWeight: 600, marginBottom: 6, fontSize: 13 }}>Recommended Actions</div>
                  <ul style={{ margin: 0, paddingLeft: 20 }}>
                    {aiResult.recommended_actions.map((a: string, i: number) => <li key={i} style={{ fontSize: 13, color: '#22c55e', marginBottom: 4 }}>{a}</li>)}
                  </ul>
                </div>
              )}
              {aiResult.answer && <p style={{ fontSize: 14, lineHeight: 1.6 }}>{aiResult.answer}</p>}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ─── Compliance & Policies Tab ───────────────────────────────────────────────
function ComplianceTab({ refreshKey }: { refreshKey: number }) {
  const { profile } = useUser();
  const isAdmin = profile?.role === 'admin';
  const [compliance, setCompliance] = useState<any>(null);
  const [policies, setPolicies] = useState<any[]>([]);
  const [sub, setSub] = useState<'compliance' | 'policies'>('compliance');
  const [policyForm, setPolicyForm] = useState({ name: '', rule_type: '', action: 'block', description: '' });
  const [saving, setSaving] = useState(false);
  const [policyErr, setPolicyErr] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<any>(null);

  const load = useCallback(() => {
    supplyChainAPI.getCompliance().then(r => setCompliance(r.data));
    supplyChainAPI.getPolicies().then(r => setPolicies(r.data ?? []));
  }, []);
  useEffect(() => { load(); }, [load, refreshKey]);

  const savePolicy = async () => {
    if (!policyForm.name.trim()) { setPolicyErr('Policy name is required.'); return; }
    setSaving(true);
    setPolicyErr(null);
    try {
      await supplyChainAPI.createPolicy(policyForm);
      load();
      setPolicyForm({ name: '', rule_type: '', action: 'block', description: '' });
    } catch (e: any) {
      setPolicyErr(e?.response?.data?.error || 'Failed to create policy');
    } finally { setSaving(false); }
  };

  const togglePolicy = async (id: number, enabled: boolean) => {
    setPolicyErr(null);
    try {
      await supplyChainAPI.updatePolicy(id, { is_enabled: !enabled });
      load();
    } catch (e: any) {
      setPolicyErr(e?.response?.data?.error || 'Failed to update policy');
    }
  };

  const deletePolicy = async (id: number) => {
    setPolicyErr(null);
    try {
      await supplyChainAPI.deletePolicy(id);
      load();
    } catch (e: any) {
      setPolicyErr(e?.response?.data?.error || 'Failed to delete policy');
    }
  };

  const isEvaluated = Boolean(compliance?.evaluated);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div style={{ display: 'flex', gap: 8 }}>
        {(['compliance', 'policies'] as const).map(s => (
          <ActionButton key={s} variant={sub === s ? 'primary' : 'ghost'} onClick={() => setSub(s)}>
            {s === 'compliance' ? 'Compliance Frameworks' : 'Policy Engine'}
          </ActionButton>
        ))}
      </div>

      {sub === 'compliance' && compliance && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <MetricCard
            label="Overall Compliance Score"
            value={isEvaluated ? `${compliance.overall_score}%` : '—'}
            color={!isEvaluated ? 'var(--text-3)' : compliance.overall_score >= 70 ? '#22c55e' : compliance.overall_score >= 50 ? '#f97316' : '#ef4444'}
            sub={isEvaluated ? 'Derived from SLSA, NIST SSDF & CIS Supply Chain checks' : 'Connect a repository or import an SBOM to evaluate'}
          />
          {!isEvaluated ? (
            <SectionCard title="Compliance Frameworks">
              <EmptyNote text="No supply chain data available yet. Connect a GitHub/GitLab repository, push CI/CD telemetry, or import a CycloneDX/SPDX SBOM to evaluate SLSA v1.0, NIST SSDF, and CIS Supply Chain controls." />
            </SectionCard>
          ) : (
            <>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 12 }}>
                {(compliance.frameworks ?? []).map((f: any, i: number) => (
                  <div key={i} className="g-card" style={{ padding: 16 }}>
                    <div style={{ fontWeight: 600, marginBottom: 4 }}>{f.name}</div>
                    <div style={{ fontSize: 24, fontWeight: 700, color: f.score >= 70 ? '#22c55e' : f.score >= 50 ? '#f97316' : '#ef4444', marginBottom: 8 }}>{f.score}%</div>
                    <ScoreBar score={f.score} color={f.score >= 70 ? '#22c55e' : f.score >= 50 ? '#f97316' : '#ef4444'} />
                    <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 6 }}>{f.passed} passed · {f.failed} failed · {f.total} total</div>
                  </div>
                ))}
              </div>
              <SectionCard title="Failed Controls">
                <DataTable<any>
                  rows={compliance.failed_controls ?? []}
                  rowKey={(c: any, i: number) => i}
                  columns={[
                    { key: 'control', header: 'Control', render: (c: any) => <code style={{ fontSize: 12 }}>{c.control}</code> },
                    { key: 'title', header: 'Title', render: (c: any) => <span style={{ fontSize: 13 }}>{c.title}</span> },
                    { key: 'framework', header: 'Framework', render: (c: any) => <Badge label={c.framework} color="#6366f1" /> },
                    { key: 'severity', header: 'Severity', render: (c: any) => <Badge label={c.severity} color={SEV_COLOR[c.severity]} /> },
                  ]}
                />
              </SectionCard>
            </>
          )}
        </div>
      )}

      {sub === 'policies' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          {policyErr && <div style={{ fontSize: 12, color: '#ef4444' }}>{policyErr}</div>}
          {isAdmin && (
            <SectionCard title="New Policy">
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 12, marginBottom: 12 }}>
                <input className="g-input" placeholder="Policy name*" value={policyForm.name} onChange={e => setPolicyForm({ ...policyForm, name: e.target.value })} />
                <select className="g-select" value={policyForm.rule_type} onChange={e => setPolicyForm({ ...policyForm, rule_type: e.target.value })}>
                  <option value="">Rule Type</option>
                  {['vulnerability', 'sbom', 'pipeline', 'secret', 'signing', 'license', 'dependency'].map(t => <option key={t} value={t}>{t}</option>)}
                </select>
                <select className="g-select" value={policyForm.action} onChange={e => setPolicyForm({ ...policyForm, action: e.target.value })}>
                  <option value="block">Block</option>
                  <option value="warn">Warn</option>
                  <option value="audit">Audit Only</option>
                </select>
              </div>
              <div style={{ display: 'flex', gap: 12 }}>
                <input className="g-input" style={{ flex: 1 }} placeholder="Description" value={policyForm.description} onChange={e => setPolicyForm({ ...policyForm, description: e.target.value })} />
                <ActionButton variant="primary" onClick={savePolicy} loading={saving}>{saving ? 'Saving…' : 'Create Policy'}</ActionButton>
              </div>
            </SectionCard>
          )}
          <DataTable<any>
            rows={policies}
            rowKey={(p: any) => p.id}
            columns={[
              { key: 'name', header: 'Name', render: (p: any) => <span style={{ fontWeight: 600 }}>{p.name}</span> },
              { key: 'rule_type', header: 'Rule Type', render: (p: any) => <Badge label={p.rule_type || '—'} color="#6366f1" /> },
              { key: 'action', header: 'Action', render: (p: any) => <Badge label={p.action} color={p.action === 'block' ? '#ef4444' : p.action === 'warn' ? '#f97316' : '#64748b'} /> },
              { key: 'status', header: 'Status', render: (p: any) => isAdmin ? (
                <button className="g-btn g-btn-ghost" onClick={() => togglePolicy(p.id, p.is_enabled)} style={{ fontSize: 11, padding: '2px 8px', color: p.is_enabled ? '#22c55e' : '#ef4444', display: 'inline-flex', alignItems: 'center' }}>
                  <Dot on={p.is_enabled} />{p.is_enabled ? 'Enabled' : 'Disabled'}
                </button>
              ) : (
                <span style={{ fontSize: 11, color: p.is_enabled ? '#22c55e' : '#ef4444', display: 'inline-flex', alignItems: 'center' }}>
                  <Dot on={p.is_enabled} />{p.is_enabled ? 'Enabled' : 'Disabled'}
                </span>
              ) },
              { key: 'description', header: 'Description', render: (p: any) => <span style={{ fontSize: 12, color: 'var(--text-3)' }}>{p.description}</span> },
              { key: 'actions', header: '', render: (p: any) => isAdmin ? (
                <button className="g-btn g-btn-ghost" onClick={() => setDeleteTarget(p)} style={{ fontSize: 11, color: '#ef4444' }}>Delete</button>
              ) : null },
            ]}
          />
          <Modal
            open={Boolean(deleteTarget)}
            onClose={() => setDeleteTarget(null)}
            title="Delete Supply Chain Policy"
            subtitle={deleteTarget?.name}
            footer={
              <>
                <ActionButton variant="ghost" onClick={() => setDeleteTarget(null)}>Cancel</ActionButton>
                <ActionButton
                  variant="danger"
                  onClick={async () => {
                    const targetId = deleteTarget?.id;
                    setDeleteTarget(null);
                    if (targetId != null) await deletePolicy(targetId);
                  }}
                >
                  Delete Policy
                </ActionButton>
              </>
            }
          >
            <p style={{ fontSize: 12, color: 'var(--text-2)', lineHeight: 1.6 }}>
              Permanently delete supply chain policy <strong style={{ color: 'var(--text-1)' }}>{deleteTarget?.name}</strong>?
            </p>
          </Modal>
        </div>
      )}
    </div>
  );
}

// ─── Analytics Tab ────────────────────────────────────────────────────────────
function AnalyticsTab({ refreshKey }: { refreshKey: number }) {
  const [analytics, setAnalytics] = useState<any>(null);

  useEffect(() => { supplyChainAPI.getAnalytics().then(r => setAnalytics(r.data)); }, [refreshKey]);

  if (!analytics) return <div style={{ color: 'var(--text-3)', padding: 32 }}>Loading analytics…</div>;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
        <SectionCard title="Most Vulnerable Projects">
          {(analytics.most_vulnerable_projects ?? []).length === 0 ? (
            <EmptyNote text="No vulnerable projects recorded yet." />
          ) : (analytics.most_vulnerable_projects ?? []).map((p: any, i: number) => (
            <div key={i} style={{ marginBottom: 12 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                <span style={{ fontWeight: 600 }}>{p.name}</span>
                <span style={{ color: RISK_COLOR(p.risk), fontWeight: 700 }}>{p.cve_count} CVEs ({p.critical} critical)</span>
              </div>
              <ScoreBar score={p.risk} />
            </div>
          ))}
        </SectionCard>
        <SectionCard title="Most Used Dependencies">
          {(analytics.most_used_dependencies ?? []).length === 0 ? (
            <EmptyNote text="No dependencies inventoried yet." />
          ) : (analytics.most_used_dependencies ?? []).map((d: any, i: number) => (
            <div key={i} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 0', borderBottom: '1px solid var(--border)' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span style={{ fontWeight: 600 }}>{d.package}</span>
                <Badge label={d.ecosystem} color="#6366f1" />
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span style={{ fontSize: 12, color: 'var(--text-3)' }}>{d.used_by} repos</span>
                {d.has_vuln && <Badge label="vulnerable" color="#ef4444" />}
              </div>
            </div>
          ))}
        </SectionCard>
      </div>
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
        <SectionCard title="Secret Findings by Type">
          {(analytics.secret_findings_by_type ?? []).length === 0 ? (
            <EmptyNote text="No leaked secrets detected." />
          ) : (analytics.secret_findings_by_type ?? []).map((s: any, i: number) => (
            <div key={i} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '6px 0', borderBottom: '1px solid var(--border)' }}>
              <span style={{ fontSize: 13 }}>{s.type.replace(/_/g, ' ')}</span>
              <span style={{ fontWeight: 700, color: '#ef4444' }}>{s.count}</span>
            </div>
          ))}
        </SectionCard>
        <SectionCard title="Build Failure Summary">
          {(analytics.build_failures ?? []).length === 0 ? (
            <EmptyNote text="No failing build pipelines recorded." />
          ) : (analytics.build_failures ?? []).map((b: any, i: number) => (
            <div key={i} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 0', borderBottom: '1px solid var(--border)' }}>
              <span style={{ fontWeight: 600 }}>{b.pipeline}</span>
              <div>
                <span style={{ color: '#ef4444', fontWeight: 700 }}>{b.failures} {b.failures === 1 ? 'failure' : 'failures'}</span>
                <span style={{ fontSize: 11, color: 'var(--text-3)', marginLeft: 8 }}>last: {timeAgo(b.last_failure)}</span>
              </div>
            </div>
          ))}
        </SectionCard>
      </div>
      <SectionCard title="CVE Discovery Trend (14 days)">
        <div style={{ display: 'flex', alignItems: 'flex-end', gap: 4, height: 86 }}>
          {(analytics.compliance_trend ?? []).map((p: any, i: number) => {
            const max = Math.max(...(analytics.compliance_trend ?? []).map((x: any) => x.count), 1);
            const h = p.count > 0 ? Math.max((p.count / max) * 60, 6) : 2;
            return (
              <div key={i} title={`${p.date}: ${p.count} CVEs`} style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 4 }}>
                <div style={{ width: '100%', background: p.count > 0 ? 'var(--accent)' : 'var(--border)', borderRadius: 2, height: `${h}px`, opacity: 0.75 + (i / 14) * 0.25 }} />
                {i % 4 === 0 && <div style={{ fontSize: 9, color: 'var(--text-3)', transform: 'rotate(-30deg)' }}>{p.date?.slice(5)}</div>}
              </div>
            );
          })}
        </div>
      </SectionCard>
    </div>
  );
}

// ─── Response & Reports Tab ───────────────────────────────────────────────────
function ResponseTab({ onMutated }: { onMutated: () => void }) {
  const { profile } = useUser();
  const canWrite = Boolean(profile && profile.role !== 'viewer');
  const canManageAgents = Boolean(profile && (profile.can_manage_agents || profile.role === 'admin'));
  const [action, setAction] = useState('quarantine_artifact');
  const [target, setTarget] = useState('');
  const [reason, setReason] = useState('');
  const [result, setResult] = useState<any>(null);
  const [executing, setExecuting] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [reportType, setReportType] = useState('executive');
  const [report, setReport] = useState<any>(null);
  const [generating, setGenerating] = useState(false);
  const DESTRUCTIVE_SC = new Set(['quarantine_artifact']);

  const ACTIONS = [
    { value: 'quarantine_artifact', label: 'Quarantine Artifact (IOC)', desc: 'Flag artifact quarantined & block its hash in XCloak IOCs (accepts name or name:version)' },
    { value: 'create_incident', label: 'Create Incident', desc: 'Open a security incident for supply chain escalation' },
  ];

  const execute = async () => {
    if (!target.trim()) {
      setResult({ error: 'Target is required.' });
      return;
    }
    setExecuting(true);
    try {
      const r = await supplyChainAPI.respond({ action, target: target.trim(), reason: reason.trim() });
      setResult(r.data);
      onMutated();
    } catch (err: any) {
      setResult({ error: err?.response?.data?.error || 'Action failed' });
    } finally { setExecuting(false); }
  };

  const generateReport = async () => {
    setGenerating(true);
    try {
      const r = await supplyChainAPI.generateReport({ report_type: reportType });
      setReport(r.data);
    } catch (err: any) {
      setReport({ error: err?.response?.data?.error || 'Report generation failed' });
    } finally { setGenerating(false); }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <SectionCard title="Response Actions">
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 10, marginBottom: 16 }}>
          {ACTIONS.map(a => (
            <div key={a.value}
              onClick={() => setAction(a.value)}
              style={{ padding: 12, border: `2px solid ${action === a.value ? 'var(--accent)' : 'var(--border)'}`, borderRadius: 8, cursor: 'pointer', background: action === a.value ? 'var(--accent)11' : undefined }}>
              <div style={{ fontWeight: 600, fontSize: 13 }}>{a.label}</div>
              <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 4 }}>{a.desc}</div>
            </div>
          ))}
        </div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <input className="g-input" placeholder="Target* (artifact name or name:version, repo, pipeline…)" value={target} onChange={e => setTarget(e.target.value)} />
          <div style={{ display: 'flex', gap: 10 }}>
            <input className="g-input" style={{ flex: 1 }} placeholder="Reason / justification" value={reason} onChange={e => setReason(e.target.value)} />
            {canManageAgents ? (
              <ActionButton
                variant="primary"
                disabled={!target.trim()}
                onClick={() => DESTRUCTIVE_SC.has(action) ? setConfirmOpen(true) : execute()}
                loading={executing}
                style={{ background: '#ef4444' }}
              >
                {executing ? 'Executing…' : 'Execute'}
              </ActionButton>
            ) : (
              <span style={{ fontSize: 12, color: 'var(--text-3)', alignSelf: 'center' }}>Requires agent management permission</span>
            )}
          </div>
          <a href="/playbooks" className="g-btn g-btn-ghost" style={{ textAlign: 'center' as const }}>Run SOAR Playbook</a>
        </div>
        <Modal
          open={confirmOpen}
          onClose={() => setConfirmOpen(false)}
          title="Confirm Supply Chain Response Action"
          subtitle={ACTIONS.find(a => a.value === action)?.label}
          footer={
            <>
              <ActionButton variant="ghost" onClick={() => setConfirmOpen(false)}>Cancel</ActionButton>
              <ActionButton
                variant="danger"
                loading={executing}
                onClick={async () => {
                  setConfirmOpen(false);
                  await execute();
                }}
              >
                Confirm Execute
              </ActionButton>
            </>
          }
        >
          <p style={{ fontSize: 12, color: 'var(--text-2)', lineHeight: 1.6 }}>
            Execute <strong style={{ color: 'var(--text-1)' }}>{ACTIONS.find(a => a.value === action)?.label}</strong>
            {target ? <> on <code style={{ fontFamily: 'monospace', color: 'var(--text-1)' }}>{target}</code></> : null}? This action marks the artifact quarantined and blocks its hash in Xcloak IOCs.
          </p>
        </Modal>
        {result && (
          <div style={{ marginTop: 16, padding: 12, background: result.error ? '#ef444422' : '#22c55e22', borderRadius: 6, borderLeft: `3px solid ${result.error ? '#ef4444' : '#22c55e'}` }}>
            {result.error ? result.error : result.message}
          </div>
        )}
      </SectionCard>

      <SectionCard
        title="Generate Report"
        actions={canWrite ? <ActionButton variant="primary" onClick={generateReport} loading={generating}>{generating ? 'Generating…' : 'Generate with AI'}</ActionButton> : undefined}
      >
        <div style={{ display: 'flex', gap: 12, marginBottom: 16 }}>
          {['executive', 'technical', 'compliance', 'audit'].map(t => (
            <ActionButton key={t} variant={reportType === t ? 'primary' : 'ghost'} onClick={() => setReportType(t)}>
              {t.charAt(0).toUpperCase() + t.slice(1)}
            </ActionButton>
          ))}
        </div>
        {report?.error && (
          <div style={{ padding: 12, background: '#ef444422', borderLeft: '3px solid #ef4444', borderRadius: 6, color: '#ef4444', fontSize: 13 }}>
            {report.error}
          </div>
        )}
        {report && !report.error && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <div>
              <div style={{ fontWeight: 700, fontSize: 18, marginBottom: 8 }}>{report.title}</div>
              <p style={{ fontSize: 14, lineHeight: 1.6, color: 'var(--text-2)' }}>{report.executive_summary}</p>
            </div>
            {report.key_findings && (
              <div>
                <div style={{ fontWeight: 600, marginBottom: 8 }}>Key Findings</div>
                <ul style={{ margin: 0, paddingLeft: 20 }}>
                  {report.key_findings.map((f: string, i: number) => <li key={i} style={{ fontSize: 13, marginBottom: 4 }}>{f}</li>)}
                </ul>
              </div>
            )}
            {report.top_recommendations && (
              <div>
                <div style={{ fontWeight: 600, marginBottom: 8 }}>Top Recommendations</div>
                {report.top_recommendations.map((r: any, i: number) => (
                  <div key={i} style={{ padding: '10px 14px', background: 'var(--border)', borderRadius: 6, marginBottom: 8, display: 'flex', alignItems: 'flex-start', gap: 12 }}>
                    <span style={{ background: 'var(--accent)', color: '#fff', borderRadius: '50%', width: 22, height: 22, display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 12, flexShrink: 0, fontWeight: 700 }}>{r.priority}</span>
                    <div>
                      <div style={{ fontWeight: 600, fontSize: 13 }}>{r.action}</div>
                      <div style={{ fontSize: 11, color: 'var(--text-3)' }}>Effort: {r.estimated_effort}</div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </SectionCard>
    </div>
  );
}

// ─── Main Page ────────────────────────────────────────────────────────────────
export default function SupplyChainPage() {
  const { profile } = useUser();
  const canConnect = Boolean(profile && (profile.role === 'admin' || (profile as any).can_manage_integrations));
  const [tab, setTab] = useState<Tab>('overview');
  const [dash, setDash] = useState<any>(null);
  const [refreshKey, setRefreshKey] = useState(0);
  const [connectOpen, setConnectOpen] = useState(false);

  const loadDash = useCallback(() => {
    supplyChainAPI.getDashboard().then(r => setDash(r.data));
  }, []);

  useEffect(() => { loadDash(); }, [loadDash, refreshKey]);

  const handleMutated = useCallback(() => {
    setRefreshKey(k => k + 1);
  }, []);

  const hasData = Boolean(dash?.has_data || dash?.repositories > 0);

  return (
    <RootLayout title="Supply Chain Security"
      subtitle="Repository inventory · Dependency management · SBOM · Pipeline security · Artifact integrity · Vulnerability management"
      actions={
        <div style={{ display: 'flex', alignItems: 'center', gap: 14, fontSize: 13 }}>
          {dash && (
            <>
              <span style={{ color: '#ef4444' }}>{dash.critical_cves} critical CVEs</span>
              <span style={{ color: '#f97316' }}>{dash.secret_findings} open secrets</span>
              <span style={{ color: hasData ? RISK_COLOR(dash.risk_score) : 'var(--text-3)', fontWeight: 700 }}>
                Risk: {hasData ? dash.risk_score : '—'}
              </span>
            </>
          )}
          {canConnect && (
            <ActionButton variant="primary" onClick={() => setConnectOpen(true)}>
              <Plus style={{ width: 14, height: 14 }} /> Connect Repo
            </ActionButton>
          )}
        </div>
      }>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 0, height: '100%' }}>
        <div style={{ borderBottom: '1px solid var(--border)' }}>
          <TabBar
            tabs={(Object.keys(TAB_LABELS) as Tab[]).map(t => ({ key: t, label: TAB_LABELS[t], icon: TAB_ICONS[t] }))}
            active={tab}
            onChange={t => setTab(t as Tab)}
          />
        </div>
        <div style={{ flex: 1, overflow: 'auto', padding: 24 }}>
          {tab === 'overview' && <OverviewTab dash={dash} canConnect={canConnect} onOpenConnect={() => setConnectOpen(true)} />}
          {tab === 'repos' && <ReposTab refreshKey={refreshKey} canConnect={canConnect} onOpenConnect={() => setConnectOpen(true)} onMutated={handleMutated} />}
          {tab === 'pipelines' && <PipelinesTab refreshKey={refreshKey} />}
          {tab === 'sbom' && <SBOMTab refreshKey={refreshKey} onMutated={handleMutated} />}
          {tab === 'secrets' && <SecretsTab refreshKey={refreshKey} onMutated={handleMutated} />}
          {tab === 'intelligence' && <IntelligenceTab refreshKey={refreshKey} />}
          {tab === 'compliance' && <ComplianceTab refreshKey={refreshKey} />}
          {tab === 'analytics' && <AnalyticsTab refreshKey={refreshKey} />}
          {tab === 'response' && <ResponseTab onMutated={handleMutated} />}
        </div>
      </div>

      <ConnectRepoModal
        open={connectOpen}
        onClose={() => setConnectOpen(false)}
        onCreated={handleMutated}
      />
    </RootLayout>
  );
}
