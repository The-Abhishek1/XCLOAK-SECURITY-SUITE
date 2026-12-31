'use client';
import { useState, useEffect, useRef, useMemo } from 'react';
import { RootLayout } from '@/components/layout/RootLayout';
import { containerSecurityAPI } from '@/lib/api';
import { timeAgo } from '@/lib/utils';
import { MetricCard, SectionCard, DataTable, TabBar, ActionButton, Modal } from '@/components/design-system';
import { useUser } from '@/context/UserContext';
import {
  LayoutDashboard, Boxes, Package, Activity, Lock, Radar, ClipboardCheck, BarChart3, Siren, Check, X,
  Plug, Play, Key, Copy, RefreshCw, Trash2, Terminal, Search, CheckCircle, Zap,
} from 'lucide-react';

const SEV_BG: Record<string, string> = {
  critical: 'background:rgba(220,38,38,0.15);color:#f87171;border:1px solid rgba(220,38,38,0.3)',
  high:     'background:rgba(234,88,12,0.15);color:#fb923c;border:1px solid rgba(234,88,12,0.3)',
  medium:   'background:rgba(202,138,4,0.15);color:#facc15;border:1px solid rgba(202,138,4,0.3)',
  low:      'background:rgba(34,197,94,0.15);color:#4ade80;border:1px solid rgba(34,197,94,0.3)',
  clean:    'background:rgba(34,197,94,0.15);color:#4ade80;border:1px solid rgba(34,197,94,0.3)',
  warn:     'background:rgba(202,138,4,0.15);color:#facc15;border:1px solid rgba(202,138,4,0.3)',
};
type Tab = 'overview' | 'inventory' | 'images' | 'runtime' | 'rbac' | 'intelligence' | 'compliance' | 'analytics' | 'response';

const TAB_ICONS: Record<Tab, any> = {
  overview: LayoutDashboard, inventory: Boxes, images: Package, runtime: Activity, rbac: Lock,
  intelligence: Radar, compliance: ClipboardCheck, analytics: BarChart3, response: Siren,
};

function SevBadge({ v }: { v: string }) {
  const style = SEV_BG[v?.toLowerCase()] || SEV_BG.low;
  return <span style={{ ...Object.fromEntries(style.split(';').filter(Boolean).map(s => { const [k, val] = s.split(':'); return [k.trim().replace(/-([a-z])/g, (_: string, c: string) => c.toUpperCase()), val?.trim()]; })), padding: '2px 8px', borderRadius: 4, fontSize: 11, fontWeight: 600, textTransform: 'uppercase' as const, whiteSpace: 'nowrap' as const }}>{v}</span>;
}
function RiskBar({ score }: { score: number }) {
  const color = score >= 80 ? '#ef4444' : score >= 60 ? '#f97316' : score >= 40 ? '#eab308' : '#22c55e';
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
      <div style={{ flex: 1, height: 6, background: 'var(--bg-3)', borderRadius: 3 }}>
        <div style={{ width: `${Math.min(100, Math.max(0, score))}%`, height: '100%', background: color, borderRadius: 3, transition: 'width 0.4s' }} />
      </div>
      <span style={{ fontSize: 12, color, fontWeight: 600, minWidth: 28 }}>{score}</span>
    </div>
  );
}

function ScoreBar({ score }: { score: number }) {
  const color = score >= 80 ? '#22c55e' : score >= 60 ? '#eab308' : score >= 40 ? '#f97316' : '#ef4444';
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
      <div style={{ flex: 1, height: 6, background: 'var(--bg-3)', borderRadius: 3 }}>
        <div style={{ width: `${Math.min(100, Math.max(0, score))}%`, height: '100%', background: color, borderRadius: 3, transition: 'width 0.4s' }} />
      </div>
      <span style={{ fontSize: 12, color, fontWeight: 600, minWidth: 28 }}>{score}%</span>
    </div>
  );
}

function OkBad({ ok }: { ok: boolean }) {
  return ok
    ? <Check style={{ width: 13, height: 13, color: '#22c55e' }} />
    : <X style={{ width: 13, height: 13, color: '#ef4444' }} />;
}

const K8S_PROVIDER_LABELS: Record<string, string> = {
  kubernetes: 'Self-Hosted Kubernetes',
  aws: 'Amazon EKS',
  gcp: 'Google GKE',
  azure: 'Azure AKS',
  k3s: 'k3s / Lightweight K8s',
  openshift: 'OpenShift',
  docker: 'Docker / Containerd Host',
};

function OverviewTab() {
  const { profile } = useUser();
  const isAdmin = Boolean(profile && (profile.role === 'admin' || (profile as any).can_manage_integrations));
  const [dash, setDash] = useState<any>(null);
  const [clusters, setClusters] = useState<any[]>([]);
  const [showAdd, setShowAdd] = useState(false);
  const [connMode, setConnMode] = useState<'api' | 'push'>('api');
  const [form, setForm] = useState({
    name: '',
    provider: 'kubernetes',
    region: '',
    api_server_url: '',
    bearer_token: '',
    ca_cert_pem: '',
    insecure_skip_verify: false,
    verify: true,
  });
  const [saving, setSaving] = useState(false);
  const [connErr, setConnErr] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ text: string; err?: boolean } | null>(null);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<any>(null);
  const [ingestModal, setIngestModal] = useState<{ cluster: any; token?: string } | null>(null);
  const [copied, setCopied] = useState(false);

  const reloadAll = () => {
    Promise.all([containerSecurityAPI.getDashboard(), containerSecurityAPI.getClusters()]).then(([dr, cr]) => {
      setDash(dr.data);
      setClusters(cr.data || []);
    });
  };
  useEffect(() => { reloadAll(); }, []);

  const handleCreate = async () => {
    if (!form.name.trim()) { setConnErr('Cluster name is required.'); return; }
    setSaving(true);
    setConnErr(null);
    setNotice(null);
    try {
      const payload: any = {
        name: form.name.trim(),
        provider: form.provider,
        region: form.region.trim(),
        connection_mode: connMode,
        verify: connMode === 'api' ? form.verify : false,
      };
      if (connMode === 'api') {
        payload.credentials = {
          api_server_url: form.api_server_url.trim(),
          bearer_token: form.bearer_token.trim(),
          ca_cert_pem: form.ca_cert_pem.trim(),
          insecure_skip_verify: form.insecure_skip_verify,
        };
      }
      const r = await containerSecurityAPI.createCluster(payload);
      const created = {
        id: r.data?.id,
        name: form.name.trim(),
        provider: form.provider,
        connection_mode: connMode,
        ingest_token_prefix: r.data?.ingest_token_prefix,
      };
      setShowAdd(false);
      setForm({ name: '', provider: 'kubernetes', region: '', api_server_url: '', bearer_token: '', ca_cert_pem: '', insecure_skip_verify: false, verify: true });
      setNotice({ text: r.data?.test_result?.message || `Cluster "${created.name}" registered (${connMode === 'api' ? 'Read-Only K8s API' : 'Push Collector'}).` });
      if (connMode === 'push' || r.data?.ingest_token) {
        setIngestModal({ cluster: created, token: r.data?.ingest_token });
      }
      reloadAll();
    } catch (e: any) {
      setConnErr(e?.response?.data?.error || 'Failed to add Kubernetes cluster');
    } finally {
      setSaving(false);
    }
  };

  const handleTest = async (cl: any) => {
    setBusyId(cl.id);
    setNotice(null);
    try {
      const r = await containerSecurityAPI.testCluster(cl.id);
      setNotice({ text: r.data?.test_result?.message || `Verified Kubernetes API for ${cl.name}` });
      reloadAll();
    } catch (e: any) {
      setNotice({ text: e?.response?.data?.error || `Connection test failed for ${cl.name}`, err: true });
      reloadAll();
    } finally {
      setBusyId(null);
    }
  };

  const handleSync = async (cl: any) => {
    setBusyId(cl.id);
    setNotice(null);
    try {
      const r = await containerSecurityAPI.syncCluster(cl.id);
      const s = r.data?.summary;
      setNotice({
        text: s
          ? `Synced ${cl.name}: ${s.nodes} nodes, ${s.pods} pods, ${s.images} images, ${s.rbac_findings} RBAC findings, ${s.network_policies} network policies.`
          : `Synced ${cl.name}`,
      });
      reloadAll();
    } catch (e: any) {
      setNotice({ text: e?.response?.data?.error || `Sync failed for ${cl.name}`, err: true });
      reloadAll();
    } finally {
      setBusyId(null);
    }
  };

  const handleRotate = async (cl: any) => {
    setBusyId(cl.id);
    try {
      const r = await containerSecurityAPI.rotateClusterToken(cl.id);
      setIngestModal({ cluster: { ...cl, ingest_token_prefix: r.data?.ingest_token_prefix }, token: r.data?.ingest_token });
      reloadAll();
    } catch (e: any) {
      setNotice({ text: e?.response?.data?.error || 'Failed to rotate ingest token', err: true });
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (id: number) => {
    try {
      await containerSecurityAPI.deleteCluster(id);
      setNotice({ text: 'Cluster connector removed.' });
      reloadAll();
    } catch (e: any) {
      setNotice({ text: e?.response?.data?.error || 'Failed to delete cluster', err: true });
    }
  };

  const d = dash || {};
  const evaluated = Boolean(d.posture_evaluated);
  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://your-xcloak-host';
  const curlSnippet = ingestModal
    ? `curl -X POST ${origin}/api/containers/ingest/push \\\n  -H "Content-Type: application/json" \\\n  -H "X-Container-Token: ${ingestModal.token || '<YOUR_X_CONTAINER_TOKEN>'}" \\\n  -d '{"nodes":[{"name":"node-1","os":"Ubuntu 24.04","cpu_cores":4,"memory_gb":16,"runtime":"containerd","status":"ready"}],"pods":[{"namespace":"default","name":"web-1","image":"ghcr.io/org/web:1.0","status":"Running","has_resource_limits":true}],"images":[{"image":"ghcr.io/org/web","registry":"ghcr.io","tag":"1.0","cve_critical":0,"cve_high":1,"signature_valid":true,"sbom_available":true}]}'`
    : '';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
        <MetricCard label="Clusters" value={d.clusters ?? '—'} color="var(--accent)" />
        <MetricCard label="Nodes" value={d.nodes ?? '—'} color="var(--accent)" />
        <MetricCard label="Pods" value={d.pods ?? '—'} color="var(--accent)" />
        <MetricCard label="Namespaces" value={d.namespaces ?? '—'} color="var(--accent)" />
        <MetricCard label="Running Pods" value={d.running_containers ?? '—'} color="var(--accent)" />
        <MetricCard label="Runtime Alerts" value={d.runtime_alerts ?? '—'} color={d.runtime_alerts > 0 ? '#ef4444' : undefined} />
        <MetricCard label="Vulnerable Images" value={d.vulnerable_images ?? '—'} color={d.vulnerable_images > 0 ? '#f97316' : undefined} />
        <MetricCard label="Critical Findings" value={d.critical_findings ?? '—'} color={d.critical_findings > 0 ? '#ef4444' : undefined} />
      </div>

      <SectionCard
        title={`Connected Kubernetes Clusters & Collectors (${clusters.length})`}
        actions={
          isAdmin ? (
            <ActionButton variant="primary" icon={Plug} onClick={() => { setShowAdd(s => !s); setConnErr(null); }} style={{ fontSize: 12 }}>
              {showAdd ? 'Close' : 'Connect Cluster / Collector'}
            </ActionButton>
          ) : undefined
        }
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {notice && (
            <div style={{ padding: '10px 12px', borderRadius: 6, fontSize: 12, display: 'flex', justifyContent: 'space-between', alignItems: 'center', background: notice.err ? 'rgba(239,68,68,0.1)' : 'rgba(34,197,94,0.1)', border: `1px solid ${notice.err ? 'rgba(239,68,68,0.3)' : 'rgba(34,197,94,0.3)'}`, color: notice.err ? '#f87171' : '#4ade80' }}>
              <span>{notice.text}</span>
              <button style={{ background: 'none', border: 'none', color: 'inherit', fontSize: 11, cursor: 'pointer' }} onClick={() => setNotice(null)}>Dismiss</button>
            </div>
          )}

          {isAdmin && showAdd && (
            <div className="g-card" style={{ padding: 16, display: 'flex', flexDirection: 'column', gap: 12, border: '1px solid var(--accent-border)' }}>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <ActionButton variant={connMode === 'api' ? 'primary' : 'ghost'} icon={Lock} onClick={() => { setConnMode('api'); setConnErr(null); }} style={{ fontSize: 12 }}>
                  Read-Only Kubernetes API (ServiceAccount Token)
                </ActionButton>
                <ActionButton variant={connMode === 'push' ? 'primary' : 'ghost'} icon={Terminal} onClick={() => { setConnMode('push'); setConnErr(null); }} style={{ fontSize: 12 }}>
                  Push-Ingest Collector (Falco / Trivy / CI-CD — Zero Creds Stored)
                </ActionButton>
              </div>
              <div style={{ fontSize: 11, color: 'var(--text-3)' }}>
                {connMode === 'api'
                  ? 'Directly queries /api/v1/nodes, /api/v1/pods, ClusterRoles/Bindings, and NetworkPolicies using a read-only ServiceAccount Bearer Token (encrypted with AES-256-GCM at rest).'
                  : 'Generates a per-cluster X-Container-Token so Falco, Trivy, Kyverno, or a lightweight CronJob can push telemetry to POST /api/containers/ingest/push without exposing your K8s API.'}
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 8 }}>
                <input className="g-input" style={{ fontSize: 12 }} placeholder="Cluster name (e.g. prod-eks-us-east)" value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
                <select className="g-select" style={{ fontSize: 12 }} value={form.provider} onChange={e => setForm(f => ({ ...f, provider: e.target.value }))}>
                  {Object.entries(K8S_PROVIDER_LABELS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
                </select>
                <input className="g-input" style={{ fontSize: 12 }} placeholder="Region / Datacenter (e.g. us-east-1)" value={form.region} onChange={e => setForm(f => ({ ...f, region: e.target.value }))} />
              </div>

              {connMode === 'api' && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 8 }}>
                    <input className="g-input" style={{ fontSize: 12 }} placeholder="Kubernetes API Server URL (https://...:6443)" value={form.api_server_url} onChange={e => setForm(f => ({ ...f, api_server_url: e.target.value }))} />
                    <input type="password" className="g-input" style={{ fontSize: 12 }} placeholder="Read-Only ServiceAccount Bearer Token" value={form.bearer_token} onChange={e => setForm(f => ({ ...f, bearer_token: e.target.value }))} />
                  </div>
                  <textarea className="g-input" rows={3} style={{ fontSize: 11, fontFamily: 'monospace', width: '100%' }} placeholder="Optional Cluster CA Certificate PEM (-----BEGIN CERTIFICATE----- ...)" value={form.ca_cert_pem} onChange={e => setForm(f => ({ ...f, ca_cert_pem: e.target.value }))} />
                  <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', fontSize: 12, color: 'var(--text-2)' }}>
                    <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
                      <input type="checkbox" checked={form.verify} onChange={e => setForm(f => ({ ...f, verify: e.target.checked }))} />
                      Verify live Kubernetes API connection before saving
                    </label>
                    <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
                      <input type="checkbox" checked={form.insecure_skip_verify} onChange={e => setForm(f => ({ ...f, insecure_skip_verify: e.target.checked }))} />
                      Allow self-signed cluster TLS cert (dev/k3s only)
                    </label>
                  </div>
                </div>
              )}

              {connErr && <div style={{ fontSize: 12, color: '#f87171' }}>{connErr}</div>}

              <div style={{ display: 'flex', gap: 8 }}>
                <ActionButton variant="primary" loading={saving} onClick={handleCreate} style={{ fontSize: 12 }}>
                  {connMode === 'api' ? 'Save & Encrypt Cluster' : 'Create Push-Ingest Cluster'}
                </ActionButton>
                <ActionButton variant="ghost" onClick={() => setShowAdd(false)} style={{ fontSize: 12 }}>Cancel</ActionButton>
              </div>
            </div>
          )}

          {clusters.length === 0 ? (
            <div style={{ padding: 20, textAlign: 'center', color: 'var(--text-3)', fontSize: 12 }}>
              No Kubernetes clusters or container collectors connected yet. Connect a cluster via Read-Only Kubernetes API or generate a Push-Ingest Collector token for Falco, Trivy, or CI/CD.
            </div>
          ) : (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(280px, 1fr))', gap: 12 }}>
              {clusters.map((cl: any) => (
                <div key={cl.id} className="g-card" style={{ padding: 14, display: 'flex', flexDirection: 'column', gap: 10 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8 }}>
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontWeight: 600, fontSize: 13, fontFamily: 'monospace' }}>{cl.name}</div>
                      <div style={{ fontSize: 11, color: 'var(--text-3)' }}>
                        {K8S_PROVIDER_LABELS[cl.provider] || cl.provider}{cl.k8s_version ? ` · ${cl.k8s_version}` : ''}{cl.region ? ` · ${cl.region}` : ''}
                      </div>
                    </div>
                    <SevBadge v={cl.status === 'healthy' ? 'clean' : cl.status === 'error' ? 'critical' : 'medium'} />
                  </div>
                  <div style={{ display: 'flex', gap: 10, fontSize: 11, color: 'var(--text-2)', flexWrap: 'wrap' }}>
                    <span>Mode: <strong>{cl.connection_mode === 'api' ? 'Read-Only K8s API' : 'Push Collector'}</strong></span>
                    <span>Nodes: <strong>{cl.node_count}</strong></span>
                    <span>Compliance: <strong>{cl.compliance_score}%</strong></span>
                  </div>
                  {cl.last_error && (
                    <div style={{ fontSize: 10, color: '#f87171', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={cl.last_error}>
                      Error: {cl.last_error}
                    </div>
                  )}
                  {isAdmin && (
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', paddingTop: 4, borderTop: '1px solid var(--border)' }}>
                      {cl.connection_mode === 'api' && (
                        <>
                          <ActionButton variant="ghost" icon={CheckCircle} loading={busyId === cl.id} onClick={() => handleTest(cl)} style={{ fontSize: 11, padding: '4px 8px' }}>Test</ActionButton>
                          <ActionButton variant="primary" icon={Play} loading={busyId === cl.id} onClick={() => handleSync(cl)} style={{ fontSize: 11, padding: '4px 8px' }}>Sync Now</ActionButton>
                        </>
                      )}
                      <ActionButton variant="ghost" icon={Key} onClick={() => setIngestModal({ cluster: cl })} style={{ fontSize: 11, padding: '4px 8px' }}>Ingest</ActionButton>
                      <ActionButton variant="ghost" icon={Trash2} onClick={() => setDeleteTarget(cl)} style={{ fontSize: 11, padding: '4px 8px', marginLeft: 'auto' }} title="Delete cluster" />
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </SectionCard>

      <Modal
        open={Boolean(ingestModal)}
        onClose={() => { setIngestModal(null); setCopied(false); }}
        title="Container & Kubernetes Push-Ingest Setup"
        subtitle={ingestModal?.cluster?.name}
        footer={
          <>
            {isAdmin && ingestModal?.cluster?.id && (
              <ActionButton variant="ghost" icon={RefreshCw} loading={busyId === ingestModal.cluster.id} onClick={() => handleRotate(ingestModal.cluster)} style={{ fontSize: 12 }}>
                Rotate Token
              </ActionButton>
            )}
            <ActionButton variant="primary" onClick={() => { setIngestModal(null); setCopied(false); }} style={{ fontSize: 12 }}>Done</ActionButton>
          </>
        }
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12, fontSize: 12 }}>
          {ingestModal?.token ? (
            <div style={{ padding: 10, borderRadius: 6, background: 'rgba(202,138,4,0.12)', border: '1px solid rgba(202,138,4,0.35)' }}>
              <div style={{ fontWeight: 600, color: '#facc15', marginBottom: 4 }}>Save this X-Container-Token now (shown once)</div>
              <code style={{ fontSize: 11, wordBreak: 'break-all', color: 'var(--text-1)' }}>{ingestModal.token}</code>
            </div>
          ) : (
            <div style={{ color: 'var(--text-3)' }}>
              Active token prefix: <code style={{ color: 'var(--text-1)' }}>{ingestModal?.cluster?.ingest_token_prefix || 'none'}…</code> — click <strong>Rotate Token</strong> to issue a new secret.
            </div>
          )}
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
              <span style={{ color: 'var(--text-3)', fontWeight: 600 }}>Push Nodes / Pods / Trivy Images / Falco Alerts</span>
              <button
                style={{ background: 'none', border: 'none', color: 'var(--accent)', cursor: 'pointer', fontSize: 11, display: 'inline-flex', alignItems: 'center', gap: 4 }}
                onClick={() => { navigator.clipboard?.writeText(curlSnippet); setCopied(true); setTimeout(() => setCopied(false), 1800); }}
              >
                {copied ? <><Check style={{ width: 12, height: 12 }} />Copied</> : <><Copy style={{ width: 12, height: 12 }} />Copy curl</>}
              </button>
            </div>
            <pre className="g-card" style={{ padding: 10, fontSize: 10, fontFamily: 'monospace', whiteSpace: 'pre-wrap', overflowX: 'auto', color: 'var(--text-2)' }}>{curlSnippet}</pre>
          </div>
        </div>
      </Modal>

      <Modal
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        title="Delete Kubernetes Cluster Connector"
        subtitle={deleteTarget?.name}
        footer={
          <>
            <ActionButton variant="ghost" onClick={() => setDeleteTarget(null)} style={{ fontSize: 12 }}>Cancel</ActionButton>
            <ActionButton variant="danger" onClick={async () => { const id = deleteTarget?.id; setDeleteTarget(null); if (id) await handleDelete(id); }} style={{ fontSize: 12 }}>
              Delete Cluster
            </ActionButton>
          </>
        }
      >
        <p style={{ fontSize: 12, color: 'var(--text-2)' }}>
          Remove cluster <strong style={{ color: 'var(--text-1)' }}>{deleteTarget?.name}</strong> and revoke its push-ingest token?
        </p>
      </Modal>

      <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap' }}>
        <SectionCard title="Security Posture" className="flex-1">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14, minWidth: 280 }}>
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                <span style={{ fontSize: 12, color: 'var(--text-2)' }}>Container Risk Score</span>
                <span style={{ fontSize: 12, fontWeight: 600 }}>{evaluated ? `${d.container_risk_score ?? 0}%` : '—'}</span>
              </div>
              {evaluated ? <RiskBar score={d.container_risk_score ?? 0} /> : <div style={{ fontSize: 11, color: 'var(--text-3)' }}>No clusters evaluated yet</div>}
            </div>
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                <span style={{ fontSize: 12, color: 'var(--text-2)' }}>Compliance Score</span>
                <span style={{ fontSize: 12, fontWeight: 600 }}>{evaluated ? `${d.compliance_score ?? 0}%` : '—'}</span>
              </div>
              {evaluated ? <ScoreBar score={d.compliance_score ?? 0} /> : <div style={{ fontSize: 11, color: 'var(--text-3)' }}>No clusters evaluated yet</div>}
            </div>
          </div>
        </SectionCard>
        <SectionCard title="Security Concerns" className="flex-1">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12, minWidth: 280 }}>
            {[
              { label: 'Privileged Pods', val: d.privileged_pods, color: '#ef4444' },
              { label: 'Pods Without Resource Limits', val: d.pods_no_limits, color: '#f97316' },
              { label: 'Vulnerable Images', val: d.vulnerable_images, color: '#f97316' },
              { label: 'Open Runtime Alerts', val: d.runtime_alerts, color: '#ef4444' },
            ].map(row => (
              <div key={row.label} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{row.label}</span>
                <span style={{ fontSize: 16, fontWeight: 700, color: (row.val ?? 0) > 0 ? row.color : '#22c55e' }}>{row.val ?? 0}</span>
              </div>
            ))}
          </div>
        </SectionCard>
        <SectionCard title="Coverage" className="flex-1">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10, minWidth: 280 }}>
            {[
              { label: 'Runtime Protection', status: Boolean(d.coverage?.runtime_protection) },
              { label: 'Image Scanning', status: Boolean(d.coverage?.image_scanning) },
              { label: 'RBAC Analysis', status: Boolean(d.coverage?.rbac_analysis) },
              { label: 'Network Policies', status: Boolean(d.coverage?.network_policies) },
              { label: 'Admission Control', status: Boolean(d.coverage?.admission_control) },
              { label: 'Supply Chain Signing', status: Boolean(d.coverage?.supply_chain_signing) },
            ].map(row => (
              <div key={row.label} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{row.label}</span>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4, fontSize: 11, fontWeight: 600, color: row.status ? '#22c55e' : '#ef4444' }}>
                  <OkBad ok={row.status} /> {row.status ? 'Active' : 'Not Ingested'}
                </span>
              </div>
            ))}
          </div>
        </SectionCard>
      </div>
    </div>
  );
}

function InventoryTab() {
  const [sub, setSub] = useState<'clusters' | 'nodes' | 'namespaces' | 'pods'>('clusters');
  const [clusters, setClusters] = useState<any[]>([]);
  const [nodes, setNodes] = useState<any[]>([]);
  const [namespaces, setNamespaces] = useState<any[]>([]);
  const [pods, setPods] = useState<any[]>([]);
  const [podNs, setPodNs] = useState('');
  const [privOnly, setPrivOnly] = useState(false);

  const loadPods = (nsFilter = podNs, onlyPriv = privOnly) => {
    const params: any = {};
    if (nsFilter.trim()) params.namespace = nsFilter.trim();
    if (onlyPriv) params.privileged = 'true';
    containerSecurityAPI.getPods(params).then(r => setPods(r.data || []));
  };

  useEffect(() => {
    containerSecurityAPI.getClusters().then(r => setClusters(r.data || []));
    containerSecurityAPI.getNodes().then(r => setNodes(r.data || []));
    containerSecurityAPI.getNamespaces().then(r => setNamespaces(r.data || []));
    loadPods('', false);
  }, []);
  const PROV_COLOR: Record<string, string> = { aws: '#f97316', gcp: '#3b82f6', azure: '#8b5cf6', kubernetes: '#22c55e', k3s: '#22c55e', openshift: '#ef4444' };
  return (
    <div>
      <div style={{ display: 'flex', gap: 8, marginBottom: 20 }}>
        {(['clusters', 'nodes', 'namespaces', 'pods'] as const).map(s => (
          <ActionButton key={s} variant={sub === s ? 'primary' : 'ghost'} onClick={() => setSub(s)} style={{ textTransform: 'capitalize' }}>{s}</ActionButton>
        ))}
      </div>
      {sub === 'clusters' && (
        <DataTable<any>
          rows={clusters}
          rowKey={(cl: any) => cl.id}
          columns={[
            { key: 'name', header: 'Cluster', render: (cl: any) => <span style={{ fontWeight: 600, fontFamily: 'monospace', fontSize: 12 }}>{cl.name}</span> },
            { key: 'provider', header: 'Provider', render: (cl: any) => <span style={{ color: PROV_COLOR[cl.provider] || 'var(--text-1)', fontWeight: 600, fontSize: 12, textTransform: 'uppercase' }}>{cl.provider}</span> },
            { key: 'mode', header: 'Mode', render: (cl: any) => <span style={{ fontSize: 11, color: 'var(--text-2)' }}>{cl.connection_mode === 'api' ? 'K8s API' : 'Push'}</span> },
            { key: 'k8s_version', header: 'K8s Version', render: (cl: any) => <span style={{ fontFamily: 'monospace', fontSize: 12 }}>{cl.k8s_version || '—'}</span> },
            { key: 'node_count', header: 'Nodes', render: (cl: any) => <span>{cl.node_count}</span> },
            { key: 'region', header: 'Region', render: (cl: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{cl.region || '—'}</span> },
            { key: 'risk', header: 'Risk', render: (cl: any) => <RiskBar score={cl.risk_score} /> },
            { key: 'compliance', header: 'Compliance', render: (cl: any) => <ScoreBar score={cl.compliance_score} /> },
            { key: 'status', header: 'Status', render: (cl: any) => <SevBadge v={cl.status === 'healthy' ? 'clean' : cl.status === 'error' ? 'critical' : 'medium'} /> },
          ]}
        />
      )}
      {sub === 'nodes' && (
        <DataTable<any>
          rows={nodes}
          rowKey={(n: any) => n.id}
          columns={[
            { key: 'name', header: 'Node', render: (n: any) => <span style={{ fontFamily: 'monospace', fontSize: 11, maxWidth: 200, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', display: 'block' }}>{n.name}</span> },
            { key: 'os', header: 'OS', render: (n: any) => <span style={{ fontSize: 11 }}>{n.os}</span> },
            { key: 'runtime', header: 'Runtime', render: (n: any) => <span style={{ fontSize: 11, fontFamily: 'monospace' }}>{n.runtime}</span> },
            { key: 'cpu', header: 'CPU', render: (n: any) => <span>{n.cpu_cores} vCPU</span> },
            { key: 'memory', header: 'Memory', render: (n: any) => <span>{n.memory_gb} GB</span> },
            { key: 'pod_count', header: 'Pods', render: (n: any) => <span>{n.pod_count}</span> },
            { key: 'vuln_count', header: 'CVEs', render: (n: any) => <span style={{ color: n.vuln_count > 4 ? '#ef4444' : n.vuln_count > 2 ? '#f97316' : '#22c55e', fontWeight: 600 }}>{n.vuln_count}</span> },
            { key: 'risk', header: 'Risk', render: (n: any) => <RiskBar score={n.risk_score} /> },
            { key: 'status', header: 'Status', render: (n: any) => <SevBadge v={n.status === 'ready' ? 'clean' : 'high'} /> },
          ]}
        />
      )}
      {sub === 'namespaces' && (
        <DataTable<any>
          rows={namespaces}
          rowKey={(ns: any) => ns.namespace}
          columns={[
            { key: 'namespace', header: 'Namespace', render: (ns: any) => <span style={{ fontFamily: 'monospace', fontWeight: 600 }}>{ns.namespace}</span> },
            { key: 'pod_count', header: 'Pods', render: (ns: any) => <span>{ns.pod_count}</span> },
            { key: 'privileged_pods', header: 'Privileged Pods', render: (ns: any) => <span style={{ color: ns.privileged_pods > 0 ? '#ef4444' : '#22c55e', fontWeight: 600 }}>{ns.privileged_pods}</span> },
            { key: 'risk', header: 'Risk Score', width: '200px', render: (ns: any) => <RiskBar score={Math.round(ns.risk_score)} /> },
          ]}
        />
      )}
      {sub === 'pods' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <input className="g-input" style={{ fontSize: 12, maxWidth: 220 }} placeholder="Filter by namespace..." value={podNs} onChange={e => setPodNs(e.target.value)} onKeyDown={e => e.key === 'Enter' && loadPods(podNs, privOnly)} />
            <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, color: 'var(--text-2)', cursor: 'pointer' }}>
              <input type="checkbox" checked={privOnly} onChange={e => { setPrivOnly(e.target.checked); loadPods(podNs, e.target.checked); }} />
              Privileged only
            </label>
            <ActionButton variant="primary" icon={Search} onClick={() => loadPods(podNs, privOnly)} style={{ fontSize: 12 }}>Filter</ActionButton>
            <ActionButton variant="ghost" icon={RefreshCw} onClick={() => { setPodNs(''); setPrivOnly(false); loadPods('', false); }} style={{ fontSize: 12 }}>Reset</ActionButton>
          </div>
          <DataTable<any>
            rows={pods}
            rowKey={(p: any) => p.id}
            columns={[
              { key: 'name', header: 'Pod', render: (p: any) => <span style={{ fontFamily: 'monospace', fontSize: 11, maxWidth: 200, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', display: 'block' }}>{p.name}</span> },
              { key: 'namespace', header: 'Namespace', render: (p: any) => <span style={{ fontFamily: 'monospace', fontSize: 11 }}>{p.namespace}</span> },
              { key: 'image', header: 'Image', render: (p: any) => <span style={{ fontFamily: 'monospace', fontSize: 11 }}>{p.image}</span> },
              { key: 'priv', header: 'Priv', render: (p: any) => <OkBad ok={!p.is_privileged} /> },
              { key: 'root', header: 'Root', render: (p: any) => <OkBad ok={!p.run_as_root} /> },
              { key: 'host_net', header: 'Host Net', render: (p: any) => <OkBad ok={!p.host_network} /> },
              { key: 'limits', header: 'Limits', render: (p: any) => <OkBad ok={p.has_resource_limits} /> },
              { key: 'risk', header: 'Risk', width: '140px', render: (p: any) => <RiskBar score={p.risk_score} /> },
            ]}
          />
        </div>
      )}
    </div>
  );
}

function ImagesTab() {
  const [images, setImages] = useState<any[]>([]);
  const [supply, setSupply] = useState<any>(null);
  const [sub, setSub] = useState<'scan' | 'supply'>('scan');
  useEffect(() => {
    containerSecurityAPI.getImages().then(r => setImages(r.data || []));
    containerSecurityAPI.getSupplyChain().then(r => setSupply(r.data));
  }, []);
  const sc = supply || {};
  return (
    <div>
      <div style={{ display: 'flex', gap: 8, marginBottom: 20 }}>
        <ActionButton variant={sub === 'scan' ? 'primary' : 'ghost'} onClick={() => setSub('scan')}>Image Scan Results</ActionButton>
        <ActionButton variant={sub === 'supply' ? 'primary' : 'ghost'} onClick={() => setSub('supply')}>Supply Chain</ActionButton>
      </div>
      {sub === 'scan' && (
        <DataTable<any>
          rows={images}
          rowKey={(img: any) => img.id}
          columns={[
            { key: 'image', header: 'Image', render: (img: any) => (
              <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <span style={{ fontFamily: 'monospace', fontSize: 11, fontWeight: 600 }}>{img.image}:{img.tag}</span>
                {img.is_blocked && <SevBadge v="critical" />}
              </div>
            ) },
            { key: 'registry', header: 'Registry', render: (img: any) => <span style={{ fontSize: 11 }}>{img.registry}</span> },
            { key: 'os', header: 'OS', render: (img: any) => <span style={{ fontSize: 11 }}>{img.os}</span> },
            { key: 'age', header: 'Age', render: (img: any) => <span style={{ fontSize: 11, color: img.age_days > 365 ? '#ef4444' : 'var(--text-2)' }}>{img.age_days}d</span> },
            { key: 'critical', header: 'Critical', render: (img: any) => <span style={{ color: img.cve_critical > 0 ? '#ef4444' : 'var(--text-3)', fontWeight: img.cve_critical > 0 ? 700 : 400 }}>{img.cve_critical}</span> },
            { key: 'high', header: 'High', render: (img: any) => <span style={{ color: img.cve_high > 0 ? '#f97316' : 'var(--text-3)', fontWeight: img.cve_high > 0 ? 700 : 400 }}>{img.cve_high}</span> },
            { key: 'medium', header: 'Med', render: (img: any) => <span style={{ color: 'var(--text-2)' }}>{img.cve_medium}</span> },
            { key: 'low', header: 'Low', render: (img: any) => <span style={{ color: 'var(--text-3)' }}>{img.cve_low}</span> },
            { key: 'secrets', header: 'Secrets', render: (img: any) => img.has_secrets
              ? <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, color: '#ef4444', fontWeight: 700 }}><X style={{ width: 12, height: 12 }} /> YES</span>
              : <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, color: '#22c55e', fontWeight: 700 }}><Check style={{ width: 12, height: 12 }} /> No</span> },
            { key: 'signed', header: 'Signed', render: (img: any) => <OkBad ok={img.signature_valid} /> },
            { key: 'sbom', header: 'SBOM', render: (img: any) => <OkBad ok={img.sbom_available} /> },
            { key: 'risk', header: 'Risk', width: '120px', render: (img: any) => <RiskBar score={img.risk_score} /> },
          ]}
        />
      )}
      {sub === 'supply' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
          <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
            <MetricCard label="Total Images" value={sc.total_images ?? '—'} color="var(--accent)" />
            <MetricCard label="Signed Images" value={sc.signed_images ?? '—'} sub={`${sc.signature_rate ?? 0}% coverage`} color="#22c55e" />
            <MetricCard label="SBOM Available" value={sc.sbom_available ?? '—'} sub={`${sc.sbom_rate ?? 0}% coverage`} color="#3b82f6" />
            <MetricCard label="Old Base Images" value={sc.old_base_images ?? '—'} sub="> 180 days old" color={sc.old_base_images > 0 ? '#f97316' : undefined} />
          </div>
          <SectionCard title="Registry Trust">
            <DataTable<any>
              rows={sc.trusted_registries || []}
              rowKey={(r: any) => r.registry}
              columns={[
                { key: 'registry', header: 'Registry', render: (r: any) => <span style={{ fontFamily: 'monospace', fontWeight: 600 }}>{r.registry}</span> },
                { key: 'trusted', header: 'Trusted', render: (r: any) => r.trusted
                  ? <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, color: '#22c55e', fontWeight: 700 }}><Check style={{ width: 12, height: 12 }} /> Trusted</span>
                  : <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, color: '#ef4444', fontWeight: 700 }}><X style={{ width: 12, height: 12 }} /> Untrusted</span> },
                { key: 'images', header: 'Images', render: (r: any) => <span>{r.images}</span> },
              ]}
            />
          </SectionCard>
          <SectionCard title="Supply Chain Posture Checks">
            {(sc.total_images ?? 0) === 0 ? (
              <div style={{ fontSize: 12, color: 'var(--text-3)' }}>No container images scanned yet. Sync a Kubernetes cluster or push Trivy/Grype image scans to evaluate supply chain posture.</div>
            ) : (
              [
                { ok: (sc.signature_rate ?? 0) === 100, text: (sc.signature_rate ?? 0) === 100 ? 'All tracked container images have valid signatures' : `Only ${sc.signature_rate ?? 0}% of images are signed — enable Cosign signing for production builds` },
                { ok: (sc.sbom_rate ?? 0) === 100, text: (sc.sbom_rate ?? 0) === 100 ? 'All tracked container images include SBOMs' : `Only ${sc.sbom_rate ?? 0}% of images have SBOMs — generate and attach CycloneDX/SPDX SBOMs (syft/trivy)` },
                { ok: (sc.trusted_registries || []).every((r: any) => r.trusted), text: (sc.trusted_registries || []).every((r: any) => r.trusted) ? 'All images come from trusted registries' : 'Untrusted container registries detected — restrict allowed registries via OPA Gatekeeper / Kyverno' },
                { ok: (sc.old_base_images ?? 0) === 0, text: (sc.old_base_images ?? 0) === 0 ? 'No base images older than 180 days detected' : `${sc.old_base_images} image(s) are older than 180 days — refresh base images via Renovate or Dependabot` },
              ].map((rec, i) => (
                <div key={i} style={{ display: 'flex', alignItems: 'flex-start', gap: 10, marginBottom: 10 }}>
                  <OkBad ok={rec.ok} />
                  <span style={{ fontSize: 13, color: 'var(--text-2)' }}>{rec.text}</span>
                </div>
              ))
            )}
          </SectionCard>
        </div>
      )}
    </div>
  );
}

function RuntimeTab() {
  const { profile } = useUser();
  const canWrite = Boolean(profile && profile.role !== 'viewer');
  const canManageAgents = Boolean(profile && (profile.can_manage_agents || profile.role === 'admin'));
  const [alerts, setAlerts] = useState<any[]>([]);
  const [selected, setSelected] = useState<any>(null);
  const [sevFilter, setSevFilter] = useState('');
  const [typeFilter, setTypeFilter] = useState('');
  const [acting, setActing] = useState(false);
  const [rtMsg, setRtMsg] = useState<{ text: string; err?: boolean } | null>(null);

  const reload = (sev = sevFilter, atype = typeFilter) => {
    const params: any = {};
    if (sev) params.severity = sev;
    if (atype) params.alert_type = atype;
    containerSecurityAPI.getRuntimeAlerts(params).then(r => setAlerts(r.data || []));
  };
  useEffect(() => { reload('', ''); }, []);

  const doTriage = async (id: number, status: string) => {
    setActing(true);
    setRtMsg(null);
    try {
      await containerSecurityAPI.patchRuntimeAlert(id, { status });
      setSelected((prev: any) => prev && prev.id === id ? { ...prev, status } : prev);
      setRtMsg({ text: `Alert marked ${status.replace('_', ' ')}` });
      reload();
    } catch (e: any) {
      setRtMsg({ text: e?.response?.data?.error || 'Failed to update alert status', err: true });
    } finally {
      setActing(false);
    }
  };

  const doEscalate = async () => {
    if (!selected) return;
    setActing(true);
    setRtMsg(null);
    try {
      const r = await containerSecurityAPI.respond({ action: 'create_incident', pod_name: selected.pod_name || selected.alert_type, namespace: selected.namespace });
      setRtMsg({ text: r.data?.message || 'Incident created' });
    } catch (e: any) {
      setRtMsg({ text: e?.response?.data?.error || 'Failed to create incident', err: true });
    } finally {
      setActing(false);
    }
  };

  const ALERT_COLOR: Record<string, string> = { reverse_shell: '#ef4444', crypto_mining: '#a855f7', container_escape: '#ef4444', privilege_escalation: '#f97316', file_tampering: '#eab308', unexpected_network: '#3b82f6' };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        <select className="g-select" style={{ fontSize: 12 }} value={sevFilter} onChange={e => { setSevFilter(e.target.value); reload(e.target.value, typeFilter); }}>
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select className="g-select" style={{ fontSize: 12 }} value={typeFilter} onChange={e => { setTypeFilter(e.target.value); reload(sevFilter, e.target.value); }}>
          <option value="">All Alert Types</option>
          {Object.keys(ALERT_COLOR).map(k => <option key={k} value={k}>{k.replace(/_/g, ' ')}</option>)}
        </select>
        <ActionButton variant="ghost" icon={RefreshCw} onClick={() => { setSevFilter(''); setTypeFilter(''); reload('', ''); }} style={{ fontSize: 12 }}>Reset</ActionButton>
      </div>
      <div style={{ display: 'flex', gap: 16 }}>
        <div style={{ flex: 2 }}>
          <DataTable<any>
            rows={alerts}
            rowKey={(a: any) => a.id}
            onRowClick={a => { setSelected(a); setRtMsg(null); }}
            rowStyle={(a: any) => selected?.id === a.id ? { background: 'rgba(100,200,255,0.04)' } : undefined}
            columns={[
              { key: 'alert_type', header: 'Alert Type', render: (a: any) => (
                <span style={{ color: ALERT_COLOR[a.alert_type] || 'var(--text-1)', fontWeight: 600, fontSize: 12 }}>
                  {a.alert_type?.replace(/_/g, ' ').replace(/\b\w/g, (l: string) => l.toUpperCase())}
                </span>
              ) },
              { key: 'severity', header: 'Severity', render: (a: any) => <SevBadge v={a.severity} /> },
              { key: 'pod_name', header: 'Pod', render: (a: any) => <span style={{ fontFamily: 'monospace', fontSize: 11, maxWidth: 160, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', display: 'block' }}>{a.pod_name}</span> },
              { key: 'namespace', header: 'Namespace', render: (a: any) => <span style={{ fontFamily: 'monospace', fontSize: 11 }}>{a.namespace}</span> },
              { key: 'mitre', header: 'MITRE', render: (a: any) => <code style={{ fontSize: 10, background: 'var(--bg-3)', padding: '1px 5px', borderRadius: 3 }}>{a.mitre_technique}</code> },
              { key: 'status', header: 'Status', render: (a: any) => <SevBadge v={a.status === 'open' ? 'critical' : a.status === 'investigating' ? 'medium' : 'clean'} /> },
              { key: 'time', header: 'Time', render: (a: any) => <span style={{ fontSize: 11, color: 'var(--text-3)' }}>{timeAgo(a.created_at)}</span> },
            ]}
          />
        </div>
        {selected && (
          <div className="g-card" style={{ flex: 1, minWidth: 280, padding: 20, position: 'sticky', top: 16, alignSelf: 'flex-start' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 16 }}>
              <div style={{ fontSize: 14, fontWeight: 600 }}>Alert Details</div>
              <ActionButton variant="ghost" style={{ padding: '2px 8px', fontSize: 11 }} onClick={() => setSelected(null)}><X style={{ width: 12, height: 12 }} /></ActionButton>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {[
                { label: 'Type', val: selected.alert_type?.replace(/_/g, ' ') },
                { label: 'Status', val: selected.status },
                { label: 'Pod', val: selected.pod_name },
                { label: 'Container', val: selected.container_name || 'N/A' },
                { label: 'Namespace', val: selected.namespace },
                { label: 'MITRE', val: selected.mitre_technique || 'N/A' },
                { label: 'Source IP', val: selected.source_ip || 'N/A' },
                { label: 'Process', val: selected.process || 'N/A' },
              ].map(row => (
                <div key={row.label}>
                  <div style={{ fontSize: 10, color: 'var(--text-3)', textTransform: 'uppercase' as const, letterSpacing: '0.05em' }}>{row.label}</div>
                  <div style={{ fontSize: 12, fontFamily: 'monospace', color: 'var(--text-1)', wordBreak: 'break-all' as const, marginTop: 2 }}>{row.val}</div>
                </div>
              ))}
              {selected.command && (
                <div>
                  <div style={{ fontSize: 10, color: 'var(--text-3)', textTransform: 'uppercase' as const, marginBottom: 4 }}>Command</div>
                  <code style={{ fontSize: 10, background: 'rgba(0,0,0,0.3)', padding: 8, borderRadius: 4, display: 'block', wordBreak: 'break-all' as const, color: '#ef4444' }}>{selected.command}</code>
                </div>
              )}
              <div style={{ fontSize: 12, color: 'var(--text-2)', lineHeight: 1.5, borderTop: '1px solid var(--border)', paddingTop: 8 }}>{selected.description}</div>
              {canWrite && (
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', paddingTop: 8, borderTop: '1px solid var(--border)' }}>
                  {(['investigating', 'resolved', 'false_positive', 'open'] as const).filter(st => st !== selected.status).map(st => (
                    <ActionButton key={st} variant="ghost" disabled={acting} onClick={() => doTriage(selected.id, st)} style={{ fontSize: 11, padding: '4px 8px', textTransform: 'capitalize' }}>
                      {st === 'open' ? 'Reopen' : st.replace('_', ' ')}
                    </ActionButton>
                  ))}
                </div>
              )}
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                {canManageAgents && (
                  <ActionButton variant="primary" icon={Zap} disabled={acting} onClick={doEscalate} style={{ fontSize: 11, padding: '4px 8px' }}>Create Incident</ActionButton>
                )}
                <ActionButton variant="ghost" icon={Search} onClick={() => window.location.assign(`/log-search?q=${encodeURIComponent(selected.pod_name || selected.source_ip || '')}`)} style={{ fontSize: 11, padding: '4px 8px', color: '#60a5fa' }}>
                  Pivot to SIEM
                </ActionButton>
              </div>
              {rtMsg && <div style={{ fontSize: 11, color: rtMsg.err ? '#f87171' : '#4ade80' }}>{rtMsg.text}</div>}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function RBACTab() {
  const [rbac, setRbac] = useState<any>(null);
  const [secrets, setSecrets] = useState<any>(null);
  const [netpols, setNetpols] = useState<any[]>([]);
  const [admission, setAdmission] = useState<any[]>([]);
  const [sub, setSub] = useState<'rbac' | 'secrets' | 'network' | 'admission'>('rbac');
  useEffect(() => {
    containerSecurityAPI.getRBAC().then(r => setRbac(r.data));
    containerSecurityAPI.getSecrets().then(r => setSecrets(r.data));
    containerSecurityAPI.getNetworkPolicies().then(r => setNetpols(r.data || []));
    containerSecurityAPI.getAdmission().then(r => setAdmission(r.data || []));
  }, []);
  const r = rbac || {}; const sc = secrets || {};
  return (
    <div>
      <div style={{ display: 'flex', gap: 8, marginBottom: 20 }}>
        {(['rbac', 'secrets', 'network', 'admission'] as const).map(s => (
          <ActionButton key={s} variant={sub === s ? 'primary' : 'ghost'} onClick={() => setSub(s)}>
            {s === 'rbac' ? 'RBAC' : s.charAt(0).toUpperCase() + s.slice(1)}
          </ActionButton>
        ))}
      </div>
      {sub === 'rbac' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
            <MetricCard label="Total Findings" value={r.total ?? '—'} color="#ef4444" />
            <MetricCard label="Cluster Roles" value={r.cluster_roles ?? '—'} color="#f97316" />
            <MetricCard label="Bindings" value={r.bindings ?? '—'} color="var(--accent)" />
            <MetricCard label="Excessive Perms" value={r.excessive ?? '—'} color="#f97316" />
            <MetricCard label="Wildcard Perms" value={r.wildcard ?? '—'} color="#ef4444" />
          </div>
          <DataTable<any>
            rows={r.findings || []}
            rowKey={(f: any) => f.id}
            columns={[
              { key: 'kind', header: 'Kind', render: (f: any) => <span style={{ fontFamily: 'monospace', fontSize: 11 }}>{f.kind}</span> },
              { key: 'name', header: 'Name', render: (f: any) => <span style={{ fontFamily: 'monospace', fontSize: 11, fontWeight: 600 }}>{f.name}</span> },
              { key: 'subject', header: 'Subject', render: (f: any) => <span style={{ fontFamily: 'monospace', fontSize: 11 }}>{f.subject}</span> },
              { key: 'namespace', header: 'Namespace', render: (f: any) => <span style={{ fontFamily: 'monospace', fontSize: 11 }}>{f.namespace}</span> },
              { key: 'finding_type', header: 'Finding', render: (f: any) => <span style={{ fontSize: 11 }}>{f.finding_type?.replace(/_/g, ' ')}</span> },
              { key: 'severity', header: 'Severity', render: (f: any) => <SevBadge v={f.severity} /> },
              { key: 'description', header: 'Description', render: (f: any) => <span style={{ fontSize: 11, color: 'var(--text-2)', maxWidth: 280, display: 'block' }}>{f.description}</span> },
            ]}
          />
        </div>
      )}
      {sub === 'secrets' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
          <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
            <MetricCard label="Kubernetes Secrets" value={sc.total_secrets ?? '—'} color="var(--accent)" />
          </div>
          <SectionCard title="Secrets Providers">
            <DataTable<any>
              rows={sc.providers || []}
              rowKey={(p: any) => p.name}
              columns={[
                { key: 'name', header: 'Provider', render: (p: any) => <span style={{ fontWeight: 600 }}>{p.name}</span> },
                { key: 'count', header: 'Count', render: (p: any) => <span>{p.count}</span> },
                { key: 'status', header: 'Status', render: (p: any) => <SevBadge v={p.status === 'active' ? 'clean' : 'medium'} /> },
              ]}
            />
          </SectionCard>
        </div>
      )}
      {sub === 'network' && (
        <DataTable<any>
          rows={netpols}
          rowKey={(np: any) => np.id}
          columns={[
            { key: 'name', header: 'Name', render: (np: any) => <span style={{ fontFamily: 'monospace', fontSize: 11, fontWeight: 600 }}>{np.name}</span> },
            { key: 'namespace', header: 'Namespace', render: (np: any) => <span style={{ fontFamily: 'monospace', fontSize: 11 }}>{np.namespace}</span> },
            { key: 'direction', header: 'Direction', render: (np: any) => <span style={{ fontSize: 11 }}>{np.direction}</span> },
            { key: 'pod_selector', header: 'Pod Selector', render: (np: any) => <code style={{ fontSize: 10, background: 'var(--bg-3)', padding: '1px 5px', borderRadius: 3 }}>{np.pod_selector}</code> },
            { key: 'peer', header: 'Peer', render: (np: any) => <span style={{ fontSize: 11 }}>{np.peer}</span> },
            { key: 'port', header: 'Port', render: (np: any) => <span style={{ fontFamily: 'monospace', fontSize: 11 }}>{np.port}</span> },
            { key: 'status', header: 'Status', render: (np: any) => <SevBadge v={np.status === 'active' ? 'clean' : np.status === 'warn' ? 'medium' : np.status === 'missing' ? 'high' : 'clean'} /> },
          ]}
        />
      )}
      {sub === 'admission' && (
        <DataTable<any>
          rows={admission}
          rowKey={(v: any) => v.id}
          columns={[
            { key: 'workload', header: 'Workload', render: (v: any) => <span style={{ fontFamily: 'monospace', fontSize: 11, fontWeight: 600 }}>{v.workload}</span> },
            { key: 'kind', header: 'Kind', render: (v: any) => <span style={{ fontSize: 11 }}>{v.kind}</span> },
            { key: 'namespace', header: 'Namespace', render: (v: any) => <span style={{ fontFamily: 'monospace', fontSize: 11 }}>{v.namespace}</span> },
            { key: 'violation_type', header: 'Violation', render: (v: any) => <span style={{ fontSize: 11 }}>{v.violation_type?.replace(/_/g, ' ')}</span> },
            { key: 'severity', header: 'Severity', render: (v: any) => <SevBadge v={v.severity} /> },
            { key: 'action', header: 'Action', render: (v: any) => <SevBadge v={v.action === 'denied' ? 'clean' : v.action === 'allowed' ? 'high' : 'medium'} /> },
            { key: 'time', header: 'Time', render: (v: any) => <span style={{ fontSize: 11, color: 'var(--text-3)' }}>{v.created_at ? timeAgo(v.created_at) : '—'}</span> },
          ]}
        />
      )}
    </div>
  );
}

function IntelligenceTab() {
  const { profile } = useUser();
  const canWrite = Boolean(profile && profile.role !== 'viewer');
  const [intel, setIntel] = useState<any>(null);
  const [timeline, setTimeline] = useState<any[]>([]);
  const [aiMode, setAiMode] = useState<'alert' | 'image' | 'ask'>('alert');
  const [aiInput, setAiInput] = useState('');
  const [aiRes, setAiRes] = useState<any>(null);
  const [aiLoading, setAiLoading] = useState(false);
  useEffect(() => {
    containerSecurityAPI.getThreatIntel().then(r => setIntel(r.data));
    containerSecurityAPI.getTimeline().then(r => setTimeline(r.data || []));
  }, []);
  const ti = intel || {};
  const doAI = async () => {
    setAiLoading(true);
    setAiRes(null);
    try {
      const payload: any = { mode: aiMode };
      if (aiMode === 'image') payload.image = aiInput;
      else if (aiMode === 'alert') payload.alert = aiInput;
      else payload.content = aiInput;
      const r = await containerSecurityAPI.analyzeAI(payload);
      setAiRes(r.data);
    } catch (e: any) {
      setAiRes({ error: e?.response?.data?.error || 'AI analysis failed — verify LLM provider in Settings.' });
    } finally {
      setAiLoading(false);
    }
  };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap' }}>
        <SectionCard title="Malicious Images" className="flex-1">
          <div style={{ minWidth: 260 }}>
            {(ti.malicious_images || []).map((img: any) => (
              <div key={img.image + img.tag} style={{ marginBottom: 10, padding: '8px 10px', background: 'var(--bg-3)', borderRadius: 6, border: '1px solid var(--border)' }}>
                <code style={{ fontSize: 11, fontWeight: 600, color: '#ef4444' }}>{img.image}:{img.tag}</code>
                <div style={{ fontSize: 10, color: 'var(--text-3)', marginTop: 2 }}>{img.registry}</div>
              </div>
            ))}
            {(ti.malicious_images || []).length === 0 && <div style={{ fontSize: 11, color: 'var(--text-3)' }}>No images flagged as malware-containing.</div>}
          </div>
        </SectionCard>
        <SectionCard title="K8s Ecosystem CVEs to Watch" className="flex-1">
          <div style={{ minWidth: 260 }}>
            <div style={{ fontSize: 10, color: 'var(--text-3)', marginBottom: 8 }}>General advisory content — not a per-image scan result for this tenant.</div>
            {(ti.recent_cves || []).map((cv: any) => (
              <div key={cv.cve} style={{ marginBottom: 10, display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                <div>
                  <span style={{ fontFamily: 'monospace', fontWeight: 600, color: '#ef4444', fontSize: 13 }}>{cv.cve}</span>
                  <span style={{ fontSize: 11, color: 'var(--text-3)', marginLeft: 8 }}>{cv.type?.replace(/_/g, ' ')}</span>
                  <div style={{ fontSize: 11, color: 'var(--text-2)', marginTop: 2 }}>{cv.affected}</div>
                </div>
                <span style={{ fontWeight: 700, fontSize: 14, color: cv.score >= 9 ? '#ef4444' : cv.score >= 7 ? '#f97316' : '#eab308' }}>{cv.score}</span>
              </div>
            ))}
          </div>
        </SectionCard>
        <SectionCard title="IOC Matches (Blocked Images)" className="flex-1">
          <div style={{ minWidth: 260 }}>
            {(ti.ioc_matches || []).map((ioc: any) => (
              <div key={ioc.value} style={{ marginBottom: 10, padding: '8px 10px', background: 'var(--bg-3)', borderRadius: 6, border: '1px solid var(--border)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <code style={{ fontSize: 11 }}>{ioc.value}</code>
                  <span style={{ fontSize: 11, fontWeight: 700, color: '#ef4444' }}>{ioc.hits} hits</span>
                </div>
                <div style={{ fontSize: 10, color: 'var(--text-3)', marginTop: 2 }}>{ioc.type?.toUpperCase()}</div>
              </div>
            ))}
            {(ti.ioc_matches || []).length === 0 && <div style={{ fontSize: 11, color: 'var(--text-3)' }}>No blocked images yet.</div>}
          </div>
        </SectionCard>
      </div>
      <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap' }}>
        <SectionCard title="AI Security Analysis" className="flex-1">
          <div style={{ minWidth: 320 }}>
            <div style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
              {(['alert', 'image', 'ask'] as const).map(m => (
                <ActionButton key={m} variant={aiMode === m ? 'primary' : 'ghost'} onClick={() => setAiMode(m)} style={{ fontSize: 11, padding: '4px 10px', textTransform: 'capitalize' }}>{m}</ActionButton>
              ))}
            </div>
            <textarea
              className="g-input"
              rows={3}
              style={{ width: '100%', resize: 'vertical' as const, fontFamily: 'monospace', fontSize: 12 }}
              placeholder={aiMode === 'alert' ? 'Paste runtime alert details...' : aiMode === 'image' ? 'Paste image scan results...' : 'Ask a Kubernetes security question...'}
              value={aiInput}
              onChange={e => setAiInput(e.target.value)}
            />
            {canWrite ? (
              <ActionButton variant="primary" style={{ marginTop: 10, width: '100%', justifyContent: 'center' }} onClick={doAI} loading={aiLoading} disabled={!aiInput.trim()}>
                {aiLoading ? 'Analyzing...' : 'Analyze with AI'}
              </ActionButton>
            ) : (
              <div style={{ marginTop: 10, fontSize: 12, color: 'var(--text-3)' }}>Read-only role: AI analysis requires analyst or admin permissions.</div>
            )}
            {aiRes && (
              <div style={{ marginTop: 16, padding: 14, background: 'rgba(0,0,0,0.2)', borderRadius: 8, border: `1px solid ${aiRes.error ? 'rgba(239,68,68,0.4)' : 'var(--border)'}` }}>
                {aiRes.error && <div style={{ fontSize: 12, color: '#f87171', marginBottom: 8 }}>{aiRes.error}</div>}
                {aiRes.verdict && <div style={{ marginBottom: 10 }}><SevBadge v={aiRes.verdict === 'confirmed_threat' ? 'critical' : aiRes.verdict === 'false_positive' ? 'clean' : 'medium'} /></div>}
                {aiRes.risk && <div style={{ marginBottom: 10 }}><SevBadge v={aiRes.risk} /></div>}
                {aiRes.answer && <p style={{ fontSize: 12, color: 'var(--text-1)', lineHeight: 1.6, marginBottom: 12 }}>{aiRes.answer}</p>}
                {aiRes.explanation && <p style={{ fontSize: 12, color: 'var(--text-2)', lineHeight: 1.6, marginBottom: 12 }}>{aiRes.explanation}</p>}
                {aiRes.mitre_techniques && (
                  <div style={{ marginBottom: 10 }}>
                    <div style={{ fontSize: 10, color: 'var(--text-3)', textTransform: 'uppercase' as const, marginBottom: 4 }}>MITRE ATT&CK</div>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                      {aiRes.mitre_techniques.map((t: string) => <code key={t} style={{ fontSize: 10, background: 'var(--bg-3)', padding: '2px 6px', borderRadius: 3 }}>{t}</code>)}
                    </div>
                  </div>
                )}
                {aiRes.recommended_actions && (
                  <div>
                    <div style={{ fontSize: 10, color: 'var(--text-3)', textTransform: 'uppercase' as const, marginBottom: 6 }}>Recommended Actions</div>
                    {aiRes.recommended_actions.map((a: string, i: number) => (
                      <div key={i} style={{ display: 'flex', gap: 8, marginBottom: 6 }}>
                        <span style={{ color: 'var(--accent)', fontWeight: 700 }}>{i + 1}.</span>
                        <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{a}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </SectionCard>
        <SectionCard title="Security Timeline" className="flex-1">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10, maxHeight: 400, overflowY: 'auto', minWidth: 320 }}>
            {timeline.map((ev: any) => (
              <div key={ev.id} style={{ padding: '10px 12px', background: 'var(--thead-bg)', borderRadius: 6, borderLeft: `3px solid ${ev.severity === 'critical' ? '#ef4444' : ev.severity === 'high' ? '#f97316' : ev.severity === 'medium' ? '#eab308' : '#22c55e'}` }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                  <span style={{ fontSize: 12, fontWeight: 600, textTransform: 'capitalize' }}>{ev.event_type?.replace(/_/g, ' ')}</span>
                  <SevBadge v={ev.severity} />
                </div>
                <div style={{ fontSize: 11, color: 'var(--text-2)', marginBottom: 4 }}>{ev.description}</div>
                <div style={{ fontSize: 10, color: 'var(--text-3)' }}>{ev.namespace}/{ev.pod_name} · {timeAgo(ev.created_at)}</div>
              </div>
            ))}
          </div>
        </SectionCard>
      </div>
    </div>
  );
}

function ComplianceTab() {
  const [comp, setComp] = useState<any>(null);
  useEffect(() => { containerSecurityAPI.getCompliance().then(r => setComp(r.data)); }, []);
  const c = comp || {};
  const bySeverity = c.by_severity || {};
  const compEvaluated = Boolean(c.evaluated && c.overall_score !== null && c.overall_score !== undefined);
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
        <MetricCard label="Overall Compliance Score" value={compEvaluated ? `${c.overall_score}%` : '—'} color={!compEvaluated ? undefined : c.overall_score >= 80 ? '#22c55e' : c.overall_score >= 60 ? '#f97316' : '#ef4444'} />
        <MetricCard label="Admission Violations" value={c.total_violations ?? '—'} color={c.total_violations > 0 ? '#f97316' : undefined} />
        <MetricCard label="Denied" value={c.denied ?? '—'} color="#22c55e" />
        <MetricCard label="Allowed" value={c.allowed ?? '—'} color={c.allowed > 0 ? '#ef4444' : undefined} />
      </div>
      <SectionCard title="Violations by Severity">
        <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap' }}>
          {[
            { label: 'Critical', val: bySeverity.critical ?? 0, color: '#ef4444' },
            { label: 'High', val: bySeverity.high ?? 0, color: '#f97316' },
            { label: 'Medium', val: bySeverity.medium ?? 0, color: '#eab308' },
            { label: 'Low', val: bySeverity.low ?? 0, color: '#22c55e' },
          ].map(row => (
            <div key={row.label} style={{ textAlign: 'center' as const, minWidth: 80 }}>
              <div style={{ fontSize: 20, fontWeight: 700, color: row.color }}>{row.val}</div>
              <div style={{ fontSize: 11, color: 'var(--text-3)' }}>{row.label}</div>
            </div>
          ))}
        </div>
      </SectionCard>
      <SectionCard title="Recent Admission Violations">
        <DataTable<any>
          rows={c.recent_violations || []}
          rowKey={(v: any, i: number) => i}
          columns={[
            { key: 'workload', header: 'Workload', render: (v: any) => <span style={{ fontFamily: 'monospace', fontSize: 11, fontWeight: 600 }}>{v.workload}</span> },
            { key: 'kind', header: 'Kind', render: (v: any) => <span style={{ fontSize: 11 }}>{v.kind}</span> },
            { key: 'violation_type', header: 'Violation', render: (v: any) => <span style={{ fontSize: 11 }}>{v.violation_type?.replace(/_/g, ' ')}</span> },
            { key: 'severity', header: 'Severity', render: (v: any) => <SevBadge v={v.severity} /> },
            { key: 'action', header: 'Action', render: (v: any) => <SevBadge v={v.action === 'denied' ? 'clean' : v.action === 'allowed' ? 'high' : 'medium'} /> },
            { key: 'time', header: 'Time', render: (v: any) => <span style={{ fontSize: 11, color: 'var(--text-3)' }}>{v.created_at ? timeAgo(v.created_at) : '—'}</span> },
          ]}
        />
      </SectionCard>
    </div>
  );
}

function AnalyticsTab() {
  const [analytics, setAnalytics] = useState<any>(null);
  useEffect(() => { containerSecurityAPI.getAnalytics().then(r => setAnalytics(r.data)); }, []);
  const a = analytics || {};
  const maxAlerts = useMemo(() => Math.max(1, ...(a.runtime_alert_trend || []).map((p: any) => p.count)), [a.runtime_alert_trend]);
  const maxAlertType = useMemo(() => Math.max(1, ...(a.alert_by_type || []).map((t: any) => t.count)), [a.alert_by_type]);
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
        <MetricCard label="Total Pods" value={a.total_pods ?? '—'} color="var(--accent)" />
        <MetricCard label="Privileged Pods" value={a.privileged_pods ?? '—'} color={a.privileged_pods > 0 ? '#ef4444' : undefined} />
      </div>
      <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap' }}>
        <SectionCard title="Runtime Alerts — 14 Day Trend" className="flex-[2]">
          <div style={{ display: 'flex', alignItems: 'flex-end', gap: 3, height: 80, paddingBottom: 24, minWidth: 320 }}>
            {(a.runtime_alert_trend || []).map((p: any) => (
              <div key={p.date} title={`${p.date}: ${p.count} runtime alert${p.count === 1 ? '' : 's'}`} style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 4, height: '100%', justifyContent: 'flex-end' }}>
                <div style={{ width: '80%', background: p.count > 4 ? '#ef4444' : p.count > 2 ? '#f97316' : 'var(--accent)', borderRadius: 2, height: `${(p.count / maxAlerts) * 56 + 4}px`, minHeight: 4 }} />
                <span style={{ fontSize: 9, color: 'var(--text-3)' }}>{p.date?.slice(5)}</span>
              </div>
            ))}
          </div>
        </SectionCard>
        <SectionCard title="Alerts by Type" className="flex-1">
          <div style={{ minWidth: 260 }}>
            {(a.alert_by_type || []).length === 0 && <div style={{ fontSize: 12, color: 'var(--text-3)' }}>No runtime alerts recorded.</div>}
            {(a.alert_by_type || []).map((t: any) => (
              <div key={t.type} style={{ marginBottom: 10 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                  <span style={{ fontSize: 12, color: 'var(--text-2)', textTransform: 'capitalize' }}>{t.type?.replace(/_/g, ' ')}</span>
                  <span style={{ fontSize: 12, fontWeight: 600 }}>{t.count}</span>
                </div>
                <div style={{ height: 4, background: 'var(--bg-3)', borderRadius: 2 }}>
                  <div style={{ width: `${(t.count / maxAlertType) * 100}%`, height: '100%', background: 'var(--accent)', borderRadius: 2 }} />
                </div>
              </div>
            ))}
          </div>
        </SectionCard>
      </div>
      <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap' }}>
        <SectionCard title="Top Vulnerable Images" className="flex-1">
          <div style={{ minWidth: 300 }}>
            <DataTable<any>
              rows={a.top_vulnerable_images || []}
              rowKey={(img: any, i: number) => i}
              columns={[
                { key: 'image', header: 'Image', render: (img: any) => <span style={{ fontFamily: 'monospace', fontSize: 11 }}>{img.image}</span> },
                { key: 'critical', header: 'Critical', render: (img: any) => <span style={{ color: '#ef4444', fontWeight: 700 }}>{img.cve_critical}</span> },
                { key: 'high', header: 'High', render: (img: any) => <span style={{ color: '#f97316', fontWeight: 700 }}>{img.cve_high}</span> },
                { key: 'risk', header: 'Risk', width: '120px', render: (img: any) => <RiskBar score={img.risk} /> },
              ]}
            />
          </div>
        </SectionCard>
        <SectionCard title="Namespace Risk" className="flex-1">
          <div style={{ minWidth: 300 }}>
            {(a.namespace_risk || []).length === 0 && <div style={{ fontSize: 12, color: 'var(--text-3)' }}>No pods ingested yet.</div>}
            {(a.namespace_risk || []).map((ns: any) => (
              <div key={ns.namespace} style={{ marginBottom: 12 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                  <span style={{ fontFamily: 'monospace', fontSize: 12, fontWeight: 600 }}>{ns.namespace}</span>
                  <span style={{ fontSize: 11, color: 'var(--text-3)' }}>{ns.pods} pods</span>
                </div>
                <RiskBar score={ns.risk} />
              </div>
            ))}
          </div>
        </SectionCard>
      </div>
    </div>
  );
}

function ResponseTab() {
  const { profile } = useUser();
  const canWrite = Boolean(profile && profile.role !== 'viewer');
  const canManageAgents = Boolean(profile && (profile.can_manage_agents || profile.role === 'admin'));
  const [attackPaths, setAttackPaths] = useState<any>(null);
  const [vulns, setVulns] = useState<any[]>([]);
  const [action, setAction] = useState('block_image');
  const [target, setTarget] = useState('');
  const [ns, setNs] = useState('');
  const [msg, setMsg] = useState('');
  const [msgErr, setMsgErr] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [executing, setExecuting] = useState(false);
  const [reportType, setReportType] = useState('executive');
  const [reportResult, setReportResult] = useState<any>(null);
  const [reportLoading, setReportLoading] = useState(false);
  useEffect(() => {
    containerSecurityAPI.getAttackPaths().then(r => setAttackPaths(r.data));
    containerSecurityAPI.getVulnerabilities().then(r => setVulns(r.data || []));
  }, []);
  const ap = attackPaths || {};
  const ACTIONS = [
    { id: 'block_image', label: 'Block Image (IOC)', desc: 'Add image to XCloak IOC blocklist & flag blocked', color: '#a855f7', target: 'image' },
    { id: 'isolate_node_agent', label: 'Isolate Node Agent', desc: 'Queue host isolation approval task for matching enrolled agent', color: '#ef4444', target: 'node' },
    { id: 'create_incident', label: 'Create Incident', desc: 'Open a security incident for container escalation', color: '#3b82f6', target: 'pod' },
  ] as const;
  const activeAction = ACTIONS.find(a => a.id === action) ?? ACTIONS[0];
  const doAction = async () => {
    setExecuting(true);
    try {
      const body: any = { action };
      if (activeAction.target === 'pod') { body.pod_name = target; body.namespace = ns; }
      else if (activeAction.target === 'node') { body.node_name = target; }
      else if (activeAction.target === 'image') { body.image = target; }
      const r = await containerSecurityAPI.respond(body);
      setMsg(r.data?.message || 'Action executed');
      setMsgErr(false);
    } catch (err: any) {
      setMsg(err?.response?.data?.error || 'Action failed');
      setMsgErr(true);
    } finally {
      setExecuting(false);
    }
    setTimeout(() => setMsg(''), 5000);
  };
  const doReport = async () => {
    setReportLoading(true);
    try {
      const r = await containerSecurityAPI.generateReport({ report_type: reportType });
      setReportResult(r.data);
    } catch (e: any) {
      setReportResult({ error: e?.response?.data?.error || 'Report generation failed — verify LLM provider in Settings.' });
    } finally {
      setReportLoading(false);
    }
  };
  const riskPods = ap.risk_pods || [];
  const riskRBAC = ap.risk_rbac || [];
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <SectionCard title="Top Risk Factors">
        <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap' }}>
          <div style={{ flex: 1, minWidth: 280 }}>
            <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--text-3)', textTransform: 'uppercase' as const, marginBottom: 8 }}>Highest-Risk Pods</div>
            {riskPods.length === 0 && <div style={{ fontSize: 12, color: 'var(--text-3)' }}>No privileged/root/host-network pods found.</div>}
            {riskPods.map((p: any) => (
              <div key={p.namespace + p.name} style={{ marginBottom: 8, padding: '8px 10px', background: 'var(--bg-3)', borderRadius: 6, border: '1px solid var(--border)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <code style={{ fontSize: 11, fontWeight: 600 }}>{p.namespace}/{p.name}</code>
                  <RiskBar score={p.risk_score} />
                </div>
                <div style={{ fontSize: 10, color: 'var(--text-3)', marginTop: 2 }}>
                  {[p.is_privileged && 'privileged', p.run_as_root && 'root', p.host_network && 'host network'].filter(Boolean).join(' · ')}
                </div>
              </div>
            ))}
          </div>
          <div style={{ flex: 1, minWidth: 280 }}>
            <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--text-3)', textTransform: 'uppercase' as const, marginBottom: 8 }}>RBAC Excessive Permissions</div>
            {riskRBAC.length === 0 && <div style={{ fontSize: 12, color: 'var(--text-3)' }}>No excessive-permission RBAC findings.</div>}
            {riskRBAC.map((r: any, i: number) => (
              <div key={i} style={{ marginBottom: 8, padding: '8px 10px', background: 'var(--bg-3)', borderRadius: 6, border: '1px solid var(--border)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <code style={{ fontSize: 11, fontWeight: 600 }}>{r.kind}/{r.name}</code>
                  <SevBadge v={r.severity} />
                </div>
                <div style={{ fontSize: 10, color: 'var(--text-3)', marginTop: 2 }}>{r.subject} · {r.finding_type?.replace(/_/g, ' ')}</div>
              </div>
            ))}
          </div>
        </div>
      </SectionCard>
      {vulns.length > 0 && (
        <SectionCard title="Vulnerability Summary">
          <DataTable<any>
            rows={vulns}
            rowKey={(v: any) => v.id}
            columns={[
              { key: 'image', header: 'Image', render: (v: any) => <span style={{ fontFamily: 'monospace', fontSize: 11, fontWeight: 600 }}>{v.image}</span> },
              { key: 'critical', header: 'Critical', render: (v: any) => <span style={{ color: '#ef4444', fontWeight: 700 }}>{v.cve_critical}</span> },
              { key: 'high', header: 'High', render: (v: any) => <span style={{ color: '#f97316', fontWeight: 700 }}>{v.cve_high}</span> },
              { key: 'medium', header: 'Medium', render: (v: any) => <span style={{ color: '#eab308' }}>{v.cve_medium}</span> },
              { key: 'low', header: 'Low', render: (v: any) => <span style={{ color: 'var(--text-3)' }}>{v.cve_low}</span> },
              { key: 'risk', header: 'Risk', width: '120px', render: (v: any) => <RiskBar score={v.risk_score} /> },
            ]}
          />
        </SectionCard>
      )}
      <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap' }}>
        <SectionCard title="Response Actions" className="flex-1">
          <div style={{ minWidth: 340 }}>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, marginBottom: 16 }}>
              {ACTIONS.map(a => (
                <button key={a.id} onClick={() => setAction(a.id)} style={{ textAlign: 'left' as const, padding: '10px 12px', borderRadius: 8, border: `1px solid ${action === a.id ? a.color : 'var(--border)'}`, background: action === a.id ? `${a.color}22` : 'var(--thead-bg)', cursor: 'pointer', transition: 'all 0.2s' }}>
                  <div style={{ fontWeight: 600, fontSize: 12, color: action === a.id ? a.color : 'var(--text-1)' }}>{a.label}</div>
                  <div style={{ fontSize: 10, color: 'var(--text-3)', marginTop: 2 }}>{a.desc}</div>
                </button>
              ))}
            </div>
            {activeAction.target === 'pod' && (
              <>
                <input className="g-input" placeholder="Pod name" value={target} onChange={e => setTarget(e.target.value)} style={{ marginBottom: 8, width: '100%' }} />
                <input className="g-input" placeholder="Namespace" value={ns} onChange={e => setNs(e.target.value)} style={{ marginBottom: 12, width: '100%' }} />
              </>
            )}
            {activeAction.target === 'node' && (
              <input className="g-input" placeholder="Node name" value={target} onChange={e => setTarget(e.target.value)} style={{ marginBottom: 12, width: '100%' }} />
            )}
            {activeAction.target === 'image' && (
              <input className="g-input" placeholder="Image (e.g. docker.io/xmrig/xmrig)" value={target} onChange={e => setTarget(e.target.value)} style={{ marginBottom: 12, width: '100%' }} />
            )}
            {canManageAgents ? (
              <ActionButton
                variant="primary"
                style={{ width: '100%', justifyContent: 'center' }}
                disabled={!target.trim() || executing}
                loading={executing}
                onClick={() => setConfirmOpen(true)}
              >
                Execute: {activeAction.label}
              </ActionButton>
            ) : (
              <div style={{ fontSize: 12, color: 'var(--text-3)', padding: '6px 0' }}>
                Requires agent management permission to execute container response actions.
              </div>
            )}
            <Modal
              open={confirmOpen}
              onClose={() => setConfirmOpen(false)}
              title={`Confirm ${activeAction.label}`}
              subtitle={activeAction.desc}
              footer={
                <>
                  <ActionButton variant="ghost" onClick={() => setConfirmOpen(false)}>Cancel</ActionButton>
                  <ActionButton
                    variant="danger"
                    loading={executing}
                    onClick={async () => {
                      setConfirmOpen(false);
                      await doAction();
                    }}
                  >
                    Confirm Execute
                  </ActionButton>
                </>
              }
            >
              <p style={{ fontSize: 12, color: 'var(--text-2)', lineHeight: 1.6 }}>
                Are you sure you want to run <strong style={{ color: 'var(--text-1)' }}>{activeAction.label}</strong> on{' '}
                <code style={{ fontFamily: 'monospace', color: 'var(--text-1)' }}>{ns ? `${ns}/${target}` : target}</code>? This action can disrupt running workloads.
              </p>
            </Modal>
            <a href="/playbooks" className="g-btn g-btn-ghost" style={{ marginTop: 8, width: '100%', justifyContent: 'center', display: 'flex', alignItems: 'center', gap: 6 }}>
              Run SOAR Playbook
            </a>
            {msg && (
              <div style={{ marginTop: 12, padding: '10px 14px', background: msgErr ? 'rgba(239,68,68,0.1)' : 'rgba(34,197,94,0.1)', border: `1px solid ${msgErr ? 'rgba(239,68,68,0.3)' : 'rgba(34,197,94,0.3)'}`, borderRadius: 6, fontSize: 12, color: msgErr ? '#f87171' : '#4ade80' }}>{msg}</div>
            )}
          </div>
        </SectionCard>
        <SectionCard title="Generate Report" className="flex-1">
          <div style={{ minWidth: 320 }}>
            <select className="g-select" value={reportType} onChange={e => setReportType(e.target.value)} style={{ width: '100%', marginBottom: 12 }}>
              <option value="executive">Executive Summary</option>
              <option value="technical">Technical Deep Dive</option>
              <option value="compliance">Compliance Report</option>
              <option value="incident">Incident Response Report</option>
            </select>
            {canWrite ? (
              <ActionButton variant="primary" style={{ width: '100%', justifyContent: 'center' }} onClick={doReport} loading={reportLoading}>
                {reportLoading ? 'Generating...' : 'Generate with AI'}
              </ActionButton>
            ) : (
              <div style={{ fontSize: 12, color: 'var(--text-3)' }}>Read-only role: report generation requires analyst or admin permissions.</div>
            )}
            {reportResult && (
              <div style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 12 }}>
                {reportResult.error && (
                  <div style={{ padding: '10px 14px', background: 'rgba(239,68,68,0.1)', border: '1px solid rgba(239,68,68,0.3)', borderRadius: 6, fontSize: 12, color: '#f87171' }}>{reportResult.error}</div>
                )}
                <div style={{ fontWeight: 600, fontSize: 14, color: 'var(--accent)' }}>{reportResult.title}</div>
                {reportResult.executive_summary && <p style={{ fontSize: 12, color: 'var(--text-2)', lineHeight: 1.6 }}>{reportResult.executive_summary}</p>}
                {reportResult.key_findings && (
                  <div>
                    <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 6 }}>Key Findings</div>
                    {reportResult.key_findings.map((f: string, i: number) => (
                      <div key={i} style={{ display: 'flex', gap: 8, marginBottom: 6 }}>
                        <span style={{ color: '#ef4444', fontWeight: 700 }}>•</span>
                        <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{f}</span>
                      </div>
                    ))}
                  </div>
                )}
                {reportResult.top_recommendations && (
                  <div>
                    <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 6 }}>Top Recommendations</div>
                    {reportResult.top_recommendations.map((rec: any, i: number) => (
                      <div key={i} style={{ display: 'flex', gap: 8, marginBottom: 8 }}>
                        <span style={{ color: 'var(--accent)', fontWeight: 700 }}>{rec.priority}.</span>
                        <div>
                          <div style={{ fontSize: 12, color: 'var(--text-1)' }}>{rec.action}</div>
                          <div style={{ fontSize: 10, color: 'var(--text-3)', marginTop: 2 }}>Est. effort: {rec.estimated_effort}</div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </SectionCard>
      </div>
    </div>
  );
}

export default function ContainerSecurityPage() {
  const [tab, setTab] = useState<Tab>('overview');
  const loaded = useRef<Record<string, boolean>>({});
  if (!loaded.current[tab]) loaded.current[tab] = true;
  const TAB_LABELS: Record<Tab, string> = {
    overview: 'Overview', inventory: 'Inventory', images: 'Images', runtime: 'Runtime',
    rbac: 'RBAC + Network', intelligence: 'Intelligence',
    compliance: 'Compliance', analytics: 'Analytics', response: 'Attack Paths + Response',
  };
  const visibleTabs: Tab[] = ['overview', 'inventory', 'images', 'runtime', 'rbac', 'intelligence', 'compliance', 'analytics', 'response'];
  return (
    <RootLayout title="Container & Kubernetes Security"
      subtitle="Runtime protection, image scanning, RBAC analysis, and compliance for containerized workloads.">
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div style={{ borderBottom: '1px solid var(--border)', paddingBottom: 4 }}>
        <TabBar
          tabs={visibleTabs.map(t => ({ key: t, label: TAB_LABELS[t], icon: TAB_ICONS[t] }))}
          active={tab}
          onChange={t => setTab(t as Tab)}
        />
      </div>
      <div>
        {loaded.current['overview']      && <div style={{ display: tab === 'overview'      ? 'block' : 'none' }}><OverviewTab /></div>}
        {loaded.current['inventory']     && <div style={{ display: tab === 'inventory'     ? 'block' : 'none' }}><InventoryTab /></div>}
        {loaded.current['images']        && <div style={{ display: tab === 'images'        ? 'block' : 'none' }}><ImagesTab /></div>}
        {loaded.current['runtime']       && <div style={{ display: tab === 'runtime'       ? 'block' : 'none' }}><RuntimeTab /></div>}
        {loaded.current['rbac']          && <div style={{ display: tab === 'rbac'          ? 'block' : 'none' }}><RBACTab /></div>}
        {loaded.current['intelligence']  && <div style={{ display: tab === 'intelligence'  ? 'block' : 'none' }}><IntelligenceTab /></div>}
        {loaded.current['compliance']    && <div style={{ display: tab === 'compliance'    ? 'block' : 'none' }}><ComplianceTab /></div>}
        {loaded.current['analytics']     && <div style={{ display: tab === 'analytics'     ? 'block' : 'none' }}><AnalyticsTab /></div>}
        {loaded.current['response']      && <div style={{ display: tab === 'response'      ? 'block' : 'none' }}><ResponseTab /></div>}
      </div>
    </div>
    </RootLayout>
  );
}
