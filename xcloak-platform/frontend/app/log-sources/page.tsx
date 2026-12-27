'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import { Activity, Code2, Copy, FileText, Plus, RefreshCw, Server, Workflow, X } from 'lucide-react';
import { RootLayout } from '@/components/layout/RootLayout';
import { Modal } from '@/components/design-system';
import { authAPI, logSourcesAPI } from '@/lib/api';
import { formatDate } from '@/lib/utils';

interface LogSource {
  id: number;
  name: string;
  source_type: 'http' | 'syslog';
  ip_address?: string;
  api_key_hint?: string;
  format: string;
  device_type?: string;
  enabled: boolean;
  last_event: string | null;
  api_key?: string;
}

const statuses = {
  online: { label: 'Receiving', color: 'var(--green)' },
  warning: { label: 'Quiet', color: 'var(--yellow)' },
  offline: { label: 'Stale', color: 'var(--red)' },
  waiting: { label: 'No events yet', color: 'var(--text-3)' },
  disabled: { label: 'Disabled', color: 'var(--text-3)' },
  unavailable: { label: 'Unavailable', color: 'var(--text-3)' },
} as const;

type Status = keyof typeof statuses;
type DetailTab = 'Health' | 'Stats' | 'Parser' | 'Recent Logs' | 'Config' | 'Test';
type MainTab = 'Sources' | 'Marketplace' | 'Monitoring' | 'Pipeline';

interface SourceHealth {
  id: number;
  name: string;
  status: Status;
  last_event: string | null;
  events_last_minute: number;
  daily_events: number;
  eps: number;
}

type Monitoring = Record<Status, number> & {
  total: number;
  events_last_minute: number;
  daily_events: number;
  total_eps: number;
  sources: SourceHealth[];
};

interface Preset {
  id: string;
  label: string;
  category: string;
  vendor: string;
  transport: LogSource['source_type'];
  format: string;
}

const generic: Preset = { id: 'generic', label: 'Generic source', category: 'General', vendor: '', transport: 'syslog', format: 'auto' };
const presets: Preset[] = [
  generic,
  { id: 'windows', label: 'Windows', category: 'Operating Systems', vendor: 'Microsoft', transport: 'http', format: 'winevent' },
  { id: 'linux', label: 'Linux / Unix', category: 'Operating Systems', vendor: 'Generic', transport: 'syslog', format: 'syslog' },
  { id: 'macos', label: 'macOS', category: 'Operating Systems', vendor: 'Apple', transport: 'syslog', format: 'syslog' },
  { id: 'freebsd', label: 'FreeBSD / Solaris', category: 'Operating Systems', vendor: 'Generic', transport: 'syslog', format: 'syslog' },
  { id: 'palo_alto', label: 'Palo Alto NGFW', category: 'Network Devices', vendor: 'Palo Alto Networks', transport: 'syslog', format: 'cef' },
  { id: 'fortinet', label: 'FortiGate', category: 'Network Devices', vendor: 'Fortinet', transport: 'syslog', format: 'cef' },
  { id: 'cisco_asa', label: 'Cisco ASA / FTD', category: 'Network Devices', vendor: 'Cisco', transport: 'syslog', format: 'auto' },
  { id: 'checkpoint', label: 'Check Point', category: 'Network Devices', vendor: 'Check Point', transport: 'syslog', format: 'cef' },
  { id: 'pfsense', label: 'pfSense / OPNsense', category: 'Network Devices', vendor: 'Netgate/Deciso', transport: 'syslog', format: 'auto' },
  { id: 'cisco_ios_router', label: 'Cisco IOS Router', category: 'Network Devices', vendor: 'Cisco', transport: 'syslog', format: 'auto' },
  { id: 'juniper_router', label: 'Juniper Router', category: 'Network Devices', vendor: 'Juniper', transport: 'syslog', format: 'auto' },
  { id: 'cisco_switch', label: 'Cisco Switch', category: 'Network Devices', vendor: 'Cisco', transport: 'syslog', format: 'auto' },
  { id: 'f5', label: 'F5 BIG-IP', category: 'Network Devices', vendor: 'F5 Networks', transport: 'syslog', format: 'auto' },
  { id: 'openvpn', label: 'OpenVPN', category: 'Network Devices', vendor: 'OpenVPN Inc.', transport: 'syslog', format: 'auto' },
  { id: 'snort_suricata', label: 'Snort / Suricata', category: 'Network Devices', vendor: 'Cisco/OISF', transport: 'syslog', format: 'json' },
  { id: 'zeek', label: 'Zeek (Bro)', category: 'Network Devices', vendor: 'Zeek Project', transport: 'syslog', format: 'json' },
  { id: 'squid', label: 'Squid Proxy', category: 'Network Devices', vendor: 'Squid Project', transport: 'syslog', format: 'auto' },
  { id: 'crowdstrike', label: 'CrowdStrike Falcon', category: 'Security Products', vendor: 'CrowdStrike', transport: 'http', format: 'json' },
  { id: 'sentinelone', label: 'SentinelOne', category: 'Security Products', vendor: 'SentinelOne', transport: 'http', format: 'json' },
  { id: 'defender', label: 'Microsoft Defender', category: 'Security Products', vendor: 'Microsoft', transport: 'http', format: 'json' },
  { id: 'nessus', label: 'Tenable / Nessus', category: 'Security Products', vendor: 'Tenable', transport: 'http', format: 'json' },
  { id: 'misp', label: 'MISP', category: 'Security Products', vendor: 'MISP Project', transport: 'http', format: 'json' },
  { id: 'canary', label: 'Thinkst Canary', category: 'Security Products', vendor: 'Thinkst', transport: 'http', format: 'json' },
  { id: 'aws', label: 'AWS CloudTrail', category: 'Cloud Platforms', vendor: 'Amazon', transport: 'http', format: 'json' },
  { id: 'azure', label: 'Azure Monitor', category: 'Cloud Platforms', vendor: 'Microsoft', transport: 'http', format: 'json' },
  { id: 'gcp', label: 'GCP Cloud Logging', category: 'Cloud Platforms', vendor: 'Google', transport: 'http', format: 'json' },
  { id: 'oracle_cloud', label: 'Oracle Cloud', category: 'Cloud Platforms', vendor: 'Oracle', transport: 'http', format: 'json' },
  { id: 'digitalocean', label: 'DigitalOcean', category: 'Cloud Platforms', vendor: 'DigitalOcean', transport: 'http', format: 'json' },
  { id: 'o365', label: 'Microsoft 365', category: 'SaaS', vendor: 'Microsoft', transport: 'http', format: 'json' },
  { id: 'google_workspace', label: 'Google Workspace', category: 'SaaS', vendor: 'Google', transport: 'http', format: 'json' },
  { id: 'okta', label: 'Okta', category: 'SaaS', vendor: 'Okta', transport: 'http', format: 'json' },
  { id: 'slack', label: 'Slack', category: 'SaaS', vendor: 'Salesforce', transport: 'http', format: 'json' },
  { id: 'github', label: 'GitHub', category: 'SaaS', vendor: 'GitHub (Microsoft)', transport: 'http', format: 'json' },
  { id: 'gitlab', label: 'GitLab', category: 'SaaS', vendor: 'GitLab Inc.', transport: 'http', format: 'json' },
  { id: 'jira', label: 'Jira', category: 'SaaS', vendor: 'Atlassian', transport: 'http', format: 'json' },
  { id: 'zoom', label: 'Zoom', category: 'SaaS', vendor: 'Zoom Communications', transport: 'http', format: 'json' },
  { id: 'kubernetes', label: 'Kubernetes', category: 'Containers', vendor: 'CNCF', transport: 'syslog', format: 'json' },
  { id: 'docker', label: 'Docker', category: 'Containers', vendor: 'Docker Inc.', transport: 'syslog', format: 'json' },
  { id: 'openshift', label: 'OpenShift', category: 'Containers', vendor: 'Red Hat', transport: 'syslog', format: 'json' },
  { id: 'rancher', label: 'Rancher', category: 'Containers', vendor: 'SUSE', transport: 'syslog', format: 'json' },
  { id: 'nginx', label: 'Nginx', category: 'Applications', vendor: 'F5 / Nginx Inc.', transport: 'syslog', format: 'auto' },
  { id: 'apache', label: 'Apache httpd', category: 'Applications', vendor: 'Apache Foundation', transport: 'syslog', format: 'auto' },
  { id: 'iis', label: 'IIS', category: 'Applications', vendor: 'Microsoft', transport: 'http', format: 'json' },
  { id: 'redis', label: 'Redis', category: 'Applications', vendor: 'Redis Inc.', transport: 'syslog', format: 'auto' },
  { id: 'kafka', label: 'Apache Kafka', category: 'Applications', vendor: 'Apache Foundation', transport: 'syslog', format: 'json' },
  { id: 'rabbitmq', label: 'RabbitMQ', category: 'Applications', vendor: 'Broadcom / VMware', transport: 'syslog', format: 'auto' },
  { id: 'postgresql', label: 'PostgreSQL', category: 'Databases', vendor: 'PostgreSQL Global Dev Group', transport: 'syslog', format: 'auto' },
  { id: 'mysql', label: 'MySQL / MariaDB', category: 'Databases', vendor: 'Oracle / MariaDB Corp', transport: 'syslog', format: 'auto' },
  { id: 'mongodb', label: 'MongoDB', category: 'Databases', vendor: 'MongoDB Inc.', transport: 'syslog', format: 'json' },
  { id: 'mssql', label: 'SQL Server', category: 'Databases', vendor: 'Microsoft', transport: 'http', format: 'json' },
  { id: 'elasticsearch', label: 'Elasticsearch', category: 'Databases', vendor: 'Elastic', transport: 'syslog', format: 'json' },
  { id: 'dns', label: 'DNS Server', category: 'Infrastructure', vendor: 'ISC / Microsoft', transport: 'syslog', format: 'auto' },
  { id: 'dhcp', label: 'DHCP Server', category: 'Infrastructure', vendor: 'ISC / Microsoft', transport: 'syslog', format: 'auto' },
  { id: 'active_directory', label: 'Active Directory', category: 'Infrastructure', vendor: 'Microsoft', transport: 'http', format: 'winevent' },
  { id: 'vmware', label: 'VMware ESXi', category: 'Infrastructure', vendor: 'Broadcom / VMware', transport: 'syslog', format: 'auto' },
  { id: 'proxmox', label: 'Proxmox VE', category: 'Infrastructure', vendor: 'Proxmox Server Solutions', transport: 'syslog', format: 'auto' },
  { id: 'radius', label: 'RADIUS / NPS', category: 'Infrastructure', vendor: 'Various', transport: 'syslog', format: 'auto' },
];
const categories = [...new Set(presets.map(preset => preset.category))];
const bulkActions = { enable: 'Enabled', disable: 'Disabled', delete: 'Deleted' } as const;
const detailTabs: DetailTab[] = ['Health', 'Stats', 'Parser', 'Recent Logs', 'Config', 'Test'];
const mainTabs = [
  { label: 'Sources', icon: Server }, { label: 'Marketplace', icon: Plus },
  { label: 'Monitoring', icon: Activity }, { label: 'Pipeline', icon: Workflow },
] as const;
const loadingText = 'Loading…';

function errorMessage(error: unknown, fallback: string) {
  const value = (error as { response?: { data?: { error?: unknown } } })?.response?.data?.error;
  return typeof value === 'string' ? value : fallback;
}

function StatusBadge({ status }: { status: Status }) {
  const entry = statuses[status] ?? statuses.unavailable;
  return <span className="whitespace-nowrap text-xs font-medium" style={{ color: entry.color }}>{entry.label}</span>;
}

function ReceiptTime({ value }: { value?: string | null }) {
  return value ? <time dateTime={value} title={value}>{formatDate(value)}</time> : <span>Never</span>;
}

function CodeBlock({ text, copyLabel }: { text: string; copyLabel: string }) {
  const [feedback, setFeedback] = useState('');
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setFeedback('Copied');
    } catch {
      setFeedback('Select the text to copy it.');
    }
  }
  return <div className="space-y-2">
    <pre className="rounded-lg bg-[var(--bg-0)] p-3 text-xs whitespace-pre-wrap break-all">{text}</pre>
    <div className="flex items-center gap-2">
      <button className="g-btn g-btn-ghost text-xs" onClick={copy}><Copy className="h-3 w-3" />{copyLabel}</button>
      <span role="status" className="text-xs">{feedback}</span>
    </div>
  </div>;
}

function ReceiverInstructions({ transport, origin }: { transport: LogSource['source_type']; origin: string }) {
  if (transport === 'http') {
    return <div className="space-y-2">
      <CodeBlock copyLabel="Copy HTTP example" text={`POST ${origin}/api/ingest\nX-Api-Key: <source-key>\nContent-Type: application/json\n\n{"message":"receipt check"}`} />
      <p>Send a JSON object, an array of objects, NDJSON, or one plain-text event per line. Each request can contain up to 5,000 events and 10 MiB.</p>
    </div>;
  }
  return <div className="space-y-2">
    <p>Forward to the published syslog receiver port using UDP or newline-delimited TCP. The backend listens on port 514 by default. Check your deployment for the host port and listener addresses.</p>
    <p>Register the sender IP the receiver sees. Leave the IP empty only for a wildcard on a trusted network. Ambiguous routes reject incoming messages.</p>
  </div>;
}

function Dialog({ title, children, onClose }: { title: string; children: ReactNode; onClose?: () => void }) {
  return <div className="g-modal-backdrop">
    <section role="dialog" aria-modal="true" aria-label={title} className="g-modal max-h-[90vh] overflow-y-auto" style={{ maxWidth: 620 }}>
      <header className="flex items-center justify-between border-b border-[var(--border)] p-4">
        <h2 className="font-semibold">{title}</h2>
        {onClose && <button aria-label="Close dialog" className="g-btn g-btn-ghost" onClick={onClose}><X className="h-4 w-4" /></button>}
      </header>
      {children}
    </section>
  </div>;
}

function SourceSetup({ preset, origin, onClose, onCreated }: {
  preset: Preset; origin: string; onClose: () => void; onCreated: (id: number) => void;
}) {
  const [transport, setTransport] = useState(preset.transport);
  const [name, setName] = useState(preset === generic ? '' : preset.label);
  const [format, setFormat] = useState(preset.format);
  const [ip, setIP] = useState('');
  const [secret, setSecret] = useState('');
  const [createdID, setCreatedID] = useState(0);
  const [showKey, setShowKey] = useState(false);
  const [copyStatus, setCopyStatus] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function create(event: FormEvent) {
    event.preventDefault();
    setError('');
    setBusy(true);
    try {
      const { data }: { data: LogSource } = await logSourcesAPI.create({
        name, source_type: transport, ip_address: transport === 'syslog' ? ip : '', format, device_type: preset.id,
      });
      if (data.api_key) {
        setSecret(data.api_key);
        setCreatedID(data.id);
      } else {
        onCreated(data.id);
      }
    } catch (error) {
      setError(errorMessage(error, 'Could not create the source.'));
    } finally {
      setBusy(false);
    }
  }

  if (secret) {
    return <Dialog title="Save your source key">
      <div className="space-y-3 p-4 text-sm">
        <p>Store the key securely before closing this dialog. Xcloak displays it once.</p>
        <code aria-label="Source key" className="block break-all rounded-lg bg-[var(--bg-0)] p-3">{showKey ? secret : '•'.repeat(32)}</code>
        <div className="flex items-center gap-2">
          <button className="g-btn g-btn-ghost" onClick={() => setShowKey(!showKey)}>{showKey ? 'Hide key' : 'Show key'}</button>
          <button className="g-btn g-btn-ghost" onClick={async () => {
            try {
              await navigator.clipboard.writeText(secret);
              setCopyStatus('Key copied');
            } catch {
              setCopyStatus('Show the key to copy it manually.');
            }
          }}>Copy key</button>
          <span role="status">{copyStatus}</span>
        </div>
        <ReceiverInstructions transport="http" origin={origin} />
        <button className="g-btn g-btn-primary" onClick={() => onCreated(createdID)}>I saved the key</button>
      </div>
    </Dialog>;
  }

  return <Dialog title={preset === generic ? 'Add Log Source' : `Add ${preset.label}`} onClose={busy ? undefined : onClose}>
    <div className="space-y-4 p-4 text-sm">
      <form onSubmit={create} className="space-y-3">
        <label className="block">Source name<input id="log-source-create-name" name="name" className="g-input mt-1 w-full" value={name} onChange={e => setName(e.target.value)} maxLength={100} required /></label>
        <label className="block">Transport
          <select id="log-source-create-transport" name="transport" className="g-select mt-1 w-full" value={transport} onChange={e => setTransport(e.target.value as LogSource['source_type'])}>
            <option value="syslog">Syslog</option><option value="http">HTTP push</option>
          </select>
        </label>
        {transport === 'syslog' && <label className="block">Sender IP<input id="log-source-create-ip" name="ipAddress" className="g-input mt-1 w-full" value={ip} onChange={e => setIP(e.target.value)} placeholder="192.0.2.10" maxLength={45} /></label>}
        <label className="block">Expected format<input id="log-source-create-format" name="format" className="g-input mt-1 w-full" value={format} onChange={e => setFormat(e.target.value)} maxLength={30} required /></label>
        {error && <p role="alert" className="text-[var(--red)]">{error}</p>}
        <button className="g-btn g-btn-primary" type="submit" disabled={busy}>{busy ? 'Creating…' : 'Create source'}</button>
      </form>
      <ReceiverInstructions transport={transport} origin={origin} />
    </div>
  </Dialog>;
}

interface Entry {
  id: number;
  log_source: string;
  log_message: string;
  collected_at: string;
  format: string;
  truncated: boolean;
}

interface DetailData {
  Stats: Pick<SourceHealth, 'status' | 'eps' | 'daily_events' | 'events_last_minute'>;
  Parser: { configured_format: string; formats: Record<string, number>; sample_count: number };
  'Recent Logs': { logs: Entry[]; raw_visible?: boolean };
}

const detailRequests = {
  Stats: logSourcesAPI.getStats,
  Parser: logSourcesAPI.getParser,
  'Recent Logs': logSourcesAPI.getRecentLogs,
};

function StatValues({ data }: { data: DetailData['Stats'] }) {
  if (data.status === 'unavailable') return <p>Receipt data is unavailable for this source.</p>;
  return <dl className="grid grid-cols-2 gap-3 lg:grid-cols-3">
    {[
      ['Last minute', data.events_last_minute.toLocaleString()],
      ['Last 24 hours', data.daily_events.toLocaleString()],
      ['Events per second', data.eps.toFixed(3)],
    ].map(([label, value]) => <div key={label} className="g-card p-3">
      <dt className="text-[var(--text-3)]">{label}</dt><dd className="mt-1 font-mono text-lg">{value}</dd>
    </div>)}
  </dl>;
}

function SourceConfig({ src, origin, canManage, onChanged }: {
  src: LogSource; origin: string; canManage: boolean; onChanged: () => Promise<void>;
}) {
  const [name, setName] = useState(src.name);
  const [deviceType, setDeviceType] = useState(src.device_type ?? '');
  const [format, setFormat] = useState(src.format);
  const [enabled, setEnabled] = useState(src.enabled);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [saved, setSaved] = useState(false);

  async function save(event: FormEvent) {
    event.preventDefault();
    setSaving(true);
    setError('');
    setSaved(false);
    try {
      await logSourcesAPI.update(src.id, { name, device_type: deviceType, format, enabled });
      setName(name.trim());
      setDeviceType(deviceType.trim());
      setFormat(format.trim());
      await onChanged();
      setSaved(true);
    } catch (error) {
      setError(errorMessage(error, 'Could not save the configuration.'));
    } finally {
      setSaving(false);
    }
  }

  return <div className="space-y-4">
    <p>{src.source_type === 'http' ? `HTTP push · Key ${src.api_key_hint || 'unavailable'}` : `Syslog · ${src.ip_address || 'Any sender IP'}`}</p>
    {canManage ? <form className="space-y-3" onSubmit={save}>
      <label className="block">Source name<input id="log-source-edit-name" name="name" className="g-input mt-1 w-full" value={name} maxLength={100} required onChange={e => setName(e.target.value)} /></label>
      <label className="block">Device type<input id="log-source-edit-device-type" name="deviceType" className="g-input mt-1 w-full" value={deviceType} maxLength={100} onChange={e => setDeviceType(e.target.value)} /></label>
      <label className="block">Expected format<input id="log-source-edit-format" name="format" className="g-input mt-1 w-full" value={format} maxLength={30} required onChange={e => setFormat(e.target.value)} /></label>
      <label className="flex items-center gap-2"><input id="log-source-edit-enabled" name="enabled" type="checkbox" checked={enabled} onChange={e => setEnabled(e.target.checked)} />Receive logs</label>
      {error && <p role="alert" className="text-[var(--red)]">{error}</p>}
      <div className="flex items-center gap-3"><button className="g-btn g-btn-primary" type="submit" disabled={saving}>{saving ? 'Saving…' : 'Save configuration'}</button>
        {saved && <span role="status">Configuration saved</span>}
      </div>
    </form> : <dl className="space-y-1">
      <div><dt className="inline text-[var(--text-3)]">Device type </dt><dd className="inline">{src.device_type || 'Unspecified'}</dd></div>
      <div><dt className="inline text-[var(--text-3)]">Expected format </dt><dd className="inline">{src.format}</dd></div>
      <div><dt className="inline text-[var(--text-3)]">Receive logs </dt><dd className="inline">{src.enabled ? 'Enabled' : 'Disabled'}</dd></div>
    </dl>}
    <ReceiverInstructions transport={src.source_type} origin={origin} />
  </div>;
}

function SourceDetail({ src, health, origin, canManage, revision, onClose, onChanged, onDelete }: {
  src: LogSource; health?: SourceHealth; origin: string; canManage: boolean; revision: number;
  onClose: () => void; onChanged: () => Promise<void>; onDelete: () => void;
}) {
  const [tab, setTab] = useState<DetailTab>('Health');
  const [response, setResponse] = useState<{ tab: DetailTab; revision: number; data?: unknown; error?: string }>();
  const [check, setCheck] = useState<{ status: Status; message: string; last_event: string | null; events_last_minute: number }>();
  const [checking, setChecking] = useState(false);
  const [checkError, setCheckError] = useState('');
  useEffect(() => {
    if (tab !== 'Stats' && tab !== 'Parser' && tab !== 'Recent Logs') return;
    let active = true;
    detailRequests[tab](src.id).then(({ data }) => {
      if (active) setResponse({ tab, revision, data });
    }).catch(error => {
      if (active) setResponse({ tab, revision, error: errorMessage(error, 'Could not load this section.') });
    });
    return () => { active = false; };
  }, [tab, src.id, revision]);

  async function checkReceipts() {
    setChecking(true);
    setCheck(undefined);
    setCheckError('');
    try {
      const { data } = await logSourcesAPI.test(src.id);
      setCheck(data);
    } catch (err) {
      setCheckError(errorMessage(err, 'Could not verify receipts.'));
    } finally {
      setChecking(false);
    }
  }

  const current = response?.tab === tab && response.revision === revision ? response : undefined;
  let content: ReactNode;
  switch (tab) {
    case 'Health':
      content = <>
        <div className="flex items-center gap-3"><span className="font-semibold">Ingestion</span><StatusBadge status={health?.status ?? 'unavailable'} /></div>
        <p>Last event <ReceiptTime value={health?.last_event ?? src.last_event} /></p>
        <p className="text-[var(--text-3)]">Receiving means an event arrived within five minutes. Quiet covers five to sixty minutes. Stale starts at one hour.</p>
      </>;
      break;
    case 'Config':
      content = <SourceConfig src={src} origin={origin} canManage={canManage} onChanged={onChanged} />;
      break;
    case 'Test':
      content = <>
        <p>Send a log from the configured sender and then check the receiver’s stored receipts.</p>
        <button className="g-btn g-btn-primary" disabled={checking} onClick={checkReceipts}>{checking ? 'Checking…' : 'Check receipts'}</button>
        {checkError && <p role="alert" className="text-[var(--red)]">{checkError}</p>}
        {check && <div role="status" className="g-card space-y-2 p-3">
          <StatusBadge status={check.status} /><p>{check.message}</p>
          <p>Last event <ReceiptTime value={check.last_event} /></p>
          <p>{check.status !== 'unavailable' && `${check.events_last_minute.toLocaleString()} events in the last minute`}</p>
        </div>}
      </>;
      break;
    default:
      if (!current) content = <p role="status">{loadingText}</p>;
      else if (current.error) content = <p role="alert" className="text-[var(--red)]">{current.error}</p>;
      else if (tab === 'Stats') content = <StatValues data={current.data as DetailData['Stats']} />;
      else if (tab === 'Parser') {
        const data = current.data as DetailData['Parser'];
        content = <>
          <p>Expected format <strong>{data.configured_format}</strong></p>
          <p>The parser selects a format from each message. The expected format is a configuration label.</p>
          <h3 className="font-semibold">Formats in the latest {data.sample_count} receipts</h3>
          {data.sample_count === 0 ? <p>No events to inspect.</p> :
            <ul className="space-y-2">{Object.entries(data.formats).map(([format, count]) => <li key={format} className="flex justify-between gap-3"><span>{format}</span><span>{count}</span></li>)}</ul>}
        </>;
      } else {
        const { logs, raw_visible } = current.data as DetailData['Recent Logs'];
        content = logs.length === 0 ? <p>No events to display.</p> : <>
          {raw_visible === false && <p>Viewer access includes receipt time and format. Raw messages require analyst access.</p>}
          <ol className="space-y-3">
            {logs.map(log => <li key={`${log.id}-${log.collected_at}`} className="g-card space-y-1 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-[var(--text-3)]"><ReceiptTime value={log.collected_at} /><span>{log.format || 'Unrecorded format'} · {log.log_source}</span></div>
              {raw_visible !== false && <pre className="whitespace-pre-wrap break-all text-xs">{log.log_message}{log.truncated ? '…' : ''}</pre>}
            </li>)}
          </ol>
        </>;
      }
  }

  return <section aria-label="Source details" className="g-card min-w-0 space-y-4 p-4">
    <header className="flex items-start justify-between gap-2">
      <div className="min-w-0"><h2 className="break-words text-base font-semibold">{src.name}</h2><p className="text-xs text-[var(--text-3)]">Source #{src.id}</p></div>
      <div className="flex flex-wrap gap-2">
        {canManage && <button className="g-btn g-btn-ghost text-xs text-[var(--red)]" onClick={onDelete}>Delete source</button>}
        <button className="g-btn g-btn-ghost" aria-label="Close source details" onClick={onClose}><X className="h-4 w-4" /></button>
      </div>
    </header>
    <div className="xc-tabs">
      {detailTabs.map(item => <button className={`xc-tab ${tab === item ? 'xc-tab-active' : ''}`} aria-pressed={tab === item} key={item} onClick={() => setTab(item)}>{item}</button>)}
    </div>
    <div className="space-y-3 text-sm">{content}</div>
  </section>;
}

function Marketplace({ canManage, onSelect }: { canManage: boolean; onSelect: (preset: Preset) => void }) {
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState('');
  const search = query.trim().toLowerCase();
  const matches = presets.filter(preset =>
    (!category || preset.category === category) &&
    [preset.label, preset.vendor, preset.id].some(value => value.toLowerCase().includes(search)),
  );
  return <section className="space-y-4" aria-label="Source templates">
    <p>Use a template to prefill a source. Configure the device or forwarding service to push logs over the selected transport.</p>
    <div className="xc-toolbar">
      <input id="log-source-template-search" name="templateQuery" className="g-input w-full sm:w-64" aria-label="Search templates" placeholder="Search templates" value={query} onChange={e => setQuery(e.target.value)} />
      <select id="log-source-template-category" name="templateCategory" className="g-select" aria-label="Template category" value={category} onChange={e => setCategory(e.target.value)}>
        <option value="">All categories</option>
        {categories.map(value => <option key={value}>{value}</option>)}
      </select>
    </div>
    {matches.length === 0 ? <p>No templates match your filters.</p> :
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {matches.map(preset => <article key={preset.id} className="g-card space-y-2 p-4">
          <h2 className="font-semibold">{preset.label}</h2>
          <p className="text-xs text-[var(--text-3)]">{preset.vendor || preset.category} · {preset.transport === 'http' ? 'HTTP push' : 'Syslog'}</p>
          {canManage && <button className="g-btn g-btn-ghost text-xs" aria-label={`Use ${preset.label} template`} onClick={() => onSelect(preset)}>Use template</button>}
        </article>)}
      </div>}
  </section>;
}

function MonitoringView({ monitoring, canManage, onOpen }: { monitoring: Monitoring; canManage: boolean; onOpen: (id: number) => void }) {
  const [insights, setInsights] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  async function analyze() {
    setLoading(true);
    setError('');
    setInsights([]);
    try {
      const { data } = await logSourcesAPI.aiInsights();
      setInsights(data.insights);
    } catch (err) {
      setError(errorMessage(err, 'Could not generate source insights.'));
    } finally {
      setLoading(false);
    }
  }

  return <section className="space-y-4" aria-label="Log source monitoring">
    <StatValues data={{ status: 'online', eps: monitoring.total_eps, daily_events: monitoring.daily_events, events_last_minute: monitoring.events_last_minute }} />
    <p className="text-xs text-[var(--text-3)]">Totals cover configured sources. The per-second rate is averaged over one minute.</p>
    <dl className="grid grid-cols-2 gap-2 md:grid-cols-3 lg:grid-cols-6">
      {(Object.keys(statuses) as Status[]).map(status => <div className="g-card p-3" key={status}>
        <dt><StatusBadge status={status} /></dt><dd className="mt-1 font-mono text-lg">{monitoring[status]}</dd>
      </div>)}
    </dl>
    <div className="xc-list">
      {monitoring.sources.map(src => <div className="xc-list-row flex flex-wrap items-center justify-between gap-3" key={src.id}>
        <button className="g-btn g-btn-ghost text-xs" onClick={() => onOpen(src.id)}>{src.name}</button>
        <StatusBadge status={src.status} />
        <span className="text-xs"><ReceiptTime value={src.last_event} /></span>
      </div>)}
    </div>
    {canManage && <div className="g-card space-y-3 p-4">
      <button className="g-btn g-btn-ghost" onClick={analyze} disabled={loading}>{loading ? 'Generating…' : 'AI Source Insights'}</button>
      <p className="text-xs text-[var(--text-3)]">Send source IDs and receipt counts to the configured AI service.</p>
      {error && <p role="alert" className="text-[var(--red)]">{error}</p>}
      {insights.length > 0 && <ul className="list-disc space-y-2 pl-4 text-sm">{insights.map((insight, index) => <li key={index}>{insight}</li>)}</ul>}
    </div>}
  </section>;
}

type Listener = { status: 'listening' | 'starting' | 'unavailable'; port: number };
type ReceiverStatus = { syslog_udp: Listener; syslog_tcp: Listener };

function Pipeline({ origin, revision }: { origin: string; revision: number }) {
  const [receiver, setReceiver] = useState<ReceiverStatus>();
  const [error, setError] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    setReceiver(undefined);
    setError('');
    logSourcesAPI.getReceiver(controller.signal).then(({ data }) => {
      if (controller.signal.aborted) return;
      if (data?.syslog_udp && data?.syslog_tcp) setReceiver(data);
      else setError('Receiver status is unavailable.');
    }).catch(() => {
      if (!controller.signal.aborted) setError('Receiver status is unavailable.');
    });
    return () => controller.abort();
  }, [revision]);

  return <section className="space-y-4" aria-label="Ingestion pipeline">
    <ol className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      {[
        { name: 'Receive', Icon: Server, detail: 'Match a syslog sender IP or authenticate an HTTP source key.' },
        { name: 'Normalize', Icon: Code2, detail: 'Identify formats from messages and extract structured fields.' },
        { name: 'Store', Icon: FileText, detail: 'Commit events and record receipt counts in PostgreSQL.' },
        { name: 'Detect', Icon: Activity, detail: 'Evaluate the stored batch with the configured detection rules.' },
      ].map(({ name, Icon, detail }) => <li key={name} className="g-card space-y-2 p-4">
        <Icon className="h-4 w-4 text-[var(--accent)]" /><h2 className="font-semibold">{name}</h2><p className="text-xs">{detail}</p>
      </li>)}
    </ol>
    <div className="grid gap-3 md:grid-cols-2">
      <div className="g-card space-y-3 p-4 text-sm"><h2 className="font-semibold">HTTP push</h2><ReceiverInstructions transport="http" origin={origin} /></div>
      <div className="g-card space-y-3 p-4 text-sm">
        <h2 className="font-semibold">Syslog (UDP / TCP)</h2>
        {error ? <p role="alert">{error}</p> : !receiver ? <p role="status">Checking listener status…</p> : (
          <dl className="space-y-1" aria-label="Syslog listener status">
            {([['UDP', receiver.syslog_udp], ['TCP', receiver.syslog_tcp]] as const).map(([protocol, listener]) => (
              <div key={protocol} className="flex items-center gap-2">
                <dt className="font-medium">{protocol}</dt>
                <dd>{listener.status === 'listening' ? `Listening on backend port ${listener.port}` : listener.status === 'starting' ? 'Starting' : 'Unavailable'}</dd>
              </div>
            ))}
          </dl>
        )}
        <ReceiverInstructions transport="syslog" origin={origin} />
      </div>
    </div>
  </section>;
}

export default function LogSourcesPage() {
  const [sources, setSources] = useState<LogSource[]>([]);
  const [monitoring, setMonitoring] = useState<Monitoring | null>(null);
  const [canManage, setCanManage] = useState(false);
  const [tab, setTab] = useState<MainTab>('Sources');
  const [selectedID, setSelectedID] = useState<number>();
  const [selection, setSelection] = useState<number[]>([]);
  const [confirmDelete, setConfirmDelete] = useState<{ ids: number[]; single?: LogSource } | null>(null);
  const [preset, setPreset] = useState<Preset>();
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState('');
  const [status, setStatus] = useState('');
  const [origin, setOrigin] = useState('<receiver-origin>');
  const [loading, setLoading] = useState(true);
  const [listError, setListError] = useState('');
  const [monitoringError, setMonitoringError] = useState('');
  const [notice, setNotice] = useState('');
  const [actionError, setActionError] = useState('');
  const [mutating, setMutating] = useState(false);
  const [revision, setRevision] = useState(0);
  const request = useRef(0);

  const refresh = useCallback(async () => {
    const id = ++request.current;
    setLoading(true);
    const [list, metrics] = await Promise.allSettled([logSourcesAPI.getAll(), logSourcesAPI.getMonitoring()]);
    if (id !== request.current) return;
    if (list.status === 'fulfilled') {
      const rows = list.value.data as LogSource[];
      const ids = new Set(rows.map(row => row.id));
      setSources(rows);
      setSelection(previous => previous.filter(src => ids.has(src)));
      setListError('');
    } else {
      setListError(errorMessage(list.reason, 'Could not load log sources.'));
    }
    if (metrics.status === 'fulfilled') {
      setMonitoring(metrics.value.data);
      setMonitoringError('');
    } else {
      setMonitoring(null);
      setMonitoringError(errorMessage(metrics.reason, 'Could not load source monitoring.'));
    }
    setRevision(value => value + 1);
    setLoading(false);
  }, []);

  useEffect(() => {
    let active = true;
    setOrigin(window.location.origin);
    void refresh();
    authAPI.getProfile().then(({ data }) => {
      if (active) setCanManage(data.can_manage_agents === true);
    }).catch(() => { if (active) setCanManage(false); });
    return () => { active = false; };
  }, [refresh]);

  const health = new Map(monitoring?.sources.map(src => [src.id, src]));
  const selected = listError ? undefined : sources.find(source => source.id === selectedID);
  const search = query.trim().toLowerCase();
  const templateIDs = new Set(presets.filter(item => item.category === category).map(item => item.id));
  const matches = sources.filter(src =>
    (!status || (health.get(src.id)?.status ?? 'unavailable') === status) &&
    (!category || templateIDs.has(src.device_type ?? '')) &&
    [src.name, src.device_type, src.ip_address].some(value => value?.toLowerCase().includes(search)),
  );

  const presentSelection = matches.filter(src => selection.includes(src.id)).map(src => src.id);
  const allSelected = matches.length > 0 && presentSelection.length === matches.length;
  function toggleAll() {
    const visible = new Set(matches.map(src => src.id));
    if (allSelected) setSelection(previous => previous.filter(id => !visible.has(id)));
    else setSelection(previous => [...new Set([...previous, ...visible])]);
  }

  async function executeChange(action: keyof typeof bulkActions, ids: number[], single?: LogSource) {
    setMutating(true);
    setNotice('');
    setActionError('');
    try {
      let affected = 1;
      if (single) await logSourcesAPI.remove(single.id);
      else affected = (await logSourcesAPI.bulk(action, ids)).data.affected;
      setSelection(previous => previous.filter(id => !ids.includes(id)));
      if (action === 'delete' && selectedID !== undefined && ids.includes(selectedID)) setSelectedID(undefined);
      setNotice(`${bulkActions[action]} ${affected} ${affected === 1 ? 'source' : 'sources'}`);
      await refresh();
    } catch (err) {
      setActionError(errorMessage(err, 'Could not update log sources.'));
    } finally {
      setMutating(false);
    }
  }

  function change(action: keyof typeof bulkActions, ids: number[], single?: LogSource) {
    if (action === 'delete') {
      setConfirmDelete({ ids, single });
      return;
    }
    void executeChange(action, ids, single);
  }

  function openSource(id: number) {
    setSelectedID(id);
    setTab('Sources');
  }

  return <RootLayout title="Log Sources" subtitle="Configure senders and verify log receipts" onRefresh={refresh} refreshing={loading}>
    <div className="space-y-4">
      <header className="flex flex-wrap items-center justify-between gap-3 border-b" style={{ borderColor: 'var(--border)' }}>
        <nav aria-label="Log Sources tabs" className="xc-tabs border-b-0">
          {mainTabs.map(({ label, icon: Icon }) => <button key={label} className={`xc-tab ${tab === label ? 'xc-tab-active' : ''}`}
            aria-pressed={tab === label} onClick={() => setTab(label)}>
            <Icon className="h-3.5 w-3.5" />{label}
          </button>)}
        </nav>
        <div className="flex flex-wrap gap-2 pb-2">
          <button className="g-btn g-btn-ghost text-xs" onClick={refresh} disabled={loading}><RefreshCw className="h-3.5 w-3.5" />Refresh</button>
          {canManage && <button className="g-btn g-btn-primary text-xs" onClick={() => setPreset(generic)}><Plus className="h-3.5 w-3.5" />Add Source</button>}
        </div>
      </header>

      {notice && <p role="status" className="text-sm text-[var(--green)]">{notice}</p>}
      {actionError && <p role="alert" className="text-sm text-[var(--red)]">{actionError}</p>}
      {preset && <SourceSetup preset={preset} origin={origin} onClose={() => setPreset(undefined)} onCreated={id => {
        setPreset(undefined);
        setActionError('');
        setNotice('Source created');
        setQuery('');
        setCategory('');
        setStatus('');
        openSource(id);
        void refresh();
      }} />}

      {tab === 'Marketplace' && <Marketplace canManage={canManage} onSelect={setPreset} />}
      {tab === 'Pipeline' && <Pipeline origin={origin} revision={revision} />}
      {tab === 'Monitoring' && (monitoring ?
        <MonitoringView key={revision} monitoring={monitoring} canManage={canManage} onOpen={openSource} /> :
        <p role={monitoringError ? 'alert' : 'status'}>{monitoringError || loadingText}</p>)}

      {tab === 'Sources' && <section className="space-y-4" aria-label="Configured sources">
        <div className="xc-toolbar">
          <input id="log-sources-search" name="query" className="g-input w-full sm:w-64" aria-label="Search sources" placeholder="Search name, device type or IP" value={query} onChange={e => setQuery(e.target.value)} />
          <select id="log-sources-status" name="status" className="g-select" aria-label="Source status" value={status} onChange={e => setStatus(e.target.value)}>
            <option value="">All statuses</option>
            {Object.entries(statuses).map(([key, value]) => <option key={key} value={key}>{value.label}</option>)}
          </select>
          <select id="log-sources-category" name="category" className="g-select" aria-label="Source category" value={category} onChange={e => setCategory(e.target.value)}>
            <option value="">All categories</option>
            {categories.map(value => <option key={value}>{value}</option>)}
          </select>
        </div>
        {monitoringError && <p role="alert" className="text-[var(--red)]">{monitoringError}</p>}
        {listError ? <p role="alert" className="text-[var(--red)]">{listError}</p> :
          <div className={`grid items-start gap-4 ${selected ? 'xl:grid-cols-2' : ''}`}>
            <div className="g-card min-w-0 space-y-3 overflow-x-auto p-3">
              {canManage && presentSelection.length > 0 && <div className="flex flex-wrap items-center gap-2 text-xs">
                <span>{presentSelection.length} selected</span>
                {(['enable', 'disable', 'delete'] as const).map(action =>
                  <button key={action} className="g-btn g-btn-ghost capitalize" disabled={mutating || presentSelection.length > 200}
                    onClick={() => change(action, presentSelection)}>{action} selected</button>)}
                {presentSelection.length > 200 && <span>Select at most 200 sources per action.</span>}
              </div>}
              {matches.length === 0 ? <p className="text-sm">{loading ? loadingText : sources.length ? 'No sources match your filters.' : 'No log sources configured.'}</p> :
                <table className="g-table w-full text-left text-xs">
                  <thead><tr>
                    {canManage && <th><input type="checkbox" aria-label="Select visible sources" checked={allSelected} onChange={toggleAll} /></th>}
                    <th>Name</th><th>Transport</th><th>Status</th><th>Last event</th>
                  </tr></thead>
                  <tbody>{matches.map(src => <tr key={src.id} className={src.id === selectedID ? 'bg-[var(--accent-glow)]' : ''}>
                    {canManage && <td><input type="checkbox" aria-label={`Select ${src.name}`} checked={selection.includes(src.id)}
                      onChange={e => setSelection(e.target.checked ? [...selection, src.id] : selection.filter(id => id !== src.id))} /></td>}
                    <td><button onClick={() => openSource(src.id)} className="break-words text-left font-medium text-[var(--accent)] hover:underline">{src.name}</button></td>
                    <td>{src.source_type === 'http' ? 'HTTP' : 'Syslog'}{src.ip_address && <small className="block text-[var(--text-3)]">{src.ip_address}</small>}</td>
                    <td><StatusBadge status={health.get(src.id)?.status ?? 'unavailable'} /></td>
                    <td><ReceiptTime value={src.last_event} /></td>
                  </tr>)}</tbody>
                </table>}
            </div>
            {selected && <SourceDetail key={selected.id} src={selected} health={health.get(selected.id)} origin={origin}
              canManage={canManage && !mutating} revision={revision} onClose={() => setSelectedID(undefined)} onChanged={refresh}
              onDelete={() => change('delete', [selected.id], selected)} />}
          </div>}
      </section>}
    </div>
    {confirmDelete && (
      <Modal
        open={Boolean(confirmDelete)}
        title={confirmDelete.single ? `Delete ${confirmDelete.single.name}?` : `Delete ${confirmDelete.ids.length} selected sources?`}
        onClose={() => setConfirmDelete(null)}>
        <div className="space-y-4">
          <p className="text-xs" style={{ color: 'var(--text-2)' }}>
            Ingestion will stop immediately and stored history will follow your retention policy.
          </p>
          <div className="flex justify-end gap-2">
            <button type="button" className="g-btn g-btn-ghost text-xs" onClick={() => setConfirmDelete(null)}>Cancel</button>
            <button
              type="button"
              className="g-btn text-xs"
              style={{ background: 'rgba(248,81,73,0.14)', color: 'var(--red)', border: '1px solid rgba(248,81,73,0.35)' }}
              onClick={() => {
                const target = confirmDelete;
                setConfirmDelete(null);
                void executeChange('delete', target.ids, target.single);
              }}>
              Delete
            </button>
          </div>
        </div>
      </Modal>
    )}
  </RootLayout>;
}
