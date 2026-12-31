import axios, { type InternalAxiosRequestConfig } from 'axios';
import type { ReportSMTPStatus } from './reportDelivery';
import type { SchedulerReportKind, SoftwareInventorySnapshot, EndpointServiceRecord, EndpointStartupRecord, EndpointDriverRecord, EndpointScheduledTaskRecord, AgentControlAssessment, AgentSecurityStatus, AnomalyAssessmentView, Agent, AgentLoginRecord, AgentProcess, AgentUSBEvent, Connection, ConnectionSnapshot, ProcessInventorySnapshot, InstalledPackage, PackageInventorySnapshot, PackageAdvisoryScan, PackageAdvisoryView, Vulnerability, FIMAlert, FIMBaselineView, IndexedFileHash, DesktopAgentPolicy, AlertEvidence, DashboardFilters, DashboardHealth, DashboardRange, DashboardSnapshot, FleetHealthSnapshot, UserSession } from '@/types';

const api = axios.create({
  baseURL: '/api',
  headers: { 'Content-Type': 'application/json' },
  withCredentials: true,
});

// Session cookie is sent automatically by the browser (withCredentials: true
// above). No Authorization header needed — the backend reads the httpOnly cookie.

const OPTIONAL_PATTERNS = [
  /\/agents\/\d+$/,
  /\/agents\/\d+\/risk/,
  /\/agents\/\d+\/timeline/,
  /\/agents\/\d+\/vulnerabilities/,
  /\/agents\/\d+\/summary/,
  /\/agents\/\d+\/processes/,
  /\/agents\/\d+\/connections/,
  /\/agents\/\d+\/services/,
  /\/agents\/\d+\/scheduled-tasks/,
  /\/agents\/\d+\/users/,
  /\/agents\/\d+\/packages/,
  /\/threat-feeds/,
  /\/quarantine/,
];

function onPublicAuthPage(): boolean {
  const path = window.location.pathname;
  return ['/login', '/signup', '/setup', '/reset-password', '/demo'].includes(path) || path.startsWith('/auth/oidc/');
}

type SessionRequest = InternalAxiosRequestConfig & { sessionRetried?: boolean; sessionGeneration?: number };
let sessionRenewal: Promise<number> | undefined;
let sessionGeneration = 0;
let signInRedirectPending = false;

api.interceptors.request.use((request: SessionRequest) => {
  request.sessionGeneration = sessionGeneration;
  return request;
});

function renewBrowserSession(): Promise<number> {
  sessionRenewal ??= fetch('/api/auth/refresh', { method: 'POST', credentials: 'same-origin' })
    .then(response => {
      if (response.ok) sessionGeneration++;
      return response.status;
    })
    .catch(() => 0)
    .finally(() => { sessionRenewal = undefined; });
  return sessionRenewal;
}

// Lightweight DOM toast — used by the demo 403 interceptor without needing
// React context (api.ts is not a component).
function showDemoToast() {
  if (typeof document === 'undefined') return;
  const existing = document.getElementById('xcloak-demo-toast');
  if (existing) { existing.remove(); }

  const el = document.createElement('div');
  el.id = 'xcloak-demo-toast';
  el.innerHTML = `
    <span style="font-size:16px">🔒</span>
    <span><strong>Demo mode</strong> — this action is disabled in the live demo.
    <a href="https://xcloak.tech" target="_blank" rel="noopener noreferrer" style="color:#60a5fa;text-decoration:underline;margin-left:6px">Get full access →</a></span>
  `;
  Object.assign(el.style, {
    position:     'fixed',
    bottom:       '24px',
    left:         '50%',
    transform:    'translateX(-50%) translateY(12px)',
    zIndex:       '99999',
    display:      'flex',
    alignItems:   'center',
    gap:          '10px',
    padding:      '12px 18px',
    borderRadius: '10px',
    background:   '#1e293b',
    border:       '1px solid #334155',
    color:        '#e2e8f0',
    fontSize:     '13px',
    fontFamily:   'inherit',
    boxShadow:    '0 8px 32px rgba(0,0,0,0.5)',
    opacity:      '0',
    transition:   'opacity 0.2s ease, transform 0.2s ease',
    maxWidth:     'calc(100vw - 32px)',
    whiteSpace:   'nowrap',
  });
  document.body.appendChild(el);
  requestAnimationFrame(() => {
    el.style.opacity = '1';
    el.style.transform = 'translateX(-50%) translateY(0)';
  });
  setTimeout(() => {
    el.style.opacity = '0';
    el.style.transform = 'translateX(-50%) translateY(8px)';
    setTimeout(() => el.remove(), 250);
  }, 3500);
}

api.interceptors.response.use(
  response => response,
  async error => {
    const url = error.config?.url || '';
    const isOptional = OPTIONAL_PATTERNS.some(p => p.test(url));

    // In demo mode, swallow ALL 403s so pages never crash.
    // - Mutations blocked by DemoReadOnly middleware → show toast
    // - GET endpoints gated by RBAC (e.g. settings, roles) → silent null so
    //   the component renders an empty state instead of throwing
    if (error.response?.status === 403) {
      if (typeof window !== 'undefined' && !signInRedirectPending && !onPublicAuthPage()) {
        const code = error.response.data?.code;
        if (code === 'mfa_enrollment_required' && window.location.pathname !== '/mfa/enroll') {
          signInRedirectPending = true;
          window.location.replace('/mfa/enroll');
        } else if (code === 'mfa_sign_in_required') {
          signInRedirectPending = true;
          document.cookie = 'logged_in=; path=/; Max-Age=0';
          window.location.replace('/login?mfa_required=1');
        }
      }
      const isDemo = typeof document !== 'undefined' &&
        document.cookie.split(';').some(c => c.trim().startsWith('demo_mode='));
      const isDemoMsg = (error.response?.data?.error ?? '').includes('demo mode');
      if (isDemo || isDemoMsg) {
        const method = (error.config?.method ?? 'get').toUpperCase();
        if (method !== 'GET' && method !== 'HEAD') {
          showDemoToast();
        }
        return Promise.resolve({ data: null, status: 403, headers: {}, config: error.config });
      }
    }

    if (error.response?.status === 402 && typeof window !== 'undefined') {
      const code = error.response.data?.error;
      if (code === 'subscription_required' && !window.location.pathname.startsWith('/settings')) {
        window.location.replace('/settings?tab=billing');
      }
    }

    if (error.response?.status === 401 && typeof window !== 'undefined') {
      const onPublicPage = onPublicAuthPage();
      const challenge = error.response.headers?.['www-authenticate'] === 'Bearer';
      const request = error.config as SessionRequest | undefined;
      if (!onPublicPage && challenge && request && !request.sessionRetried) {
        request.sessionRetried = true;
        if (request.sessionGeneration !== sessionGeneration) return api.request(request);
        const status = await renewBrowserSession();
        if (status === 200) return api.request(request);
        if (status !== 401) return Promise.reject(error);
      }
      if (!onPublicPage && !signInRedirectPending && (challenge || !isOptional)) {
        signInRedirectPending = true;
        document.cookie = 'logged_in=; path=/; Max-Age=0';
        window.location.replace('/login');
      }
    }
    return Promise.reject(error);
  }
);

type MFARecoveryCodes = { recovery_codes: string[]; reauthentication_required: boolean };
export type MFAChange = { enabled: boolean; reauthentication_required: boolean; recovery_codes?: string[] };

export const authAPI = {
  register:       (data: { username: string; email: string; password: string; role: string }) => api.post('/auth/register', data),
  login:          (data: { username: string; password: string })                                => api.post('/auth/login', data),
  getProfile:     ()                                   => api.get('/auth/profile'),
  updateProfile:  (data: any)                          => api.patch('/auth/profile', data),
  changePassword: (data: { current_password: string; new_password: string }) => api.post('/auth/change-password', data),
  setup2FA:       ()                                   => api.post<{ secret: string; qr_url: string; expires_at: string }>('/auth/2fa/setup'),
  verify2FA:      (code: string)                       => api.post<MFAChange>('/auth/2fa/verify', { code }),
  disable2FA:     (code: string)                       => api.delete<MFAChange>('/auth/2fa', { data: { code } }),
  get2FAStatus:   ()                                   => api.get<{ enabled: boolean; recovery_codes_remaining: number; mfa_required: boolean }>('/auth/2fa/status'),
  rotateRecoveryCodes: (code: string)                   => api.post<MFARecoveryCodes>('/auth/2fa/recovery-codes', { code }),
};
export const notificationsAPI = {
  getEmailRules:    ()              => api.get('/notifications/email'),
  createEmailRule:  (data: any)     => api.post('/notifications/email', data),
  toggleEmailRule:  (id: number, enabled: boolean) => api.patch(`/notifications/email/${id}/toggle`, { enabled }),
  deleteEmailRule:  (id: number)    => api.delete(`/notifications/email/${id}`),
  getSMTPConfig:    ()              => api.get('/settings/smtp'),
  saveSMTPConfig:   (data: any)     => api.put('/settings/smtp', data),
};

export interface OnboardingChecklistStatus {
  agents_count: number;
  smtp_configured: boolean;
  ai_configured: boolean;
  starter_loaded: boolean;
  counts: {
    sigma_rules: number;
    yara_rules: number;
    correlation_rules: number;
    threat_actors: number;
    threat_feeds: number;
    hunt_templates: number;
    playbooks: number;
    firewall_rules: number;
  };
}

export const onboardingAPI = {
  getStatus:       () => api.get<OnboardingChecklistStatus>('/settings/onboarding-status'),
  loadStarterPack: () => api.post<{ message: string; status: OnboardingChecklistStatus }>('/settings/load-starter-pack'),
};

export const agentsAPI = {
  getAll:             ()           => api.get('/agents'),
  getEnrolled:        ()           => api.get<Agent[]>('/agents', { params: { scope: 'endpoints' }, timeout: 15000 }),
  getById:            (id: number) => api.get(`/agents/${id}`),
  rotateToken: (id: number) => api.post<{ agent_id: number; new_token: string; rotated_at: string }>(`/agents/${id}/rotate-token`),
  getSummary:         (id: number) => api.get(`/agents/${id}/summary`),
  getRisk:            (id: number) => api.get(`/agents/${id}/risk`),
  getTimeline:        (id: number) => api.get(`/agents/${id}/timeline`),
  getVulnerabilities: (id: number) => api.get<Vulnerability[]>(`/agents/${id}/vulnerabilities`),
  getPackageAdvisories: (id: number) => api.get<PackageAdvisoryView>(`/agents/${id}/vulnerabilities`, { params: { view: 'assessment' } }),
  vulnerabilityScan:  (id: number) => api.post<PackageAdvisoryScan>(`/agents/${id}/vulnerability-scan`, undefined, { timeout: 45000 }),
  heartbeat:          (data: { agent_id: number }) => api.post('/agents/heartbeat', data),

  // NEW: list endpoints for agent detail tabs
  getProcesses:   (id: number) => api.get(`/agents/${id}/processes`),
  getProcessSnapshot: (id: number, params: { q?: string; page: number; limit: number; snapshot?: string }, signal?: AbortSignal) =>
    api.get<ProcessInventorySnapshot | AgentProcess[]>(`/agents/${id}/processes`, { params: { ...params, view: 'snapshot' }, signal }),
  getConnections: (id: number, params: { q?: string; page: number; limit: number; snapshot?: string }, signal?: AbortSignal) =>
    api.get<ConnectionSnapshot | Connection[]>(`/agents/${id}/connections`, { params: { ...params, view: 'snapshot' }, signal }),
  getServices: (id: number, params: { q?: string; page: number; limit: number; snapshot?: string }, signal?: AbortSignal) =>
    api.get<SoftwareInventorySnapshot<EndpointServiceRecord> | EndpointServiceRecord[]>(`/agents/${id}/services`, { params: { ...params, view: 'snapshot' }, signal }),
  getUsers:       (id: number) => api.get(`/agents/${id}/users`),
  getPackages:    (id: number) => api.get(`/agents/${id}/packages`),
  getPackageSnapshot: (id: number, params: { q?: string; page: number; limit: number; snapshot?: string }, signal?: AbortSignal) =>
    api.get<PackageInventorySnapshot | InstalledPackage[]>(`/agents/${id}/packages`, { params: { ...params, view: 'snapshot' }, signal }),
  getFileHashes:  (id: number) => api.get<IndexedFileHash[]>(`/agents/${id}/filehashes`),
  getHealth:         ()           => api.get('/agents/health').catch(() => ({ data: [] })),
  getFleetHealth:    (signal?: AbortSignal) => api.get<FleetHealthSnapshot>('/agents/fleet-health', { signal, timeout: 10000 }),
  getTasks:          (id: number) => api.get(`/agents/${id}/tasks`),
  getStartup: (id: number, params: { q?: string; page: number; limit: number; snapshot?: string }, signal?: AbortSignal) =>
    api.get<SoftwareInventorySnapshot<EndpointStartupRecord> | EndpointStartupRecord[]>(`/agents/${id}/startup`, { params: { ...params, view: 'snapshot' }, signal }),
  getRegistry:       (id: number) => api.get(`/agents/${id}/registry`),
  getUsbHistory:     (id: number) => api.get<AgentUSBEvent[]>(`/agents/${id}/usb-history`),
  getLoginHistory:   (id: number) => api.get<AgentLoginRecord[]>(`/agents/${id}/login-history`),
  getScheduledTasks: (id: number, params: { q?: string; page: number; limit: number; snapshot?: string }, signal?: AbortSignal) =>
    api.get<SoftwareInventorySnapshot<EndpointScheduledTaskRecord> | EndpointScheduledTaskRecord[]>(`/agents/${id}/scheduled-tasks`, { params: { ...params, view: 'snapshot' }, signal }),
  getDiskUsage:      (id: number) => api.get<{ agent_id: number; mount_point: string; device: string; fs_type: string; total_gb: number; used_gb: number; free_gb: number; used_pct: number }[]>(`/agents/${id}/disk_usage`),
  getSuidBinaries:   (id: number) => api.get<{ agent_id: number; file_path: string; mode: string; uid: number; gid: number }[]>(`/agents/${id}/suid_binaries`),
  getDrivers: (id: number, params: { q?: string; page: number; limit: number; snapshot?: string }, signal?: AbortSignal) =>
    api.get<SoftwareInventorySnapshot<EndpointDriverRecord> | EndpointDriverRecord[]>(`/agents/${id}/drivers`, { params: { ...params, view: 'snapshot' }, signal }),
  getPolicies:         (id: number) => api.get<DesktopAgentPolicy>(`/agents/${id}/policies`),
  setDesktopPolicy: (id: number, data: { expected_revision: number; removable_disk_write: 'monitor' | 'deny' }) =>
    api.put(`/agents/${id}/policies`, data),
  getAgentHealth:      (id: number) => api.get(`/agents/${id}/health`).catch(() => ({ data: null })),
  getRiskBreakdown:    (id: number) => api.get(`/agents/${id}/risk/breakdown`).catch(() => ({ data: null })),
  getSecurityStatus:   (id: number) => api.get<AgentSecurityStatus>(`/agents/${id}/security-status`),
  getCISFindings:      (id: number) => api.get<AgentControlAssessment>(`/cis/agents/${id}`),
  getCISScore:         (id: number) => api.get(`/cis/agents/${id}/score`).catch(() => ({ data: null })),
  triggerCISScan:      (id: number) => api.post(`/cis/agents/${id}/scan`),
  getNetworkAnomalies: (id: number) => api.get(`/nba/baseline/${id}`).catch(() => ({ data: null })),
  getAuditHistory:   (id: number) => api.get(`/agents/${id}/audit-history`),
  bulk:              (data: { agent_ids: number[]; action: string; payload?: any }) => api.post<{ total: number; status: 'pending_approval' | 'pending' }>('/agents/bulk', data),
};

type AgentGroupInput = { name: string; description: string; agent_ids: number[] };

export const agentGroupsAPI = {
  getAll: () => api.get('/agent-groups'),
  create: (data: AgentGroupInput) => api.post('/agent-groups', data),
  update: (id: number, data: AgentGroupInput) => api.put(`/agent-groups/${id}`, data),
  remove: (id: number) => api.delete(`/agent-groups/${id}`),
};

export const alertsAPI = {
  getAll:    () => api.get('/alerts'),
  getPaginated: (page = 1, perPage = 50, severity = '', agentId = '', status = '', query = '', dates?: { from: string; to: string }) =>
    api.get('/alerts/paginated', { params: { page, per_page: perPage, severity: severity || undefined, agent_id: agentId || undefined,
      status: status || undefined, q: query || undefined, from: dates?.from || undefined, to: dates?.to || undefined } }),
  getFiltered: (params: Record<string, any>) => api.get('/alerts/paginated', { params }),
  getByAgent: (agentId: number, status = 'all', perPage = 200) =>
    api.get('/alerts/paginated', { params: { agent_id: agentId, status, page: 1, per_page: perPage } }),
  acknowledge:     (id: number, note = '') => api.post(`/alerts/${id}/acknowledge`, { note }),
  resolve:         (id: number, note = '') => api.post(`/alerts/${id}/resolve`, { note }),
  bulkAcknowledge: (ids: number[], note = '') => api.post('/alerts/bulk-acknowledge', { ids, note }),
  bulkResolve: (ids: number[], note = '') => api.post('/alerts/bulk-resolve', { ids, note }),
  snooze:          (id: number, minutes: number) => api.patch(`/alerts/${id}/snooze`, { minutes }),
  resume:          (id: number) => api.delete(`/alerts/${id}/snooze`),
  updateNote:      (id: number, note: string)    => api.patch(`/alerts/${id}/note`, { note }),
};

export const incidentsAPI = {
  getAll:         ()                              => api.get('/incidents'),
  getCounts:      ()                              => api.get('/incidents/counts'),
  getPaginated:   (page = 1, perPage = 25, status = '', severity = '', q = '') =>
    api.get('/incidents/paginated', { params: { page, per_page: perPage, status: status || undefined, severity: severity || undefined, q: q || undefined } }),
  getById:        (id: number)                   => api.get(`/incidents/${id}`).catch(() => ({ data: null })),
  getEvents:      (id: number)                   => api.get(`/incidents/${id}/events`),
  getAlerts:      (id: number)                   => api.get(`/incidents/${id}/alerts`),
  getDeepDive:    (id: number)                   => api.get(`/incidents/${id}/deepdive`).catch(() => ({ data: null })),
  updateStatus:   (id: number, status: string)   => api.put(`/incidents/${id}/status`, { status }),
  updateSeverity: (id: number, severity: string) => api.patch(`/incidents/${id}/severity`, { severity }),
  addNote:        (id: number, note: string)     => api.post(`/incidents/${id}/notes`, { note }),
  // Enterprise additions
  getAnalytics:   ()                                    => api.get('/incidents/analytics').catch(() => ({ data: null })),
  getTasks:       (id: number)                          => api.get(`/incidents/${id}/tasks`),
  createTask:     (id: number, text: string)            => api.post(`/incidents/${id}/tasks`, { text }),
  toggleTask:     (id: number, tid: number, completed?: boolean) => api.patch(`/incidents/${id}/tasks/${tid}`, { completed }),
  aiRootCause:    (id: number)                          => api.post(`/incidents/${id}/ai-root-cause`),
  getSimilar:     (id: number)                          => api.get(`/incidents/${id}/similar`).catch(() => ({ data: [] })),
  responseAction: (id: number, action: string, params?: Record<string, unknown>) =>
    api.post(`/incidents/${id}/response-action`, { action, params: params ?? {} }),
};

export const dashboardAPI = {
  getOverview: () => api.get('/dashboard/overview'),
  getMetrics:  (range: string) => api.get('/dashboard/metrics', { params: { range } }),
  getSnapshot: (range: DashboardRange, filters: DashboardFilters, signal: AbortSignal) =>
    api.get<DashboardSnapshot>('/dashboard/snapshot', { params: { range, ...filters }, signal, timeout: 15000 }),
  getHealth: (signal: AbortSignal) => api.get<DashboardHealth>('/health/deep', {
    signal, timeout: 5000, validateStatus: status => status === 200 || status === 503,
  }),
};

export const attackPathAPI = {
  get: () => api.get('/attack-path'),
};

export const networkMapAPI = {
  get:        (sinceMinutes = 60, limit = 5000) =>
    api.get('/network-map', { params: { since_minutes: sinceMinutes, limit } }),
  getIPInfo:  (ip: string) => api.get('/network-map/ip-info', { params: { ip } }),
  getPortInfo:(port: string) => api.get('/network-map/port-info', { params: { port } }),
};

export const iocsAPI = {
  // unwraps the paginated envelope so existing callers still get an array
  getAll:     ()                         => api.get('/iocs').then(r => ({ ...r, data: r.data?.data ?? r.data ?? [] })),
  getPaged:   (params: { page?: number; limit?: number; search?: string; type?: string }) =>
    api.get('/iocs', { params }),
  getById:    (id: number)               => api.get(`/iocs/${id}`),
  create:     (data: any)                => api.post('/iocs', data),
  update:     (id: number, data: any)    => api.put(`/iocs/${id}`, data),
  delete:     (id: number)               => api.delete(`/iocs/${id}`),
  enable:     (id: number)               => api.patch(`/iocs/${id}/enable`),
  disable:    (id: number)               => api.patch(`/iocs/${id}/disable`),
  bulkImport: (data: any)                => api.post('/iocs/import', data),
  bulkCreate: (data: any)                => api.post('/iocs/bulk', data),
};

export const playbooksAPI = {
  getAll:        ()                      => api.get('/playbooks'),
  getById:       (id: number)            => api.get(`/playbooks/${id}`),
  getActions:    (id: number)            => api.get(`/playbooks/${id}/actions`),
  create:        (data: any)             => api.post('/playbooks', data),
  update:        (id: number, data: any) => api.put(`/playbooks/${id}`, data),
  delete:        (id: number)            => api.delete(`/playbooks/${id}`),
  enable:        (id: number)            => api.patch(`/playbooks/${id}/enable`),
  disable:       (id: number)            => api.patch(`/playbooks/${id}/disable`),
  createAction:  (data: any)             => api.post('/playbook-actions', data),
  deleteAction:  (id: number)            => api.delete(`/playbook-actions/${id}`),
  getExecutions: ()                      => api.get('/playbook-executions'),
  getStepResults: (executionId: number) => api.get(`/playbook-executions/${executionId}/steps`),
};

export const sigmaAPI = {
  // unwraps the paginated envelope so existing callers still get an array
  getAll:   ()                      => api.get('/sigma/rules').then(r => ({ ...r, data: Array.isArray(r.data?.data) ? r.data.data : [] })),
  getPaged: (params: { page?: number; limit?: number; search?: string; severity?: string }) =>
    api.get('/sigma/rules', { params }),
  create:   (data: any)             => api.post('/sigma/rules', data),
  update:   (id: number, data: any) => api.put(`/sigma/rules/${id}`, data),
  delete:   (id: number)            => api.delete(`/sigma/rules/${id}`),
  enable:   (id: number)            => api.patch(`/sigma/rules/${id}/enable`),
  disable:  (id: number)            => api.patch(`/sigma/rules/${id}/disable`),
  test:     (data: { message: string }) => api.post('/sigma/rules/test', data),
  import:   (form: FormData)        => api.post('/sigma/import', form, { headers: { 'Content-Type': 'multipart/form-data' } }),
  stats:    ()                      => api.get('/sigma/stats'),
  // Enterprise endpoints
  dashboard:     ()                             => api.get('/sigma/dashboard').catch(() => ({ data: null })),
  mitreCoverage: ()                             => api.get('/sigma/mitre-coverage').catch(() => ({ data: null })),
  analytics:     ()                             => api.get('/sigma/analytics').catch(() => ({ data: null })),
  categories:    ()                             => api.get('/sigma/categories').catch(() => ({ data: null })),
  performance:   ()                             => api.get('/sigma/performance').catch(() => ({ data: null })),
  relationships: ()                             => api.get('/sigma/relationships').catch(() => ({ data: null })),
  detail:        (id: number)                   => api.get(`/sigma/rules/${id}/detail`).catch(() => ({ data: null })),
  ai:            (body: { action: string; rule_id?: number; rule_yaml?: string; prompt?: string; target?: string; context?: string }) =>
    api.post('/sigma/ai', body),
  convert:       (body: { rule_id?: number; rule_yaml?: string; target: string }) =>
    api.post('/sigma/convert', body),
  bulk:          (action: string, rule_ids: number[], value?: string) =>
    api.post('/sigma/bulk', { action, rule_ids, value }),
  export:        (format: string, rule_ids?: number[]) =>
    api.post('/sigma/export', { format, rule_ids: rule_ids ?? [] }, { responseType: format === 'yaml' ? 'text' : 'json' }),
};

export const logSourcesAPI = {
  getAll:        ()                        => api.get('/log-sources'),
  create:        (data: { name: string; source_type: string; ip_address: string; format: string; device_type: string }) =>
    api.post('/log-sources', data),
  update:        (id: number, data: { enabled: boolean; name?: string; device_type?: string; format?: string }) =>
    api.put(`/log-sources/${id}`, data),
  remove:        (id: number)              => api.delete(`/log-sources/${id}`),
  getHealth:     (id: number)              => api.get(`/log-sources/${id}/health`),
  getStats:      (id: number)              => api.get(`/log-sources/${id}/stats`),
  getParser:     (id: number)              => api.get(`/log-sources/${id}/parser`),
  getRecentLogs: (id: number)              => api.get(`/log-sources/${id}/recent-logs`),
  test:          (id: number)              => api.post(`/log-sources/${id}/test`),
  getMonitoring: ()                        => api.get('/log-sources/monitoring'),
  getReceiver:   (signal?: AbortSignal)    => api.get('/log-sources/receiver', { signal }),
  aiInsights:    ()                        => api.post('/log-sources/ai-insights'),
  bulk:          (action: string, ids: number[]) => api.post('/log-sources/bulk', { action, ids }),
};

export const threatAPI = {
  scores:      (agentId?: number, hours = 24)  => api.get('/threat/scores', { params: { agent_id: agentId || 0, hours } }),
  fleet:       ()                               => api.get('/threat/fleet'),
  baselines:   (agentId: number)               => api.get('/threat/baselines', { params: { agent_id: agentId } }),
  scoreNow:    (agentId: number)               => api.post(`/threat/score/${agentId}`),
  acknowledge: (id: number)                    => api.post(`/threat/findings/${id}/acknowledge`),
  findings:    (agentId?: number)              => api.get('/ai/anomalies', { params: agentId ? { agent_id: agentId } : {} }),
  runAI:       (agentId: number)               => api.post(`/ai/anomaly/${agentId}`),
};

export const logSearchAPI = {
  search:              (params: Record<string, string | number | undefined>) => api.get('/logs/search', { params }),
  export:              (params: Record<string, string | number | undefined>, format: 'csv' | 'json' | 'ndjson' | 'snapshot') =>
                         api.get('/logs/export', { params: { ...params, format }, responseType: 'blob' }),
  stats:               ()                      => api.get('/logs/stats'),
  getSavedSearches:    ()                      => api.get('/logs/searches'),
  saveSearch:          (data: any)             => api.post('/logs/searches', data),
  deleteSearch:        (id: number)            => api.delete(`/logs/searches/${id}`),
  runSaved:            (id: number)            => api.post(`/logs/searches/${id}/run`),
  setSavedVisibility:  (id: number, shared: boolean) =>
    api.patch(`/logs/searches/${id}/visibility`, { shared_with_viewers: shared }),
  getRetention:        ()                      => api.get('/logs/retention'),
  setRetention:        (days: number)          => api.put('/logs/retention', { retention_days: days }),
  // enterprise extensions
  getIOCMatches:       (indicators: { type: string; value: string }[]) => api.post('/logs/ioc-matches', { indicators }),
  getFields:           ()                      => api.get('/logs/fields'),
  getTemplates:        ()                      => api.get('/logs/templates'),
  aiQuery:             (question: string, language?: string) => api.post('/logs/ai-query', { question, language: language ?? 'kql' }),
  aiExplain:           (query: string, hit_count: number, samples: string[]) =>
                         api.post('/logs/ai-explain', { query, hit_count, samples }),
  buildDetection:      (type: string, query: string, name: string, samples: string[]) =>
                         api.post('/logs/build-detection', { type, query, name, samples }),
  getScheduled:        ()                      => api.get('/logs/scheduled'),
  createScheduled:     (data: any)             => api.post('/logs/scheduled', data),
  runScheduled:        (id: number)            => api.post(`/logs/scheduled/${id}/run`),
  deleteScheduled:     (id: number)            => api.delete(`/logs/scheduled/${id}`),
};

export const tasksAPI = {
  create:        (data: { agent_id: number; task_type: string; payload: any }) => api.post<{ id?: number; status: 'pending' | 'pending_approval' }>('/tasks', data),
  getAgentTasks: (agentId: number)  => api.get(`/tasks/agent/${agentId}`),
  submitResult:  (data: any)        => api.post('/tasks/result', data),
  getPendingApproval: ()                       => api.get('/tasks/pending-approval').catch(() => ({ data: [] })),
  approve:            (id: number)             => api.post(`/tasks/${id}/approve`),
  reject:             (id: number, reason: string) => api.post(`/tasks/${id}/reject`, { reason }),
};


export const threatFeedsAPI = {
  getAll:  ()                    => api.get('/threat-feeds').catch(() => ({ data: [] })),
  create:  (data: any)           => api.post('/threat-feeds', data),
  update:  (id: number, data: any) => api.put(`/threat-feeds/${id}`, data),
  delete:  (id: number)          => api.delete(`/threat-feeds/${id}`),
  sync:    (id: number)          => api.post(`/threat-feeds/${id}/sync`),
};

export const intelAPI = {
  getOverview:      (hours = 24)               => api.get('/intel/overview', { params: { hours } }).catch(() => ({ data: null })),
  getAnalytics:     ()                         => api.get('/intel/analytics').catch(() => ({ data: null })),
  getCampaigns:     ()                         => api.get('/intel/campaigns').catch(() => ({ data: null })),
  getMITRE:         ()                         => api.get('/intel/mitre').catch(() => ({ data: null })),
  getRelationships: ()                         => api.get('/intel/relationships').catch(() => ({ data: null })),
  getWatchlist:     ()                         => api.get('/intel/watchlist').catch(() => ({ data: null })),
  getTimeline:      (hours = 168)              => api.get('/intel/timeline', { params: { hours } }).catch(() => ({ data: null })),
  search:           (query: string, type?: string) => api.post('/intel/search', { query, type: type ?? '' }),
  ai:               (action: string, indicator?: string, context?: string) =>
    api.post('/intel/ai', { action, indicator: indicator ?? '', context: context ?? '' }),
};

export const yaraAPI = {
  getAll:     ()                      => api.get('/yara/rules'),
  create:     (data: any)             => api.post('/yara/rules', data),
  update:     (id: number, data: any) => api.put(`/yara/rules/${id}`, data),
  delete:     (id: number)            => api.delete(`/yara/rules/${id}`),
  enable:     (id: number)            => api.patch(`/yara/rules/${id}/enable`),
  disable:    (id: number)            => api.patch(`/yara/rules/${id}/disable`),
  getMatches: (agentId?: number)      => api.get('/yara/matches', { params: agentId ? { agent_id: agentId } : {} }),
  import:     (form: FormData)        => api.post('/yara/import', form, { headers: { 'Content-Type': 'multipart/form-data' } }),
  // Enterprise
  dashboard:     ()                   => api.get('/yara/dashboard').catch(() => ({ data: null })),
  analytics:     ()                   => api.get('/yara/analytics').catch(() => ({ data: null })),
  categories:    ()                   => api.get('/yara/categories').catch(() => ({ data: null })),
  performance:   ()                   => api.get('/yara/performance').catch(() => ({ data: null })),
  relationships: ()                   => api.get('/yara/relationships').catch(() => ({ data: null })),
  detail:        (id: number)         => api.get(`/yara/rules/${id}/detail`).catch(() => ({ data: null })),
  ai:            (body: { action: string; rule_id?: number; rule_content?: string; prompt?: string; context?: string }) =>
    api.post('/yara/ai', body),
  bulk:          (action: string, rule_ids: number[]) =>
    api.post('/yara/bulk', { action, rule_ids }),
  export:        (format: string, rule_ids?: number[], all?: boolean) =>
    api.post('/yara/export', { format, rule_ids: rule_ids ?? [], all: all ?? false }),
  respond:       (matchId: number, action: string) => api.post(`/yara/matches/${matchId}/respond`, { action }),
};

export const firewallAPI = {
  getAll:       (group?: string)         => api.get('/firewall/rules', { params: group ? { group } : {} }),
  getById:      (id: number)             => api.get(`/firewall/rules/${id}`),
  create:       (data: any)              => api.post('/firewall/rules', data),
  update:       (id: number, data: any)  => api.put(`/firewall/rules/${id}`, data),
  delete:       (id: number)             => api.delete(`/firewall/rules/${id}`),
  sync:         (data: any)              => api.post('/firewall/sync', data),
  getSyncLog:   (agentId?: number)       => api.get('/firewall/sync/log', { params: agentId ? { agent_id: agentId } : {} }),
  getGroups:    ()                       => api.get('/firewall/groups'),
  getStats:     ()                       => api.get('/firewall/stats'),
  getConflicts: ()                       => api.get('/firewall/conflicts'),
  getPolicy:    ()                       => api.get('/firewall/policy'),
  setPolicy:    (action: string)         => api.put('/firewall/policy', { default_action: action }),
  bulk:         (ids: number[], action: string) => api.post('/firewall/rules/bulk', { ids, action }),
  import:       (rules: any[], mode?: string)   => api.post('/firewall/rules/import', { rules, mode: mode || 'append' }),
  getTemplates: ()                       => api.get('/firewall/templates'),
  getExpired:   ()                       => api.get('/firewall/expired'),
  pruneExpired: ()                       => api.delete('/firewall/expired'),
};

export type ReportDeliveryAttempt = {
  id: string;
  schedule_id: string;
  report_name: string;
  delivery_method?: string;
  status: string;
  due_at: string;
  started_at: string;
  finished_at?: string;
  error_message?: string;
  smtp_message_id?: string;
  export_execution_id?: string;
};

export type ReportExecution = {
  id: number;
  execution_id: string;
  report_name: string;
  status: string;
  export_format: string;
  triggered_by: string;
  executed_by: string;
  duration_ms: number | null;
  file_size_bytes: number;
  started_at: string | null;
  error_message: string | null;
  download_url: string | null;
};

export type ReportAuditEvent = {
  id: number;
  action: string;
  object_type: string;
  object_id: string | null;
  object_name: string | null;
  actor: string;
  details: string | null;
  created_at: string | null;
};

export type ReportNotification = {
  id: number;
  event_type: string;
  title: string;
  message: string;
  severity: string;
  report_name: string | null;
  read: boolean;
  created_at: string | null;
  delivery_attempt_id?: string;
};

export type ReportDashboard = {
  total_reports: number;
  scheduled_reports: number;
  generated_today: number;
  failed_reports: number;
  report_templates: number;
  shared_reports: number;
  export_history: number;
  storage_bytes: number;
  recent_executions: Pick<ReportExecution, 'execution_id' | 'report_name' | 'status' | 'started_at'>[];
  by_category: { category: string; count: number }[];
  upcoming_schedules: { schedule_id: string; report_name: string; frequency: string; next_run_at: string }[];
  can_export_audit: boolean;
};

export type ReportAnalytics = {
  total_executions: number;
  success_executions: number;
  failed_executions: number;
  other_executions: number;
  success_rate: string | null;
  avg_duration_ms: number | null;
  retained_exports: number;
  storage_bytes: number;
  most_generated: { report_id: string; report_name: string; count: number }[];
  by_export_format: { format: string; count: number }[];
};

export const rpeAPI = {
  getDashboard:          ()                            => api.get<ReportDashboard>('/rpe/dashboard'),
  getBuilderOptions:     ()                            => api.get<{ can_manage: boolean }>('/rpe/builder-options'),
  preview:              (data: { name: string; layout: unknown }) => api.post('/rpe/preview', data),
  getReports:            (params?: any)                => api.get('/rpe/reports', { params }),
  createReport:          (data: any)                   => api.post('/rpe/reports', data),
  updateReport:          (id: number, data: any)       => api.patch(`/rpe/reports/${id}`, data),
  deleteReport:          (id: number)                  => api.delete(`/rpe/reports/${id}`),
  generate:              (reportId: string, data?: any) => api.post(`/rpe/generate/${reportId}`, data || {}),
  getVersions:           (reportId: string)            => api.get(`/rpe/reports/${reportId}/versions`).catch(() => ({ data: [] })),
  shareReport:           (reportId: string, data: any) => api.post(`/rpe/reports/${reportId}/share`, data),
  getTemplates:          ()                            => api.get('/rpe/templates'),
  createTemplate:        (data: any)                   => api.post('/rpe/templates', data),
  deleteTemplate:        (id: number)                  => api.delete(`/rpe/templates/${id}`),
  getSchedules:          ()                            => api.get('/rpe/schedules'),
  getScheduleOptions:    ()                            => api.get<{
    can_manage: boolean;
    worker_enabled: boolean;
    smtp_status?: ReportSMTPStatus;
  }>('/rpe/schedule-options'),
  createSchedule:        (data: any)                   => api.post('/rpe/schedules', data),
  updateSchedule:        (id: number, data: any)       => api.patch(`/rpe/schedules/${id}`, data),
  skipOverdueSchedule:   (id: number, runAt: string) =>
    api.post<{ next_run_at: string | null }>(`/rpe/schedules/${id}/skip-overdue`, { run_at: runAt }),
  deleteSchedule:        (id: number)                  => api.delete(`/rpe/schedules/${id}`),
  getExecutions:         ()                            => api.get<ReportExecution[]>('/rpe/executions'),
  getDeliveryHistory:    (beforeId?: string, attemptId?: string) =>
    api.get<{ attempts: ReportDeliveryAttempt[]; next_before_id: string }>('/rpe/delivery-history', {
      params: { before_id: beforeId || undefined, attempt_id: attemptId },
    }),
  getExports:            ()                            => api.get('/rpe/exports').catch(() => ({ data: [] })),
  getShared:             ()                            => api.get('/rpe/shared').catch(() => ({ data: [] })),
  getNotifications:      ()                            => api.get<ReportNotification[]>('/rpe/notifications'),
  markNotificationsRead: (ids: number[])                => api.patch('/rpe/notifications/read', { ids }),
  getAnalytics:          ()                            => api.get<ReportAnalytics>('/rpe/analytics'),
  getAudit:               (query: string, beforeId?: string) =>
    api.get<ReportAuditEvent[]>('/rpe/audit', {
      params: { limit: 25, q: query || undefined, before_id: beforeId || undefined },
    }),
  ai:                    (data: any)                   => api.post('/rpe/ai', data),
};

export const fweAPI = {
  getDashboard:          ()                         => api.get('/fwe/dashboard').catch(() => ({ data: null })),
  getPolicies:           ()                         => api.get('/fwe/policies').catch(() => ({ data: [] })),
  createPolicy:          (data: any)                => api.post('/fwe/policies', data),
  updatePolicy:          (id: number, data: any)    => api.patch(`/fwe/policies/${id}`, data),
  deletePolicy:          (id: number)               => api.delete(`/fwe/policies/${id}`),
  getZones:              ()                         => api.get('/fwe/zones').catch(() => ({ data: [] })),
  createZone:            (data: any)                => api.post('/fwe/zones', data),
  getNAT:                ()                         => api.get('/fwe/nat').catch(() => ({ data: [] })),
  createNAT:             (data: any)                => api.post('/fwe/nat', data),
  deleteNAT:             (id: number)               => api.delete(`/fwe/nat/${id}`),
  getThreats:            (params?: any)             => api.get('/fwe/threats', { params }).catch(() => ({ data: [] })),
  getConnections:        ()                         => api.get('/fwe/connections').catch(() => ({ data: [] })),
  getBlocked:            ()                         => api.get('/fwe/blocked').catch(() => ({ data: [] })),
  block:                 (data: any)                => api.post('/fwe/block', data),
  getApprovals:          (params?: any)             => api.get('/fwe/approvals', { params }).catch(() => ({ data: [] })),
  createApproval:        (data: any)                => api.post('/fwe/approvals', data),
  decideApproval:        (id: number, data: any)    => api.post(`/fwe/approvals/${id}/decide`, data),
  getNotifications:      ()                         => api.get('/fwe/notifications').catch(() => ({ data: [] })),
  markNotificationsRead: ()                         => api.patch('/fwe/notifications/read', {}),
  getAnalytics:          ()                         => api.get('/fwe/analytics').catch(() => ({ data: null })),
  getAudit:              ()                         => api.get('/fwe/audit').catch(() => ({ data: [] })),
  ai:                    (data: any)                => api.post('/fwe/ai', data),
  validate:              ()                         => api.post('/fwe/validate', {}),
  report:                (data: any)                => api.post('/fwe/report', data),
};

export const auditAPI = {
  getLogs:      ()                                     => api.get('/audit/logs'),
  getPaginated: (page = 1, perPage = 50, action = '') =>
    api.get('/audit/logs/paginated', { params: { page, per_page: perPage, action: action || undefined } }),
  getExportStatus: () => api.get('/audit/export/status'),
};

export const usersAPI = {
  getAll:     ()                             => api.get('/users'),
  updateRole: (id: number, role: string)    => api.put(`/users/${id}/role`, { role }),
  toggle:     (id: number, active: boolean) => api.patch(`/users/${id}/toggle`, { is_active: active }),
  delete:     (id: number)                  => api.delete(`/users/${id}`),
  invite:     (username: string, email: string, role: string) =>
    api.post<{ message: string; invite_link?: string; expires_at: string }>('/users/invite', { username, email, role }),
};

export const complianceAPI = {
  generate:  (reportType: string)  => api.post('/compliance/reports', { report_type: reportType }),
  getAll:    ()                    => api.get('/compliance/reports'),
  getById:   (id: number)          => api.get(`/compliance/reports/${id}`),
  getScores: (id: number)          => api.get(`/compliance/reports/${id}/scores`),
  getLatestScores: ()              => api.get('/compliance/scores/latest').catch(() => ({ data: [] })),
  delete:    (id: number)          => api.delete(`/compliance/reports/${id}`),
  pdfUrl:    (id: number)          => `${api.defaults.baseURL}/compliance/reports/${id}/pdf`,
};

export const exportAPI = {
  download: (kind: 'alerts' | 'incidents' | 'vulnerabilities' | 'audit') =>
    api.get<Blob>(`/export/${kind}`, { responseType: 'blob' }),
};


export const stteAPI = {
  getOrg:              ()          => api.get('/stte/org').catch(() => ({ data: null })),
  updateOrg:           (d: any)    => api.patch('/stte/org', d),
  getAIConfig:         ()          => api.get('/stte/ai').catch(() => ({ data: null })),
  updateAIConfig:      (d: any)    => api.patch('/stte/ai', d),
  getBackups:          ()          => api.get('/stte/backups').catch(() => ({ data: null })),
  triggerBackup:       ()          => api.post('/stte/backups/trigger', {}),
  testBackupStorage:   (d: any)    => api.post('/stte/backups/test', d),
  downloadBackupUrl:   (id: string) => `/api/stte/backups/${encodeURIComponent(id)}/download`,
  updateBackupConfig:  (d: any)    => api.patch('/stte/backups/config', d),
  getUpdates:          ()          => api.get('/stte/updates').catch(() => ({ data: null })),
  checkUpdates:        ()          => api.post('/stte/updates/check', {}),
  getLicense:          ()          => api.get('/stte/license').catch(() => ({ data: null })),
  activateLicense:     (d: any)    => api.post('/stte/license/activate', d),
  getAgentsConfig:     ()          => api.get('/stte/agents-config').catch(() => ({ data: null })),
  updateAgentsConfig:  (d: any)    => api.patch('/stte/agents-config', d),
  getAudit:            ()          => api.get('/stte/audit').catch(() => ({ data: [] })),
};

export const aiaAPI = {
  getDashboard:            ()                       => api.get('/aia/dashboard').catch(() => ({ data: null })),
  getSessions:             (params?: any)           => api.get('/aia/sessions', { params }).catch(() => ({ data: [] })),
  createSession:           (data: any)              => api.post('/aia/sessions', data),
  getMessages:             (id: string)             => api.get(`/aia/sessions/${id}/messages`).catch(() => ({ data: [] })),
  updateSession:           (id: string, data: any)  => api.patch(`/aia/sessions/${id}`, data),
  deleteSession:           (id: string)             => api.delete(`/aia/sessions/${id}`),
  chat:                    (data: any)              => api.post('/aia/chat', data),
  getRecommendations:      ()                       => api.get('/aia/recommendations').catch(() => ({ data: [] })),
  generateRecommendations: ()                       => api.post('/aia/recommendations/generate'),
  updateRecommendation:    (id: string, data: any)  => api.patch(`/aia/recommendations/${id}`, data),
  getActions:              ()                       => api.get('/aia/actions').catch(() => ({ data: [] })),
  createAction:            (data: any)              => api.post('/aia/actions', data),
  approveAction:           (id: string, data: any)  => api.patch(`/aia/actions/${id}/approve`, data),
  getPrompts:              (params?: any)           => api.get('/aia/prompts', { params }).catch(() => ({ data: [] })),
  createPrompt:            (data: any)              => api.post('/aia/prompts', data),
  deletePrompt:            (id: string)             => api.delete(`/aia/prompts/${id}`),
  usePrompt:               (id: string)             => api.post(`/aia/prompts/${id}/use`).catch(() => ({})),
  getAnalytics:            ()                       => api.get('/aia/analytics').catch(() => ({ data: null })),
  getReports:              ()                       => api.get('/aia/reports').catch(() => ({ data: [] })),
  generateReport:          (data: any)              => api.post('/aia/reports', data),
  deleteReport:            (id: string)             => api.delete(`/aia/reports/${id}`),
  getAudit:                ()                       => api.get('/aia/audit').catch(() => ({ data: [] })),
};

export const aiAPI = {
  triageAlert:      (alertId: number)                           => api.post(`/ai/triage/${alertId}`),
  summarizeIncident:(id: number)                                => api.post(`/ai/incidents/${id}/summarize`),
  runAnomaly:       (agentId: number) => api.post(`/ai/anomaly/${agentId}`, undefined, { timeout: 130000 }),
  getAnomalyAssessment: (agentId: number) => api.get<AnomalyAssessmentView>('/ai/anomalies', { params: { agent_id: agentId, view: 'assessment' } }),
  chat:             (message: string, history: any[])           => api.post('/ai/chat', { message, history }),
  getChatHistory:   ()                                          => api.get('/ai/chat/history'),
  clearChatHistory: ()                                          => api.delete('/ai/chat/history'),
};

export const fimAPI = {
  getBaseline:    (agentId: number) => api.get<FIMBaselineView>(`/agents/${agentId}/fim/baseline`, { params: { view: 'scan' } }),
  acceptBaseline: (agentId: number, { file_path, id }: FIMAlert) => api.post(`/agents/${agentId}/fim/baseline/accept`, { file_path, alert_id: id }),
};

export const mitreAPI = {
  getMappings: () => api.get('/mitre/mappings'),
};



export const correlationAPI = {
  getAll:          ()                               => api.get('/correlation/rules'),
  create:          (rule: any)                      => api.post('/correlation/rules', rule),
  update:          (id: number, rule: any)          => api.put(`/correlation/rules/${id}`, rule),
  toggle:          (id: number, enabled: boolean)   => api.patch(`/correlation/rules/${id}/toggle`, { enabled }),
  delete:          (id: number)                     => api.delete(`/correlation/rules/${id}`),
  getMatches:      (ruleId?: number)                => api.get('/correlation/matches', { params: ruleId ? { rule_id: ruleId } : {} }),
  // Enterprise
  getOverview:     (hours = 24)                     => api.get('/correlation/overview', { params: { hours } }).catch(() => ({ data: null })),
  getTrends:       (hours = 24)                     => api.get('/correlation/trends', { params: { hours } }).catch(() => ({ data: null })),
  getAnalytics:    (limit = 50)                     => api.get('/correlation/analytics', { params: { limit } }).catch(() => ({ data: null })),
  getGraph:        (hours = 24)                     => api.get('/correlation/graph', { params: { hours } }).catch(() => ({ data: null })),
  getAlertGrouping:(hours = 24)                     => api.get('/correlation/alert-grouping', { params: { hours } }).catch(() => ({ data: null })),
  getPerformance:  ()                               => api.get('/correlation/performance').catch(() => ({ data: null })),
  aiAnalysis:      (action: string, context?: string) => api.post('/correlation/ai-analysis', { action, context: context ?? '' }),
  simulate:        (chain: string[], windowMinutes = 10) => api.post('/correlation/simulate', { chain, window_minutes: windowMinutes }),
};

export type APIKey = {
  id: number;
  label: string;
  key_prefix: string;
  role: string;
  created_by: string;
  last_used_at: string | null;
  expires_at: string | null;
  revoked_at: string | null;
  role_unavailable: boolean;
};

export const apiKeysAPI = {
  getAll:  ()                                                     => api.get<APIKey[]>('/api-keys'),
  create:  (label: string, role: string, expiresInDays?: number)  =>
    api.post<{ key: string; api_key: APIKey }>('/api-keys', { label, role, expires_in_days: expiresInDays ?? 0 }),
  revoke:  (id: number)                                           => api.delete(`/api-keys/${id}`),
};

export const customRolesAPI = {
  getAll:        ()                                          => api.get('/custom-roles'),
  getPermissions:()                                          => api.get('/permissions'),
  create:        (name: string, permissions: string[])       => api.post('/custom-roles', { name, permissions }),
  update:        (id: number, permissions: string[])         => api.put(`/custom-roles/${id}`, { permissions }),
  delete:        (id: number)                                => api.delete(`/custom-roles/${id}`),
};

export const tneAPI = {
  getDashboard:       ()                  => api.get('/tne/dashboard').catch(() => ({ data: null })),
  getTenants:         (params?: any)      => api.get('/tne/tenants', { params }).catch(() => ({ data: [] })),
  createTenant:       (data: any)         => api.post('/tne/tenants', data),
  getTenantDetail:    (ref: string)       => api.get(`/tne/tenants/${ref}`).catch(() => ({ data: null })),
  updateTenant:       (ref: string, d: any) => api.patch(`/tne/tenants/${ref}`, d),
  updateStatus:       (ref: string, status: string) => api.patch(`/tne/tenants/${ref}/status`, { status }),
  getModules:         (ref: string)       => api.get(`/tne/tenants/${ref}/modules`).catch(() => ({ data: [] })),
  updateModule:       (ref: string, d: any) => api.patch(`/tne/tenants/${ref}/modules`, d),
  getResources:       (ref: string)       => api.get(`/tne/tenants/${ref}/resources`).catch(() => ({ data: null })),
  updateResources:    (ref: string, d: any) => api.patch(`/tne/tenants/${ref}/resources`, d),
  getHealth:          (ref: string)       => api.get(`/tne/tenants/${ref}/health`).catch(() => ({ data: [] })),
  getTenantUsage:     (ref: string)       => api.get(`/tne/tenants/${ref}/usage`).catch(() => ({ data: null })),
  getBilling:         (ref: string)       => api.get(`/tne/tenants/${ref}/billing`).catch(() => ({ data: null })),
  getPlatformHealth:  ()                  => api.get('/tne/health').catch(() => ({ data: null })),
  getAnalytics:       ()                  => api.get('/tne/analytics').catch(() => ({ data: null })),
  askAI:              (d: any)            => api.post('/tne/ai', d),
  getReports:         ()                  => api.get('/tne/reports').catch(() => ({ data: null })),
  getAudit:           ()                  => api.get('/tne/audit').catch(() => ({ data: [] })),
};

export const platformAPI = {
  getCapabilities:  ()                                                                            => api.get('/platform/capabilities'),
  getTenants:       ()                                                                            => api.get('/platform/tenants'),
  createTenant:     (name: string, slug: string, adminUsername: string, adminEmail: string)        =>
    api.post('/platform/tenants', { name, slug, admin_username: adminUsername, admin_email: adminEmail }),
  toggleTenant:     (id: number, active: boolean)                                                  => api.patch(`/platform/tenants/${id}/toggle`, { is_active: active }),
  deleteTenant:     (id: number)                                                                   => api.delete(`/platform/tenants/${id}`),
  getReleases:      ()                                                                            => api.get('/platform/agent-releases'),
  publishRelease:   (data: { platform: string; version: string; sha256: string; download_url: string }) =>
    api.post('/platform/agent-releases', data),
  getTenantDomains: (id: number)                       => api.get(`/platform/tenants/${id}/domains`),
  addTenantDomain:  (id: number, domain: string)       => api.post(`/platform/tenants/${id}/domains`, { domain }),
  deleteTenantDomain: (tenantID: number, domainID: number) => api.delete(`/platform/tenants/${tenantID}/domains/${domainID}`),
  // SaaS admin
  getSaasMode:         ()                              => api.get('/platform/saas/mode'),
  setSaasMode:         (enabled: boolean)              => api.post('/platform/saas/mode', { enabled }),
  getSaasStats:        ()                              => api.get('/platform/saas/stats'),
  getAllSubscriptions:  ()                              => api.get('/platform/saas/subscriptions'),
  updateSubscription:  (tenantID: number, data: { plan: string; status: string; notes?: string }) =>
    api.patch(`/platform/saas/subscriptions/${tenantID}`, data),
  getAllPlans:          ()                              => api.get('/platform/saas/plans'),
  // License admin
  getLicenseMode:      ()                              => api.get('/platform/license/mode'),
  setLicenseMode:      (enabled: boolean)              => api.post('/platform/license/mode', { enabled }),
  getLicenseKeys:      ()                              => api.get('/platform/license/keys'),
  generateLicenseKey:  (data: {
    customer_name: string; customer_email: string; tier: string;
    agent_limit: number; user_limit: number; expires_at: string; notes?: string;
  })                                                   => api.post('/platform/license/keys', data),
  revokeLicenseKey:    (keyID: string, reason?: string) =>
    api.delete(`/platform/license/keys/${keyID}${reason ? `?reason=${encodeURIComponent(reason)}` : ''}`),
  regenerateLicenseToken: (keyID: string)              => api.post(`/platform/license/keys/${keyID}/regenerate`, {}),
};

export const billingAPI = {
  getSubscription:   ()                              => api.get('/billing/subscription'),
  getPlans:          ()                              => api.get('/billing/plans'),
  requestUpgrade:    (plan: string, message?: string) => api.post('/billing/request-upgrade', { plan, message: message ?? '' }),
  createCheckout:    (plan: string, purchaseType?: 'saas' | 'self_hosted') =>
    api.post('/billing/checkout', { plan, purchase_type: purchaseType ?? '' }),
  createPortal:      ()                              => api.post('/billing/portal', {}),
  getInvoices:       ()                              => api.get('/billing/invoices').catch(() => ({ data: { invoices: [] } })),
};

export const ssoAPI = {
  discover: (email: string) => api.get(`/auth/sso-discover?email=${encodeURIComponent(email)}`),
};



export const cmdbAPI = {
  getDashboard:          ()                    => api.get('/ace/dashboard').catch(() => ({ data: null })),
  getAssets:             (params?: any)        => api.get('/ace/assets', { params }).catch(() => ({ data: [] })),
  createAsset:           (d: any)              => api.post('/ace/assets', d),
  getAssetDetail:        (id: string)          => api.get(`/ace/assets/${id}`).catch(() => ({ data: null })),
  updateAsset:           (id: string, d: any)  => api.patch(`/ace/assets/${id}`, d),
  deleteAsset:           (id: string)          => api.delete(`/ace/assets/${id}`),
  getTimeline:           (id: string)          => api.get(`/ace/assets/${id}/timeline`).catch(() => ({ data: [] })),
  getRelationships:      (assetId?: string)    => api.get('/ace/relationships', { params: assetId ? { asset_id: assetId } : {} }).catch(() => ({ data: { nodes: [], edges: [] } })),
  createRelationship:    (d: any)              => api.post('/ace/relationships', d),
  getDiscovery:          ()                    => api.get('/ace/discovery').catch(() => ({ data: null })),
  getHealth:             ()                    => api.get('/ace/health').catch(() => ({ data: null })),
  getRisk:               ()                    => api.get('/ace/risk').catch(() => ({ data: null })),
  getAnalytics:          ()                    => api.get('/ace/analytics').catch(() => ({ data: null })),
  getCompliance:         ()                    => api.get('/ace/compliance').catch(() => ({ data: null })),
  getSecurityEvents:     (assetId?: string)    => api.get('/ace/security', { params: assetId ? { asset_id: assetId } : {} }).catch(() => ({ data: { events: [] } })),
  bulkOperation:         (data: any)           => api.post('/ace/bulk', data),
  getReports:            ()                    => api.get('/ace/reports').catch(() => ({ data: [] })),
  generateReport:        (data: any)           => api.post('/ace/reports', data),
  deleteReport:          (id: string)          => api.delete(`/ace/reports/${encodeURIComponent(id)}`),
  getNotifications:      ()                    => api.get('/ace/notifications').catch(() => ({ data: [] })),
  markNotificationsRead: ()                    => api.patch('/ace/notifications/read', {}),
  getAudit:              ()                    => api.get('/ace/audit').catch(() => ({ data: [] })),
  ai:                    (data: any)           => api.post('/ace/ai', data),
};

export const executiveAPI = {
  getMetrics:          ()         => api.get('/executive/metrics').catch(() => ({ data: null })),
  downloadReport:      ()         => api.get('/executive/report/download', { responseType: 'blob' }),
  getDashboard:        ()         => api.get('/exe/dashboard').catch(() => ({ data: null })),
  getRisk:             ()         => api.get('/exe/risk').catch(() => ({ data: null })),
  getKPIs:             ()         => api.get('/exe/kpis').catch(() => ({ data: null })),
  getBusinessImpact:   ()         => api.get('/exe/business-impact').catch(() => ({ data: null })),
  getThreatLandscape:  ()         => api.get('/exe/threat-landscape').catch(() => ({ data: null })),
  getCompliance:       ()         => api.get('/exe/compliance').catch(() => ({ data: null })),
  getVulns:            ()         => api.get('/exe/vulnerabilities').catch(() => ({ data: null })),
  getIncidents:        ()         => api.get('/exe/incidents').catch(() => ({ data: null })),
  getAssets:           ()         => api.get('/exe/assets').catch(() => ({ data: null })),
  getForecasting:      ()         => api.get('/exe/forecasting').catch(() => ({ data: null })),
  getAnalytics:        ()         => api.get('/exe/analytics').catch(() => ({ data: null })),
  getReports:          ()         => api.get('/exe/reports').catch(() => ({ data: [] })),
  generateReport:      (data:any) => api.post('/exe/reports', data),
  getNotifications:    ()         => api.get('/exe/notifications').catch(() => ({ data: [] })),
  markNotificationsRead: ()       => api.patch('/exe/notifications/read', {}),
  getIntegrations:     ()         => api.get('/exe/integrations').catch(() => ({ data: [] })),
  getAudit:            ()         => api.get('/exe/audit').catch(() => ({ data: [] })),
  ai:                  (data:any) => api.post('/exe/ai', data),
};

export const scheduledReportsAPI = {
  getAll:   ()                          => api.get('/scheduled-reports'),
  create:   (data: any)                => api.post('/scheduled-reports', data),
  update:   (id: number, data: any)    => api.put(`/scheduled-reports/${id}`, data),
  setEnabled: (id: number, enabled: boolean) => api.patch(`/scheduled-reports/${id}/status`, { enabled }),
  skipOverdue: (id: number, runAt: string) =>
    api.post<{ next_run_at: string }>(`/scheduled-reports/${id}/skip-overdue`, { run_at: runAt }),
  delete:   (id: number)               => api.delete(`/scheduled-reports/${id}`),
};



export const investigateAPI = {
  getContext: (alertID: number) => api.get(`/alerts/${alertID}/investigate`),
  getEvidence: (alertID: number) => api.get<AlertEvidence>(`/alerts/${alertID}/evidence`),
};

export const uebaAPI = {
  getUsers:         (params?: Record<string, any>) => api.get('/ueba/users', { params }),
  getEvents:        (params?: Record<string, any>) => api.get('/ueba/events', { params }),
  analyze:          ()                             => api.post('/ueba/analyze'),
  // Enterprise additions
  getAnalytics:     ()                             => api.get('/ueba/analytics').catch(() => ({ data: null })),
  getUserDetail:    (username: string)             => api.get(`/ueba/users/${encodeURIComponent(username)}`).catch(() => ({ data: null })),
  getUserTimeline:  (username: string)             => api.get(`/ueba/users/${encodeURIComponent(username)}/timeline`).catch(() => ({ data: { events: [] } })),
  getPeerComparison:(username: string)             => api.get(`/ueba/users/${encodeURIComponent(username)}/peer-comparison`).catch(() => ({ data: null })),
  getAIInsights:    (username: string)             => api.post(`/ueba/users/${encodeURIComponent(username)}/ai-insights`),
  responseAction:   (username: string, action: string, params?: Record<string, string>) =>
    api.post(`/ueba/users/${encodeURIComponent(username)}/response-action`, { action, params: params ?? {} }),
  getWatchlist:     ()                             => api.get('/ueba/watchlist').catch(() => ({ data: { watchlist: [] } })),
  addToWatchlist:   (username: string, category: string) => api.post('/ueba/watchlist', { username, category }),
  removeFromWatchlist: (username: string)          => api.delete(`/ueba/watchlist/${encodeURIComponent(username)}`),
};

export const insiderThreatAPI = {
  getScores:      (days: number, minScore: number) =>
    api.get('/insider-threat', { params: { days, min_score: minScore } }),
  getSummary:     () => api.get('/insider-threat/summary'),
  // Enterprise additions
  getAnalytics:   () => api.get('/insider-threat/analytics').catch(() => ({ data: null })),
  getUserDetail:  (username: string) => api.get(`/insider-threat/users/${encodeURIComponent(username)}`).catch(() => ({ data: null })),
  getUserTimeline:(username: string) => api.get(`/insider-threat/users/${encodeURIComponent(username)}/timeline`).catch(() => ({ data: { events: [] } })),
  aiAnalysis:     (username: string) => api.post(`/insider-threat/users/${encodeURIComponent(username)}/ai-analysis`),
  responseAction: (username: string, action: string, params?: Record<string, string>) =>
    api.post(`/insider-threat/users/${encodeURIComponent(username)}/response-action`, { action, params: params ?? {} }),
  getPolicyViolations: (username?: string) =>
    api.get('/insider-threat/policy-violations', { params: username ? { username } : undefined }).catch(() => ({ data: { violations: [] } })),
  getPolicies:    () => api.get('/insider-threat/policies').catch(() => ({ data: { policies: [] } })),
  createPolicy:   (data: any) => api.post('/insider-threat/policies', data),
  getWatchlist:   () => api.get('/insider-threat/watchlist').catch(() => ({ data: { watchlist: [] } })),
  addToWatchlist: (username: string, category: string) => api.post('/insider-threat/watchlist', { username, category }),
  removeFromWatchlist: (username: string) => api.delete(`/insider-threat/watchlist/${encodeURIComponent(username)}`),
};

export const nbaAPI = {
  getAnomalies:         (limit = 200)         => api.get('/nba/anomalies', { params: { limit } }),
  acknowledge:          (id: number)           => api.post(`/nba/anomalies/${id}/acknowledge`),
  getBaseline:          (agentId: number)      => api.get(`/nba/baseline/${agentId}`),
  analyze:              ()                     => api.post('/nba/analyze'),
  getOverview:          (minutes = 60)         => api.get('/nba/overview', { params: { minutes } }).catch(() => ({ data: null })),
  getFlows:             (params?: { proto?: string; ip?: string; host?: string; minutes?: number; limit?: number }) =>
                          api.get('/nba/flows', { params }).catch(() => ({ data: null })),
  getTrafficAnalysis:   (hours = 24)           => api.get('/nba/traffic-analysis', { params: { hours } }).catch(() => ({ data: null })),
  getDnsAnalytics:      (hours = 24)           => api.get('/nba/dns-analytics', { params: { hours } }).catch(() => ({ data: null })),
  getTlsAnalytics:      (hours = 24)           => api.get('/nba/tls-analytics', { params: { hours } }).catch(() => ({ data: null })),
  getBeacons:           ()                     => api.get('/nba/beacons').catch(() => ({ data: null })),
  getLateralMovement:   ()                     => api.get('/nba/lateral-movement').catch(() => ({ data: null })),
  getThreatIntel:       (hours = 24)           => api.get('/nba/threat-intel', { params: { hours } }).catch(() => ({ data: null })),
  aiInsights:           (body: { context?: string; host?: string }) => api.post('/nba/ai-insights', body),
  responseAction:       (action: string, params?: Record<string, unknown>) => api.post('/nba/response-action', { action, ...params }),
  getMitreMapping:      ()                     => api.get('/nba/mitre-mapping').catch(() => ({ data: null })),
  getProtocolBreakdown: (hours = 24)           => api.get('/nba/protocol-breakdown', { params: { hours } }).catch(() => ({ data: null })),
  getHostTimeline:      (host: string, hours = 24) => api.get('/nba/host-timeline', { params: { host, hours } }).catch(() => ({ data: null })),
  getAnalytics:         (hours = 24)           => api.get('/nba/analytics', { params: { hours } }).catch(() => ({ data: null })),
};

export const dpiAPI = {
  getFindings: (params?: {
    agent_id?: number;
    finding_type?: string;
    severity?: string;
    alert_only?: boolean;
    limit?: number;
    offset?: number;
  }) => api.get('/dpi/findings', { params }),
  getSummary:           ()                            => api.get('/dpi/summary'),
  getOverview:          (hours = 24)                  => api.get('/dpi/overview', { params: { hours } }).catch(() => ({ data: null })),
  getSessions:          (params?: { proto?: string; hours?: number; limit?: number }) =>
                          api.get('/dpi/sessions', { params }),
  getHTTPInspection:    (params?: { q?: string; hours?: number; limit?: number }) =>
                          api.get('/dpi/http-inspection', { params }).catch(() => ({ data: null })),
  getDNSInspection:     (hours = 24)                  => api.get('/dpi/dns-inspection', { params: { hours } }).catch(() => ({ data: null })),
  getTLSInspection:     (hours = 24)                  => api.get('/dpi/tls-inspection', { params: { hours } }).catch(() => ({ data: null })),
  getFiles:             (hours = 24)                  => api.get('/dpi/files', { params: { hours } }).catch(() => ({ data: null })),
  getDLP:               (hours = 24)                  => api.get('/dpi/dlp', { params: { hours } }).catch(() => ({ data: null })),
  getAnalytics:         (hours = 24)                  => api.get('/dpi/analytics', { params: { hours } }).catch(() => ({ data: null })),
  getPerformance:       ()                            => api.get('/dpi/performance').catch(() => ({ data: null })),
  getProtocolAnomalies: (hours = 24)                  => api.get('/dpi/protocol-anomalies', { params: { hours } }).catch(() => ({ data: null })),
  search:               (q: string)                   => api.get('/dpi/search', { params: { q } }).catch(() => ({ data: null })),
  aiInspect:            (body: { context?: string; finding_id?: number; session_key?: string }) =>
                          api.post('/dpi/ai-inspect', body),
  responseAction:       (action: string, params?: Record<string, unknown>) =>
                          api.post('/dpi/response-action', { action, ...params }),
};

export interface SigmaReplaySample {
  source?: string;
  message: string;
  expected_match: boolean;
}

export interface SigmaReplayResult {
  events_replayed: number;
  events_skipped: number;
  log_limit_hit: boolean;
  rule_limit_hit: boolean;
  rules: Array<{
    id: number;
    title: string;
    status: string;
    enabled: boolean;
    eligible_events: number;
    matched_events: number;
    outcomes?: { expected_matches: number; missed_matches: number; unexpected_matches: number };
  }>;
  fixtures?: Array<{ event_number: number; expected_match: boolean; eligible: boolean; matched: boolean }>;
}

export const detectionAPI = {
  getOverview:    (hours = 24)                               => api.get('/detection/overview', { params: { hours } }).catch(() => ({ data: null })),
  getTrends:      (hours = 24)                               => api.get('/detection/trends', { params: { hours } }).catch(() => ({ data: null })),
  getCoverage:    ()                                         => api.get('/detection/coverage').catch(() => ({ data: null })),
  getAnalytics:   (limit = 50)                               => api.get('/detection/analytics', { params: { limit } }).catch(() => ({ data: null })),
  getPerformance: ()                                         => api.get('/detection/performance').catch(() => ({ data: null })),
  aiAssistant:    (action: string, content: string, context?: string) =>
                    api.post('/detection/ai-assistant', { action, content, context: context ?? '' }),
  simulate:       (ruleType: string, ruleId: number, hours = 24) =>
                    api.post('/detection/simulate', { rule_type: ruleType, rule_id: ruleId, hours }),
  replaySigma:    (ruleId: number, hours: number, samples?: SigmaReplaySample[]) =>
                    api.post<SigmaReplayResult>('/detection/replay', { rule_id: ruleId, hours, samples }),
};

export const sessionsAPI = {
  getMy:          ()          => api.get<{ sessions: UserSession[] }>('/auth/sessions'),
  getAll:         ()          => api.get<{ sessions: UserSession[] }>('/sessions'),
  revoke:         (id: number)=> api.delete(`/sessions/${id}`),
};

export const liveStreamAPI = {
  issueTicket: (signal: AbortSignal) =>
    api.post<{ ticket: string; same_origin?: boolean }>('/ws/ticket', undefined, { signal }),
};

export const securityPolicyAPI = {
  get:    ()          => api.get('/security-policy'),
  update: (data: any) => api.put('/security-policy', data),
};


export type MDMELegacyAction = {
  action_id: string;
  device_id: string;
  device_name: string | null;
  action_type: string;
  status: string;
  initiated_by: string;
  result: string | null;
  created_at: string | null;
};

export type MDMEThreatInventory = {
  summary: { open: number; investigating: number; resolved: number };
  threats: {
    threat_id: string;
    device_id: string;
    device_name: string | null;
    threat_type: string;
    title: string;
    description: string | null;
    severity: string;
    status: string;
    detected_at: string | null;
    resolved_at: string | null;
    resolved_by: string | null;
  }[];
};

export type MDMEAppInventory = {
  apps: {
    app_name: string;
    bundle_id: string | null;
    version: string | null;
    vendor: string | null;
    category: string | null;
    status: string | null;
    device_count: number;
    last_installed_at: string | null;
  }[];
  total: number;
  summary: { approved: number; risky: number; blocked: number };
};

export type MDMEPolicyRecord = {
  policy_id: string;
  name: string;
  policy_type: string;
  platform: string;
  enabled: boolean | null;
  priority: number | null;
  min_os_version: string | null;
  require_encryption: boolean | null;
  require_screen_lock: boolean | null;
  screen_lock_timeout: number | null;
  require_biometric: boolean | null;
  block_camera: boolean | null;
  block_usb: boolean | null;
  block_bluetooth: boolean | null;
  require_vpn: boolean | null;
  require_complex_password: boolean | null;
  min_password_length: number | null;
};

export type MDMEFleetDashboard = {
  total: number;
  enrolled: number;
  unmanaged: number;
  compliant: number;
  non_compliant: number;
  unknown_compliance: number;
  rooted_jailbroken: number;
  lost: number;
  quarantined: number;
  enrollment_rate: number | null;
  compliance_rate: number | null;
  avg_risk_score: number | null;
  risk_observations: number;
  open_threats: number;
  by_platform: { platform: string; count: number }[];
  recent_checkins: { device_id: string; device_name: string; platform: string; compliance_status: string; last_checkin_at: string }[];
};

export type MDMEFleetAnalytics = {
  os_distribution: { platform: string; os_version: string | null; count: number }[];
  dept_distribution: { department: string | null; count: number }[];
  enrollment_trend: { month_start: string; enrolled: number }[];
  top_apps: { app_name: string; bundle_id: string | null; category: string | null; device_count: number }[];
};

export type MDMEComplianceSummary = {
  total: number;
  compliant: number;
  non_compliant: number;
  unknown: number;
  compliance_rate: number;
  controls: {
    control: string;
    passed: number;
    failed: number;
    unknown: number;
    not_applicable: number;
    pct: number;
  }[];
  violations: { violation: string; count: number; severity: string }[];
  non_compliant_devices: {
    device_id: string;
    device_name: string;
    owner: string | null;
    department: string | null;
    risk_score: number | null;
  }[];
};

export const mdmeAPI = {
  getDashboard:          ()                     => api.get<MDMEFleetDashboard>('/mdme/dashboard'),
  getDevices:            (params?: any)         => api.get('/mdme/devices', { params }),
  getDeviceDetail:       (id: string)           => api.get(`/mdme/devices/${encodeURIComponent(id)}`),
  getTimeline:           (id: string)           => api.get(`/mdme/devices/${id}/timeline`).catch(() => ({ data: [] })),
  getApps:               (params: { status?: string; search?: string; page: number; limit: number }) =>
    api.get<MDMEAppInventory>('/mdme/apps', { params }),
  getPolicies:           ()                     => api.get<MDMEPolicyRecord[]>('/mdme/policies'),
  getCompliance:         ()                     => api.get<MDMEComplianceSummary>('/mdme/compliance'),
  getRemoteActions:      ()                     => api.get<MDMELegacyAction[]>('/mdme/remote-actions'),
  getThreats:            ()                     => api.get<MDMEThreatInventory>('/mdme/threats'),
  updateThreat:          (id: string, status: 'investigating' | 'resolved') =>
    api.patch(`/mdme/threats/${encodeURIComponent(id)}`, { status }),
  getAnalytics:          ()                     => api.get<MDMEFleetAnalytics>('/mdme/analytics'),
  ai:                    (data: any)            => api.post('/mdme/ai', data),
  getReports:            ()                     => api.get('/mdme/reports').catch(() => ({ data: [] })),
  generateReport:        (data: any)            => api.post('/mdme/reports', data),
  deleteReport:          (id: string)           => api.delete(`/mdme/reports/${encodeURIComponent(id)}`),
  getNotifications:      ()                     => api.get('/mdme/notifications').catch(() => ({ data: [] })),
  markNotificationsRead: ()                     => api.patch('/mdme/notifications/read', {}),
  getAudit:              ()                     => api.get('/mdme/audit').catch(() => ({ data: [] })),
};

export type MDMEnrollmentStatus = 'enrolled' | 'pending' | 'blocked' | 'unenrolled';

export type EnrolledDevice = {
  id: number;
  agent_id?: number;
  device_name: string;
  model: string;
  manufacturer?: string;
  hardware?: string;
  platform: string;
  os_version: string;
  security_patch_level?: string;
  owner_email?: string;
  enrollment_type?: string;
  compliance_status?: string;
  status: MDMEnrollmentStatus;
  is_encrypted?: boolean;
  has_passcode?: boolean;
  is_jailbroken?: boolean;
  developer_mode_on?: boolean;
  usb_debugging_enabled?: boolean;
  unknown_sources_enabled?: boolean;
  vpn_active?: boolean;
  biometric_enrolled?: boolean;
  battery_level?: number;
  battery_charging?: boolean;
  network_type?: string;
  wifi_ssid?: string;
  storage_total_gb?: number;
  storage_free_gb?: number;
  ram_total_mb?: number;
  last_check_in?: string;
  last_app_scan_at?: string;
  app_snapshot_received_at?: string;
  total_app_count: number;
};

export type MDMCommandRecord = {
  id: number;
  command_type: string;
  status: string;
  queued_at: string;
  error_msg?: string;
};

export type MDMPolicyRule = { rule_type: string; value: string; severity: string };
export type MDMPolicyInput = {
  name: string;
  description: string;
  platforms: string[];
  is_active: boolean;
  rules: MDMPolicyRule[];
};
export type MDMPolicy = MDMPolicyInput & { id: number };
export type MDMComplianceOutcome = 'compliant' | 'non_compliant' | 'unknown';
export type MDMComplianceRow = {
  id: number;
  name: string;
  platform: string;
  status: MDMComplianceOutcome;
  reason: string;
  last_check_in?: string;
};
export type MDMComplianceSummary = {
  total: number;
  compliant: number;
  non_compliant: number;
  unknown: number;
  as_of: string;
  top_failures: { rule_type: string; count: number }[];
  devices: MDMComplianceRow[];
};
export type MDMDeviceCompliance = {
  status: MDMComplianceOutcome;
  reason: string;
  results: {
    rule_id: number;
    rule_type: string;
    policy_name: string;
    severity: string;
    status: 'pass' | 'fail' | 'unknown';
    actual_value: string;
  }[];
};

export type MDMAppSnapshot = {
  captured_at: string | null;
  apps: {
    id: number;
    package_name: string;
    app_name: string;
    version: string;
    installer: string;
    is_system_app: boolean;
  }[];
};

export const mdmAPI = {
  // Devices
  getDevices:     (params?: { platform?: string; status?: string; owner_email?: string }) =>
    api.get<{ devices: EnrolledDevice[] }>('/mdm/devices', { params }),
  getDevice:      (id: number) => api.get(`/mdm/devices/${id}`),
  getAppSnapshot: (id: number) => api.get<MDMAppSnapshot>(`/mdm/devices/${id}/apps`),
  unenrollDevice: (id: number) => api.delete<{ status: MDMEnrollmentStatus }>(`/mdm/devices/${id}`),
  blockDevice:    (id: number) => api.post<{ status: MDMEnrollmentStatus }>(`/mdm/devices/${id}/block`),
  unblockDevice:  (id: number) => api.post<{ status: MDMEnrollmentStatus }>(`/mdm/devices/${id}/unblock`),
  getCompliance: (id: number) => api.get<MDMDeviceCompliance>(`/mdm/devices/${id}/compliance`),
  getComplianceSummary: () => api.get<MDMComplianceSummary>('/mdm/compliance/summary'),
  runCompliance: () => api.post<MDMComplianceSummary>('/mdm/compliance/run'),
  getPolicies: () => api.get<{ policies: MDMPolicy[] }>('/mdm/policies'),
  savePolicy: (policy: MDMPolicyInput, id?: number) => id !== undefined
    ? api.put<{ id: number }>(`/mdm/policies/${id}`, policy)
    : api.post<{ id: number }>('/mdm/policies', policy),
  deletePolicy: (id: number) => api.delete(`/mdm/policies/${id}`),

  // Commands
  queueCommand:   (deviceId: number, commandType: string, payload?: Record<string, unknown>) =>
    api.post<{ command_id: number; status: 'pending' }>(`/mdm/devices/${deviceId}/commands`, { command_type: commandType, payload: payload ?? {} }),
  getCommands:    (deviceId: number, limit = 50) =>
    api.get<{ commands: MDMCommandRecord[] }>(`/mdm/devices/${deviceId}/commands`, { params: { limit } }),
  cancelRefresh: (deviceId: number, commandId: number) =>
    api.post<void>(`/mdm/devices/${deviceId}/commands/${commandId}/cancel`),

  // Enrollment tokens
  getTokens:   () => api.get('/mdm/enrollment-tokens'),
  createRecoveryGrant: (deviceId: number) =>
    api.post<{ token: string; expires_at: string }>(`/mdm/devices/${deviceId}/recovery-grant`),
  getTokenStatus: (id: number) => api.get(`/mdm/enrollment-tokens/${id}`),
  createToken: (label: string, platform = 'any', maxUses?: number, expiresIn?: number) =>
    api.post('/mdm/enrollment-tokens', { label, platform, max_uses: maxUses, expires_in: expiresIn }),
  revokeToken: (id: number) => api.delete(`/mdm/enrollment-tokens/${id}`),
};

export const clustersAPI = {
  getAll:      (limit = 200)             => api.get('/clusters', { params: { limit } }).catch(() => ({ data: [] })),
  getAlerts:   (id: number)              => api.get(`/clusters/${id}/alerts`).catch(() => ({ data: [] })),
  analyze:     ()                        => api.post('/clusters/analyze'),
  suppress:    (id: number)              => api.post(`/clusters/${id}/suppress`),
  // enterprise
  getOverview:  (hours = 24)             => api.get('/clusters/overview', { params: { hours } }),
  getList:      (status = '', limit = 100) => api.get('/clusters/list', { params: { status, limit } }),
  getAnalytics: ()                       => api.get('/clusters/analytics'),
  getCampaigns: ()                       => api.get('/clusters/campaigns'),
  getDetail:    (id: number)             => api.get(`/clusters/${id}/detail`),
  getTimeline:  (id: number)             => api.get(`/clusters/${id}/timeline`),
  getGraph:     (id: number)             => api.get(`/clusters/${id}/graph`),
  aiAnalysis:   (action: string, clusterId?: number, context?: string) =>
    api.post('/clusters/ai', { action, cluster_id: clusterId ?? 0, context: context ?? '' }),
  bulkAction:   (id: number, action: string, note?: string) =>
    api.post(`/clusters/${id}/bulk-action`, { action, note: note ?? '' }),
  merge:        (id: number, mergeIntoId: number) =>
    api.post(`/clusters/${id}/merge`, { merge_into_id: mergeIntoId }),
};

export const threatActorsAPI = {
  getAll:    ()                       => api.get('/threat-actors').catch(() => ({ data: [] })),
  create:    (data: any)              => api.post('/threat-actors', data),
  remove:    (id: number)             => api.delete(`/threat-actors/${id}`),
  update:    (id: number, data: any)  => api.patch(`/threat-actors/${id}`, data),
  getAlerts: (id: number, limit = 10) =>
    api.get(`/threat-actors/${id}/alerts`, { params: { limit } }).catch(() => ({ data: [] })),
  // enterprise
  getDashboard:         ()                              => api.get('/threat-actors/dashboard').catch(() => ({ data: null })),
  getAnalytics:         ()                              => api.get('/threat-actors/analytics').catch(() => ({ data: null })),
  ai:                   (action: string, actorId?: number, actorName?: string, context?: string) =>
    api.post('/threat-actors/ai', { action, actor_id: actorId ?? 0, actor_name: actorName ?? '', context: context ?? '' }),
  getProfile:           (id: number)                    => api.get(`/threat-actors/${id}/profile`).catch(() => ({ data: null })),
  getCampaigns:         (id: number)                    => api.get(`/threat-actors/${id}/campaigns`).catch(() => ({ data: null })),
  getMalware:           (id: number)                    => api.get(`/threat-actors/${id}/malware`).catch(() => ({ data: null })),
  getInfrastructure:    (id: number)                    => api.get(`/threat-actors/${id}/infrastructure`).catch(() => ({ data: null })),
  getExposure:          (id: number)                    => api.get(`/threat-actors/${id}/exposure`).catch(() => ({ data: null })),
  getDetectionCoverage: (id: number)                    => api.get(`/threat-actors/${id}/detection-coverage`).catch(() => ({ data: null })),
  getRelationships:     (id: number)                    => api.get(`/threat-actors/${id}/relationships`).catch(() => ({ data: null })),
  getTimeline:          (id: number)                    => api.get(`/threat-actors/${id}/timeline`).catch(() => ({ data: null })),
  getIOCs:              (id: number)                    => api.get(`/threat-actors/${id}/iocs`).catch(() => ({ data: null })),
  getMITRE:             (id: number)                    => api.get(`/threat-actors/${id}/mitre`).catch(() => ({ data: null })),
  hunt:                 (id: number, huntType: string)  => api.post(`/threat-actors/${id}/hunt`, { hunt_type: huntType }),
  response:             (id: number, action: string, note?: string) =>
    api.post(`/threat-actors/${id}/response`, { action, note: note ?? '' }),
};

export const ja3API = {
  getAll:       ()            => api.get('/ja3/fingerprints').catch(() => ({ data: [] })),
  create:       (data: any)   => api.post('/ja3/fingerprints', data),
  remove:       (id: number)  => api.delete(`/ja3/fingerprints/${id}`),
  detail:       (hash: string)=> api.get(`/ja3/fingerprints/${hash}/detail`).catch(() => ({ data: null })),
  // enterprise
  dashboard:    ()  => api.get('/ja3/dashboard').catch(() => ({ data: null })),
  analytics:    ()  => api.get('/ja3/analytics').catch(() => ({ data: null })),
  tlsStats:     ()  => api.get('/ja3/tls-stats').catch(() => ({ data: null })),
  behavioral:   ()  => api.get('/ja3/behavioral').catch(() => ({ data: null })),
  relationships:()  => api.get('/ja3/relationships').catch(() => ({ data: null })),
  threatIntel:  ()  => api.get('/ja3/threat-intel').catch(() => ({ data: null })),
  timeline:     ()  => api.get('/ja3/timeline').catch(() => ({ data: null })),
  watchlist:    ()  => api.get('/ja3/watchlist').catch(() => ({ data: [] })),
  addWatchlist: (body: { hash?: string; label: string; watch_type?: string }) => api.post('/ja3/watchlist', body),
  removeWatchlist: (id: number) => api.delete(`/ja3/watchlist/${id}`),
  ai:           (body: { action: string; hash?: string; threat_name?: string; prompt?: string; context?: string }) => api.post('/ja3/ai', body),
  export:       (body: { format: string; ids?: number[] }) => api.post('/ja3/export', body),
  bulk:         (action: string, ids: number[]) => api.post('/ja3/bulk', { action, ids }),
};

export const huntAPI = {
  getSaved:    ()              => api.get('/hunt/queries').catch(() => ({ data: [] })),
  run:         (data: any)     => api.post('/hunt/run', data),
  rerun:       (id: number)    => api.post(`/hunt/queries/${id}/run`, {}),
  deleteSaved: (id: number)    => api.delete(`/hunt/queries/${id}`),
  promote:     (data: any)     => api.post('/sigma/rules/from-hunt', data),
};

export const threatHuntAPI = {
  // Read
  dashboard:   ()            => api.get('/threat-hunt/dashboard').catch(() => ({ data: null })),
  library:     (params?: { category?: string; status?: string }) =>
    api.get('/threat-hunt/library', { params }).catch(() => ({ data: [] })),
  categories:  ()            => api.get('/threat-hunt/categories').catch(() => ({ data: null })),
  findings:    (params?: { hunt_id?: number; severity?: string; status?: string }) =>
    api.get('/threat-hunt/findings', { params }).catch(() => ({ data: [] })),
  metrics:     ()            => api.get('/threat-hunt/metrics').catch(() => ({ data: null })),
  mitreCoverage: ()          => api.get('/threat-hunt/mitre-coverage').catch(() => ({ data: null })),
  get:         (id: number)  => api.get(`/threat-hunt/${id}`).catch(() => ({ data: null })),
  comments:    (id: number)  => api.get(`/threat-hunt/${id}/comments`).catch(() => ({ data: [] })),
  // Mutate
  create:      (body: any)   => api.post('/threat-hunt', body),
  update:      (id: number, body: any) => api.patch(`/threat-hunt/${id}`, body),
  remove:      (id: number)  => api.delete(`/threat-hunt/${id}`),
  execute:     (id: number)  => api.post(`/threat-hunt/${id}/execute`, {}),
  schedule:    (id: number, body: any) => api.post(`/threat-hunt/${id}/schedule`, body),
  comment:     (id: number, content: string) => api.post(`/threat-hunt/${id}/comment`, { content }),
  ackFinding:  (fid: number, status: string) => api.post(`/threat-hunt/findings/${fid}/ack`, { status }),
  ai:          (body: { action: string; hunt_id?: number; hunt_name?: string; hypothesis?: string; category?: string; prompt?: string; context?: string }) =>
    api.post('/threat-hunt/ai', body),
  export:      (body: { hunt_id: number; format: string }) => api.post('/threat-hunt/export', body),
  response:    (body: { action: string; hunt_id?: number; finding_id?: number; target?: string; reason?: string }) =>
    api.post('/threat-hunt/response', body),
};

export const huntWorkbenchAPI = {
  getTemplates:   ()              => api.get('/hunt/templates').catch(() => ({ data: [] })),
  createTemplate: (data: any)     => api.post('/hunt/templates', data),
  deleteTemplate: (id: number)    => api.delete(`/hunt/templates/${id}`),
  getRuns:        ()              => api.get('/hunt/runs').catch(() => ({ data: [] })),
  getRunDetail:   (id: number)    => api.get(`/hunt/runs/${id}`),
  execute:        (data: any)     => api.post('/hunt/execute', data).catch(() => ({ data: null })),
  updateNotes:    (id: number, notes: string, severity: string) =>
    api.patch(`/hunt/runs/${id}/notes`, { notes, severity }),
  // enterprise
  dashboard:      () => api.get('/hunt/dashboard').catch(() => ({ data: null })),
  analytics:      () => api.get('/hunt/analytics').catch(() => ({ data: null })),
  mitreCoverage:  () => api.get('/hunt/mitre-coverage').catch(() => ({ data: null })),
  ai:             (body: { action: string; query?: string; results?: string; context?: string; prompt?: string; run_id?: number }) =>
    api.post('/hunt/ai', body),
  iocHunt:        (body: { ioc_type: string; value: string; time_range?: string }) =>
    api.post('/hunt/ioc', body),
  ttpHunt:        (body: { ttp: string; time_range?: string }) =>
    api.post('/hunt/ttp', body),
  actorHunt:      (body: { actor: string; time_range?: string }) =>
    api.post('/hunt/actor', body),
  export:         (body: { run_id: number; format: string }) =>
    api.post('/hunt/export', body),
  notebook:       (run_id?: number) =>
    api.get('/hunt/notebook', run_id ? { params: { run_id } } : undefined).catch(() => ({ data: [] })),
  addNote:        (body: { run_id?: number; content: string; content_type?: string }) =>
    api.post('/hunt/notebook', body),
  deleteNote:     (id: number) => api.delete(`/hunt/notebook/${id}`),
  response:       (body: { action: string; agent_id?: number; target?: string; run_id?: number; reason?: string }) =>
    api.post('/hunt/response', body),
};

export const dfirAPI = {
  // Dashboard & analytics
  dashboard:      ()                      => api.get('/dfir/dashboard').catch(() => ({ data: null })),
  analytics:      ()                      => api.get('/dfir/analytics').catch(() => ({ data: null })),
  search:         (q: string)             => api.get('/dfir/search', { params: { q } }).catch(() => ({ data: null })),
  // Investigations CRUD
  investigations: (params?: { status?: string; priority?: string }) =>
    api.get('/dfir/investigations', { params }).catch(() => ({ data: [] })),
  getInvestigation: (id: number)          => api.get(`/dfir/investigations/${id}`).catch(() => ({ data: null })),
  create:         (body: any)             => api.post('/dfir/investigations', body),
  update:         (id: number, body: any) => api.patch(`/dfir/investigations/${id}`, body),
  close:          (id: number)            => api.delete(`/dfir/investigations/${id}`),
  // Evidence
  evidence:       (params?: { investigation_id?: number; type?: string }) =>
    api.get('/dfir/evidence', { params }).catch(() => ({ data: [] })),
  evidenceItem:   (eid: number)           => api.get(`/dfir/evidence/${eid}`).catch(() => ({ data: null })),
  custody:        (eid: number)           => api.get(`/dfir/evidence/${eid}/custody`).catch(() => ({ data: [] })),
  addCustody:     (eid: number, body: any) => api.post(`/dfir/evidence/${eid}/custody`, body),
  // Collection
  collect:        (id: number, body: any) => api.post(`/dfir/investigations/${id}/collect`, body),
  tasks:          (id: number)            => api.get(`/dfir/investigations/${id}/tasks`).catch(() => ({ data: [] })),
  // Timeline
  timeline:       (id: number, params?: { type?: string; limit?: number }) =>
    api.get(`/dfir/investigations/${id}/timeline`, { params }).catch(() => ({ data: [] })),
  addTimelineEvent: (id: number, body: any) => api.post(`/dfir/investigations/${id}/timeline`, body),
  // Forensic analysis
  processTree:    (id: number)            => api.get(`/dfir/investigations/${id}/process-tree`).catch(() => ({ data: null })),
  memoryAnalyze:  (id: number)            => api.post(`/dfir/investigations/${id}/memory`, {}),
  network:        (id: number, params?: { protocol?: string }) =>
    api.get(`/dfir/investigations/${id}/network`, { params }).catch(() => ({ data: [] })),
  artifacts:      (id: number, params?: { platform?: string; artifact?: string }) =>
    api.get(`/dfir/investigations/${id}/artifacts`, { params }).catch(() => ({ data: null })),
  fileAnalysis:   (body: { sha256?: string; file_path?: string; file_name?: string }) =>
    api.post('/dfir/file-analysis', body),
  malwareAnalysis: (body: { evidence_id?: number; sha256?: string; file_name?: string; context?: string }) =>
    api.post('/dfir/malware-analysis', body),
  // AI assistant
  ai:             (id: number, body: { action: string; context?: string; prompt?: string }) =>
    api.post(`/dfir/investigations/${id}/ai`, body),
  // Notebook
  notebook:       (id: number)            => api.get(`/dfir/investigations/${id}/notebook`).catch(() => ({ data: [] })),
  addNote:        (id: number, body: any) => api.post(`/dfir/investigations/${id}/notebook`, body),
  deleteNote:     (nid: number)           => api.delete(`/dfir/notebook/${nid}`),
  // Graph & Intel
  graph:          (id: number)            => api.get(`/dfir/investigations/${id}/graph`).catch(() => ({ data: null })),
  threatIntel:    (id: number)            => api.get(`/dfir/investigations/${id}/threat-intel`).catch(() => ({ data: null })),
  // Response & Reports
  response:       (id: number, body: any) => api.post(`/dfir/investigations/${id}/response`, body),
  report:         (id: number, body: { report_type: string; format?: string }) =>
    api.post(`/dfir/investigations/${id}/report`, body),
};

export const deceptionAPI = {
  getDashboard:       ()                   => api.get('/deception/dashboard').catch(() => ({ data: null })),
  getDecoys:          (params?: any)       => api.get('/deception/decoys', { params }).catch(() => ({ data: [] })),
  createDecoy:        (data: any)          => api.post('/deception/decoys', data),
  updateDecoy:        (id: number, data: any) => api.patch(`/deception/decoys/${id}`, data),
  deleteDecoy:        (id: number)         => api.delete(`/deception/decoys/${id}`),
  deploy:             (data: any)          => api.post('/deception/deploy', data),
  getHoneytokens:     (params?: any)       => api.get('/deception/honeytokens', { params }).catch(() => ({ data: [] })),
  createHoneytoken:   (data: any)          => api.post('/deception/honeytokens', data),
  deleteHoneytoken:   (id: number)         => api.delete(`/deception/honeytokens/${id}`),
  getTriggers:        (params?: any)       => api.get('/deception/triggers', { params }).catch(() => ({ data: [] })),
  getCampaigns:       ()                   => api.get('/deception/campaigns').catch(() => ({ data: [] })),
  getTimeline:        (params?: any)       => api.get('/deception/timeline', { params }).catch(() => ({ data: [] })),
  getGraph:           ()                   => api.get('/deception/graph').catch(() => ({ data: { nodes: [], edges: [] } })),
  getThreatIntel:     (ip: string)         => api.get('/deception/threat-intel', { params: { ip } }),
  analyzeAI:          (data: any)          => api.post('/deception/ai', data),
  getHealth:          ()                   => api.get('/deception/health').catch(() => ({ data: { decoys: [], online: 0, offline: 0, degraded: 0 } })),
  respond:            (data: any)          => api.post('/deception/response', data),
  getAnalytics:       ()                   => api.get('/deception/analytics').catch(() => ({ data: null })),
  getWatchlists:      ()                   => api.get('/deception/watchlists').catch(() => ({ data: [] })),
  createWatchlist:    (data: any)          => api.post('/deception/watchlists', data),
  deleteWatchlist:    (id: number)         => api.delete(`/deception/watchlists/${id}`),
  getPolicies:        ()                   => api.get('/deception/policies').catch(() => ({ data: [] })),
  createPolicy:       (data: any)          => api.post('/deception/policies', data),
  deletePolicy:       (id: number)         => api.delete(`/deception/policies/${id}`),
  generateReport:     (data: any)          => api.post('/deception/report', data),
  getTemplates:       ()                   => api.get('/deception/templates').catch(() => ({ data: [] })),
};

// Canary tokens + honeyports — a separate, real detection backend
// (public trip-tracking endpoint, tested) that had zero frontend caller
// anywhere in the app before this pass; the Deception page's own
// getDecoys/getHoneytokens/getTriggers calls above are a parallel data
// model with no real detection pipeline behind it.
export const canaryAPI = {
  getTokens:        ()                     => api.get('/canary/tokens').catch(() => ({ data: [] })),
  createToken:      (data: any)            => api.post('/canary/tokens', data),
  deleteToken:      (id: number)           => api.delete(`/canary/tokens/${id}`),
  toggleToken:      (id: number, is_active: boolean) => api.patch(`/canary/tokens/${id}/toggle`, { is_active }),
  getTrips:         (params?: { token_id?: number; limit?: number }) => api.get('/canary/trips', { params }).catch(() => ({ data: [] })),
  getHoneyports:    ()                     => api.get('/honeyports').catch(() => ({ data: [] })),
  createHoneyport:  (data: any)            => api.post('/honeyports', data),
  deleteHoneyport:  (id: number)           => api.delete(`/honeyports/${id}`),
};

export const cloudSecurityAPI = {
  getDashboard:      ()                   => api.get('/cloud/dashboard').catch(() => ({ data: null })),
  getAccounts:       ()                   => api.get('/cloud/accounts').catch(() => ({ data: [] })),
  createAccount:     (data: any)          => api.post('/cloud/accounts', data),
  deleteAccount:     (id: number)         => api.delete(`/cloud/accounts/${id}`),
  testAccount:       (id: number)         => api.post(`/cloud/accounts/${id}/test`, {}),
  syncAccount:       (id: number)         => api.post(`/cloud/accounts/${id}/sync`, {}),
  rotateAccountToken:(id: number)         => api.post(`/cloud/accounts/${id}/rotate-token`, {}),
  getInventory:      (params?: any)       => api.get('/cloud/inventory', { params }).catch(() => ({ data: [] })),
  getCSPMFindings:   (params?: any)       => api.get('/cloud/cspm/findings', { params }).catch(() => ({ data: [] })),
  getCSPMSummary:    ()                   => api.get('/cloud/cspm/summary').catch(() => ({ data: [] })),
  patchFinding:      (id: number, data: any) => api.patch(`/cloud/cspm/findings/${id}`, data),
  patchThreat:       (id: number, data: any) => api.patch(`/cloud/threats/${id}`, data),
  getCIEMIdentities: (params?: any)       => api.get('/cloud/ciem/identities', { params }).catch(() => ({ data: [] })),
  getCIEMRisks:      ()                   => api.get('/cloud/ciem/risks').catch(() => ({ data: null })),
  getThreats:        (params?: any)       => api.get('/cloud/threats', { params }).catch(() => ({ data: [] })),
  getExposure:       ()                   => api.get('/cloud/exposure').catch(() => ({ data: null })),
  getCompliance:     (params?: any)       => api.get('/cloud/compliance', { params }).catch(() => ({ data: [] })),
  getTimeline:       (params?: any)       => api.get('/cloud/timeline', { params }).catch(() => ({ data: [] })),
  getAttackPaths:    ()                   => api.get('/cloud/attack-paths').catch(() => ({ data: { nodes: [], edges: [] } })),
  getDrift:          (params?: any)       => api.get('/cloud/drift', { params }).catch(() => ({ data: [] })),
  patchDrift:        (id: number)         => api.patch(`/cloud/drift/${id}`, {}),
  getVulnerabilities:(params?: any)       => api.get('/cloud/vulnerabilities', { params }).catch(() => ({ data: [] })),
  getThreatIntel:    ()                   => api.get('/cloud/threat-intel').catch(() => ({ data: null })),
  analyzeAI:         (data: any)          => api.post('/cloud/ai', data),
  getAnalytics:      ()                   => api.get('/cloud/analytics').catch(() => ({ data: null })),
  respond:           (data: any)          => api.post('/cloud/response', data),
  generateReport:    (data: any)          => api.post('/cloud/report', data),
};

export const srAPI = {
  getDashboard:    ()                    => api.get('/sr/dashboard').catch(() => ({ data: null })),
  getScripts:      (params?: any)        => api.get('/sr/scripts', { params }).catch(() => ({ data: [] })),
  getScript:       (id: number)          => api.get(`/sr/scripts/${id}`).catch(() => ({ data: null })),
  createScript:    (data: any)           => api.post('/sr/scripts', data),
  updateScript:    (id: number, data: any) => api.patch(`/sr/scripts/${id}`, data),
  deleteScript:    (id: number)          => api.delete(`/sr/scripts/${id}`),
  execute:         (data: any)           => api.post('/sr/execute', data),
  getExecutions:   (params?: any)        => api.get('/sr/executions', { params }).catch(() => ({ data: [] })),
  getExecution:    (id: number)          => api.get(`/sr/executions/${id}`).catch(() => ({ data: null })),
  askAI:           (data: any)           => api.post('/sr/ai', data).catch(() => ({ data: null })),
  getSchedules:    ()                    => api.get('/sr/schedules').catch(() => ({ data: [] })),
  createSchedule:  (data: any)           => api.post('/sr/schedules', data),
  toggleSchedule:  (id: number, enabled: boolean) => api.patch(`/sr/schedules/${id}`, { enabled }),
  deleteSchedule:  (id: number)          => api.delete(`/sr/schedules/${id}`),
  getApprovals:    (params?: any)        => api.get('/sr/approvals', { params }).catch(() => ({ data: [] })),
  decide:          (id: number, data: any) => api.post(`/sr/approvals/${id}/decide`, data),
  getAnalytics:    ()                    => api.get('/sr/analytics').catch(() => ({ data: null })),
  getAudit:        (params?: any)        => api.get('/sr/audit', { params }).catch(() => ({ data: [] })),
  generateReport:  (data: any)           => api.post('/sr/report', data).catch(() => ({ data: null })),
};

export const qeAPI = {
  getDashboard:    ()              => api.get('/qe/dashboard').catch(() => ({ data: null })),
  getQueue:        (params?: any)  => api.get('/qe/queue', { params }).catch(() => ({ data: [] })),
  getItem:         (id: number)    => api.get(`/qe/items/${id}`).catch(() => ({ data: null })),
  createItem:      (data: any)     => api.post('/qe/items', data),
  action:          (id: number, data: any) => api.post(`/qe/items/${id}/action`, data),
  approve:         (id: number, data: any) => api.post(`/qe/items/${id}/approve`, data),
  collectEvidence: (id: number)    => api.post(`/qe/items/${id}/evidence`, {}),
  getEvidence:     (id: number)    => api.get(`/qe/items/${id}/evidence`).catch(() => ({ data: [] })),
  askAI:           (data: any)     => api.post('/qe/ai', data).catch(() => ({ data: null })),
  getAudit:        (params?: any)  => api.get('/qe/audit', { params }).catch(() => ({ data: [] })),
  getAnalytics:    ()              => api.get('/qe/analytics').catch(() => ({ data: null })),
  generateReport:  (data: any)     => api.post('/qe/report', data).catch(() => ({ data: null })),
};

export const supAPI = {
  getDashboard:   ()             => api.get('/sup/dashboard').catch(() => ({ data: null })),
  getRules:       (params?: any) => api.get('/sup/rules', { params }).catch(() => ({ data: [] })),
  createRule:     (data: any)    => api.post('/sup/rules', data),
  updateRule:     (id: number, data: any) => api.patch(`/sup/rules/${id}`, data),
  deleteRule:     (id: number)   => api.delete(`/sup/rules/${id}`),
  approveRule:    (id: number, data: any) => api.post(`/sup/rules/${id}/approve`, data),
  preview:        (data: any)    => api.post('/sup/preview', data).catch(() => ({ data: null })),
  askAI:          (data: any)    => api.post('/sup/ai', data).catch(() => ({ data: null })),
  getAudit:       (params?: any) => api.get('/sup/audit', { params }).catch(() => ({ data: [] })),
  getAnalytics:   ()             => api.get('/sup/analytics').catch(() => ({ data: null })),
  generateReport: (data: any)    => api.post('/sup/report', data).catch(() => ({ data: null })),
};

export const vqAPI = {
  getDashboard:   ()              => api.get('/vq/dashboard').catch(() => ({ data: null })),
  getQueue:       (params?: any)  => api.get('/vq/queue', { params }).catch(() => ({ data: [] })),
  getItem:        (id: number)    => api.get(`/vq/items/${id}`).catch(() => ({ data: null })),
  assign:         (id: number, data: any) => api.post(`/vq/items/${id}/assign`, data),
  action:         (id: number, data: any) => api.post(`/vq/items/${id}/action`, data),
  verify:         (id: number, data: any) => api.post(`/vq/items/${id}/verify`, data),
  getDependencies:(id: number)    => api.get(`/vq/items/${id}/dependencies`).catch(() => ({ data: [] })),
  addDependency:  (id: number, data: any) => api.post(`/vq/items/${id}/dependencies`, data),
  getExceptions:  ()              => api.get('/vq/exceptions').catch(() => ({ data: [] })),
  createException:(data: any)     => api.post('/vq/exceptions', data),
  updateException:(eid: number, data: any) => api.patch(`/vq/exceptions/${eid}`, data),
  deleteException:(eid: number)   => api.delete(`/vq/exceptions/${eid}`),
  bulk:           (data: any)     => api.post('/vq/bulk', data),
  askAI:          (data: any)     => api.post('/vq/ai', data).catch(() => ({ data: null })),
  getAnalytics:   ()              => api.get('/vq/analytics').catch(() => ({ data: null })),
  getSLA:         ()              => api.get('/vq/sla').catch(() => ({ data: null })),
  generateReport: (data: any)     => api.post('/vq/report', data).catch(() => ({ data: null })),
};

export const vmAPI = {
  getDashboard:     ()              => api.get('/vm/dashboard').catch(() => ({ data: null })),
  getInventory:     (params?: any)  => api.get('/vm/inventory', { params }).catch(() => ({ data: [] })),
  getFinding:       (id: number)    => api.get(`/vm/findings/${id}`).catch(() => ({ data: null })),
  findingAction:    (id: number, data: any) => api.post(`/vm/findings/${id}/action`, data),
  verifyFinding:    (id: number)    => api.post(`/vm/findings/${id}/verify`, {}),
  getAssets:        (params?: any)  => api.get('/vm/assets', { params }).catch(() => ({ data: [] })),
  getAsset:         (id: number)    => api.get(`/vm/assets/${id}`).catch(() => ({ data: null })),
  getAttackSurface: ()              => api.get('/vm/attack-surface').catch(() => ({ data: null })),
  getAttackPaths:   ()              => api.get('/vm/attack-paths').catch(() => ({ data: [] })),
  getThreatIntel:   ()              => api.get('/vm/threat-intel').catch(() => ({ data: null })),
  getPatches:       ()              => api.get('/vm/patches').catch(() => ({ data: [] })),
  patchAction:      (id: number, data: any) => api.post(`/vm/patches/${id}/action`, data),
  getCompliance:    ()              => api.get('/vm/compliance').catch(() => ({ data: null })),
  getAnalytics:     ()              => api.get('/vm/analytics').catch(() => ({ data: null })),
  getScans:         ()              => api.get('/vm/scans').catch(() => ({ data: [] })),
  launchScan:       (data: any)     => api.post('/vm/scans', data),
  getExceptions:    ()              => api.get('/vm/exceptions').catch(() => ({ data: [] })),
  createException:  (data: any)     => api.post('/vm/exceptions', data),
  updateException:  (eid: number, data: any) => api.patch(`/vm/exceptions/${eid}`, data),
  deleteException:  (eid: number)   => api.delete(`/vm/exceptions/${eid}`),
  askAI:            (data: any)     => api.post('/vm/ai', data).catch(() => ({ data: null })),
  generateReport:   (data: any)     => api.post('/vm/report', data).catch(() => ({ data: null })),
};

export const aqAPI = {
  getDashboard:    ()              => api.get('/aq/dashboard').catch(() => ({ data: null })),
  getQueue:        (params?: any)  => api.get('/aq/queue', { params }).catch(() => ({ data: [] })),
  createRequest:   (data: any)     => api.post('/aq/queue', data),
  getRequest:      (id: number)    => api.get(`/aq/queue/${id}`).catch(() => ({ data: null })),
  decide:          (id: number, data: any) => api.post(`/aq/queue/${id}/decision`, data),
  delegate:        (id: number, data: any) => api.post(`/aq/queue/${id}/delegate`, data),
  emergency:       (id: number, data: any) => api.post(`/aq/queue/${id}/emergency`, data),
  getComments:     (id: number)    => api.get(`/aq/queue/${id}/comments`).catch(() => ({ data: [] })),
  addComment:      (id: number, data: any) => api.post(`/aq/queue/${id}/comments`, data),
  getTimeline:     (id: number)    => api.get(`/aq/queue/${id}/timeline`).catch(() => ({ data: [] })),
  getEvidence:     (id: number)    => api.get(`/aq/queue/${id}/evidence`).catch(() => ({ data: null })),
  getPolicies:     ()              => api.get('/aq/policies').catch(() => ({ data: [] })),
  createPolicy:    (data: any)     => api.post('/aq/policies', data).catch(() => ({ data: null })),
  updatePolicy:    (pid: number, data: any) => api.patch(`/aq/policies/${pid}`, data),
  deletePolicy:    (pid: number)   => api.delete(`/aq/policies/${pid}`),
  getMatrix:       ()              => api.get('/aq/matrix').catch(() => ({ data: [] })),
  getAnalytics:    ()              => api.get('/aq/analytics').catch(() => ({ data: null })),
  getAudit:        ()              => api.get('/aq/audit').catch(() => ({ data: [] })),
  getApprovers:    ()              => api.get('/aq/approvers').catch(() => ({ data: [] })),
  askAI:           (data: any)     => api.post('/aq/ai', data).catch(() => ({ data: null })),
  generateReport:  (data: any)     => api.post('/aq/report', data).catch(() => ({ data: null })),
};

export const pbAPI = {
  getDashboard:     ()              => api.get('/pb/dashboard').catch(() => ({ data: null })),
  getLibrary:       (params?: any)  => api.get('/pb/library', { params }).catch(() => ({ data: [] })),
  createPlaybook:   (data: any)     => api.post('/pb/library', data),
  getPlaybook:      (id: number)    => api.get(`/pb/library/${id}`).catch(() => ({ data: null })),
  updatePlaybook:   (id: number, d: any) => api.patch(`/pb/library/${id}`, d),
  deletePlaybook:   (id: number)    => api.delete(`/pb/library/${id}`),
  publishPlaybook:  (id: number)    => api.post(`/pb/library/${id}/publish`, {}),
  getWorkflow:      (id: number)    => api.get(`/pb/library/${id}/workflow`).catch(() => ({ data: { nodes: [], edges: [] } })),
  saveWorkflow:     (id: number, d: any) => api.patch(`/pb/library/${id}/workflow`, d),
  executePlaybook:  (id: number, d: any) => api.post(`/pb/library/${id}/execute`, d),
  dryRun:           (id: number, d: any) => api.post(`/pb/library/${id}/dry-run`, d),
  getVersions:      (id: number)    => api.get(`/pb/library/${id}/versions`).catch(() => ({ data: [] })),
  getExecutions:    (params?: any)  => api.get('/pb/executions', { params }).catch(() => ({ data: [] })),
  getExecution:     (id: number)    => api.get(`/pb/executions/${id}`).catch(() => ({ data: null })),
  getApprovals:     ()              => api.get('/pb/approvals').catch(() => ({ data: [] })),
  approvalDecision: (id: number, d: any) => api.post(`/pb/approvals/${id}/decision`, d),
  getAnalytics:     ()              => api.get('/pb/analytics').catch(() => ({ data: null })),
  getTemplates:     ()              => api.get('/pb/templates').catch(() => ({ data: [] })),
  getMarketplace:   ()              => api.get('/pb/marketplace').catch(() => ({ data: [] })),
  installTemplate:  (id: string)    => api.post(`/pb/marketplace/${id}/install`, {}),
  analyzeAI:        (data: any)     => api.post('/pb/ai', data),
  generateReport:   (data: any)     => api.post('/pb/report', data),
  getSchedules:     ()              => api.get('/pb/schedules').catch(() => ({ data: [] })),
  createSchedule:   (data: any)     => api.post('/pb/schedules', data),
  deleteSchedule:   (id: number)    => api.delete(`/pb/schedules/${id}`),
  getIntegrations:  ()              => api.get('/pb/integrations').catch(() => ({ data: [] })),
};

export const casesAPI = {
  getDashboard:   ()             => api.get('/cases/dashboard').catch(() => ({ data: null })),
  getAnalytics:   ()             => api.get('/cases/analytics').catch(() => ({ data: null })),
  getTemplates:   ()             => api.get('/cases/templates').catch(() => ({ data: [] })),
  getCases:       (params?: any) => api.get('/cases', { params }),
  getPage:        (params: { page: number; limit: number; status: string; severity: string; q: string }) =>
    api.get('/cases/paginated', { params }),
  createCase:     (data: any)    => api.post('/cases', data),
  analyzeAI:      (data: any)    => api.post('/cases/ai', data).catch(() => ({ data: null })),
  generateReport: (data: any)    => api.post('/cases/report', data).catch(() => ({ data: null })),
  getCase:        (id: number)   => api.get(`/cases/${id}`).catch(() => ({ data: null })),
  updateCase:     (id: number, data: any) => api.patch(`/cases/${id}`, data),
  deleteCase:     (id: number)   => api.delete(`/cases/${id}`),
  getTasks:       (id: number)   => api.get(`/cases/${id}/tasks`).catch(() => ({ data: [] })),
  createTask:     (id: number, data: any) => api.post(`/cases/${id}/tasks`, data),
  updateTask:     (id: number, tid: number, data: any) => api.patch(`/cases/${id}/tasks/${tid}`, data),
  getEvidence:    (id: number)   => api.get(`/cases/${id}/evidence`).catch(() => ({ data: [] })),
  addEvidence:    (id: number, data: any) => api.post(`/cases/${id}/evidence`, data),
  getNotes:       (id: number)   => api.get(`/cases/${id}/notes`).catch(() => ({ data: [] })),
  addNote:        (id: number, data: any) => api.post(`/cases/${id}/notes`, data),
  getTimeline:    (id: number)   => api.get(`/cases/${id}/timeline`).catch(() => ({ data: [] })),
  getComments:    (id: number)   => api.get(`/cases/${id}/comments`).catch(() => ({ data: [] })),
  addComment:     (id: number, data: any) => api.post(`/cases/${id}/comments`, data),
  // compat aliases for legacy callers
  getAll:         (params?: any)          => api.get('/cases', { params }).catch(() => ({ data: [] })),
  getByID:        (id: number)            => api.get(`/cases/${id}`).catch(() => ({ data: null })),
  create:         (data: any)             => api.post('/cases', data),
  linkAlert:      (id: number, alertID: number) => api.post(`/cases/${id}/alerts`, { alert_id: alertID }),
  getAlerts:      (id: number)   => api.get(`/cases/${id}/alerts`),
  unlinkAlert:    (id: number, alertID: number) => api.delete(`/cases/${id}/alerts/${alertID}`),
};

export const defenseEvasionAPI = {
  getDashboard:         ()              => api.get('/de/dashboard').catch(() => ({ data: null })),
  getCollectors:        ()              => api.get('/de/collectors').catch(() => ({ data: [] })),
  createCollector:      (data: any)     => api.post('/de/collectors', data),
  rotateCollectorToken: (id: number)    => api.post(`/de/collectors/${id}/rotate-token`, {}),
  deleteCollector:      (id: number)    => api.delete(`/de/collectors/${id}`),
  syncAgents:           ()              => api.post('/de/sync-agents', {}),
  getControls:          (params?: any)  => api.get('/de/controls', { params }).catch(() => ({ data: { controls: [], active: 0, degraded: 0, disabled: 0 } })),
  getTamper:            (params?: any)  => api.get('/de/tamper', { params }).catch(() => ({ data: { events: [], total: 0 } })),
  updateTamper:         (id: number, data: any) => api.patch(`/de/tamper/${id}`, data),
  getLogEvasion:        (params?: any)  => api.get('/de/log-evasion', { params }).catch(() => ({ data: [] })),
  getEvasionEvents:     (params?: any)  => api.get('/de/evasion-events', { params }).catch(() => ({ data: [] })),
  updateEvent:          (id: number, data: any) => api.patch(`/de/events/${id}`, data),
  getBehavioral:        ()              => api.get('/de/behavioral').catch(() => ({ data: { detections: [] } })),
  getCorrelation:       ()              => api.get('/de/correlation').catch(() => ({ data: [] })),
  getMITRE:             ()              => api.get('/de/mitre').catch(() => ({ data: null })),
  getThreatIntel:       ()              => api.get('/de/threat-intel').catch(() => ({ data: null })),
  getTimeline:          (params?: any)  => api.get('/de/timeline', { params }).catch(() => ({ data: [] })),
  getAnalytics:         ()              => api.get('/de/analytics').catch(() => ({ data: null })),
  analyzeAI:            (data: any)     => api.post('/de/ai', data),
  respond:              (data: any)     => api.post('/de/response', data),
  generateReport:       (data: any)     => api.post('/de/report', data),
};

export const processInjectionAPI = {
  getDashboard:         ()              => api.get('/pi/dashboard').catch(() => ({ data: null })),
  getCollectors:        ()              => api.get('/pi/collectors').catch(() => ({ data: [] })),
  createCollector:      (data: any)     => api.post('/pi/collectors', data),
  rotateCollectorToken: (id: number)    => api.post(`/pi/collectors/${id}/rotate-token`, {}),
  deleteCollector:      (id: number)    => api.delete(`/pi/collectors/${id}`),
  syncAgents:           ()              => api.post('/pi/sync-agents', {}),
  getProcesses:         (params?: any)  => api.get('/pi/processes', { params }).catch(() => ({ data: [] })),
  getProcessTree:       (params?: any)  => api.get('/pi/process-tree', { params }).catch(() => ({ data: [] })),
  getInjections:        (params?: any)  => api.get('/pi/injections', { params }).catch(() => ({ data: { injections: [], total: 0, critical: 0 } })),
  updateInjection:      (id: number, data: any) => api.patch(`/pi/injections/${id}`, data),
  getMemory:            (params?: any)  => api.get('/pi/memory', { params }).catch(() => ({ data: { regions: [], rwx_pages: 0, shellcode: 0, unbacked: 0 } })),
  getModules:           (params?: any)  => api.get('/pi/modules', { params }).catch(() => ({ data: { modules: [] } })),
  getHandles:           (params?: any)  => api.get('/pi/handles', { params }).catch(() => ({ data: { handles: [] } })),
  getAPICalls:          (params?: any)  => api.get('/pi/api-calls', { params }).catch(() => ({ data: { api_calls: [], monitored_apis: [] } })),
  getBehavioral:        ()              => api.get('/pi/behavioral').catch(() => ({ data: { detections: [] } })),
  getThreatIntel:       ()              => api.get('/pi/threat-intel').catch(() => ({ data: null })),
  getTimeline:          (params?: any)  => api.get('/pi/timeline', { params }).catch(() => ({ data: [] })),
  updateAlert:          (id: number, data: any) => api.patch(`/pi/alerts/${id}`, data),
  getMITREMap:          ()              => api.get('/pi/mitre').catch(() => ({ data: null })),
  getAnalytics:         ()              => api.get('/pi/analytics').catch(() => ({ data: null })),
  analyzeAI:            (data: any)     => api.post('/pi/ai', data),
  respond:              (data: any)     => api.post('/pi/response', data),
  generateReport:       (data: any)     => api.post('/pi/report', data),
};

export const otICSAPI = {
  getDashboard:       ()              => api.get('/ot/dashboard').catch(() => ({ data: null })),
  getSensors:         ()              => api.get('/ot/sensors').catch(() => ({ data: [] })),
  createSensor:       (data: any)     => api.post('/ot/sensors', data),
  deleteSensor:       (id: number)    => api.delete(`/ot/sensors/${id}`),
  testSensor:         (id: number)    => api.post(`/ot/sensors/${id}/test`, {}),
  syncSensor:         (id: number)    => api.post(`/ot/sensors/${id}/sync`, {}),
  rotateSensorToken:  (id: number)    => api.post(`/ot/sensors/${id}/rotate-token`, {}),
  getAssets:          (params?: any)  => api.get('/ot/assets', { params }).catch(() => ({ data: [] })),
  getTopology:        ()              => api.get('/ot/topology').catch(() => ({ data: null })),
  getProtocols:       ()              => api.get('/ot/protocols').catch(() => ({ data: null })),
  getTraffic:         (params?: any)  => api.get('/ot/traffic', { params }).catch(() => ({ data: [] })),
  getAlerts:          (params?: any)  => api.get('/ot/alerts', { params }).catch(() => ({ data: null })),
  updateAlert:        (id: number, data: any) => api.patch(`/ot/alerts/${id}`, data),
  getDevices:         ()              => api.get('/ot/devices').catch(() => ({ data: null })),
  getThreats:         ()              => api.get('/ot/threats').catch(() => ({ data: null })),
  getDPI:             ()              => api.get('/ot/dpi').catch(() => ({ data: null })),
  getRisk:            ()              => api.get('/ot/risk').catch(() => ({ data: null })),
  getVulnerabilities: ()              => api.get('/ot/vulnerabilities').catch(() => ({ data: null })),
  getZones:           ()              => api.get('/ot/zones').catch(() => ({ data: null })),
  createZone:         (data: any)     => api.post('/ot/zones', data),
  deleteZone:         (id: number)    => api.delete(`/ot/zones/${id}`),
  getBaseline:        ()              => api.get('/ot/baseline').catch(() => ({ data: null })),
  getThreatIntel:     ()              => api.get('/ot/threat-intel').catch(() => ({ data: null })),
  getTimeline:        (params?: any)  => api.get('/ot/timeline', { params }).catch(() => ({ data: [] })),
  getCompliance:      ()              => api.get('/ot/compliance').catch(() => ({ data: null })),
  getAttackPaths:     ()              => api.get('/ot/attack-paths').catch(() => ({ data: null })),
  getAnalytics:       ()              => api.get('/ot/analytics').catch(() => ({ data: null })),
  analyzeAI:          (data: any)     => api.post('/ot/ai', data),
  respond:            (data: any)     => api.post('/ot/response', data),
  generateReport:     (data: any)     => api.post('/ot/report', data),
};

export const supplyChainAPI = {
  getDashboard:          ()              => api.get('/supply-chain/dashboard').catch(() => ({ data: null })),
  getRepositories:       (params?: any)  => api.get('/supply-chain/repositories', { params }).catch(() => ({ data: [] })),
  createRepository:      (data: any)     => api.post('/supply-chain/repositories', data),
  deleteRepository:      (id: number)    => api.delete(`/supply-chain/repositories/${id}`),
  testRepository:        (id: number)    => api.post(`/supply-chain/repositories/${id}/test`, {}),
  syncRepository:        (id: number)    => api.post(`/supply-chain/repositories/${id}/sync`, {}),
  rotateRepositoryToken: (id: number)    => api.post(`/supply-chain/repositories/${id}/rotate-token`, {}),
  getDependencies:       (params?: any)  => api.get('/supply-chain/dependencies', { params }).catch(() => ({ data: [] })),
  getVulnerabilities:    (params?: any)  => api.get('/supply-chain/vulnerabilities', { params }).catch(() => ({ data: null })),
  getSBOMs:              ()              => api.get('/supply-chain/sboms').catch(() => ({ data: [] })),
  importSBOM:            (data: any)     => api.post('/supply-chain/sboms/import', data),
  getPipelines:          ()              => api.get('/supply-chain/pipelines').catch(() => ({ data: [] })),
  getSecrets:            ()              => api.get('/supply-chain/secrets').catch(() => ({ data: null })),
  updateSecret:          (id: number, data: any) => api.patch(`/supply-chain/secrets/${id}`, data),
  getCodeIntegrity:      ()              => api.get('/supply-chain/code-integrity').catch(() => ({ data: null })),
  getArtifacts:          ()              => api.get('/supply-chain/artifacts').catch(() => ({ data: [] })),
  getThirdParty:         ()              => api.get('/supply-chain/third-party').catch(() => ({ data: null })),
  getProvenance:         ()              => api.get('/supply-chain/provenance').catch(() => ({ data: null })),
  getThreatIntel:        ()              => api.get('/supply-chain/threat-intel').catch(() => ({ data: null })),
  getTimeline:           (params?: any)  => api.get('/supply-chain/timeline', { params }).catch(() => ({ data: [] })),
  getAnalytics:          ()              => api.get('/supply-chain/analytics').catch(() => ({ data: null })),
  getCompliance:         ()              => api.get('/supply-chain/compliance').catch(() => ({ data: null })),
  getPolicies:           ()              => api.get('/supply-chain/policies').catch(() => ({ data: [] })),
  createPolicy:          (data: any)     => api.post('/supply-chain/policies', data),
  updatePolicy:          (id: number, data: any) => api.patch(`/supply-chain/policies/${id}`, data),
  deletePolicy:          (id: number)    => api.delete(`/supply-chain/policies/${id}`),
  analyzeAI:             (data: any)     => api.post('/supply-chain/ai', data),
  respond:               (data: any)     => api.post('/supply-chain/response', data),
  generateReport:        (data: any)     => api.post('/supply-chain/report', data),
};

export const adSecurityAPI = {
  getDashboard:      ()              => api.get('/ad/dashboard').catch(() => ({ data: null })),
  getDomains:        ()              => api.get('/ad/domains').catch(() => ({ data: [] })),
  createDomain:      (data: any)     => api.post('/ad/domains', data),
  deleteDomain:      (id: number)    => api.delete(`/ad/domains/${id}`),
  testDomain:        (id: number)    => api.post(`/ad/domains/${id}/test`, {}),
  syncDomain:        (id: number)    => api.post(`/ad/domains/${id}/sync`, {}),
  rotateDomainToken: (id: number)    => api.post(`/ad/domains/${id}/rotate-token`, {}),
  getInventory:      ()              => api.get('/ad/inventory').catch(() => ({ data: null })),
  getIdentityRisk:   (params?: any)  => api.get('/ad/identity-risk', { params }).catch(() => ({ data: null })),
  getAuthMonitor:    (params?: any)  => api.get('/ad/auth-monitor', { params }).catch(() => ({ data: null })),
  getAttacks:        (params?: any)  => api.get('/ad/attacks', { params }).catch(() => ({ data: null })),
  patchAttack:       (id: number, data: any) => api.patch(`/ad/attacks/${id}`, data),
  getGPOChanges:     ()              => api.get('/ad/gpo-changes').catch(() => ({ data: [] })),
  getChanges:        ()              => api.get('/ad/changes').catch(() => ({ data: [] })),
  getAttackPaths:    ()              => api.get('/ad/attack-paths').catch(() => ({ data: null })),
  getTiering:        ()              => api.get('/ad/tiering').catch(() => ({ data: null })),
  getExposure:       ()              => api.get('/ad/exposure').catch(() => ({ data: null })),
  getThreatIntel:    ()              => api.get('/ad/threat-intel').catch(() => ({ data: null })),
  getTimeline:       (params?: any)  => api.get('/ad/timeline', { params }).catch(() => ({ data: [] })),
  getGraph:          ()              => api.get('/ad/graph').catch(() => ({ data: null })),
  getAnalytics:      ()              => api.get('/ad/analytics').catch(() => ({ data: null })),
  getAssessment:     ()              => api.get('/ad/assessment').catch(() => ({ data: null })),
  analyzeAI:         (data: any)     => api.post('/ad/ai', data),
  respond:           (data: any)     => api.post('/ad/response', data),
  generateReport:    (data: any)     => api.post('/ad/report', data),
};

export const containerSecurityAPI = {
  getDashboard:       ()              => api.get('/containers/dashboard').catch(() => ({ data: null })),
  getClusters:        ()              => api.get('/containers/clusters').catch(() => ({ data: [] })),
  createCluster:      (data: any)     => api.post('/containers/clusters', data),
  deleteCluster:      (id: number)    => api.delete(`/containers/clusters/${id}`),
  testCluster:        (id: number)    => api.post(`/containers/clusters/${id}/test`, {}),
  syncCluster:        (id: number)    => api.post(`/containers/clusters/${id}/sync`, {}),
  rotateClusterToken: (id: number)    => api.post(`/containers/clusters/${id}/rotate-token`, {}),
  getNodes:           (params?: any)  => api.get('/containers/nodes', { params }).catch(() => ({ data: [] })),
  getNamespaces:      ()              => api.get('/containers/namespaces').catch(() => ({ data: [] })),
  getPods:            (params?: any)  => api.get('/containers/pods', { params }).catch(() => ({ data: [] })),
  getImages:          (params?: any)  => api.get('/containers/images', { params }).catch(() => ({ data: [] })),
  getSupplyChain:     ()              => api.get('/containers/supply-chain').catch(() => ({ data: null })),
  getRuntimeAlerts:   (params?: any)  => api.get('/containers/runtime-alerts', { params }).catch(() => ({ data: [] })),
  patchRuntimeAlert:  (id: number, data: any) => api.patch(`/containers/runtime-alerts/${id}`, data),
  getRBAC:            ()              => api.get('/containers/rbac').catch(() => ({ data: null })),
  getSecrets:         ()              => api.get('/containers/secrets').catch(() => ({ data: null })),
  getNetworkPolicies: ()              => api.get('/containers/network-policies').catch(() => ({ data: [] })),
  getAdmission:       ()              => api.get('/containers/admission').catch(() => ({ data: [] })),
  getCompliance:      ()              => api.get('/containers/compliance').catch(() => ({ data: null })),
  getThreatIntel:     ()              => api.get('/containers/threat-intel').catch(() => ({ data: null })),
  getTimeline:        (params?: any)  => api.get('/containers/timeline', { params }).catch(() => ({ data: [] })),
  getVulnerabilities: (params?: any)  => api.get('/containers/vulnerabilities', { params }).catch(() => ({ data: [] })),
  getAttackPaths:     ()              => api.get('/containers/attack-paths').catch(() => ({ data: null })),
  getAnalytics:       ()              => api.get('/containers/analytics').catch(() => ({ data: null })),
  respond:            (data: any)     => api.post('/containers/response', data),
  analyzeAI:          (data: any)     => api.post('/containers/ai', data),
  generateReport:     (data: any)     => api.post('/containers/report', data),
};

export const emailSecurityAPI = {
  getDashboard:         ()             => api.get('/email/dashboard').catch(() => ({ data: null })),
  getConnectors:        ()             => api.get('/email/connectors').catch(() => ({ data: [] })),
  createConnector:      (data: any)    => api.post('/email/connectors', data),
  deleteConnector:      (id: number)   => api.delete(`/email/connectors/${id}`),
  testConnector:        (id: number)   => api.post(`/email/connectors/${id}/test`, {}),
  syncConnector:        (id: number)   => api.post(`/email/connectors/${id}/sync`, {}),
  rotateConnectorToken: (id: number)   => api.post(`/email/connectors/${id}/rotate-token`, {}),
  getMailFlow:          ()             => api.get('/email/mail-flow').catch(() => ({ data: null })),
  getMessages:          (params?: any) => api.get('/email/messages', { params }).catch(() => ({ data: [] })),
  getThreats:           (params?: any) => api.get('/email/threats', { params }).catch(() => ({ data: [] })),
  getAttachments:       (params?: any) => api.get('/email/attachments', { params }).catch(() => ({ data: [] })),
  getURLs:              (params?: any) => api.get('/email/urls', { params }).catch(() => ({ data: [] })),
  getAuthResults:       (params?: any) => api.get('/email/auth-results', { params }).catch(() => ({ data: null })),
  getSenderIntel:       (params?: any) => api.get('/email/sender-intel', { params }).catch(() => ({ data: null })),
  getThreatIntel:       ()             => api.get('/email/threat-intel').catch(() => ({ data: null })),
  getCampaigns:         ()             => api.get('/email/campaigns').catch(() => ({ data: [] })),
  getTimeline:          (params?: any) => api.get('/email/timeline', { params }).catch(() => ({ data: [] })),
  getUserRisk:          ()             => api.get('/email/user-risk').catch(() => ({ data: [] })),
  getAnalytics:         ()             => api.get('/email/analytics').catch(() => ({ data: null })),
  getPolicies:          ()             => api.get('/email/policies').catch(() => ({ data: [] })),
  createPolicy:         (data: any)    => api.post('/email/policies', data),
  patchPolicy:          (id: number, data: any) => api.patch(`/email/policies/${id}`, data),
  deletePolicy:         (id: number)   => api.delete(`/email/policies/${id}`),
  getReported:          ()             => api.get('/email/reported').catch(() => ({ data: [] })),
  createReported:       (data: any)    => api.post('/email/reported', data),
  patchReported:        (id: number, data: any) => api.patch(`/email/reported/${id}`, data),
  analyzeAI:            (data: any)    => api.post('/email/ai', data),
  respond:              (data: any)    => api.post('/email/response', data),
  generateReport:       (data: any)    => api.post('/email/report', data),
};

export const suppressionAPI = {
  getAll:  ()                              => api.get('/suppression/rules').catch(() => ({ data: [] })),
  create:  (data: any)                     => api.post('/suppression/rules', data),
  toggle:  (id: number, enabled: boolean)  => api.patch(`/suppression/rules/${id}/toggle`, { enabled }),
  remove:  (id: number)                    => api.delete(`/suppression/rules/${id}`),
};


export const schedulerAPI = {
  getAll:  ()                              => api.get('/scheduler/tasks').catch(() => ({ data: [] })),
  create:  (data: any)                     => api.post('/scheduler/tasks', data),
  toggle:  (id: number, enabled: boolean)  => api.patch(`/scheduler/tasks/${id}/toggle`, { enabled }),
  run:     (id: number)                    => api.post(`/scheduler/tasks/${id}/run`, {}),
  remove:  (id: number)                    => api.delete(`/scheduler/tasks/${id}`),
};

function readScheduler(path: string, signal?: AbortSignal) {
  return api.get<unknown>(`/ste/${path}`, { signal, timeout: 12000 });
}

export const steAPI = {
  getOptions: (signal?: AbortSignal) => readScheduler('options', signal),
  getDashboard: (signal?: AbortSignal) => readScheduler('dashboard', signal),
  getTasks: (signal?: AbortSignal) => readScheduler('tasks', signal),
  getExecutions: (signal?: AbortSignal) => readScheduler('executions', signal),
  getUpcoming: (signal?: AbortSignal) => readScheduler('upcoming', signal),
  getApprovals: (signal?: AbortSignal) => readScheduler('approvals', signal),
  getNotifications: (signal?: AbortSignal) => readScheduler('notifications', signal),
  getAnalytics: (signal?: AbortSignal) => readScheduler('analytics', signal),
  getAudit: (signal?: AbortSignal) => readScheduler('audit', signal),
  createTask:            (data: any)                => api.post('/ste/tasks', data),
  updateTask:            (id: number, data: any)    => api.patch(`/ste/tasks/${id}`, data),
  deleteTask:            (id: number)               => api.delete(`/ste/tasks/${id}`),
  runTask:               (id: number)               => api.post(`/ste/tasks/${id}/run`, {}),
  decideApproval:        (id: number, data: any)    => api.post(`/ste/approvals/${id}/decide`, data),
  markNotificationsRead: ()                         => api.patch('/ste/notifications/read', {}),
  ai:                    (data: any)                => api.post('/ste/ai', data),
  report: (type: SchedulerReportKind, days: number, signal?: AbortSignal) =>
    api.post<unknown>('/ste/report', { report_type: type, days }, { signal, timeout: 20000 }),
};


export type FrameworkControl = {
  id: number;
  framework_id: string;
  control_id: string;
  name: string;
  category: string;
  priority: string;
  assessment_status: string;
  risk_level: string;
  owner: string | null;
  evidence_count: number;
  requirement: string | null;
  notes: string | null;
  last_reviewed_at: string | null;
  reviewed_by: string | null;
};

export type FrameworkEvidence = {
  id: number;
  framework_id: string;
  control_id: string | null;
  name: string;
  description: string | null;
  evidence_type: string;
  file_name: string | null;
  file_size_bytes: number;
  file_hash: string | null;
  has_file: boolean;
  source: string | null;
  uploaded_by: string;
  verified: boolean;
  verified_by: string | null;
  verified_at: string | null;
  expires_at: string | null;
};

export type FrameworkEvidenceInput = {
  framework_id: string;
  control_id: string;
  name: string;
  description: string;
  evidence_type: string;
  source: string;
};

export type FrameworkRemediationStatus = 'open' | 'in_progress' | 'in_review' | 'verified' | 'closed' | 'cancelled';

export type FrameworkRemediationDetails = {
  priority: string;
  assigned_to: string;
  assigned_team: string;
  due_date: string;
  notes: string;
};

export type FrameworkRemediation = {
  id: number;
  framework_id: string;
  control_id: string;
  control_name: string;
  title: string;
  description: string | null;
  priority: string;
  status: string;
  assigned_to: string | null;
  assigned_team: string | null;
  due_date: string | null;
  notes: string | null;
  verified_by: string | null;
  verified_at: string | null;
  closed_at: string | null;
  verification_status: string;
  overdue: boolean;
  revision: number;
  allowed_statuses: FrameworkRemediationStatus[];
};

export type FrameworkNotification = {
  id: number;
  event_type: string;
  title: string;
  message: string;
  severity: string;
  framework_id: string | null;
  control_id: string | null;
  read: boolean;
  created_at: string | null;
};

export const fceAPI = {
  getDashboard:          ()                             => api.get('/fce/dashboard'),
  getFrameworks:         (params?: any)                 => api.get('/fce/frameworks', { params }).catch(() => ({ data: [] })),
  createFramework:       (data: any)                    => api.post('/fce/frameworks', data),
  updateFramework:       (id: number, data: any)        => api.patch(`/fce/frameworks/${id}`, data),
  deleteFramework:       (id: number)                   => api.delete(`/fce/frameworks/${id}`),
  getControls: (params: { framework_id?: string; status?: string; risk_level?: string; search?: string; limit: number; after_id?: string }, signal: AbortSignal) =>
    api.get<FrameworkControl[]>('/fce/controls', { params, signal }),
  createControl: (data: { framework_id: string; control_id: string; name: string; requirement: string; risk_level: string }) =>
    api.post('/fce/controls', data),
  updateControl:         (id: number, data: any)        => api.patch(`/fce/controls/${id}`, data),
  getEvidence: (params: { framework_id?: string; before_id?: string }, signal?: AbortSignal) =>
    api.get<FrameworkEvidence[]>('/fce/evidence', { params, signal }),
  addEvidence: (data: FrameworkEvidenceInput, file?: File) => {
    if (!file) return api.post('/fce/evidence', data);
    const form = new FormData();
    form.set('metadata', JSON.stringify(data));
    form.set('file', file);
    return api.post('/fce/evidence', form, { headers: { 'Content-Type': 'multipart/form-data' } });
  },
  downloadEvidence: (id: number) => api.get<Blob>(`/fce/evidence/${id}/download`, { responseType: 'blob' }),
  verifyEvidence: (id: number, verified: boolean) => api.patch(`/fce/evidence/${id}/verification`, { verified }),
  deleteEvidence: (id: number) => api.delete(`/fce/evidence/${id}`),
  getGaps:               (params?: any)                 => api.get('/fce/gaps', { params }),
  getAssessments:        ()                             => api.get('/fce/assessments'),
  runAssessment:         (data: any)                    => api.post('/fce/assessments', data),
  getRemediations: (params: { status?: string; framework_id?: string; before_id?: string }, signal?: AbortSignal) =>
    api.get<FrameworkRemediation[]>('/fce/remediations', { params, signal }),
  createRemediation: (data: { framework_id: string; control_id: string; title: string; description: string } & FrameworkRemediationDetails) =>
    api.post<{ id: number; remediation_id: string }>('/fce/remediations', data),
  updateRemediation: (id: number, data: Partial<FrameworkRemediationDetails> & { status?: FrameworkRemediationStatus; expected_revision: number }) =>
    api.patch(`/fce/remediations/${id}`, data),
  getNotifications: (beforeId: string | undefined, signal: AbortSignal) =>
    api.get<FrameworkNotification[]>('/fce/notifications', { params: { before_id: beforeId }, signal }),
  markNotificationsRead: (ids: number[]) => api.patch<{ ok: boolean }>('/fce/notifications/read', { ids }),
  getAnalytics:          ()                             => api.get('/fce/analytics'),
  getAudit:              ()                             => api.get('/fce/audit').catch(() => ({ data: [] })),
  ai:                    (data: any)                    => api.post('/fce/ai', data),
};

export type SplunkSettings = {
  name: 'splunk';
  enabled: boolean;
  audit_stream_configured?: boolean;
  config: { url?: string; index?: string; token?: string };
};

export type IntegrationDelivery = {
  id: number;
  integration: string;
  event_type: string;
  status_code: number;
  success: boolean;
  error_msg: string;
  delivered_at: string;
};

export const integrationsAPI = {
  getAll:          ()          => api.get('/integrations'),
  getDeliveries:   ()          => api.get('/integrations/deliveries').catch(() => ({ data: [] })),
  getSplunkDeliveries: () => api.get<IntegrationDelivery[]>('/integrations/deliveries', { params: { integration: 'splunk' } }),
  testSplunk:          () => api.post<{ success: boolean; status_code: number; message: string }>('/integrations/splunk/test'),
  getInstallTokens:()          => api.get('/integrations/install-tokens').catch(() => ({ data: [] })),
  getInstallTokenStatus: (id: number) => api.get(`/integrations/install-tokens/${id}`),
  createInstallToken: (label: string) => api.post('/integrations/install-tokens', { label }),
  save:            (name: string, data: any) => api.put(`/integrations/${name}`, data),
  test:            (name: string)            => api.post(`/integrations/${name}/test`),
};
export const liveLogAPI = {
  stats: (agentId: number, signal: AbortSignal) =>
    api.get<{ total_logs: number; last_hour_logs: number }>('/live-logs/stats', { params: { agent_id: agentId }, signal }),
  explainLog: (message: string, source: string, fields: object, signal: AbortSignal) =>
    api.post<{ explanation: string }>('/ai/explain-log', { message, source, fields }, { signal }),
  summarizeLogs: (messages: string[], signal: AbortSignal) =>
    api.post<{ summary: string }>('/ai/summarize-logs', { messages }, { signal }),
};

export const timelineAPI = {
  get: (params?: {
    limit?: number;
    offset?: number;
    event_types?: string;
    severity?: string;
    agent_id?: number;
    search?: string;
    hostname?: string;
    from?: string;
    to?: string;
  }, signal?: AbortSignal) => api.get('/timeline', { params: { limit: 500, ...params }, signal }),
  stats: () => api.get<Record<string, number>>('/timeline/stats'),
};
export const riskPostureAPI = {
  get:     ()  => api.get('/risk-posture').catch(() => ({ data: null })),
  history: (limit = 30) => api.get('/risk-posture/history', { params: { limit } }).catch(() => ({ data: [] })),
  refresh: ()  => api.post('/risk-posture/refresh').catch(() => ({ data: null })),
};
export const elasticAPI = {
  health:   (signal?: AbortSignal) => api.get('/elastic/health', { signal }),
  indices:  (signal?: AbortSignal) => api.get('/elastic/indices', { signal }),
  query:    (data: { index?: string; dsl: Record<string, unknown> }, signal?: AbortSignal) => api.post('/elastic/query', data, { signal }),
  mapping:  (index: string, signal?: AbortSignal) => api.get(`/elastic/mappings/${encodeURIComponent(index)}`, { signal }),
  explain:  (data: { index?: string; dsl: Record<string, unknown> }) => api.post('/elastic/explain', data),
  aiQuery:  (prompt: string) => api.post('/ai/es-query', { prompt }),
};
export const socMetricsAPI = {
  getDashboard:          ()         => api.get('/sme/dashboard').catch(() => ({ data: null })),
  getAlerts:             ()         => api.get('/sme/alerts').catch(() => ({ data: null })),
  getIncidents:          ()         => api.get('/sme/incidents').catch(() => ({ data: null })),
  getCases:              ()         => api.get('/sme/cases').catch(() => ({ data: null })),
  getAnalysts:           ()         => api.get('/sme/analysts').catch(() => ({ data: null })),
  getDetection:          ()         => api.get('/sme/detection').catch(() => ({ data: null })),
  getAutomation:         ()         => api.get('/sme/automation').catch(() => ({ data: null })),
  getThreats:            ()         => api.get('/sme/threats').catch(() => ({ data: null })),
  getEndpoints:          ()         => api.get('/sme/endpoints').catch(() => ({ data: null })),
  getVulns:              ()         => api.get('/sme/vulns').catch(() => ({ data: null })),
  getCompliance:         ()         => api.get('/sme/compliance').catch(() => ({ data: null })),
  getInfrastructure:     ()         => api.get('/sme/infrastructure').catch(() => ({ data: null })),
  getReports:            ()         => api.get('/sme/reports').catch(() => ({ data: [] })),
  generateReport:        (data:any) => api.post('/sme/reports', data),
  deleteReport:          (id: string) => api.delete(`/sme/reports/${encodeURIComponent(id)}`),
  getNotifications:      ()         => api.get('/sme/notifications').catch(() => ({ data: [] })),
  markNotificationsRead: ()         => api.patch('/sme/notifications/read', {}),
  getAudit:              ()         => api.get('/sme/audit').catch(() => ({ data: [] })),
  ai:                    (data:any) => api.post('/sme/ai', data),
};

export const alertDetailAPI = {
  getPlaybookRecs:   (id: number) => api.get(`/alerts/${id}/playbook-recommendations`),
  executeRec:        (id: number, recID: number) =>
    api.post(`/alerts/${id}/execute-recommendation`, { recommendation_id: recID }),
  updateNote:        (id: number, note: string) => api.patch(`/alerts/${id}/note`, { note }),
  respond:           (id: number, data: any) => api.post(`/alerts/${id}/respond`, data),
  suppressSigmaRule: ({ rule_name, agent_id, hours }: { rule_name: string; agent_id: number; hours: number }) =>
    api.post('/suppression/rules', {
      name:           `Suppress: ${rule_name}`,
      rule_name,
      agent_id,
      window_minutes: hours * 60,
      enabled:        true,
    }),
};

export default api;
