import type { DashboardRange, DashboardSnapshot } from '@/types';
import sample from './data.json';
import { demoAgentsLive } from './fresh';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
const WINDOWS: Record<DashboardRange, { duration: number; bucket: number }> = {
  '1h': { duration: HOUR, bucket: 5 * MINUTE },
  '24h': { duration: DAY, bucket: HOUR },
  '7d': { duration: 7 * DAY, bucket: 6 * HOUR },
  '30d': { duration: 30 * DAY, bucket: DAY },
};

function utc(value: string) {
  return Date.parse(/(?:Z|[+-]\d{2}:\d{2})$/.test(value) ? value : value + 'Z');
}

const hosts = new Map(demoAgentsLive().map(agent => [agent.id, agent.hostname]));
const rawAlerts = sample.alerts.map(alert => ({
  ...alert, time: utc(alert.created_at), hostname: hosts.get(alert.agent_id) ?? '',
}));
const rawIncidents = sample.incidents.map(incident => ({ ...incident, time: utc(incident.created_at) }));
const sampleEnd = Math.max(...rawAlerts.map(alert => alert.time), ...rawIncidents.map(incident => incident.time)) + 1;

export function demoDashboardSnapshot(params: URLSearchParams): DashboardSnapshot | null {
  const range = (params.get('range') ?? '24h') as DashboardRange;
  const severity = params.get('severity') ?? '';
  const status = params.get('status') ?? '';
  const query = (params.get('q') ?? '').trim().toLowerCase();
  if (!Object.hasOwn(WINDOWS, range) || !['', 'critical', 'high', 'medium', 'low', 'other'].includes(severity) ||
      !['', 'open', 'snoozed', 'acknowledged', 'resolved'].includes(status) || Array.from(query).length > 160) return null;

  // Dynamically anchor the demo window to Date.now() so suite.xcloak.tech
  // always shows current live timestamps without manual resets.
  const now = Date.now();
  const shiftMs = now - sampleEnd;
  const alerts = rawAlerts.map(a => ({ ...a, time: a.time + shiftMs }));
  const incidents = rawIncidents.map(inc => ({ ...inc, time: inc.time + shiftMs }));

  const { duration, bucket } = WINDOWS[range];
  const start = now - duration;
  const inWindow = alerts.filter(alert => alert.time >= start && alert.time <= now);
  const created = incidents.filter(incident => incident.time >= start && incident.time <= now);
  const open = alerts.filter(alert => alert.status === 'open');
  const trend = Array.from({ length: duration / bucket }, (_, index) => ({
    starts_at: new Date(start + index * bucket).toISOString(), critical: 0, high: 0, medium: 0, low: 0, other: 0,
  }));
  const tactics = new Map<string, number>();
  const matching = [];
  for (const alert of inWindow) {
    const level = alert.severity === 'critical' || alert.severity === 'high' || alert.severity === 'medium' || alert.severity === 'low'
      ? alert.severity : 'other';
    const bucketIdx = Math.min(trend.length - 1, Math.max(0, Math.floor((alert.time - start) / bucket)));
    trend[bucketIdx][level]++;
    const tactic = alert.mitre_tactic?.trim() ?? '';
    if (!['', 'unknown', 'uncategorized'].includes(tactic.toLowerCase())) tactics.set(tactic, (tactics.get(tactic) ?? 0) + 1);
    const searchable = [alert.hostname, alert.rule_name, alert.log_message, alert.mitre_technique];
    if ((!severity || severity === level) && (!status || status === alert.status) &&
        (!query || searchable.some(value => value?.toLowerCase().includes(query)))) matching.push(alert);
  }
  const iso = (time: number) => new Date(time).toISOString();
  const newest = (a: { time: number; id: number }, b: { time: number; id: number }) => b.time - a.time || b.id - a.id;

  return {
    range, window_start: iso(start), as_of: iso(now),
    queue: {
      open_alerts: open.length,
      open_critical_alerts: open.filter(alert => alert.severity === 'critical').length,
      snoozed_alerts: 0,
      active_incidents: incidents.filter(incident => incident.status === 'open' || incident.status === 'investigating').length,
      active_cases: sample.cases.filter(item => !['closed', 'resolved'].includes(item.status)).length,
      critical_findings: sample.vulnerabilities.filter(item => item.severity.toLowerCase() === 'critical').length,
    },
    alert_count: inWindow.length, alert_trend: trend, matching_alerts: matching.length,
    alert_preview: matching.sort(newest).slice(0, 10).map(({ id, hostname, rule_name, severity, status, time }) => ({
      id, hostname, rule_name, severity, status, snoozed: false, created_at: iso(time),
    })),
    incidents_created: created.length,
    recent_incidents: created.sort(newest).slice(0, 5).map(({ id, title, severity, status, time }) => ({
      id, title, severity, status, created_at: iso(time),
    })),
    top_tactics: [...tactics].sort(([a, x], [b, y]) => y - x || a.localeCompare(b)).slice(0, 8)
      .map(([label, count]) => ({ label, count })),
    rule_inventory: {
      sigma_enabled: sample.sigma_rules.filter(rule => rule.enabled).length, sigma_total: sample.sigma_rules.length,
      yara_enabled: sample.yara_rules.filter(rule => rule.enabled).length, yara_total: sample.yara_rules.length,
    },
    feeds: [...sample.threat_feeds].sort((a, b) => Number(b.enabled) - Number(a.enabled) || a.name.localeCompare(b.name) || a.id - b.id)
      .slice(0, 8).map(({ id, name, enabled, last_sync }) => ({ id, name, enabled, last_sync: last_sync ? iso(Math.min(utc(last_sync) + shiftMs, now - 60_000)) : null })),
    feed_count: sample.threat_feeds.length,
  };
}
