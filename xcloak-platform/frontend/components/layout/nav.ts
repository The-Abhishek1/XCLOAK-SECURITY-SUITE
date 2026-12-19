import {
  LayoutDashboard, Cpu, Bell, AlertTriangle, Play,
  Shield, Bug, Settings, ShieldCheck,
  Archive, Network, FileCode, Code2,
  ClipboardCheck, Bot, Radio, CalendarClock,
  GitMerge, Map, Clock, VolumeX, TerminalSquare,
  Building2, Crosshair, Activity, SearchCode, FolderOpen,
  Server, BarChart2, Users, Aperture, Gauge, Microscope,
  Target, Wifi, Layers, HardDrive, PlugZap, Fingerprint, UserX,
  Cloud, Mail, Container, ShieldOff, Package, Download,
  EyeOff, Wrench, Smartphone, DatabaseZap,
  ScrollText, KeyRound,
} from 'lucide-react';
import type { ComponentType, CSSProperties } from 'react';
import type { UserProfile } from '@/types';

export type NavIcon = ComponentType<{ className?: string; style?: CSSProperties }>;

export interface NavItem {
  href: string;
  label: string;
  icon: NavIcon;
  keywords?: string;
}

export interface NavGroup {
  group: string;
  label: string;
  icon: NavIcon;
  previewOnly?: boolean;
  platformOnly?: boolean;
  items: NavItem[];
}

export const DEFAULT_PINNED_HREFS = ['/dashboard', '/agents', '/alerts', '/cases'];

export const NAV_GROUPS: NavGroup[] = [
  {
    group: 'OVERVIEW',
    label: 'Overview',
    icon: LayoutDashboard,
    items: [
      { href: '/dashboard',    label: 'Dashboard',    icon: LayoutDashboard, keywords: 'home summary overview metrics' },
      { href: '/network-map',  label: 'Network Map',  icon: Map,             keywords: 'topology graph hosts' },
      { href: '/attack-path',  label: 'Attack Paths', icon: Crosshair,       keywords: 'chokepoint blast radius mitre' },
      { href: '/risk-posture', label: 'Risk Posture', icon: Gauge,           keywords: 'score exposure posture' },
    ],
  },
  {
    group: 'MONITORING',
    label: 'Monitoring',
    icon: Activity,
    items: [
      { href: '/agents',         label: 'Agents',       icon: Cpu,         keywords: 'endpoints fleet devices linux windows' },
      { href: '/agents/onboard', label: 'Deploy Agent', icon: Download,    keywords: 'enroll install qr token' },
      { href: '/timeline',       label: 'Timeline',     icon: Clock,       keywords: 'events chronology' },
      { href: '/live-logs',      label: 'Live Logs',    icon: Radio,       keywords: 'tail stream syslog' },
      { href: '/log-search',     label: 'Log Search',   icon: SearchCode,  keywords: 'siem query hunt' },
      { href: '/elastic-query',  label: 'ES Query',     icon: DatabaseZap, keywords: 'dsl elasticsearch' },
      { href: '/log-sources',    label: 'Log Sources',  icon: PlugZap,     keywords: 'ingest syslog http collectors' },
    ],
  },
  {
    group: 'DETECTION',
    label: 'Detection',
    icon: AlertTriangle,
    items: [
      { href: '/alerts',           label: 'Alerts',           icon: Bell,          keywords: 'triage findings' },
      { href: '/incidents',        label: 'Incidents',        icon: AlertTriangle, keywords: 'breach escalation' },
      { href: '/ueba',             label: 'UEBA',             icon: Activity,      keywords: 'user entity behavior' },
      { href: '/insider-threat',   label: 'Insider Threat',   icon: UserX,         keywords: 'exfiltration risky users' },
      { href: '/nba',              label: 'Net Behavior',     icon: Wifi,          keywords: 'flows anomalies beacon' },
      { href: '/dpi',              label: 'Deep Inspection',  icon: SearchCode,    keywords: 'packets protocol dlp' },
      { href: '/threat-detection', label: 'Detection Engine', icon: Layers,        keywords: 'rules detectors' },
      { href: '/correlation',      label: 'Correlation',      icon: GitMerge,      keywords: 'multi-stage rules' },
      { href: '/clusters',         label: 'Alert Clusters',   icon: Aperture,      keywords: 'dedup grouping' },
    ],
  },
  {
    group: 'INTEL & HUNT',
    label: 'Intel & Hunt',
    icon: Target,
    items: [
      { href: '/threat-intel',     label: 'Threat Intel',     icon: Shield,      keywords: 'ioc feeds indicators' },
      { href: '/threat-actors',    label: 'Threat Actors',    icon: Target,      keywords: 'apt adversaries' },
      { href: '/sigma-rules',      label: 'Sigma Rules',      icon: FileCode,    keywords: 'yaml detection rules' },
      { href: '/yara-rules',       label: 'YARA Rules',       icon: Code2,       keywords: 'malware signatures' },
      { href: '/ja3-fingerprints', label: 'JA3 Fingerprints', icon: Fingerprint, keywords: 'tls fingerprints' },
      { href: '/hunt-workbench',   label: 'Threat Hunting',   icon: Microscope,  keywords: 'hypothesis ttp' },
      { href: '/dfir',             label: 'DFIR',             icon: HardDrive,   keywords: 'forensics evidence' },
      { href: '/deception',        label: 'Deception',        icon: EyeOff,      keywords: 'honeypots canary decoys' },
    ],
  },
  {
    group: 'CLOUD & INFRA',
    label: 'Cloud & Infra',
    icon: Cloud,
    previewOnly: true,
    items: [
      { href: '/cloud-security',     label: 'Cloud Security',    icon: Cloud },
      { href: '/email-security',     label: 'Email Security',    icon: Mail },
      { href: '/container-security', label: 'Containers / K8s',  icon: Container },
      { href: '/ad-attacks',         label: 'AD Attacks',        icon: ShieldOff },
      { href: '/supply-chain',       label: 'Supply Chain',      icon: Package },
      { href: '/ot-ics',             label: 'OT / ICS',          icon: Wrench },
      { href: '/process-injection',  label: 'Process Injection', icon: Cpu },
      { href: '/defense-evasion',    label: 'Defense Evasion',   icon: Bug },
    ],
  },
  {
    group: 'RESPONSE',
    label: 'Response',
    icon: ShieldCheck,
    items: [
      { href: '/cases',           label: 'Cases',           icon: FolderOpen,     keywords: 'investigations tickets' },
      { href: '/playbooks',       label: 'Playbooks',       icon: Play,           keywords: 'soar automation workflows' },
      { href: '/soar-approvals',  label: 'Approval Queue',  icon: ShieldCheck,    keywords: 'pending actions review' },
      { href: '/vulnerabilities', label: 'Vulnerabilities', icon: Bug,            keywords: 'cve kev epss patches' },
      { href: '/suppression',     label: 'Suppression',     icon: VolumeX,        keywords: 'false positive mute' },
      { href: '/quarantine',      label: 'Quarantine',      icon: Archive,        keywords: 'isolated files' },
      { href: '/script-runner',   label: 'Script Runner',   icon: TerminalSquare, keywords: 'remote scripts powershell bash' },
      { href: '/scheduled-tasks', label: 'Scheduled Tasks', icon: CalendarClock,  keywords: 'cron jobs automation' },
      { href: '/firewall',        label: 'Firewall',        icon: Network,        keywords: 'block ip rules' },
    ],
  },
  {
    group: 'COMPLIANCE',
    label: 'Compliance',
    icon: ClipboardCheck,
    items: [
      { href: '/compliance',           label: 'Reports',     icon: ClipboardCheck, keywords: 'audit pdf export' },
      { href: '/framework-compliance', label: 'Frameworks',  icon: ScrollText,     keywords: 'soc2 iso27001 hipaa pci nist' },
      { href: '/executive',            label: 'Executive',   icon: BarChart2,      keywords: 'board ciso summary' },
      { href: '/soc-metrics',          label: 'SOC Metrics', icon: Users,          keywords: 'mttd mttr sla kpi' },
    ],
  },
  {
    group: 'ASSETS',
    label: 'Assets',
    icon: Server,
    items: [
      { href: '/assets', label: 'Assets (CMDB)', icon: Server,     keywords: 'inventory hardware software' },
      { href: '/mdm',    label: 'Mobile (MDM)',  icon: Smartphone, keywords: 'android ios mobile devices' },
    ],
  },
  {
    group: 'AI & SYSTEM',
    label: 'AI & System',
    icon: Bot,
    items: [
      { href: '/ai-assistant',           label: 'AI Assistant',      icon: Bot,      keywords: 'llm copilot chat triage' },
      { href: '/settings?tab=licensing', label: 'Billing & License', icon: KeyRound, keywords: 'plan license key edition' },
      { href: '/settings',               label: 'Settings',          icon: Settings, keywords: 'users mfa backup updates integrations' },
    ],
  },
  {
    group: 'PLATFORM',
    label: 'Platform',
    icon: Building2,
    platformOnly: true,
    items: [
      { href: '/platform', label: 'Tenants', icon: Building2, keywords: 'organizations multi-tenant' },
    ],
  },
];

export function showPreviewModules(): boolean {
  if (process.env.NEXT_PUBLIC_ENABLE_PREVIEW_MODULES === 'true' || process.env.NEXT_PUBLIC_DEMO_ONLY === 'true') {
    return true;
  }
  if (typeof document !== 'undefined') {
    return document.cookie.split(';').some(c => c.trim().startsWith('demo_mode='));
  }
  return false;
}

export function getVisibleNavGroups(profile: UserProfile | null): NavGroup[] {
  const showPreview = showPreviewModules();
  return NAV_GROUPS.filter(g =>
    (!g.platformOnly || (profile?.is_platform_admin && profile?.saas_mode)) &&
    (!g.previewOnly || showPreview)
  );
}

export function isNavItemActive(pathname: string | null, href: string): boolean {
  if (!pathname) return false;
  const baseHref = href.split('?')[0];
  if (href.includes('?')) return false;
  if (baseHref === '/agents') return pathname === '/agents' || (pathname.startsWith('/agents/') && !pathname.startsWith('/agents/onboard') && !pathname.startsWith('/agents/onwards'));
  return pathname === baseHref || pathname.startsWith(baseHref + '/');
}

export function findNavContext(pathname: string | null): { group: string; item: string } | null {
  if (!pathname) return null;
  for (const g of NAV_GROUPS) {
    for (const item of g.items) {
      if (isNavItemActive(pathname, item.href)) {
        return { group: g.label, item: item.label };
      }
    }
  }
  return null;
}
