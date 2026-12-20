import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatDate(d: string | null | undefined): string {
  if (!d) return '—';
  const dt = new Date(d);
  if (isNaN(dt.getTime()) || dt.getUTCFullYear() < 1971) return '—';
  return dt.toLocaleString('en-US', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });
}

export function timeAgo(d: string | null | undefined): string {
  if (!d) return '—';
  const dt = new Date(d);
  if (isNaN(dt.getTime()) || dt.getUTCFullYear() < 1971) return '—';
  const s = Math.max(0, Math.floor((Date.now() - dt.getTime()) / 1000));
  if (s < 60)    return `${s}s ago`;
  if (s < 3600)  return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

export function sevClass(s: string) {
  switch (s?.toLowerCase()) {
    case 'critical': return 's-critical';
    case 'high':     return 's-high';
    case 'medium':   return 's-medium';
    case 'low':      return 's-low';
    default:         return 's-info';
  }
}

export function sevDot(s: string) {
  switch (s?.toLowerCase()) {
    case 'critical': return 'dot-critical';
    case 'high':     return 'dot-high';
    case 'medium':   return 'dot-medium';
    default:         return 'dot-low';
  }
}

// Keep old names for backward compat
export const getSeverityClass  = sevClass;
export const getSeverityColor  = sevClass;
export const getStatusColor    = (s: string) => s === 'online' ? 's-low' : 's-info';
export const getStatusClass    = getStatusColor;
export const severityDot       = sevDot;

// Risk score helpers (risk is a 0–100 number).
export function getRiskLevel(risk: number): string {
  if (risk >= 80) return 'Critical';
  if (risk >= 60) return 'High';
  if (risk >= 40) return 'Medium';
  return 'Low';
}

export function formatUptime(seconds: number | undefined | null): string {
  if (seconds == null || !Number.isFinite(seconds) || seconds < 0) return '—';
  if (seconds < 60)   return `${Math.floor(seconds)}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`;
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  return `${d}d ${h}h`;
}

export function getRiskColor(risk: number): string {
  if (risk >= 80) return 'text-red-600';
  if (risk >= 60) return 'text-orange-600';
  if (risk >= 40) return 'text-yellow-600';
  return 'text-green-600';
}
