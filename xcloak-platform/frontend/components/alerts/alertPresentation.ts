import type { Alert } from '@/types';

export function alertStatus(alert: Alert) {
  const status = alert.status || 'open';
  if (status === 'open' && alert.suppressed_until && Date.parse(alert.suppressed_until) > Date.now()) return 'snoozed';
  return status;
}

export function alertCsvCell(value: unknown) {
  const raw = String(value ?? '');
  const safe = /^[\t\r\n]|^\s*[=+@-]/.test(raw) ? "'" + raw : raw;
  return '"' + safe.replace(/"/g, '""') + '"';
}

export function downloadAlertFile(content: string, type: string, filename: string) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}
