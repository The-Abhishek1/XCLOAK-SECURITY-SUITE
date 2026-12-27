'use client';

import { useEffect, useRef, useState } from 'react';
import { Download } from 'lucide-react';
import { ActionButton, MetricCard, SectionCard } from '@/components/design-system';
import { steAPI } from '@/lib/api';
import type { SchedulerReport, SchedulerReportKind } from '@/types';

const reportKinds: { id: SchedulerReportKind; title: string; description: string }[] = [
  { id: 'scheduled_task', title: 'Scheduled Task Report', description: 'Current schedule inventory, collectors, and next run times.' },
  { id: 'execution', title: 'Execution Report', description: 'Recorded runs, outcomes, and execution times.' },
  { id: 'failure', title: 'Failure Report', description: 'Failed runs and available failure messages.' },
  { id: 'automation', title: 'Automation Coverage Report', description: 'Timed runs by schedule and completed runtime.' },
  { id: 'audit', title: 'Scheduler Audit Report', description: 'Recorded scheduler actions, actors, and timestamps.' },
  { id: 'compliance', title: 'Approval Evidence Report', description: 'Approval requests, decisions, and linked executions.' },
];

const compactNumber = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });
const utcDateTime = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC' });

function validDate(value: unknown): value is string {
  return typeof value === 'string' && Number.isFinite(Date.parse(value));
}

function validReport(value: unknown, kind: SchedulerReportKind): value is SchedulerReport {
  if (!value || typeof value !== 'object') return false;
  const report = value as SchedulerReport;
  return report.ok === true && report.report_type === kind && typeof report.title === 'string' &&
    validDate(report.generated_at) && (kind === 'scheduled_task' ? report.period_start === null : validDate(report.period_start)) &&
    typeof report.generated_by === 'string' && typeof report.classification === 'string' &&
    typeof report.executive_summary === 'string' && typeof report.truncated === 'boolean' &&
    !!report.key_metrics && typeof report.key_metrics === 'object' && !Array.isArray(report.key_metrics) &&
    Object.values(report.key_metrics).every(metric => metric === null || (typeof metric === 'number' && Number.isFinite(metric))) &&
    Array.isArray(report.columns) && report.columns.length > 0 && report.columns.every(column => typeof column === 'string') &&
    Array.isArray(report.rows) && report.rows.every(row => Array.isArray(row) && row.length === report.columns.length &&
      row.every(cell => cell === null || typeof cell === 'string' || typeof cell === 'number'));
}

function label(key: string) {
  if (key === 'completed_timed_runtime_ms') return 'Completed timed runtime';
  if (key === 'cron_expr') return 'Cron expression';
  if (key === 'duration_ms') return 'Duration';
  return key.replace(/_/g, ' ');
}

function displayValue(key: string, value: string | number | null) {
  if (value === null || value === '') return '—';
  if (typeof value === 'number') {
    if (key.endsWith('_ms')) return `${compactNumber.format(value / 1000)} s`;
    return `${compactNumber.format(value)}${key === 'success_rate' ? '%' : ''}`;
  }
  return key.endsWith('_at') && validDate(value) ? utcDateTime.format(new Date(value)) : value;
}

export function SchedulerReports({ canExportAudit }: { canExportAudit: boolean }) {
  const [days, setDays] = useState(30);
  const [generating, setGenerating] = useState<SchedulerReportKind | null>(null);
  const [error, setError] = useState('');
  const [result, setResult] = useState<SchedulerReport | null>(null);
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => pending.current?.abort(), []);
  const visibleReport = result?.report_type === 'audit' && !canExportAudit ? null : result;

  async function generate(kind: SchedulerReportKind) {
    if (pending.current) return;
    const request = new AbortController();
    pending.current = request;
    setGenerating(kind);
    setError('');
    try {
      const { data } = await steAPI.report(kind, days, request.signal);
      if (request.signal.aborted) return;
      if (!validReport(data, kind)) {
        setError('The server returned an invalid report.');
        return;
      }
      setResult(data);
    } catch (err) {
      if (request.signal.aborted) return;
      const body = (err as { response?: { data?: { error?: unknown } } })?.response?.data;
      setError(typeof body?.error === 'string' ? body.error : 'Could not generate the report. Try again.');
    } finally {
      pending.current = null;
      if (!request.signal.aborted) setGenerating(null);
    }
  }

  function download(report: SchedulerReport) {
    const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = `scheduler-${report.report_type}-${new Date(report.generated_at).toISOString().slice(0, 10)}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <div className="space-y-4">
      <label className="flex flex-wrap items-center gap-2 text-sm">
        Report period
        <select id="ste-report-period" name="ste_report_period" className="g-select" value={days} onChange={event => setDays(Number(event.target.value))} disabled={generating !== null}>
          {[7, 30, 90].map(period => <option key={period} value={period}>Last {period} days</option>)}
        </select>
        <span className="text-xs text-[var(--text-3)]">The schedule inventory shows the current configuration.</span>
      </label>
      <div className="grid gap-3 sm:grid-cols-2">
        {reportKinds.filter(report => report.id !== 'audit' || canExportAudit).map(report => (
          <SectionCard key={report.id} title={report.title}>
            <p className="mb-3 text-xs text-[var(--text-3)]">{report.description}</p>
            <ActionButton variant="primary" disabled={generating !== null} onClick={() => void generate(report.id)}
              aria-label={`Generate ${report.title}`}>
              {generating === report.id ? 'Generating…' : 'Generate'}
            </ActionButton>
          </SectionCard>
        ))}
      </div>

      {generating && <p role="status" className="text-sm">Generating {reportKinds.find(report => report.id === generating)?.title}…</p>}
      {error && <p role="alert" className="text-sm">{error}{visibleReport && ' Showing the last generated report.'}</p>}

      {visibleReport && (
        <section className="g-card space-y-4 p-4" aria-label="Generated scheduler report">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="font-semibold">{visibleReport.title}</h2>
              <p className="text-xs text-[var(--text-3)]">
                {visibleReport.period_start
                  ? `${utcDateTime.format(new Date(visibleReport.period_start))} to ${utcDateTime.format(new Date(visibleReport.generated_at))} UTC`
                  : `Snapshot at ${utcDateTime.format(new Date(visibleReport.generated_at))} UTC`}
                {' · '}{visibleReport.classification}
              </p>
            </div>
            <ActionButton icon={Download} onClick={() => download(visibleReport)}>Download JSON</ActionButton>
          </div>
          <p className="text-sm">{visibleReport.executive_summary}</p>
          <div className="grid grid-cols-2 gap-2 lg:grid-cols-4">
            {Object.entries(visibleReport.key_metrics).map(([key, value]) =>
              <MetricCard key={key} label={label(key)} value={displayValue(key, value)} />)}
          </div>
          {visibleReport.truncated && (
            <p className="text-xs text-[var(--text-3)]">The preview and JSON include the first {visibleReport.rows.length} rows. Totals cover the full report scope.</p>
          )}
          {visibleReport.rows.length > 0 && (
            <div className="overflow-x-auto">
              <table className="g-table w-full border-collapse text-left text-xs" aria-label={`${visibleReport.title} records`}>
                <thead className="g-thead">
                  <tr>{visibleReport.columns.map(column => <th key={column} scope="col" className="p-2">{label(column)}</th>)}</tr>
                </thead>
                <tbody>
                  {visibleReport.rows.map((row, rowIndex) => (
                    <tr key={rowIndex} className="g-tr">
                      {row.map((cell, columnIndex) => (
                        <td key={visibleReport.columns[columnIndex]} className="p-2">{displayValue(visibleReport.columns[columnIndex], cell)}</td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
