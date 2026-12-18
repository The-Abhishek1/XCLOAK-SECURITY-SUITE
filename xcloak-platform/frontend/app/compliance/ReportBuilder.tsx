import { useState } from 'react';
import { ChevronDown, ChevronUp, Save, Trash2 } from 'lucide-react';
import { ActionButton, Modal, SectionCard } from '@/components/design-system';
import { rpeAPI } from '@/lib/api';

const SECTION_LABELS = {
  summary: 'Executive Summary',
  alerts: 'Alerts',
  incidents: 'Incidents',
  vulnerabilities: 'Vulnerabilities',
  compliance: 'Framework Scores',
};

type Section = keyof typeof SECTION_LABELS;

export type ReportLayout = {
  sections: Section[];
  period_days: number;
  company?: string;
  accent?: string;
};

export type SavedReport = {
  id: number;
  report_id: string;
  name: string;
  description: string | null;
  category: string;
  report_type: string;
  owner: string;
  status: string;
  generation_count: number;
  last_generated_at: string | null;
  tags: string;
  layout: ReportLayout | null;
};

export type ReportTemplate = {
  id: number;
  template_id: string;
  name: string;
  description: string | null;
  category: string;
  is_builtin: boolean;
  use_count: number;
  sections: string;
  layout: ReportLayout | null;
};

type Preview = {
  title: string;
  company?: string;
  accent?: string;
  generated_at: string;
  sections: { key: string; title: string; summary?: string; metrics?: { name: string; value: number | null }[] }[];
};

const DEFAULT_LAYOUT: ReportLayout = {
  sections: ['summary', 'alerts', 'incidents', 'vulnerabilities', 'compliance'],
  period_days: 30,
  accent: '#6366f1',
};

const LEGACY_SECTIONS = new Map<string, Section>([
  ['Executive Summary', 'summary'], ['Alert Summary', 'alerts'], ['Alert Volume', 'alerts'],
  ['Incident Timeline', 'incidents'], ['Vulnerability Table', 'vulnerabilities'],
  ['Compliance Scores', 'compliance'],
]);

function templateLayout(template: ReportTemplate): ReportLayout | null {
  if (template.layout) return template.layout;
  let names: unknown;
  try { names = JSON.parse(template.sections); } catch { return null; }
  if (!Array.isArray(names)) return null;
  const sections = Array.from(new Set(names.flatMap(name => {
    const section = LEGACY_SECTIONS.get(name);
    return section ? [section] : [];
  })));
  return sections.some(section => section !== 'summary') ? { ...DEFAULT_LAYOUT, sections } : null;
}

export function reportTags(raw: string) {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (Array.isArray(parsed)) return Array.from(new Set(parsed.filter(value => typeof value === 'string')));
  } catch {
    return Array.from(new Set(raw.split(',').map(value => value.trim()).filter(Boolean)));
  }
  return [];
}

export function reportError(error: unknown, fallback: string) {
  const response = (error as { response?: { data?: { error?: unknown } } })?.response;
  return typeof response?.data?.error === 'string' ? response.data.error : fallback;
}

export function ReportBuilder({ report, templates, categories, canManage, loading, loadError, onRetry, onSaved }: {
  report: SavedReport | null;
  templates: ReportTemplate[];
  categories: Record<string, { label: string }>;
  canManage: boolean;
  loading: boolean;
  loadError: string;
  onRetry: () => Promise<void>;
  onSaved: () => void;
}) {
  const [draft, setDraft] = useState({
    name: report?.name ?? '',
    description: report?.description ?? '',
    category: report?.category ?? 'security',
    owner: report?.owner ?? '',
    tags: reportTags(report?.tags ?? '[]').join(', '),
    layout: report?.layout ?? DEFAULT_LAYOUT,
  });
  const [templateID, setTemplateID] = useState('');
  const [templateName, setTemplateName] = useState('');
  const [showTemplate, setShowTemplate] = useState(false);
  const [removing, setRemoving] = useState<ReportTemplate | null>(null);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  function setLayout(layout: ReportLayout) {
    setDraft(current => ({ ...current, layout }));
    setPreview(null);
  }

  function selectSection(section: Section) {
    const sections = draft.layout.sections;
    setLayout({ ...draft.layout, sections: sections.includes(section) ? sections.filter(item => item !== section) : [...sections, section] });
  }

  function moveSection(index: number, offset: number) {
    const sections = [...draft.layout.sections];
    [sections[index], sections[index + offset]] = [sections[index + offset], sections[index]];
    setLayout({ ...draft.layout, sections });
  }

  async function run(action: () => Promise<void>, fallback: string) {
    setPending(true);
    setError('');
    setMessage('');
    try {
      await action();
    } catch (err) {
      setError(reportError(err, fallback));
    } finally {
      setPending(false);
    }
  }

  const validLayout = draft.layout.sections.some(section => section !== 'summary');

  return (
    <div className="flex flex-col gap-4">
      {loadError && <div role="alert" className="g-card p-3 text-sm">{loadError} <button className="g-btn g-btn-ghost" onClick={onRetry}>Retry</button></div>}
      {message && <div role="status" className="g-card p-3 text-sm">{message}</div>}
      {error && !showTemplate && !removing && <div role="alert" className="g-card p-3 text-sm">{error}</div>}
      {loading && <p className="text-sm">Loading report builder…</p>}
      {canManage && <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(280px,0.8fr)]">
        <div className="flex min-w-0 flex-col gap-4">
          <SectionCard title={report ? 'Edit Report' : 'New Report'}>
            <fieldset disabled={pending} className="flex flex-col gap-3">
              <label className="flex flex-col gap-1 text-xs">Report name
                <input className="g-input" value={draft.name} maxLength={120} onChange={event => {
                  setDraft({ ...draft, name: event.target.value });
                  setPreview(null);
                }} />
              </label>
              <label className="flex flex-col gap-1 text-xs">Description
                <input className="g-input" maxLength={500} value={draft.description} onChange={event => setDraft({ ...draft, description: event.target.value })} />
              </label>
              <label className="flex flex-col gap-1 text-xs">Owner
                <input className="g-input" maxLength={120} value={draft.owner} onChange={event => setDraft({ ...draft, owner: event.target.value })} />
              </label>
              <label className="flex flex-col gap-1 text-xs">Tags (comma-separated)
                <input className="g-input" maxLength={300} value={draft.tags} onChange={event => setDraft({ ...draft, tags: event.target.value })} />
              </label>
              <label className="flex flex-col gap-1 text-xs">Category
                <select className="g-select" value={draft.category} onChange={event => setDraft({ ...draft, category: event.target.value })}>
                  {!categories[draft.category] && <option value={draft.category}>{draft.category}</option>}
                  {Object.entries(categories).map(([key, category]) => <option key={key} value={key}>{category.label}</option>)}
                </select>
              </label>
            </fieldset>
          </SectionCard>

          <SectionCard title="Sections">
            <fieldset disabled={pending} className="flex flex-col gap-3">
              <div className="flex flex-wrap gap-2">
                {Object.entries(SECTION_LABELS).map(([section, label]) => (
                  <label key={section} className="g-card flex items-center gap-2 px-2 py-1 text-xs">
                    <input type="checkbox" checked={draft.layout.sections.includes(section as Section)} onChange={() => selectSection(section as Section)} />
                    {label}
                  </label>
                ))}
              </div>
              <ol className="flex flex-col gap-1">
                {draft.layout.sections.map((section, index) => (
                  <li key={section} className="flex items-center justify-between gap-2 rounded px-2 py-1 text-sm" style={{ background: 'var(--bg-2)' }}>
                    {SECTION_LABELS[section]}
                    <div className="flex gap-1">
                      <button type="button" aria-label={`Move ${SECTION_LABELS[section]} up`} disabled={index === 0} className="g-btn g-btn-ghost" onClick={() => moveSection(index, -1)}><ChevronUp size={14} /></button>
                      <button type="button" aria-label={`Move ${SECTION_LABELS[section]} down`} disabled={index === draft.layout.sections.length - 1} className="g-btn g-btn-ghost" onClick={() => moveSection(index, 1)}><ChevronDown size={14} /></button>
                    </div>
                  </li>
                ))}
              </ol>
              {!validLayout && <p className="text-xs">Select at least one data section.</p>}
              <label className="flex flex-col gap-1 text-xs">Activity period
                <select className="g-select" value={draft.layout.period_days} onChange={event => setLayout({ ...draft.layout, period_days: Number(event.target.value) })}>
                  {[7, 30, 90].map(days => <option key={days} value={days}>Last {days} days</option>)}
                </select>
                <small>Applies to alerts and resolved incidents.</small>
              </label>
            </fieldset>
          </SectionCard>

          <SectionCard title="Branding">
            <fieldset disabled={pending} className="flex flex-wrap items-center gap-4">
              <label className="flex flex-1 flex-col gap-1 text-xs">Company name
                <input className="g-input" maxLength={120} value={draft.layout.company ?? ''} onChange={event => setLayout({ ...draft.layout, company: event.target.value })} />
              </label>
              <label className="flex flex-col gap-1 text-xs">PDF accent color
                <input type="color" value={draft.layout.accent || '#6366f1'} onChange={event => setLayout({ ...draft.layout, accent: event.target.value })} />
              </label>
            </fieldset>
          </SectionCard>

          <div className="flex flex-wrap gap-2">
            <ActionButton disabled={pending || !validLayout} onClick={() => run(async () => {
              setPreview(null);
              const res = await rpeAPI.preview({ name: draft.name, layout: draft.layout });
              setPreview(res.data);
            }, 'Could not generate a preview.')}>Preview with current data</ActionButton>
            <ActionButton variant="primary" icon={Save} disabled={pending || !draft.name.trim() || !validLayout} onClick={() => run(async () => {
              const payload = { ...draft, tags: JSON.stringify(draft.tags.split(',').map(value => value.trim()).filter(Boolean)) };
              if (report) await rpeAPI.updateReport(report.id, payload);
              else await rpeAPI.createReport({ ...payload, template_id: templateID });
              onSaved();
            }, 'Could not save the report.')}>{report ? 'Save Report Changes' : 'Save Report'}</ActionButton>
            <ActionButton disabled={pending || !validLayout} onClick={() => {
              setError('');
              setTemplateName(draft.name.trim());
              setShowTemplate(true);
            }}>Save as Template</ActionButton>
          </div>
        </div>
        <SectionCard title="Preview">
          {preview ? <article className="break-words rounded-lg bg-white p-4 text-slate-900">
            <header className="border-b-4 pb-3" style={{ borderColor: preview.accent || '#6366f1' }}>
              <h3 className="text-base font-semibold">{preview.title}</h3>
              {preview.company && <p className="text-sm">{preview.company}</p>}
              <time dateTime={preview.generated_at} className="text-xs text-slate-600">{new Date(preview.generated_at).toLocaleString()}</time>
            </header>
            {preview.sections.map(section => <section key={section.key} className="mt-4">
              <h4 className="text-sm font-semibold">{section.title}</h4>
              {section.summary && <p className="mt-1 text-sm">{section.summary}</p>}
              {section.metrics && <dl className="mt-1 space-y-1">
                {section.metrics.map(metric => <div key={metric.name} className="flex justify-between gap-2 text-sm">
                  <dt>{metric.name}</dt><dd>{metric.value ?? 'Unavailable'}</dd>
                </div>)}
              </dl>}
            </section>)}
          </article> : <p className="text-sm text-[var(--text-3)]">Select Preview with current data to check the sections before saving.</p>}
        </SectionCard>
      </div>}

      <SectionCard title="Saved Templates">
        {!loading && templates.length === 0 && <p className="text-sm">No templates saved.</p>}
        <ul className="flex flex-col divide-y divide-[var(--border)]">
          {templates.map(template => {
            const layout = templateLayout(template);
            return <li key={template.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
              <div>
                <p className="text-sm font-semibold">{template.name}</p>
                {template.description && <p className="text-xs text-[var(--text-3)]">{template.description}</p>}
                {!template.layout && <p className="text-xs text-[var(--text-3)]">{layout ? 'Legacy template. Supported sections can be loaded.' : 'Legacy template. No supported data sections.'}</p>}
              </div>
              {canManage && <div className="flex flex-wrap gap-2">
                <ActionButton disabled={pending || !layout} onClick={() => {
                  if (!layout) return;
                  setDraft(current => ({ ...current, category: template.category, layout }));
                  setTemplateID(template.template_id);
                  setPreview(null);
                  setError('');
                  setMessage(`Loaded ${template.name}.`);
                }}>Use Template</ActionButton>
                {!template.is_builtin && <ActionButton disabled={pending} variant="danger" icon={Trash2} onClick={() => { setError(''); setRemoving(template); }}>Delete</ActionButton>}
              </div>}
            </li>;
          })}
        </ul>
      </SectionCard>

      <Modal open={showTemplate} title="Save Template" onClose={() => { if (!pending) setShowTemplate(false); }}>
        {error && <p className="mb-2 text-sm text-[var(--red)]" role="alert">{error}</p>}
        <label className="flex flex-col gap-1 text-xs">Template name
          <input className="g-input" maxLength={120} value={templateName} onChange={event => setTemplateName(event.target.value)} />
        </label>
        <div className="mt-3 flex justify-end gap-2">
          <ActionButton disabled={pending} onClick={() => setShowTemplate(false)}>Cancel</ActionButton>
          <ActionButton variant="primary" disabled={pending || !templateName.trim()} onClick={() => run(async () => {
            await rpeAPI.createTemplate({ name: templateName, layout: draft.layout, category: draft.category, description: draft.description });
            setShowTemplate(false);
            setMessage('Template saved.');
            await onRetry();
          }, 'Could not save the template.')}>Save Template</ActionButton>
        </div>
      </Modal>
      <Modal open={!!removing} title="Delete Template" onClose={() => { if (!pending) setRemoving(null); }}>
        {error && <p className="mb-2 text-sm text-[var(--red)]" role="alert">{error}</p>}
        <p className="text-sm">Delete {removing?.name} from the template library? Saved reports keep their own layouts.</p>
        <div className="mt-3 flex justify-end gap-2">
          <ActionButton disabled={pending} onClick={() => setRemoving(null)}>Cancel</ActionButton>
          <ActionButton variant="danger" disabled={pending} onClick={() => removing && run(async () => {
            await rpeAPI.deleteTemplate(removing.id);
            if (templateID === removing.template_id) setTemplateID('');
            setRemoving(null);
            setMessage('Template deleted.');
            await onRetry();
          }, 'Could not delete the template.')}>Delete Template</ActionButton>
        </div>
      </Modal>
    </div>
  );
}
