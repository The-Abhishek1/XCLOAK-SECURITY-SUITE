import { useState, type FormEvent } from 'react';
import { isAxiosError } from 'axios';
import { Modal } from '@/components/design-system';
import { agentGroupsAPI } from '@/lib/api';
import type { Agent, AgentGroup } from '@/types';

export function AgentGroupEditor({ group, agents, onClose, onSaved }: {
  group: AgentGroup | null;
  agents: Agent[];
  onClose: () => void;
  onSaved: (group: AgentGroup | null) => void;
}) {
  const [name, setName] = useState(group?.name ?? '');
  const [description, setDescription] = useState(group?.description ?? '');
  const [members, setMembers] = useState(new Set(group?.agent_ids ?? []));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [confirmDelete, setConfirmDelete] = useState(false);

  function toggle(id: number) {
    setMembers(current => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setError('');
    try {
      const input = { name: name.trim(), description: description.trim(), agent_ids: [...members] };
      const result = group ? await agentGroupsAPI.update(group.id, input) : await agentGroupsAPI.create(input);
      onSaved(result.data);
    } catch (err) {
      setError(isAxiosError(err) && typeof err.response?.data?.error === 'string'
        ? err.response.data.error : 'Could not save the agent group.');
    } finally {
      setSaving(false);
    }
  }

  async function executeRemove() {
    if (!group) return;
    setSaving(true);
    setError('');
    try {
      await agentGroupsAPI.remove(group.id);
      onSaved(null);
    } catch {
      setError('Could not delete the agent group.');
    } finally {
      setSaving(false);
    }
  }

  function remove() {
    if (!group) return;
    setConfirmDelete(true);
  }

  return (
    <form onSubmit={save} className="g-card p-4 space-y-3" aria-label={group ? 'Edit agent group' : 'Create agent group'}>
      <label className="block text-xs font-medium">
        Group name
        <input className="g-input mt-1 w-full" required value={name} maxLength={120} disabled={saving}
          onChange={event => setName(event.target.value)} />
      </label>
      <label className="block text-xs font-medium">
        Description
        <input className="g-input mt-1 w-full" value={description} maxLength={2000} disabled={saving}
          onChange={event => setDescription(event.target.value)} />
      </label>
      <fieldset className="max-h-48 overflow-auto space-y-2" disabled={saving}>
        <legend className="text-xs font-medium pb-2">Group endpoints ({members.size})</legend>
        {agents.map(agent => (
          <label key={agent.id} className="flex gap-2 text-xs">
            <input type="checkbox" checked={members.has(agent.id)} onChange={() => toggle(agent.id)} />
            {agent.hostname || `Agent ${agent.id}`}
          </label>
        ))}
        {agents.length === 0 && <p className="text-xs">Enroll an endpoint to add it to a group.</p>}
      </fieldset>
      {error && <p role="alert" className="text-xs" style={{ color: 'var(--red)' }}>{error}</p>}
      <div className="flex flex-wrap gap-2">
        <button className="g-btn g-btn-primary" disabled={saving || !name.trim()}>
          {saving ? 'Saving…' : 'Save group'}
        </button>
        <button type="button" className="g-btn g-btn-ghost" onClick={onClose} disabled={saving}>Cancel</button>
        {group && (
          <button type="button" className="g-btn g-btn-ghost" onClick={remove} disabled={saving} style={{ color: 'var(--red)' }}>
            Delete group
          </button>
        )}
      </div>
      {confirmDelete && group && (
        <Modal
          open={confirmDelete}
          title={`Delete group "${group.name}"?`}
          onClose={() => setConfirmDelete(false)}>
          <div className="space-y-4">
            <p className="text-xs" style={{ color: 'var(--text-2)' }}>
              This deletes the group only. Its member endpoints will remain enrolled.
            </p>
            <div className="flex justify-end gap-2">
              <button type="button" className="g-btn g-btn-ghost text-xs" onClick={() => setConfirmDelete(false)}>Cancel</button>
              <button
                type="button"
                className="g-btn text-xs"
                style={{ background: 'rgba(248,81,73,0.14)', color: 'var(--red)', border: '1px solid rgba(248,81,73,0.35)' }}
                onClick={() => {
                  setConfirmDelete(false);
                  void executeRemove();
                }}>
                Delete Group
              </button>
            </div>
          </div>
        </Modal>
      )}
    </form>
  );
}
