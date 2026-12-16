'use client';

import { useState } from 'react';
import { Copy, KeyRound } from 'lucide-react';
import { agentsAPI } from '@/lib/api';

export function AgentCredentialRotation({ agentId, windows, rotatedAt, onRotate }: {
  agentId: number;
  windows: boolean;
  rotatedAt?: string;
  onRotate: (at: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [replacement, setReplacement] = useState('');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  async function rotate() {
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      const { data } = await agentsAPI.rotateToken(agentId);
      if (!data?.new_token || data.agent_id !== agentId || !data.rotated_at) {
        throw new Error('The server did not confirm the replacement credential.');
      }
      setReplacement(data.new_token);
      onRotate(data.rotated_at);
    } catch (err: any) {
      setError(err?.response?.data?.error || 'Could not confirm rotation. Refresh Agent Details before retrying.');
    } finally {
      setBusy(false);
    }
  }

  async function copy() {
    setNotice('');
    setError('');
    try {
      await navigator.clipboard.writeText(replacement);
      setNotice('Replacement token copied.');
    } catch {
      setError('Clipboard unavailable. Select and copy the replacement token.');
    }
  }

  function close() {
    setReplacement('');
    setError('');
    setNotice('');
    setOpen(false);
  }

  const command = windows
    ? `.\\xcloak-agent-windows-amd64.exe replace-token ${agentId}`
    : `sudo bash xcloak-agent-install --replace-token ${agentId}`;

  return (
    <section aria-label="Endpoint credential" className="g-card p-4">
      {!open ? (
        <div className="flex flex-wrap items-center gap-3">
          <button className="g-btn g-btn-ghost text-xs" type="button" onClick={() => setOpen(true)}>
            <KeyRound className="h-3.5 w-3.5" /> Rotate endpoint token
          </button>
          {rotatedAt && (
            <p className="text-xs" style={{ color: 'var(--text-3)' }}>Last rotated <time dateTime={rotatedAt}>{new Date(rotatedAt).toLocaleString()}</time></p>
          )}
        </div>
      ) : (
        <div className="space-y-3">
          <h3 className="text-sm font-semibold" style={{ color: 'var(--text-1)' }}>
            {replacement ? 'Install the replacement token' : 'Rotate endpoint token'}
          </h3>
          <p className="text-sm" style={{ color: 'var(--text-2)' }}>
            {replacement
              ? 'Copy the replacement token now. Paste it at the prompt on this endpoint, then verify a fresh heartbeat.'
              : 'The current token stops working immediately. Make sure you can access the endpoint and update its credential.'}
          </p>
          {error && <p className="text-sm" role="alert" style={{ color: 'var(--red)' }}>{error}</p>}
          {notice && <p className="text-sm" role="status">{notice}</p>}
          {replacement ? (
            <>
              <code className="block select-all break-all rounded-md p-3 text-xs" style={{ background: 'var(--bg-2)' }}>{replacement}</code>
              <p className="text-sm">
                {windows ? 'Run the matching agent binary under its usual service account, then restart the service.'
                  : 'For the signed Linux bundle, run the matching installer on the endpoint.'}
              </p>
              <code className="block break-all text-xs">{command}</code>
              <div className="flex flex-wrap gap-2">
                <button className="g-btn g-btn-ghost text-xs" type="button" onClick={copy}>
                  <Copy className="h-3.5 w-3.5" /> Copy token
                </button>
                <button className="g-btn g-btn-primary text-xs" type="button" onClick={close}>Done</button>
              </div>
            </>
          ) : (
            <div className="flex flex-wrap gap-2">
              <button className="g-btn g-btn-primary text-xs" type="button" onClick={rotate} disabled={busy}>
                {busy ? 'Rotating…' : 'Rotate token now'}
              </button>
              <button className="g-btn g-btn-ghost text-xs" type="button" onClick={close} disabled={busy}>Cancel</button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
