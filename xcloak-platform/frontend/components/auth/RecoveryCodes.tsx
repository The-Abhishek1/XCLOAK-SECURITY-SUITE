'use client';

import { useState } from 'react';

export function RecoveryCodes({ codes, onDone, doneLabel = 'Done' }: {
  codes: string[];
  onDone: () => void;
  doneLabel?: string;
}) {
  const [copyMessage, setCopyMessage] = useState('');

  async function copyCodes() {
    try {
      await navigator.clipboard.writeText(codes.join('\n'));
      setCopyMessage('Recovery codes copied.');
    } catch {
      setCopyMessage('Select and copy the codes from the list.');
    }
  }

  return (
    <div className="space-y-3 rounded-lg border p-4" style={{ borderColor: 'var(--border)' }}>
      <h3 className="text-sm font-semibold" style={{ color: 'var(--text-1)' }}>Save your recovery codes</h3>
      <p className="text-sm" style={{ color: 'var(--text-2)' }}>
        Store these codes somewhere safe. They are shown only now. After the first sign-in step, use one if you lose your authenticator.
      </p>
      <ul aria-label="Recovery codes" className="space-y-1 rounded-md p-3 font-mono text-xs select-text" style={{ background: 'var(--bg-2)', color: 'var(--text-1)' }}>
        {codes.map(code => <li key={code} className="break-all">{code}</li>)}
      </ul>
      {copyMessage && <p role="status" className="text-xs">{copyMessage}</p>}
      <div className="flex flex-wrap gap-2">
        <button className="g-btn g-btn-ghost" type="button" onClick={copyCodes}>Copy codes</button>
        <button className="g-btn g-btn-primary" type="button" onClick={onDone}>{doneLabel}</button>
      </div>
    </div>
  );
}
