'use client';

import { useState, type FormEvent } from 'react';
import Image from 'next/image';
import QRCode from 'qrcode';
import { authAPI, type MFAChange } from '@/lib/api';

export function MFAEnrollment({ onEnabled }: { onEnabled: (result: MFAChange) => void }) {
  const [setup, setSetup] = useState<{ secret: string; qr: string } | null>(null);
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function start() {
    setBusy(true);
    setError('');
    try {
      const { data } = await authAPI.setup2FA();
      if (!data?.secret || !data.qr_url) throw new Error('Authenticator key is unavailable');
      setSetup({ secret: data.secret, qr: await QRCode.toDataURL(data.qr_url) });
    } catch (err: any) {
      setError(err?.response?.data?.error || 'Could not start MFA setup.');
    } finally {
      setBusy(false);
    }
  }

  async function confirm(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || code.length !== 6) return;
    setBusy(true);
    setError('');
    try {
      const { data } = await authAPI.verify2FA(code);
      if (!data?.enabled) throw new Error('MFA enrollment was not confirmed');
      setSetup(null);
      setCode('');
      onEnabled(data);
    } catch (err: any) {
      setError(err?.response?.data?.error || 'Could not confirm the authenticator code.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-3 text-sm" style={{ color: 'var(--text-2)' }}>
      {error && <p role="alert" style={{ color: 'var(--red)' }}>{error}</p>}
      {setup ? (
        <form onSubmit={confirm} className="space-y-3">
          <p>Scan the QR code in your authenticator app or enter the key manually. Setup expires after 10 minutes.</p>
          <div className="flex flex-wrap items-start gap-4">
            <Image src={setup.qr} alt="MFA QR code" width={160} height={160} unoptimized className="rounded-md" />
            <div className="min-w-0 flex-1 space-y-3">
              <p className="break-all rounded-md p-2" style={{ background: 'var(--bg-2)' }}>
                Manual entry key <span className="block select-all font-mono">{setup.secret}</span>
              </p>
              <label className="block">
                Authenticator confirmation code
                <input className="g-input mt-1 block w-28" inputMode="numeric" autoComplete="one-time-code"
                  placeholder="123456" maxLength={6} value={code} onChange={event => setCode(event.target.value.replace(/\D/g, ''))} />
              </label>
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <button className="g-btn g-btn-primary" type="submit" disabled={busy || code.length !== 6}>
              {busy ? 'Verifying…' : 'Confirm & Enable'}
            </button>
            <button className="g-btn g-btn-ghost" type="button" disabled={busy} onClick={() => {
              setSetup(null);
              setCode('');
              setError('');
            }}>Cancel</button>
          </div>
        </form>
      ) : (
        <button className="g-btn g-btn-primary" type="button" disabled={busy} onClick={start}>
          {busy ? 'Starting…' : 'Set Up MFA'}
        </button>
      )}
    </div>
  );
}
