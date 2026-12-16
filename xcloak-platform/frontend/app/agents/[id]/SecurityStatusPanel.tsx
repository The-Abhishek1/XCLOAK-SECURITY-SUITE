import { formatDate } from '@/lib/utils';
import type { AgentSecurityStatus } from '@/types';

const checkLabels: Record<string, [label: string, observedTrue: string, observedFalse: string, warningValue?: boolean]> = {
  secure_boot: ['UEFI Secure Boot', 'Enabled', 'Disabled', false],
  linux_tpm_visible: ['OS-visible TPM', 'Detected', 'None visible'],
  windows_tpm_present: ['TPM', 'Present', 'Absent'],
  linux_root_dmcrypt: ['Root filesystem block encryption', 'dm-crypt observed', 'Unavailable'],
  bitlocker_os: ['OS volume BitLocker protection', 'Protected', 'Protection incomplete or off', false],
  windows_firewall_profiles: ['Windows Firewall profiles', 'All enabled', 'One or more disabled', false],
  defender_antivirus: ['Microsoft Defender antivirus', 'Enabled', 'Disabled', false],
  defender_realtime: ['Microsoft Defender real-time protection', 'Enabled', 'Disabled', false],
  defender_tamper: ['Microsoft Defender tamper protection', 'Enabled', 'Disabled', false],
  android_encryption: ['Device encryption', 'Reported active', 'Reported inactive', false],
  android_screen_lock: ['Secure screen lock', 'Configured', 'Unconfigured', false],
  android_root_signal: ['Root check', 'Root signal detected', 'No root signal observed', true],
  android_developer_options: ['Developer options', 'Enabled', 'Disabled', true],
  android_vpn: ['VPN', 'Active', 'Inactive'],
  android_usb_debugging: ['USB debugging', 'Enabled', 'Disabled', true],
};

const heartbeatLabels: Record<string, string> = {
  current: 'Current', delayed: 'Delayed', offline: 'Offline', awaiting_reconnect: 'Awaiting reconnect',
};
const postureLabels: Record<string, string> = {
  current: 'Current', stale: 'Stale', unavailable: 'Measurements unavailable', unsupported: 'Unavailable on this platform',
};

export function SecurityStatusPanel({ status, loading, readFailed }: {
  status: AgentSecurityStatus | null;
  loading: boolean;
  readFailed: boolean;
}) {
  if (!status) {
    return loading ? <p role="status" className="text-xs">Loading security status…</p> : null;
  }
  const request = status.isolation_request;
  return (
    <div className="space-y-4 text-xs">
      <section className="g-card space-y-2 p-3" aria-label="Endpoint check-in">
        <p>Agent check-in · {heartbeatLabels[status.sensor_health] ?? status.sensor_health}
          {status.last_seen && ` · ${formatDate(status.last_seen)}`}
        </p>
        <p style={{ color: status.posture_state === 'stale' || readFailed ? 'var(--orange)' : 'var(--text-2)' }}>
          Endpoint measurements · {readFailed ? 'Previous report' : postureLabels[status.posture_state]}
          {status.observed_at && ` · ${formatDate(status.observed_at)}`}
        </p>
      </section>

      {status.checks.length > 0 && <dl className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        {status.checks.map(check => {
          const [label, positive, negative, warningValue] = checkLabels[check.key] ?? [check.key, 'Observed', 'Absent'];
          const current = check.state === 'current' && !readFailed;
          const value = check.value === null ? 'Unavailable' : check.value ? positive : negative;
          const color = current && check.value === warningValue ? 'var(--orange)' : 'var(--text-2)';
          return (
            <div className="g-card flex flex-wrap justify-between gap-2 p-3" key={check.key}>
              <dt style={{ color: 'var(--text-2)' }}>{label}</dt>
              <dd style={{ color }}>{value}{check.value !== null && !current ? ' · stale' : ''}</dd>
            </div>
          );
        })}
      </dl>}

      {status.platform === 'android' && (
        <p>Reported Android security patch · {status.reported_security_patch ?? 'Unavailable'}
          {status.reported_security_patch && (status.posture_state !== 'current' || readFailed) ? ' · stale' : ''}
        </p>
      )}

      {(request || status.platform === 'linux' || status.platform === 'windows') && (
        <section aria-label="Latest network isolation request" className="g-card space-y-2 p-3">
          <h3 className="font-semibold">Latest Network Isolation Request</h3>
          {request ? (
            <>
              <p>{request.action === 'de_isolate' ? 'Remove isolation' : 'Isolate endpoint'} · {request.status.replaceAll('_', ' ')} · Task #{request.id}</p>
              {request.requested_at && <p>Requested {formatDate(request.requested_at)}</p>}
              {request.completed_at && <p>Result recorded {formatDate(request.completed_at)}</p>}
              <p style={{ color: 'var(--text-2)' }}>The task status records the endpoint response for this request.</p>
            </>
          ) : <p>No isolation requests have been recorded.</p>}
        </section>
      )}
    </div>
  );
}
