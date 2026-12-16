export type ReportSMTPStatus = 'configured' | 'not_configured' | 'unavailable';

export function reportDeliveryIssue(
  workerEnabled: boolean | null,
  smtpStatus: ReportSMTPStatus | null,
  needsSMTP: boolean,
) {
  if (workerEnabled === false) return 'The report delivery worker is disabled on this server.';
  if (!needsSMTP) return '';
  if (smtpStatus === 'not_configured') return 'No SMTP relay is configured for this organization or server.';
  if (smtpStatus === 'unavailable') return 'SMTP configuration status is unavailable.';
  return '';
}
