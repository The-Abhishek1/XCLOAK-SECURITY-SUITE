import { describe, expect, it } from 'vitest';
import { reportDeliveryIssue } from './reportDelivery';

describe('reportDeliveryIssue', () => {
  it('explains worker and SMTP blockers', () => {
    expect(reportDeliveryIssue(false, 'configured', true)).toMatch(/worker is disabled/);
    expect(reportDeliveryIssue(true, 'not_configured', true)).toMatch(/No SMTP relay/);
    expect(reportDeliveryIssue(true, 'unavailable', true)).toMatch(/unavailable/);
    expect(reportDeliveryIssue(true, 'configured', true)).toBe('');
    expect(reportDeliveryIssue(true, 'not_configured', false)).toBe('');
  });
});
