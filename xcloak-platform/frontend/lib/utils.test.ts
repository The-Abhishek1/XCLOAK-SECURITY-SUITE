import { describe, expect, it } from 'vitest';
import { formatDate, formatUptime, getRiskLevel, sevClass, timeAgo } from './utils';

describe('formatDate', () => {
  it('returns an em dash for empty or invalid timestamps', () => {
    expect(formatDate(null)).toBe('—');
    expect(formatDate('')).toBe('—');
    expect(formatDate('not-a-date')).toBe('—');
    expect(formatDate('1970-01-01T00:00:00Z')).toBe('—');
  });
});

describe('timeAgo', () => {
  it('returns an em dash for missing timestamps', () => {
    expect(timeAgo(undefined)).toBe('—');
  });
});

describe('severity and risk helpers', () => {
  it('maps known severities and falls back to info', () => {
    expect(sevClass('critical')).toBe('s-critical');
    expect(sevClass('HIGH')).toBe('s-high');
    expect(sevClass('unknown')).toBe('s-info');
  });

  it('buckets risk scores', () => {
    expect(getRiskLevel(80)).toBe('Critical');
    expect(getRiskLevel(60)).toBe('High');
    expect(getRiskLevel(40)).toBe('Medium');
    expect(getRiskLevel(10)).toBe('Low');
  });
});

describe('formatUptime', () => {
  it('formats finite durations and rejects invalid values', () => {
    expect(formatUptime(null)).toBe('—');
    expect(formatUptime(-1)).toBe('—');
    expect(formatUptime(45)).toBe('45s');
    expect(formatUptime(125)).toBe('2m');
    expect(formatUptime(3661)).toBe('1h 1m');
    expect(formatUptime(90000)).toBe('1d 1h');
  });
});
