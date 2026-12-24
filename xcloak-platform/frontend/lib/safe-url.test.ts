import { describe, expect, it } from 'vitest';
import { resolveSafeSsoError, safeExternalUrl, safeHref } from './safe-url';

describe('safeExternalUrl', () => {
  it('allows http(s) URLs and blocks script schemes', () => {
    expect(safeExternalUrl('https://docs.xcloak.tech/guide')).toBe('https://docs.xcloak.tech/guide');
    expect(safeExternalUrl('javascript:alert(1)', '#')).toBe('#');
    expect(safeExternalUrl('data:text/html,hi', '#')).toBe('#');
  });
});

describe('safeHref', () => {
  it('allows same-origin paths and rejects protocol-relative URLs', () => {
    expect(safeHref('/alerts')).toBe('/alerts');
    expect(safeHref('//evil.example', '/')).toBe('/');
    expect(safeHref('javascript:alert(1)', '/')).toBe('/');
  });
});

describe('resolveSafeSsoError', () => {
  it('maps allowlisted errors and hides attacker-controlled text', () => {
    expect(resolveSafeSsoError('access_denied')).toBe('Access was denied by your identity provider.');
    expect(resolveSafeSsoError('<script>alert(1)</script>')).toBe(
      'Single Sign-On failed. Please try again or contact your administrator.',
    );
  });
});
