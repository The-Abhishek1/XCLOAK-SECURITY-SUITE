const ALLOWED_EXTERNAL_PROTOCOLS = new Set(['https:', 'http:']);

/**
 * Validates that an external URL uses an allowed http(s) scheme.
 * Blocks javascript:, data:, vbscript:, file:, and malformed URLs.
 */
export function safeExternalUrl(raw: string | null | undefined, fallback = ''): string {
  if (!raw) return fallback;
  const trimmed = raw.trim();
  if (!trimmed) return fallback;
  try {
    const parsed = new URL(trimmed);
    if (!ALLOWED_EXTERNAL_PROTOCOLS.has(parsed.protocol)) {
      return fallback;
    }
    return parsed.toString();
  } catch {
    return fallback;
  }
}

/**
 * Validates an href for anchor tags: allows same-origin relative paths
 * starting with a single '/' (blocking protocol-relative '//...') as well
 * as explicit http(s) URLs. Blocks javascript:, data:, vbscript:, etc.
 */
export function safeHref(raw: string | null | undefined, fallback = ''): string {
  if (!raw) return fallback;
  const trimmed = raw.trim();
  if (!trimmed) return fallback;
  if (trimmed.startsWith('/') && !trimmed.startsWith('//')) {
    return trimmed;
  }
  return safeExternalUrl(trimmed, fallback);
}

const SSO_ERROR_MESSAGES: Record<string, string> = {
  'organization is required': 'Organization is required to sign in with SSO.',
  'unknown organization': 'Unknown organization. Check your organization slug and try again.',
  'this tenant has been suspended': 'This organization has been suspended. Contact your administrator.',
  'sso is not configured for this organization': 'Single Sign-On is not configured for this organization.',
  'invalid or expired sso session — please try again': 'Your SSO session expired. Please try signing in again.',
  'identity provider did not return an id token': 'Identity provider did not return a valid ID token.',
  'invalid sso session — nonce mismatch': 'SSO verification failed due to a session mismatch. Please try again.',
  'identity provider did not return a verified email': 'Your identity provider did not return a verified email address.',
  'no account found for this email in this organization': 'No account was found for your email in this organization.',
  'jit provisioning succeeded but could not load new account': 'Account provisioning completed, but sign-in could not finish. Please try again.',
  'your account in this organization has been deactivated': 'Your account in this organization has been deactivated.',
  'unable to complete sso sign-in for this account': 'Unable to complete SSO sign-in for this account.',
  'session setup failed — try again': 'SSO sign-in succeeded but session setup failed. Please try again.',
  // Standard OAuth2 / OIDC error codes
  'access_denied': 'Access was denied by your identity provider.',
  'invalid_request': 'The SSO sign-in request was invalid. Please try again.',
  'unauthorized_client': 'This application is not authorized by your identity provider.',
  'unsupported_response_type': 'SSO configuration mismatch with your identity provider.',
  'invalid_scope': 'Requested SSO permissions were rejected by your identity provider.',
  'server_error': 'Your identity provider encountered a temporary error. Please try again.',
  'temporarily_unavailable': 'Your identity provider is temporarily unavailable. Please try again.',
  'login_required': 'Interactive sign-in is required by your identity provider.',
  'consent_required': 'User consent is required by your identity provider.',
  'interaction_required': 'Additional verification is required by your identity provider.',
  'session_expired': 'Your SSO session expired. Please try signing in again.',
  'invalid_state': 'SSO session state was invalid or expired. Please try again.',
  'nonce_mismatch': 'SSO verification failed due to a session mismatch. Please try again.',
  'unverified_email': 'Your identity provider did not return a verified email address.',
  'account_disabled': 'Your account has been deactivated.',
  'tenant_suspended': 'This organization has been suspended.',
  'sso_not_configured': 'Single Sign-On is not configured for this organization.',
  'unknown_organization': 'Unknown organization. Check your organization slug and try again.',
  'no_account': 'No account was found for your email in this organization.',
  'exchange_failed': 'SSO sign-in succeeded but session setup failed. Please try again.',
};

const SSO_ERROR_PREFIXES: Array<[string, string]> = [
  ['failed to reach identity provider', 'Unable to reach your identity provider. Please try again later.'],
  ['failed to exchange authorization code', 'Failed to complete SSO token exchange. Please try again.'],
  ['invalid id token', 'Identity provider returned an invalid authentication token.'],
  ['jit provisioning failed', 'Automatic account provisioning failed. Contact your administrator.'],
];

const GENERIC_SSO_ERROR = 'Single Sign-On failed. Please try again or contact your administrator.';

/**
 * Maps an untrusted SSO error query parameter through a fixed allowlist so
 * arbitrary attacker-supplied text cannot be injected into auth error banners.
 */
export function resolveSafeSsoError(raw: string | null | undefined): string {
  if (!raw) return '';
  const normalized = raw.trim().toLowerCase();
  if (!normalized) return '';
  if (Object.prototype.hasOwnProperty.call(SSO_ERROR_MESSAGES, normalized)) {
    return SSO_ERROR_MESSAGES[normalized];
  }
  for (const [prefix, message] of SSO_ERROR_PREFIXES) {
    if (normalized.startsWith(prefix)) {
      return message;
    }
  }
  return GENERIC_SSO_ERROR;
}
