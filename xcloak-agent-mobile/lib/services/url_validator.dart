import 'package:flutter/foundation.dart';

const _devLoopbackHosts = <String>{
  'localhost',
  '127.0.0.1',
  '10.0.2.2',
};

const _allowedApkUpdateHosts = <String>{
  'github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
};

int _effectivePort(Uri uri) {
  if (uri.hasPort) return uri.port;
  return uri.scheme.toLowerCase() == 'https' ? 443 : 80;
}

/// Normalizes a user-typed server URL by trimming whitespace, prepending
/// `https://` if no scheme was provided, and stripping trailing slashes.
String normalizeServerUrl(String raw) {
  var url = raw.trim();
  if (url.isEmpty) return url;
  if (!url.contains('://')) {
    url = 'https://$url';
  }
  return url.replaceAll(RegExp(r'/+$'), '');
}

/// Shared strict validator for XCloak backend base URLs.
///
/// - Requires `https://` in release builds (`kReleaseMode`).
/// - Allows `http://localhost`, `http://127.0.0.1`, and `http://10.0.2.2`
///   ONLY when `!releaseMode`.
/// - Rejects embedded `userInfo`, query strings, fragments, and non-empty paths.
String? validateServerUrl(String? raw, {bool? releaseMode}) {
  if (raw == null || raw.trim().isEmpty) return 'Required';
  final trimmed = raw.trim();
  final uri = Uri.tryParse(trimmed);
  if (uri == null || !uri.hasScheme || !uri.hasAuthority || uri.host.isEmpty) {
    return 'Enter a valid server URL';
  }
  if (uri.userInfo.isNotEmpty) {
    return 'Server URL must not contain embedded credentials';
  }
  if (uri.hasQuery || uri.hasFragment) {
    return 'Server URL must not contain query parameters or fragments';
  }
  if (uri.path.isNotEmpty && uri.path != '/') {
    return 'Server URL must not contain a path';
  }

  final scheme = uri.scheme.toLowerCase();
  final host = uri.host.toLowerCase();
  final isRelease = releaseMode ?? kReleaseMode;

  if (scheme == 'https') {
    return null;
  }
  if (scheme == 'http' && !isRelease && _devLoopbackHosts.contains(host)) {
    return null;
  }
  return 'Use an https:// URL';
}

/// Validates and normalizes [raw] into a canonical base URL without trailing
/// slashes. Throws [ArgumentError] if validation fails.
String normalizeAndValidateServerUrl(String raw, {bool? releaseMode}) {
  final trimmed = raw.trim().replaceAll(RegExp(r'/+$'), '');
  final err = validateServerUrl(trimmed, releaseMode: releaseMode);
  if (err != null) {
    throw ArgumentError('Invalid server URL: $err');
  }
  return trimmed;
}

/// Checks whether [raw] is a syntactically valid `xcloak://enroll` URI using
/// exact scheme and host matching via [Uri.tryParse].
bool isEnrollDeepLinkUri(String raw) {
  final uri = Uri.tryParse(raw.trim());
  if (uri == null) return false;
  return uri.scheme.toLowerCase() == 'xcloak' &&
      uri.host.toLowerCase() == 'enroll';
}

/// Parses and validates an `xcloak://enroll?server=...&token=...` deep-link or
/// QR code payload. Returns null if the URI is invalid or its `server`
/// parameter fails [validateServerUrl].
({String server, String token})? parseEnrollDeepLink(
  String raw, {
  bool? releaseMode,
}) {
  final uri = Uri.tryParse(raw.trim());
  if (uri == null) return null;
  if (uri.scheme.toLowerCase() != 'xcloak' ||
      uri.host.toLowerCase() != 'enroll') {
    return null;
  }

  final server = (uri.queryParameters['server'] ?? '').trim().replaceAll(RegExp(r'/+$'), '');
  final token = (uri.queryParameters['token'] ?? '').trim();
  if (server.isEmpty && token.isEmpty) return null;

  if (server.isNotEmpty && validateServerUrl(server, releaseMode: releaseMode) != null) {
    return null;
  }

  return (server: server, token: token);
}

/// Validates an MDM `update_agent` `apk_url`:
/// - Requires `https://` with no embedded credentials.
/// - Origin must match either [enrolledServerUrl] or the trusted GitHub
///   release host allowlist.
String validateApkUpdateUrl(String rawUrl, {String? enrolledServerUrl}) {
  final trimmed = rawUrl.trim();
  if (trimmed.isEmpty) {
    throw ArgumentError('update_agent command missing apk_url payload');
  }
  final uri = Uri.tryParse(trimmed);
  if (uri == null || !uri.hasScheme || !uri.hasAuthority || uri.host.isEmpty) {
    throw ArgumentError('Invalid apk_url');
  }
  if (uri.scheme.toLowerCase() != 'https') {
    throw ArgumentError('apk_url must use https://');
  }
  if (uri.userInfo.isNotEmpty) {
    throw ArgumentError('apk_url must not contain credentials');
  }

  final host = uri.host.toLowerCase();
  if (_allowedApkUpdateHosts.contains(host)) {
    return trimmed;
  }

  if (enrolledServerUrl != null && enrolledServerUrl.trim().isNotEmpty) {
    final enrolled = Uri.tryParse(enrolledServerUrl.trim());
    if (enrolled != null &&
        enrolled.scheme.toLowerCase() == 'https' &&
        enrolled.host.toLowerCase() == host &&
        _effectivePort(enrolled) == _effectivePort(uri)) {
      return trimmed;
    }
  }

  throw ArgumentError('Untrusted apk_url host: ${uri.host}');
}
