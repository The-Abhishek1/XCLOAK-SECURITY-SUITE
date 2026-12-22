import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'secure_storage.dart';

const _tlsChannel = MethodChannel('com.xcloak.agent/tls');
const _compileTimeTrustUserCa = bool.fromEnvironment('XCLOAK_TRUST_USER_CA', defaultValue: false);
final _loadedCerts = <String>{};

/// Loads user-installed CA certificates from Android's `AndroidCAStore` into
/// Dart's default [SecurityContext] ONLY when explicitly enabled via the
/// user-confirmed enterprise setting (`SecureStore.trustUserCa()`), the
/// compile-time `--dart-define=XCLOAK_TRUST_USER_CA=true` flag, or [force].
///
/// By default, only platform system CAs are trusted so rogue user CAs cannot
/// silently intercept traffic on BYOD devices.
Future<void> loadAndroidUserCaCertificates({bool force = false}) async {
  if (kIsWeb || !Platform.isAndroid) return;
  if (!force && !_compileTimeTrustUserCa) {
    final enabled = await SecureStore.trustUserCa();
    if (!enabled) return;
  }
  try {
    final pem = await _tlsChannel.invokeMethod<String>('getUserCaCertificates');
    if (pem == null || pem.trim().isEmpty) return;
    final matches = RegExp(
      r'-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----',
    ).allMatches(pem);
    for (final m in matches) {
      final block = '${m.group(0)!.trim()}\n';
      if (_loadedCerts.contains(block)) continue;
      try {
        SecurityContext.defaultContext.setTrustedCertificatesBytes(utf8.encode(block));
        _loadedCerts.add(block);
      } catch (e) {
        // Ignore already-trusted or malformed user cert entries individually.
        debugPrint('Skipping user CA cert: $e');
      }
    }
  } catch (e) {
    debugPrint('loadAndroidUserCaCertificates skipped: $e');
  }
}
