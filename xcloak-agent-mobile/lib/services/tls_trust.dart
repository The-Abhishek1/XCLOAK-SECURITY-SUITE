import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

const _tlsChannel = MethodChannel('com.xcloak.agent/tls');
final _loadedCerts = <String>{};

/// Loads user-installed CA certificates from Android's `AndroidCAStore` into
/// Dart's default [SecurityContext] so enterprise / self-hosted private CAs
/// installed via Android Settings or MDM are trusted under strict TLS.
/// Safe to call multiple times (only newly installed certificates are added).
Future<void> loadAndroidUserCaCertificates() async {
  if (kIsWeb || !Platform.isAndroid) return;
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
