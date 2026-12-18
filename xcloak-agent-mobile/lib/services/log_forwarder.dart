import 'dart:io';

import 'api_client.dart';
import 'secure_storage.dart';

// Collects and forwards Android security-relevant log lines to XCloak.
//
// Full logcat access is restricted without root; this service collects what
// the app's own process can see plus security/crash/package-change metadata.
// In a Device Owner (enterprise) deployment, the system logcat API via a
// platform method channel would give broader access.

class LogForwarder {
  // Log tags that carry the most security signal without requiring root.
  static const _tags = [
    'AndroidRuntime',    // crash / Dalvik VM errors
    'ActivityManager',   // app lifecycle — detects unexpected starts
    'PackageManager',    // install / uninstall events (sideload detection)
    'PackageInstaller',  // APK staging events
    'KeyStore',          // cryptographic op errors
    'SELinux',           // SELinux denials → privilege escalation attempts
    'Binder',            // IPC exceptions — useful for exploit detection
    'WifiService',       // WiFi association events
    'NetworkService',    // VPN state changes
    'AccessibilityService', // accessibility service bind attempts
    'DevicePolicyManager',  // MDM policy enforcement log
  ];

  static Future<void> forwardBatch() async {
    final logs = await _collectLogs();
    if (logs.isEmpty) return;

    final client   = await ApiClient.fromStorage();
    final deviceId = await SecureStore.deviceId();
    if (deviceId == null) return;

    try {
      await client.post('/api/mdm/devices/$deviceId/logs', {
        'log_source': 'android_agent',
        'logs': logs,
      });
    } catch (_) {}
  }

  static String _lastSeenLine = '';

  static Future<List<Map<String, dynamic>>> _collectLogs() async {
    final now = DateTime.now().toUtc().toIso8601String();
    try {
      final result = await Process.run('logcat', ['-d', '-v', 'brief', '-t', '200', '-s', ..._tags]);
      if (result.exitCode != 0) return [];
      final rawLines = (result.stdout as String)
          .split('\n')
          .where((l) => l.trim().isNotEmpty)
          .where((l) => !l.startsWith('---------'))
          .toList();
      if (rawLines.isEmpty) return [];

      // Only forward lines strictly after the last forwarded line so repeated
      // polls do not re-upload the exact same 200 logcat lines forever.
      var startIdx = 0;
      if (_lastSeenLine.isNotEmpty) {
        final idx = rawLines.lastIndexOf(_lastSeenLine);
        if (idx >= 0) {
          startIdx = idx + 1;
        }
      }
      final fresh = rawLines.skip(startIdx).take(200).toList();
      if (fresh.isEmpty) return [];
      _lastSeenLine = fresh.last;

      return fresh
          .map((line) => {
                'log_source':   'android_agent',
                'log_message':  line,
                'severity':     _parseSeverity(line),
                'collected_at': now,
              })
          .toList();
    } catch (_) {
      return [];
    }
  }

  // Android logcat severity: supports both brief ("E/Tag: ...") and threadtime ("07-05 11:52:01.123 123 456 E Tag: ...").
  static String _parseSeverity(String line) {
    if (line.length < 2) return 'info';
    var lvl = line[0];
    if (lvl.codeUnitAt(0) >= 48 && lvl.codeUnitAt(0) <= 57) {
      final parts = line.trim().split(RegExp(r'\s+'));
      if (parts.length >= 5 && parts[4].length == 1) {
        lvl = parts[4];
      }
    }
    return switch (lvl) {
      'F' || 'A' => 'critical',
      'E'        => 'error',
      'W'        => 'warning',
      'I'        => 'info',
      _          => 'debug',
    };
  }
}
