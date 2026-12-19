import 'dart:io';

import 'package:connectivity_plus/connectivity_plus.dart';
import 'package:device_info_plus/device_info_plus.dart';
import 'package:android_posture/android_posture.dart';

import '../models/device_posture.dart';
import 'ios_posture.dart';

// Collects device security posture on both Android and iOS.
// Root / jailbreak checks are heuristic and run entirely within standard
// platform sandboxes without requiring Device Owner or Apple MDM supervision.
class PostureCollector {
  static final _deviceInfo = DeviceInfoPlugin();

  static Future<DevicePosture> collect() async {
    if (Platform.isIOS) {
      return _collectIOS();
    }
    return _collectAndroid();
  }

  static Future<DevicePosture> _collectIOS() async {
    final iosInfo = await _deviceInfo.iosInfo;
    final network = await _networkInfo();
    final native  = await IosPosture.read();

    final nativeVpn = native['vpn_active'] as bool? ?? false;
    final storageTotal = (native['storage_total_gb'] as num?)?.toDouble() ?? 0.0;
    final storageFree  = (native['storage_free_gb'] as num?)?.toDouble() ?? 0.0;
    final ramTotalMb   = (native['ram_total_mb'] as num?)?.toInt() ?? 0;

    return DevicePosture(
      osVersion:             'iOS ${iosInfo.systemVersion}',
      buildVersion:          iosInfo.utsname.version,
      securityPatchLevel:    '',
      androidSdkVersion:     0,
      manufacturer:          'Apple',
      hardware:              iosInfo.utsname.machine,
      isEncrypted:           native['is_encrypted'] as bool?,
      hasPasscode:           native['has_passcode'] as bool?,
      passcodeCompliant:     null,
      biometricEnrolled:     native['biometric_enrolled'] as bool?,
      isRooted:              native['is_jailbroken'] as bool? ?? false,
      developerModeOn:       null,
      usbDebuggingEnabled:   null,
      unknownSourcesEnabled: null,
      vpnActive:             nativeVpn || (network['vpn'] as bool),
      batteryLevel:          (native['battery_level'] as num?)?.toInt() ?? -1,
      batteryCharging:       native['battery_charging'] as bool? ?? false,
      networkType:           network['type'] as String,
      wifiSsid:              '',
      storageTotalGb:        storageTotal,
      storageFreeGb:         storageFree,
      ramTotalMb:            ramTotalMb,
    );
  }

  static Future<DevicePosture> _collectAndroid() async {
    final androidInfo = await _deviceInfo.androidInfo;
    final storage     = await _storageStats();
    final network     = await _networkInfo();
    final native      = await AndroidPosture.read();

    return DevicePosture(
      osVersion:             'Android ${androidInfo.version.release}',
      buildVersion:          androidInfo.version.incremental,
      securityPatchLevel:    androidInfo.version.securityPatch ?? '',
      androidSdkVersion:     androidInfo.version.sdkInt,
      manufacturer:          androidInfo.manufacturer,
      hardware:              androidInfo.hardware,
      isEncrypted:           native['is_encrypted'] as bool?,
      hasPasscode:           native['has_passcode'] as bool?,
      passcodeCompliant:     null,
      biometricEnrolled:     null,
      isRooted:              await _checkRooted(androidInfo),
      developerModeOn:       native['developer_mode_on'] as bool?,
      usbDebuggingEnabled:   native['usb_debugging_enabled'] as bool?,
      unknownSourcesEnabled: native['unknown_sources_enabled'] as bool?,
      vpnActive:             network['vpn'] as bool,
      batteryLevel:          native['battery_level'] as int? ?? -1,
      batteryCharging:       native['battery_charging'] as bool? ?? false,
      networkType:           network['type'] as String,
      wifiSsid:              network['ssid'] as String,
      storageTotalGb:        storage['total'] as double,
      storageFreeGb:         storage['free'] as double,
      ramTotalMb:            await _ramMb(),
    );
  }

  // ── Root detection (Android) ──────────────────────────────────────────────

  static Future<bool> _checkRooted(AndroidDeviceInfo info) async {
    if (info.tags.contains('test-keys')) return true;
    const suPaths = [
      '/system/app/Superuser.apk', '/sbin/su', '/system/bin/su',
      '/system/xbin/su', '/data/local/xbin/su', '/data/local/bin/su',
      '/data/local/su', '/system/sd/xbin/su', '/system/bin/failsafe/su',
      '/data/local/tmp/su',
    ];
    for (final path in suPaths) {
      if (await File(path).exists()) return true;
    }
    try {
      final result = await Process.run('test', ['-S', '/dev/.magisk/mirror']);
      if (result.exitCode == 0) return true;
    } catch (_) {}
    return false;
  }

  // ── Storage (Android) ─────────────────────────────────────────────────────

  static Future<Map<String, double>> _storageStats() async {
    try {
      final result = await Process.run('df', ['-h', '/data']);
      final lines = (result.stdout as String).split('\n');
      if (lines.length >= 2) {
        final fields = lines[1].trim().split(RegExp(r'\s+'));
        if (fields.length >= 4) {
          return {
            'total': _parseSize(fields[1]),
            'free':  _parseSize(fields[3]),
          };
        }
      }
    } catch (_) {}
    return {'total': 0.0, 'free': 0.0};
  }

  static double _parseSize(String s) {
    final match = RegExp(r'([\d.]+)([KMGT]?)').firstMatch(s.toUpperCase());
    if (match == null) return 0;
    final n = double.tryParse(match.group(1)!) ?? 0;
    final unit = match.group(2) ?? '';
    return switch (unit) {
      'K' => n / 1e6,
      'M' => n / 1000,
      'G' => n,
      'T' => n * 1000,
      _   => n / 1e9,
    };
  }

  // ── RAM (Android) ─────────────────────────────────────────────────────────

  static Future<int> _ramMb() async {
    try {
      final f = File('/proc/meminfo');
      if (await f.exists()) {
        for (final line in await f.readAsLines()) {
          if (line.startsWith('MemTotal:')) {
            final kb = int.tryParse(
              line.replaceAll(RegExp(r'[^0-9]'), '')) ?? 0;
            return (kb / 1024).round();
          }
        }
      }
    } catch (_) {}
    return 0;
  }

  // ── Network ───────────────────────────────────────────────────────────────

  static Future<Map<String, dynamic>> _networkInfo() async {
    String type = 'none';
    String ssid = '';
    bool   vpn  = false;

    try {
      final result = await Connectivity().checkConnectivity();
      if (result.contains(ConnectivityResult.wifi)) {
        type = 'wifi';
        if (Platform.isAndroid) {
          try {
            final p = await Process.run('dumpsys', ['wifi']);
            final match = RegExp(r'SSID: ([^\n,]+)').firstMatch(p.stdout as String);
            if (match != null) ssid = match.group(1)!.trim().replaceAll('"', '');
          } catch (_) {}
        }
      } else if (result.contains(ConnectivityResult.mobile)) {
        type = 'mobile';
      } else if (result.contains(ConnectivityResult.ethernet)) {
        type = 'ethernet';
      }
      if (result.contains(ConnectivityResult.vpn)) {
        vpn = true;
      }
    } catch (_) {}

    if (!vpn) {
      try {
        final interfaces = await NetworkInterface.list();
        vpn = interfaces.any((i) =>
            i.name.startsWith('tun') ||
            i.name.startsWith('utun') ||
            i.name.startsWith('ipsec') ||
            i.name.startsWith('ppp') ||
            i.name.startsWith('vpn'));
      } catch (_) {}
    }

    return {'type': type, 'ssid': ssid, 'vpn': vpn};
  }

  // ── Device identity ───────────────────────────────────────────────────────

  static Future<String?> deviceIdentity() {
    if (Platform.isIOS) {
      return IosPosture.deviceIdentity();
    }
    return AndroidPosture.deviceIdentity();
  }

  static Future<Map<String, dynamic>> checkInBody(DevicePosture posture) async {
    final identity = await deviceIdentity();
    return {
      ...posture.toJson(),
      if (identity != null) 'device_identity': identity,
    };
  }

  static Future<String> deviceName() async {
    if (Platform.isIOS) {
      final info = await _deviceInfo.iosInfo;
      return info.name.isNotEmpty ? info.name : info.model;
    }
    final info = await _deviceInfo.androidInfo;
    return info.model;
  }

  static Future<String> model() async {
    if (Platform.isIOS) {
      final info = await _deviceInfo.iosInfo;
      final machine = info.utsname.machine;
      return machine.isNotEmpty ? 'Apple $machine' : 'Apple ${info.model}';
    }
    final info = await _deviceInfo.androidInfo;
    return '${info.manufacturer} ${info.model}';
  }
}
