import 'package:flutter_test/flutter_test.dart';
import 'package:xcloak_agent/models/device_posture.dart';
import 'package:xcloak_agent/services/ios_posture.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('iOS posture contract', () {
    test('serializes iOS posture without Android-only fields', () {
      final posture = DevicePosture(
        osVersion: 'iOS 18.2',
        buildVersion: 'Darwin Kernel Version 24.2.0',
        manufacturer: 'Apple',
        hardware: 'iPhone16,1',
        isEncrypted: true,
        hasPasscode: true,
        biometricEnrolled: true,
        isRooted: false,
        developerModeOn: null,
        usbDebuggingEnabled: null,
        unknownSourcesEnabled: null,
        vpnActive: true,
        batteryLevel: 88,
        batteryCharging: false,
        networkType: 'wifi',
        storageTotalGb: 256.0,
        storageFreeGb: 142.5,
        ramTotalMb: 6144,
      );

      final json = posture.toJson();

      expect(json['os_version'], 'iOS 18.2');
      expect(json['manufacturer'], 'Apple');
      expect(json['hardware'], 'iPhone16,1');
      expect(json['is_encrypted'], isTrue);
      expect(json['has_passcode'], isTrue);
      expect(json['biometric_enrolled'], isTrue);
      expect(json['is_rooted'], isFalse);
      expect(json['vpn_active'], isTrue);
      expect(json.containsKey('android_sdk_version'), isFalse);
      expect(json.containsKey('developer_mode_on'), isFalse);
      expect(json.containsKey('usb_debugging_enabled'), isFalse);
      expect(json.containsKey('unknown_sources_enabled'), isFalse);
    });

    test('IosPosture returns empty map and null identity gracefully in tests', () async {
      expect(await IosPosture.deviceIdentity(), isNull);
      expect(await IosPosture.read(), isEmpty);
    });
  });
}
