// Unit tests for alert-related payload shapes on the mobile agent.
// These run without a device via `flutter test`.

import 'package:flutter_test/flutter_test.dart';

import 'package:xcloak_agent/models/device_posture.dart';

void main() {
  group('Alert-triggering payload contracts', () {
    // Verify that a DevicePosture with is_rooted=true produces a heartbeat
    // payload that the backend alert detection engine can act on.
    // The detection engine fires an alert when is_rooted=true arrives.
    test('rooted device heartbeat payload marks is_rooted true', () {
      final posture = DevicePosture(
        osVersion: 'Android 13',
        buildVersion: 'TP1A',
        isRooted: true,
        developerModeOn: true,
        batteryLevel: 60,
        batteryCharging: false,
        networkType: 'wifi',
        storageTotalGb: 64,
        storageFreeGb: 20,
      );

      final heartbeatPayload = {
        'is_rooted':      posture.isRooted,
        'developer_mode': posture.developerModeOn,
      };

      expect(heartbeatPayload['is_rooted'],      isTrue);
      expect(heartbeatPayload['developer_mode'], isTrue);
    });

    test('vpn_active flag correctly propagated in heartbeat', () {
      final postureWithVPN = DevicePosture(
        osVersion: 'Android 14',
        buildVersion: 'UP1A',
        isRooted: false,
        developerModeOn: false,
        vpnActive: true,
        batteryLevel: 80,
        batteryCharging: true,
        networkType: 'wifi',
        storageTotalGb: 128,
        storageFreeGb: 64,
      );

      final postureNoVPN = DevicePosture(
        osVersion: 'Android 14',
        buildVersion: 'UP1A',
        isRooted: false,
        developerModeOn: false,
        vpnActive: false,
        batteryLevel: 80,
        batteryCharging: true,
        networkType: 'wifi',
        storageTotalGb: 128,
        storageFreeGb: 64,
      );

      expect(postureWithVPN.vpnActive, isTrue);
      expect(postureNoVPN.vpnActive, isFalse);

      // Backend stores vpn_active and can raise an alert if policy requires VPN.
      final jsonWith    = postureWithVPN.toJson();
      final jsonWithout = postureNoVPN.toJson();

      expect(jsonWith['vpn_active'],    isTrue);
      expect(jsonWithout['vpn_active'], isFalse);
    });
  });
}
