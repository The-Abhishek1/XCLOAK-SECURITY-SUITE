import 'package:android_posture/android_posture.dart';
import 'package:installed_apps/installed_apps.dart';

import '../models/device_posture.dart';
import 'api_client.dart';
import 'secure_storage.dart';

/// Uploads the installed packages that Android makes visible to the agent.
class ThreatDetector {
  static Future<int> runInventoryScan() async {
    final deviceId = await SecureStore.deviceId();
    if (deviceId == null) {
      throw StateError('Device is not enrolled');
    }

    final installed = await InstalledApps.getInstalledApps(
      excludeSystemApps: false,
      excludeNonLaunchableApps: false,
      withIcon: false,
    );
    // The inventory plugin also returns an empty list on collection failure.
    // An Android device should report at least its own package.
    if (installed.isEmpty) {
      throw StateError('Android app inventory is unavailable');
    }

    final installers = await AndroidPosture.appInstallers(
      installed
          .where((app) => !app.isSystemApp)
          .map((app) => app.packageName)
          .toList(),
    );
    final apps = installed
        .map((app) => AppInventoryItem(
              packageName: app.packageName,
              appName: app.name,
              version: app.versionName,
              installer: app.isSystemApp
                  ? 'system'
                  : installers[app.packageName] ?? '',
              isSystemApp: app.isSystemApp,
            ).toJson())
        .toList();

    final client = await ApiClient.fromStorage();
    final result = await client.post('/api/mdm/devices/$deviceId/apps', {
      'apps': apps,
    });
    if (result is! Map || result['received'] != apps.length) {
      throw StateError('Server did not acknowledge the complete app inventory');
    }
    return apps.length;
  }
}
