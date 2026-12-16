import 'package:android_posture/android_posture.dart';
import 'package:device_info_plus/device_info_plus.dart';
import 'package:flutter_background_service/flutter_background_service.dart';

import 'api_client.dart';
import 'posture_collector.dart';
import 'secure_storage.dart';

class EnrollmentService {
  // Enrolls this device against the XCloak backend. The enriched metadata
  // (manufacturer, SDK, security patch, storage, RAM) lets the server
  // immediately populate the device record without waiting for the first
  // check-in cycle.
  static Future<void> enroll({
    required String serverUrl,
    required String enrollToken,
    String? ownerEmail,
    String? fcmToken,
    String? apiKey,
  }) async {
    final baseUrl = serverUrl.replaceAll(RegExp(r'/+$'), '');
    final client  = ApiClient(baseUrl: baseUrl);

    final identity = await AndroidPosture.deviceIdentity();
    if (identity == null) {
      throw StateError('Android could not provide a device identity. Reopen the app and try again.');
    }
    final name       = await PostureCollector.deviceName();
    final model      = await PostureCollector.model();
    final posture    = await PostureCollector.collect();
    final androidInfo = await DeviceInfoPlugin().androidInfo;

    final body = {
      'enroll_token':        enrollToken,
      'device_identity':     identity,
      'device_name':         name,
      'model':               model,
      ...posture.toJson(),
      if (ownerEmail != null && ownerEmail.isNotEmpty) 'owner_email': ownerEmail,
      if (fcmToken != null && fcmToken.isNotEmpty) 'push_token': fcmToken,
      // Build fingerprint for forensic tracing
      'build_fingerprint':   androidInfo.fingerprint,
    };

    final result = await client.post('/api/mdm/self-enroll', body);

    await SecureStore.saveCredentials(
      serverUrl:  baseUrl,
      agentToken: result['agent_token'] as String,
      deviceId:   result['device_id'] as int,
      agentId:    result['agent_id'] as int,
      apiKey:     apiKey,
    );
  }

  static Future<void> unenroll() async {
    final client = await ApiClient.fromStorage();
    final deviceId = await SecureStore.deviceId();
    if (client.baseUrl.isEmpty || client.agentToken?.isNotEmpty != true || deviceId == null) {
      throw StateError('Enrollment details are missing.');
    }
    final result = await client.post('/api/mdm/devices/$deviceId/unenroll', {});
    if (result is! Map || result['status'] != 'unenrolled') {
      throw StateError('The server did not confirm unenrollment.');
    }
    await SecureStore.clearEnrollment();
    FlutterBackgroundService().invoke('stop');
  }
}
