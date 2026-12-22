import 'dart:io';

import 'package:device_info_plus/device_info_plus.dart';
import 'package:flutter_background_service/flutter_background_service.dart';

import 'api_client.dart';
import 'posture_collector.dart';
import 'secure_storage.dart';
import 'url_validator.dart';

class EnrollmentService {
  // Enrolls this device against the Xcloak backend. The enriched metadata
  // (manufacturer, OS/SDK, storage, RAM) lets the server immediately populate
  // the device record without waiting for the first check-in cycle.
  static Future<void> enroll({
    required String serverUrl,
    required String enrollToken,
    String? ownerEmail,
    String? fcmToken,
    String? apiKey,
  }) async {
    final baseUrl = normalizeAndValidateServerUrl(serverUrl);
    final client  = ApiClient(baseUrl: baseUrl);

    final identity = await PostureCollector.deviceIdentity();
    if (identity == null || identity.isEmpty) {
      final platformLabel = Platform.isIOS ? 'iOS' : 'Android';
      throw StateError('$platformLabel could not provide a device identity. Reopen the app and try again.');
    }
    final name    = await PostureCollector.deviceName();
    final model   = await PostureCollector.model();
    final posture = await PostureCollector.collect();

    String buildFingerprint = '';
    if (Platform.isIOS) {
      final iosInfo = await DeviceInfoPlugin().iosInfo;
      buildFingerprint = iosInfo.utsname.version;
    } else {
      final androidInfo = await DeviceInfoPlugin().androidInfo;
      buildFingerprint = androidInfo.fingerprint;
    }

    final body = {
      'enroll_token':        enrollToken,
      'device_identity':     identity,
      'device_name':         name,
      'model':               model,
      'platform':            Platform.isIOS ? 'ios' : 'android',
      ...posture.toJson(),
      if (ownerEmail != null && ownerEmail.isNotEmpty) 'owner_email': ownerEmail,
      if (fcmToken != null && fcmToken.isNotEmpty) 'push_token': fcmToken,
      'build_fingerprint':   buildFingerprint,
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

  static Future<void> unenroll({bool forceLocal = false}) async {
    final client = await ApiClient.fromStorage();
    final deviceId = await SecureStore.deviceId();
    if (!forceLocal && client.baseUrl.isNotEmpty && client.agentToken?.isNotEmpty == true && deviceId != null) {
      try {
        final result = await client.postNoRetry('/api/mdm/devices/$deviceId/unenroll', {});
        if (result is! Map || result['status'] != 'unenrolled') {
          throw StateError('The server did not confirm unenrollment.');
        }
      } on ApiException catch (e) {
        // If the device was already unenrolled/revoked remotely (401/403/404),
        // proceed with clearing local credentials so the device is never stuck.
        if (e.statusCode != 401 && e.statusCode != 403 && e.statusCode != 404) {
          rethrow;
        }
      }
    }
    await SecureStore.clearEnrollment();
    FlutterBackgroundService().invoke('stop');
  }
}
