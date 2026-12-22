import 'dart:io';

import 'api_client.dart';
import 'log_forwarder.dart';
import 'posture_collector.dart';
import 'secure_storage.dart';
import 'threat_detector.dart';
import 'url_validator.dart';

// MDM command execution layer.
//
// Polls the server's pending command queue and executes each command.
// Every command is acknowledged (with result/error) to the server after
// execution. Unknown commands are acknowledged as errors rather than
// silently dropped so operators can detect misconfigured policies.
class CommandService {
  static Future<void> pollAndExecute() async {
    var client = await ApiClient.fromStorage();
    final deviceId = await SecureStore.deviceId();
    if (deviceId == null) return;

    List cmds;
    try {
      final data = await client.get('/api/mdm/devices/$deviceId/commands/pending');
      cmds = (data as Map<String, dynamic>)['commands'] as List? ?? [];
    } catch (_) {
      return;
    }

    for (final raw in cmds) {
      final cmd   = raw as Map<String, dynamic>;
      final cmdId = cmd['id'];
      final type  = (cmd['command_type'] ?? '') as String;
      String? error;

      try {
        // Return value is a human-readable outcome string for local
        // debugging only — AcknowledgeMDMCommand has no result/message
        // column to send it to (see comment below).
        await _execute(type, cmd, client, deviceId);
        if (type == 'rotate_token') {
          client = await ApiClient.fromStorage();
        }
      } catch (e) {
        error = e.toString();
      }

      try {
        // AcknowledgeMDMCommand (api/mdm.go) binds success(bool)/error_msg —
        // it derives its own status string server-side and never reads a
        // status/result/error field, so every acknowledgement previously
        // bound to the zero value (success=false) regardless of outcome,
        // permanently recording every mobile command as "failed" even when
        // _execute() completed cleanly.
        await client.post('/api/mdm/commands/$cmdId/acknowledge', {
          'success': error == null,
          'error_msg': error ?? '',
        });
      } catch (_) {}
    }
  }

  static Future<String> _execute(
      String type, Map cmd, ApiClient client, int deviceId) async {
    switch (type) {

      // ── Read-only collection ─────────────────────────────────────────────

      case 'collect_apps':
      case 'scan_threats':
        if (Platform.isIOS) {
          throw Exception('collect_apps is restricted by the iOS sandbox — requires Apple MDM');
        }
        final count = await ThreatDetector.runInventoryScan();
        return 'app inventory uploaded — $count packages';

      case 'collect_posture':
        final posture = await PostureCollector.collect();
        await client.put('/api/mdm/devices/$deviceId/checkin', await PostureCollector.checkInBody(posture));
        return 'posture refreshed';

      case 'collect_logs':
        await LogForwarder.forwardBatch();
        return 'log batch forwarded';

      // ── Soft management ──────────────────────────────────────────────────

      case 'sync':
        // Trigger posture refresh and (on Android) push current app inventory.
        await _execute('collect_posture', cmd, client, deviceId);
        if (!Platform.isIOS) {
          await _execute('collect_apps', cmd, client, deviceId);
        }
        return 'full sync completed';

      case 'message':
        final text = (cmd['payload']?['text'] ?? '') as String;
        if (text.trim().isEmpty) throw Exception('message command missing text payload');
        await SecureStore.storePendingMessage(text);
        return 'message queued for display';

      case 'rotate_token':
        // Non-idempotent: never auto-retry on timeout/socket drop or we risk
        // bricking the device after the server commits the replacement digest.
        final response = await client.postNoRetry(
          '/api/mdm/devices/$deviceId/rotate-token', {});
        final newToken =
            (response as Map<String, dynamic>)['agent_token'] as String?;
        if (newToken != null && newToken.isNotEmpty) {
          await SecureStore.storeAgentToken(newToken);
          return 'agent token rotated';
        }
        throw StateError('Token rotation response did not contain a replacement');

      case 'update_agent':
        final rawUrl = (cmd['payload']?['apk_url'] ?? '') as String;
        final validatedUrl = validateApkUpdateUrl(
          rawUrl,
          enrolledServerUrl: client.baseUrl,
        );
        await SecureStore.storePendingMessage(
            'XCloak Agent update available. Download: $validatedUrl');
        return 'update notification queued';

      // ── Restricted management ────────────────────────────────────────────

      case 'lock':
      case 'lock_screen':
        throw Exception(Platform.isIOS
            ? 'lock_screen requires Apple MDM supervision profile — not supported in BYOD mode'
            : 'lock_screen requires Device Admin receiver — not supported in BYOD mode');

      case 'clear_passcode':
        throw Exception(Platform.isIOS
            ? 'clear_passcode requires Apple MDM supervision profile — not supported in BYOD mode'
            : 'clear_passcode requires Device Owner profile — not supported in BYOD mode');

      case 'wipe':
        throw Exception(Platform.isIOS
            ? 'wipe rejected — Apple MDM supervision profile required'
            : 'wipe rejected — Device Owner mode required');

      default:
        // Throw, not return — an unrecognized command type must acknowledge
        // as 'failed' so operators can detect misconfigured policies,
        // matching this file's own stated goal (see header comment).
        throw Exception('unknown command type: $type');
    }
  }
}
