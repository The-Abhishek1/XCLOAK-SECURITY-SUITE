import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:ui';

import 'package:flutter/widgets.dart';
import 'package:flutter_background_service/flutter_background_service.dart';
import 'package:package_info_plus/package_info_plus.dart';

import 'command_service.dart';
import 'log_forwarder.dart';
import 'posture_collector.dart';
import 'secure_storage.dart';
import 'threat_detector.dart';
import 'api_client.dart';

// Background foreground service entry point.
// Timers drive all periodic agent tasks. Jitter is applied to each interval
// to avoid thundering-herd issues on the backend when many devices start up
// simultaneously (e.g. after an OS update reboot).

const _checkinInterval   = Duration(minutes: 5);
const _cmdPollInterval   = Duration(minutes: 2);
const _logInterval       = Duration(minutes: 10);
const _inventoryInterval = Duration(minutes: 30);

// Maximum jitter added to the first tick of each collector.
const _maxJitterSeconds = 30;

int _consecutiveCheckinFailures = 0;
const _maxConsecutiveFailures = 5; // after this many failures → degrade notification
String _lastNotificationContent = '';

Future<void> initializeBackgroundService() async {
  final service = FlutterBackgroundService();
  await service.configure(
    androidConfiguration: AndroidConfiguration(
      onStart: onServiceStart,
      autoStart: false,
      autoStartOnBoot: false, // Android 15+ forbids starting dataSync FGS from BOOT_COMPLETED
      isForegroundMode: true,
      notificationChannelId: 'xcloak_agent',
      initialNotificationTitle: 'Xcloak Agent',
      initialNotificationContent: 'Monitoring device security…',
      foregroundServiceNotificationId: 888,
    ),
    iosConfiguration: IosConfiguration(
      autoStart: false,
      onForeground: onServiceStart,
      onBackground: onIosBackground,
    ),
  );
}

Future<bool> startEnrolledMonitoring() async {
  try {
    if (!await SecureStore.isEnrolled()) {
      return false;
    }
    final service = FlutterBackgroundService();
    return await service.isRunning() || await service.startService();
  } catch (_) {
    return false;
  }
}

@pragma('vm:entry-point')
Future<bool> onIosBackground(ServiceInstance service) async {
  WidgetsFlutterBinding.ensureInitialized();
  DartPluginRegistrant.ensureInitialized();
  if (!await SecureStore.isEnrolled()) {
    return true;
  }
  var appVersion = '';
  try {
    appVersion = (await PackageInfo.fromPlatform()).version;
  } catch (_) {}
  await _checkIn(service, appVersion, () {});
  await _pollCommands();
  return true;
}

@pragma('vm:entry-point')
void onServiceStart(ServiceInstance service) async {
  if (service is AndroidServiceInstance) {
    service.setAsForegroundService();
  }

  final activeTimers = <Timer>[];
  void stopServiceCleanly() {
    for (final t in activeTimers) {
      t.cancel();
    }
    activeTimers.clear();
    service.stopSelf();
  }

  service.on('stop').listen((_) => stopServiceCleanly());

  var appVersion = '';
  try {
    appVersion = (await PackageInfo.fromPlatform()).version;
  } catch (_) {
    // An unavailable build version must not prevent device check-ins.
  }

  // Immediate first runs (no jitter on startup to confirm liveness quickly).
  await _checkIn(service, appVersion, stopServiceCleanly);
  await _pollCommands();

  // Periodic timers — wait full interval before next run for already-executed jobs
  // so startup never double-fires check-in or command polling.
  activeTimers.add(Timer.periodic(_checkinInterval, (_) => _checkIn(service, appVersion, stopServiceCleanly)));
  activeTimers.add(Timer.periodic(_cmdPollInterval, (_) => _pollCommands()));
  _schedulePeriodic(activeTimers, _logInterval,       LogForwarder.forwardBatch);
  if (Platform.isAndroid) {
    _schedulePeriodic(activeTimers, _inventoryInterval, _runInventory);
  }
}

// Applies random jitter before the first tick, then uses a fixed interval.
void _schedulePeriodic(List<Timer> timers, Duration interval, Future<void> Function() fn) {
  final jitterMs = Random().nextInt(_maxJitterSeconds * 1000);
  timers.add(Timer(Duration(milliseconds: jitterMs), () {
    fn();
    timers.add(Timer.periodic(interval, (_) => fn()));
  }));
}

// ── Check-in ─────────────────────────────────────────────────────────────────

Future<void> _checkIn(ServiceInstance service, String appVersion, void Function() onUnenrolled) async {
  final enrolled = await SecureStore.isEnrolled();
  if (!enrolled) {
    onUnenrolled();
    return;
  }

  try {
    final client   = await ApiClient.fromStorage();
    final deviceId = await SecureStore.deviceId();
    final agentId  = await SecureStore.agentId();
    if (deviceId == null || agentId == null) return;

    final posture = await PostureCollector.collect();

    // MDM device posture update
    await client.put('/api/mdm/devices/$deviceId/checkin', await PostureCollector.checkInBody(posture));

    // Enriched agent heartbeat (omit nullable/unavailable fields to avoid overwriting server state)
    await client.post('/api/agents/heartbeat', {
      'agent_id':         agentId,
      'version':          appVersion,
      'platform':         Platform.isIOS ? 'ios' : 'android',
      if (posture.batteryLevel >= 0) 'battery_level': posture.batteryLevel,
      'battery_charging': posture.batteryCharging,
      'network_type':     posture.networkType,
      'is_rooted':        posture.isRooted,
      if (posture.developerModeOn != null) 'developer_mode': posture.developerModeOn,
      'storage_free_gb':  posture.storageFreeGb,
      'storage_total_gb': posture.storageTotalGb,
      'vpn_active':       posture.vpnActive,
      'security_patch':   posture.securityPatchLevel,
    });

    _consecutiveCheckinFailures = 0;
    _updateNotification(service, 'Monitoring device security…');

  } on ApiException catch (e) {
    if (e.statusCode == 403 || e.statusCode == 401) {
      // A check-in may have started just before local credential rotation.
      // Preserve enrollment so the next check-in can use the current token.
      _updateNotification(service, e.code == 'device_blocked'
          ? 'Organization blocked device access'
          : 'Check-in rejected — review enrollment in the app');
    } else if (e.code == 'device_identity_conflict') {
      _updateNotification(service, 'Device identity changed — contact your administrator for recovery');
    } else {
      _onCheckinFailure(service, 'Check-in error: ${e.statusCode}');
    }
  } catch (e) {
    _onCheckinFailure(service, 'Check-in failed');
  }
}

void _onCheckinFailure(ServiceInstance service, String reason) {
  _consecutiveCheckinFailures++;
  if (_consecutiveCheckinFailures >= _maxConsecutiveFailures) {
    _updateNotification(service, 'Agent degraded — server unreachable');
  }
}

void _updateNotification(ServiceInstance service, String content) {
  if (content == _lastNotificationContent) return;
  _lastNotificationContent = content;
  if (service is AndroidServiceInstance) {
    service.setForegroundNotificationInfo(
      title: 'Xcloak Agent',
      content: content,
    );
  }
}

// ── Command poll ──────────────────────────────────────────────────────────────

Future<void> _pollCommands() async {
  final enrolled = await SecureStore.isEnrolled();
  if (!enrolled) return;
  await CommandService.pollAndExecute();
}

// ── Inventory scan (app list) ─────────────────────────────────────────────────

Future<void> _runInventory() async {
  final enrolled = await SecureStore.isEnrolled();
  if (!enrolled) return;

  try {
    await ThreatDetector.runInventoryScan();
  } catch (_) {
    // Keep the previous snapshot and try again on the next scheduled run.
  }
}
