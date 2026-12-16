import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xcloak_agent/services/api_client.dart';
import 'package:xcloak_agent/services/command_service.dart';
import 'package:xcloak_agent/services/threat_detector.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const inventory = MethodChannel('installed_apps');
  const installers = MethodChannel('xcloak.agent/app_installers');
  const appPath = '/api/mdm/devices/22/apps';
  const pollPath = '/api/mdm/devices/22/commands/pending';
  const ackPath = '/api/mdm/commands/41/acknowledge';
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  late HttpServer server;
  late List<({String path, String? authorization, Map<String, dynamic> body})>
      requests;
  late int status;
  late int receipt;
  late String commandType;

  setUp(() async {
    HttpOverrides.global = null;
    server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    requests = [];
    status = HttpStatus.ok;
    receipt = 2;
    commandType = 'collect_apps';
    server.listen((request) async {
      final path = request.uri.path;
      final rawBody = await utf8.decoder.bind(request).join();
      requests.add((
        path: path,
        authorization: request.headers.value(HttpHeaders.authorizationHeader),
        body: rawBody.isEmpty
            ? <String, dynamic>{}
            : jsonDecode(rawBody) as Map<String, dynamic>,
      ));
      final responseBody = switch (path) {
        pollPath => {
            'commands': [
              {'id': 41, 'command_type': commandType}
            ]
          },
        ackPath => {'ok': true},
        _ => {'received': receipt},
      };
      request.response
        ..statusCode = path == appPath ? status : HttpStatus.ok
        ..headers.contentType = ContentType.json
        ..write(jsonEncode(responseBody));
      await request.response.close();
    });
    FlutterSecureStorage.setMockInitialValues({
      'xcloak_server_url': 'http://127.0.0.1:${server.port}',
      'xcloak_agent_token': 'fixture-agent-token',
      'xcloak_device_id': '22',
    });
    messenger.setMockMethodCallHandler(inventory, (call) async {
      expect(call.method, 'getInstalledApps');
      expect(call.arguments['exclude_system_apps'], isFalse);
      expect(call.arguments['exclude_non_launchable_apps'], isFalse);
      return [
        {
          'name': 'Example App',
          'package_name': 'example.app',
          'version_name': '2.0',
        },
        {
          'name': 'System App',
          'package_name': 'example.system',
          'is_system_app': true,
        },
      ];
    });
  });

  tearDown(() async {
    messenger.setMockMethodCallHandler(inventory, null);
    messenger.setMockMethodCallHandler(installers, null);
    await server.close(force: true);
  });

  test('uploads one complete snapshot and requires its matching receipt',
      () async {
    messenger.setMockMethodCallHandler(installers, (call) async {
      expect(call.method, 'read');
      expect(call.arguments, ['example.app']);
      return {'example.app': 'com.android.vending'};
    });
    expect(await ThreatDetector.runInventoryScan(), 2);
    final request = requests.single;
    expect(request.path, appPath);
    expect(request.authorization, 'Bearer fixture-agent-token');
    final apps = request.body['apps'] as List;
    expect(apps.first['package_name'], 'example.app');
    expect(apps.first['installer'], 'com.android.vending');
    expect(apps.last['is_system_app'], isTrue);
    expect(apps.last['installer'], 'system');
    expect(request.body.containsKey('sideloaded_count'), isFalse);
  });

  test('unavailable installer information preserves the full inventory',
      () async {
    messenger.setMockMethodCallHandler(installers, (_) async {
      throw PlatformException(code: 'installers_unavailable');
    });
    expect(await ThreatDetector.runInventoryScan(), 2);
    final apps = requests.single.body['apps'] as List;
    expect(apps.first['installer'], '');
    expect(apps.last['installer'], 'system');
  });

  test('collection failure leaves the server snapshot untouched', () async {
    messenger.setMockMethodCallHandler(inventory, (_) async {
      throw PlatformException(code: 'inventory_unavailable');
    });
    await expectLater(ThreatDetector.runInventoryScan(), throwsStateError);
    expect(requests, isEmpty);
  });

  test('a partial receipt or server rejection fails the requested upload',
      () async {
    receipt = 1;
    await expectLater(ThreatDetector.runInventoryScan(), throwsStateError);
    status = HttpStatus.forbidden;
    await expectLater(
        ThreatDetector.runInventoryScan(), throwsA(isA<ApiException>()));
    expect(requests, hasLength(2));
  });

  test('collect apps acknowledges a complete upload and reports rejection',
      () async {
    await CommandService.pollAndExecute();
    expect(
        requests.map((request) => request.path), [pollPath, appPath, ackPath]);
    expect(requests.last.body['success'], isTrue);

    requests.clear();
    status = HttpStatus.forbidden;
    await CommandService.pollAndExecute();
    expect(
        requests.map((request) => request.path), [pollPath, appPath, ackPath]);
    expect(requests.last.body['success'], isFalse);
    expect(requests.last.body['error_msg'], isNotEmpty);
  });

  test('legacy scan command still uploads inventory', () async {
    commandType = 'scan_threats';
    await CommandService.pollAndExecute();
    expect(
        requests.map((request) => request.path), [pollPath, appPath, ackPath]);
    expect(requests.last.body['success'], isTrue);
  });
}
