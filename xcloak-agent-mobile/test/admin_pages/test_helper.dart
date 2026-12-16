// Shared setup for the admin-pages live-integration test suite.
//
// These tests call DashboardApi methods directly (the exact same methods
// every admin screen's onPressed/initState calls) against a REAL running
// backend + Postgres — no widget rendering, no device/emulator, no adb.
// This exercises the actual network round-trip and lets us assert on real
// persisted state, which is what a UI tap ultimately has to get right too.
//
// Run against a disposable backend seeded with test data. These tests mutate
// server state and require a temporary admin API key.
//
// flutter test test/admin_pages --concurrency=1 \
//   --dart-define=XCLOAK_TEST_URL=http://127.0.0.1:8080 \
//   --dart-define=XCLOAK_TEST_API_KEY=<temporary admin key> \
//   --dart-define=XCLOAK_TEST_PLATFORM_ADMIN_EMAIL=<temporary admin email> \
//   --dart-define=XCLOAK_TEST_PLATFORM_ADMIN_PASSWORD=<temporary admin password>
import 'dart:io';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xcloak_agent/admin/api.dart';

const String testServerUrl = String.fromEnvironment(
  'XCLOAK_TEST_URL',
  defaultValue: 'http://localhost:8080',
);

const String testApiKey = String.fromEnvironment('XCLOAK_TEST_API_KEY');

/// flutter_test runs on a plain Dart VM with no real Keystore/Keychain, so
/// flutter_secure_storage's platform channel has no native side to answer
/// it. DashboardApi.loginWithApiKey writes the session there as a side
/// effect — mock the channel as a harmless no-op so that write doesn't hang.
void mockSecureStorage() {
  TestWidgetsFlutterBinding.ensureInitialized();
  // flutter_test installs a fake HttpOverrides that makes every real
  // HttpClient request come back 400 with no actual network call — these
  // tests need the real thing, since the whole point is a live round-trip
  // against the running backend.
  HttpOverrides.global = null;
  const channel =
      MethodChannel('plugins.it_nomads.com/flutter_secure_storage');
  TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
      .setMockMethodCallHandler(channel, (call) async {
    if (call.method == 'readAll') return <String, String>{};
    return null;
  });
}

Future<DashboardApi> testApi() async {
  if (testApiKey.isEmpty) {
    throw StateError('Pass a temporary admin key through '
        '--dart-define=XCLOAK_TEST_API_KEY to run live admin tests.');
  }
  mockSecureStorage();
  return DashboardApi.loginWithApiKey(testServerUrl, testApiKey);
}

Future<DashboardApi> testPlatformAdminApi() async {
  const email = String.fromEnvironment('XCLOAK_TEST_PLATFORM_ADMIN_EMAIL');
  const password =
      String.fromEnvironment('XCLOAK_TEST_PLATFORM_ADMIN_PASSWORD');
  if (email.isEmpty || password.isEmpty) {
    throw StateError('Pass temporary platform admin credentials through '
        '--dart-define=XCLOAK_TEST_PLATFORM_ADMIN_EMAIL and '
        '--dart-define=XCLOAK_TEST_PLATFORM_ADMIN_PASSWORD.');
  }
  mockSecureStorage();
  return DashboardApi.login(testServerUrl, email, password);
}
