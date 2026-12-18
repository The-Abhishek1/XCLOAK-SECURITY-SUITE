import 'package:flutter/material.dart';
import 'package:permission_handler/permission_handler.dart';

import 'admin/api.dart';
import 'admin/shell.dart';
import 'screens/mode_select.dart';
import 'screens/setup_screen.dart';
import 'services/background_worker.dart';
import 'services/secure_storage.dart';
import 'services/tls_trust.dart';
import 'theme/theme_controller.dart';
import 'theme/xcloak_theme.dart';

void main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await loadAndroidUserCaCertificates();
  await ThemeController.instance.load();
  await initializeBackgroundService();
  await Permission.notification.request();
  await startEnrolledMonitoring();
  runApp(const XCloakAgentApp());
}

class XCloakAgentApp extends StatelessWidget {
  const XCloakAgentApp({super.key});

  @override
  Widget build(BuildContext context) {
    return ValueListenableBuilder<ThemeMode>(
      valueListenable: ThemeController.instance,
      builder: (_, mode, __) => MaterialApp(
        title: 'XCloak',
        debugShowCheckedModeBanner: false,
        theme: XCloakTheme.light(),
        darkTheme: XCloakTheme.dark(),
        themeMode: mode,
        home: const _EntryPoint(),
      ),
    );
  }
}

// Routes to:
//  · ModeSelectScreen — enrolled; user picks Agent Mode or Admin Console
//  · AdminApp         — admin-only device with active session
//  · SetupScreen      — fresh install
class _EntryPoint extends StatefulWidget {
  const _EntryPoint();
  @override State<_EntryPoint> createState() => _EntryPointState();
}

class _EntryPointState extends State<_EntryPoint> {
  bool _resolved = false;
  bool _enrolled = false;
  DashboardApi? _adminApi;

  @override
  void initState() {
    super.initState();
    _resolve();
  }

  Future<void> _resolve() async {
    final enrolled = await SecureStore.isEnrolled();
    DashboardApi? adminApi;
    if (!enrolled) {
      adminApi = await DashboardApi.createFromSession();
    }
    if (!mounted) return;
    setState(() {
      _enrolled = enrolled;
      _adminApi = adminApi;
      _resolved = true;
    });
  }

  @override
  Widget build(BuildContext context) {
    if (!_resolved) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }
    if (_enrolled) return const ModeSelectScreen();
    if (_adminApi != null) return AdminApp(api: _adminApi!);
    return const SetupScreen();
  }
}
