import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../services/api_client.dart';
import '../services/background_worker.dart';
import '../services/enrollment_service.dart';
import '../theme/xcloak_theme.dart';
import '../widgets/xcloak_brand_hero.dart';
import 'admin_login.dart';
import 'mode_select.dart';
import 'qr_scanner_screen.dart';

class SetupScreen extends StatefulWidget {
  const SetupScreen({super.key});

  @override
  State<SetupScreen> createState() => _SetupScreenState();
}

class _SetupScreenState extends State<SetupScreen> {
  final _formKey    = GlobalKey<FormState>();
  final _serverCtrl = TextEditingController();
  final _tokenCtrl  = TextEditingController();
  final _emailCtrl  = TextEditingController();

  static const _deepLinkChannel = MethodChannel('com.xcloak.agent/deep_link');

  bool _loading = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _initDeepLink();
  }

  Future<void> _initDeepLink() async {
    _deepLinkChannel.setMethodCallHandler((call) async {
      if (call.method == 'onEnrollUri' && call.arguments is String) {
        _applyQuickEnrollUri(call.arguments as String, showFeedback: true);
      }
    });
    try {
      final initial = await _deepLinkChannel.invokeMethod<String>('getInitialEnrollUri');
      if (initial != null && initial.isNotEmpty) {
        _applyQuickEnrollUri(initial, showFeedback: true);
      }
    } catch (_) {
      // Non-Android / unit tests without platform channel.
    }
  }

  bool _applyQuickEnrollUri(String raw, {bool showFeedback = false}) {
    final trimmed = raw.trim();
    if (!trimmed.toLowerCase().startsWith('xcloak://enroll')) return false;
    final uri = Uri.tryParse(trimmed);
    if (uri == null) return false;
    final server = uri.queryParameters['server']?.trim() ?? '';
    final token = uri.queryParameters['token']?.trim() ?? '';
    if (server.isEmpty && token.isEmpty) return false;
    if (!mounted) return false;
    setState(() {
      if (server.isNotEmpty) _serverCtrl.text = server;
      if (token.isNotEmpty) _tokenCtrl.text = token;
      _error = null;
    });
    if (showFeedback) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(
        content: Text('Server URL and enrollment token filled from quick-enroll link.'),
      ));
    }
    return true;
  }

  Future<void> _scanQrCode() async {
    final scanned = await Navigator.of(context).push<String>(
      MaterialPageRoute(builder: (_) => const QrScannerScreen()),
    );
    if (scanned == null || scanned.isEmpty) return;
    if (!_applyQuickEnrollUri(scanned, showFeedback: true) && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(
        content: Text('Scanned QR code is not a valid xcloak://enroll link.'),
      ));
    }
  }

  Future<void> _pasteQuickEnroll() async {
    final data = await Clipboard.getData('text/plain');
    final text = data?.text?.trim() ?? '';
    if (text.isEmpty) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(
        content: Text('Clipboard is empty. Copy the quick-enroll link from Web Console → Agents → Enroll Agent.'),
      ));
      return;
    }
    if (!_applyQuickEnrollUri(text, showFeedback: true)) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(
        content: Text('Clipboard does not contain an xcloak://enroll link.'),
      ));
    }
  }

  @override
  void dispose() {
    _serverCtrl.dispose();
    _tokenCtrl.dispose();
    _emailCtrl.dispose();
    super.dispose();
  }

  Future<void> _enroll() async {
    if (!_formKey.currentState!.validate()) return;
    setState(() { _loading = true; _error = null; });
    try {
      await EnrollmentService.enroll(
        serverUrl:   _serverCtrl.text.trim(),
        enrollToken: _tokenCtrl.text.trim(),
        ownerEmail:  _emailCtrl.text.trim(),
      );
      final monitoringStarted = await startEnrolledMonitoring();
      if (!mounted) return;
      if (!monitoringStarted) {
        ScaffoldMessenger.of(context).showSnackBar(const SnackBar(
          content: Text('Device enrolled. Enable notifications and reopen Agent Mode to start monitoring.'),
        ));
      }
      Navigator.pushReplacement(
        context,
        MaterialPageRoute(builder: (_) => const ModeSelectScreen()),
      );
    } on HandshakeException {
      if (!mounted) return;
      setState(() => _error =
          'TLS certificate error. For self-hosted servers using a private CA, '
          'install your CA certificate in Android Settings → Security → Encryption & credentials.');
    } on TlsException catch (e) {
      if (!mounted) return;
      setState(() => _error = 'TLS error: ${e.message}');
    } catch (error) {
      if (!mounted) return;
      setState(() => _error = error is ApiException ? error.message : error.toString());
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;

    return Scaffold(
      body: CustomScrollView(
        slivers: [

          // ── Hero header ──────────────────────────────────────────────────
          const SliverToBoxAdapter(
            child: XBrandHero(
              title: 'XCloak',
              subtitle: 'Endpoint Security Agent & SOC Console',
              icon: Icons.verified_user_outlined,
              padding: EdgeInsets.fromLTRB(24, 34, 24, 30),
            ),
          ),

          // ── Form ─────────────────────────────────────────────────────────
          SliverToBoxAdapter(
            child: Padding(
              padding: const EdgeInsets.fromLTRB(20, 28, 20, 40),
              child: Form(
                key: _formKey,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Text('Enroll this device',
                        style: TextStyle(
                          fontSize: 18, fontWeight: FontWeight.w700,
                          color: cs.onSurface,
                        )),
                    const SizedBox(height: 4),
                    Text('Connect to your XCloak server to start monitoring.',
                        style: TextStyle(fontSize: 13, color: cs.onSurface.withValues(alpha: .55))),
                    const SizedBox(height: 16),
                    Row(
                      children: [
                        Expanded(
                          child: OutlinedButton.icon(
                            onPressed: _loading ? null : _scanQrCode,
                            icon: const Icon(Icons.qr_code_scanner_rounded, size: 18),
                            label: const Text('Scan QR Code'),
                          ),
                        ),
                        const SizedBox(width: 10),
                        OutlinedButton.icon(
                          onPressed: _loading ? null : _pasteQuickEnroll,
                          icon: const Icon(Icons.content_paste_rounded, size: 17),
                          label: const Text('Paste'),
                        ),
                      ],
                    ),
                    const SizedBox(height: 18),

                    // Server URL
                    TextFormField(
                      controller: _serverCtrl,
                      onChanged: (v) {
                        if (v.trim().toLowerCase().startsWith('xcloak://enroll')) {
                          _applyQuickEnrollUri(v, showFeedback: true);
                        }
                      },
                      decoration: InputDecoration(
                        labelText: 'Server URL',
                        hintText: 'https://xcloak.example.com',
                        prefixIcon: Icon(Icons.dns_outlined, color: cs.primary),
                      ),
                      keyboardType: TextInputType.url,
                      autocorrect: false,
                      validator: (v) {
                        if (v == null || v.trim().isEmpty) return 'Required';
                        final raw = v.trim();
                        final uri = Uri.tryParse(raw);
                        if (uri == null || !uri.hasAuthority) return 'Enter a valid URL';
                        final host = uri.host.toLowerCase();
                        final isLocal = host == 'localhost' || host == '127.0.0.1' || host == '10.0.2.2';
                        if (uri.scheme != 'https' && !(uri.scheme == 'http' && isLocal)) {
                          return 'Use an https:// URL';
                        }
                        return null;
                      },
                    ),
                    const SizedBox(height: 14),

                    // Enrollment token
                    TextFormField(
                      controller: _tokenCtrl,
                      onChanged: (v) {
                        if (v.trim().toLowerCase().startsWith('xcloak://enroll')) {
                          _applyQuickEnrollUri(v, showFeedback: true);
                        }
                      },
                      decoration: InputDecoration(
                        labelText: 'Enrollment Token',
                        hintText: 'xck-enroll-…',
                        prefixIcon: Icon(Icons.vpn_key_outlined, color: cs.primary),
                      ),
                      autocorrect: false,
                      validator: (v) => (v == null || v.trim().isEmpty) ? 'Required' : null,
                    ),
                    const SizedBox(height: 14),

                    // Email (optional)
                    TextFormField(
                      controller: _emailCtrl,
                      decoration: InputDecoration(
                        labelText: 'Email (optional)',
                        hintText: 'you@company.com',
                        prefixIcon: Icon(Icons.email_outlined, color: cs.primary),
                      ),
                      keyboardType: TextInputType.emailAddress,
                    ),

                    // Error
                    if (_error != null) ...[
                      const SizedBox(height: 16),
                      Container(
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(
                          color: const Color(0xFFEF4444).withValues(alpha: .08),
                          borderRadius: BorderRadius.circular(8),
                          border: Border.all(color: const Color(0xFFEF4444).withValues(alpha: .3)),
                        ),
                        child: Row(children: [
                          const Icon(Icons.error_outline, color: Color(0xFFEF4444), size: 16),
                          const SizedBox(width: 8),
                          Expanded(child: Text(_error!,
                              style: const TextStyle(fontSize: 12, color: Color(0xFFEF4444)))),
                        ]),
                      ),
                    ],

                    const SizedBox(height: 28),
                    FilledButton.icon(
                      onPressed: _loading ? null : _enroll,
                      icon: _loading
                          ? SizedBox(
                              width: 18, height: 18,
                              child: CircularProgressIndicator(strokeWidth: 2, color: cs.onPrimary),
                            )
                          : const Icon(Icons.check_rounded),
                      label: Text(_loading ? 'Enrolling…' : 'Enroll Device'),
                    ),
                    const SizedBox(height: 12),
                    OutlinedButton.icon(
                      onPressed: _loading
                          ? null
                          : () => Navigator.push(
                                context,
                                MaterialPageRoute(builder: (_) => const AdminLoginScreen()),
                              ),
                      icon: const Icon(Icons.admin_panel_settings_outlined, size: 18),
                      label: const Text('Admin Console Sign-In'),
                    ),
                    const SizedBox(height: 12),
                    Text(
                      'Your data stays on your server. XCloak never sends telemetry externally.',
                      textAlign: TextAlign.center,
                      style: TextStyle(fontSize: 11, color: context.xc.text3),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}
