import 'package:flutter/material.dart';
import '../admin/api.dart';
import '../admin/shell.dart';
import '../services/api_client.dart';
import '../services/background_worker.dart';
import '../services/secure_storage.dart';
import '../theme/xcloak_theme.dart';
import '../widgets/xcloak_brand_hero.dart';
import 'admin_login.dart';
import 'agent_shell.dart';

/// Entry point shown when the device is enrolled.
/// The user chooses between Agent Mode (this device's monitoring) and
/// Admin Console (full platform management — requires separate login).
class ModeSelectScreen extends StatefulWidget {
  const ModeSelectScreen({super.key});
  @override State<ModeSelectScreen> createState() => _ModeSelectState();
}

class _ModeSelectState extends State<ModeSelectScreen> {
  bool _checkingAdminSession = true;
  bool _hasAdminSession      = false;
  bool _verifyingAgent       = false;
  String _adminEmail         = '';
  String _adminRole          = '';

  @override
  void initState() {
    super.initState();
    _checkAdminSession();
  }

  Future<void> _checkAdminSession() async {
    final cookie = await SecureStore.adminCookie();
    final email  = await SecureStore.adminEmail() ?? '';
    final role   = await SecureStore.adminRole()  ?? '';
    // Only mark "has session" if there is a stored credential — actual
    // validity is verified lazily when the user taps "Resume session".
    final hasSession = (cookie != null && cookie.isNotEmpty) || true == await _hasApiKeySession();
    if (mounted) {
      setState(() {
        _checkingAdminSession = false;
        _hasAdminSession      = hasSession && email.isNotEmpty;
        _adminEmail           = email;
        _adminRole            = role;
      });
    }
  }

  Future<bool> _hasApiKeySession() async {
    final key = await SecureStore.apiKey();
    return key != null && key.startsWith('xck_');
  }

  Future<void> _goAgentMode() async {
    setState(() => _verifyingAgent = true);
    try {
      final client = await ApiClient.fromStorage();
      await client.get('/api/agents/self/summary');
      await startEnrolledMonitoring();
    } on ApiException catch (error) {
      final message = error.agentAccessMessage;
      if (mounted && message != null) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(message)));
      }
    } catch (_) {
      // Agent Mode can show local posture while the server is unreachable.
    } finally {
      if (mounted) setState(() => _verifyingAgent = false);
    }
    if (!mounted) return;
    Navigator.pushReplacement(
      context,
      MaterialPageRoute(builder: (_) => const AgentShell()),
    );
  }

  Future<void> _goAdminMode() async {
    // Try to resume an existing session first.
    final existing = await DashboardApi.createFromSession();
    if (!mounted) return;
    if (existing != null) {
      Navigator.pushReplacement(
        context,
        MaterialPageRoute(builder: (_) => AdminApp(api: existing)),
      );
    } else {
      // Clear stale session info and show login.
      await SecureStore.clearAdminSession();
      if (!mounted) return;
      Navigator.push(
        context,
        MaterialPageRoute(builder: (_) => const AdminLoginScreen()),
      ).then((_) => _checkAdminSession());
    }
  }

  Future<void> _signOutAdmin() async {
    await DashboardApi.logoutStoredSession();
    if (!mounted) return;
    setState(() { _hasAdminSession = false; _adminEmail = ''; _adminRole = ''; });
  }

  @override
  Widget build(BuildContext context) {
    final xc = context.xc;

    return Scaffold(
      body: CustomScrollView(
        slivers: [
          // ── Unified XCloak Brand Header ──────────────────────────────────
          const SliverToBoxAdapter(
            child: XBrandHero(
              title: 'XCloak',
              subtitle: 'Security Suite · Select your mode',
              icon: Icons.verified_user_outlined,
              padding: EdgeInsets.fromLTRB(24, 30, 24, 26),
            ),
          ),

          // ── Mode cards ──────────────────────────────────────────────────
          SliverPadding(
            padding: const EdgeInsets.fromLTRB(16, 20, 16, 0),
            sliver: SliverList(
              delegate: SliverChildListDelegate([
                // Agent Mode card
                _ModeCard(
                  icon: Icons.shield_outlined,
                  accent: xc.accent,
                  title: 'Agent Mode',
                  subtitle: 'Endpoint protection for this device',
                  features: const [
                    'Real-time threat monitoring',
                    'Device posture & compliance',
                    'Threat alerts & activity log',
                    'No admin credentials required',
                  ],
                  badgeText: _verifyingAgent ? 'VERIFYING…' : 'ENROLLED',
                  badgeColor: _verifyingAgent ? xc.medium : xc.success,
                  onTap: _verifyingAgent ? null : _goAgentMode,
                ),

                const SizedBox(height: 14),

                // Admin Console card
                _ModeCard(
                  icon: Icons.admin_panel_settings_outlined,
                  accent: xc.ai,
                  title: 'Admin Console',
                  subtitle: 'Full platform management',
                  features: const [
                    'Full SOC & platform management',
                    'Agents, alerts & cases',
                    'Firewall rules & policies',
                    'Requires admin credentials',
                  ],
                  badgeText: _hasAdminSession ? 'SESSION ACTIVE' : 'REQUIRES LOGIN',
                  badgeColor: _hasAdminSession ? xc.success : xc.medium,
                  onTap: _checkingAdminSession ? null : _goAdminMode,
                  sessionInfo: _hasAdminSession ? _SessionInfo(
                    email: _adminEmail,
                    role: _adminRole,
                    onSignOut: _signOutAdmin,
                  ) : null,
                ),

                const SizedBox(height: 28),

                // Footer note
                Center(
                  child: Text(
                    'Agent mode only shows data for this enrolled device.\n'
                    'Admin console provides access to all platform data.',
                    textAlign: TextAlign.center,
                    style: TextStyle(fontSize: 11.5, color: xc.text3, height: 1.5),
                  ),
                ),
                const SizedBox(height: 36),
              ]),
            ),
          ),
        ],
      ),
    );
  }
}

// ─────────────────────────────────────────────────────────────────────────────

class _SessionInfo {
  final String email;
  final String role;
  final VoidCallback onSignOut;
  const _SessionInfo({required this.email, required this.role, required this.onSignOut});
}

class _ModeCard extends StatelessWidget {
  final IconData icon;
  final Color accent;
  final String title;
  final String subtitle;
  final List<String> features;
  final String badgeText;
  final Color badgeColor;
  final VoidCallback? onTap;
  final _SessionInfo? sessionInfo;

  const _ModeCard({
    required this.icon,
    required this.accent,
    required this.title,
    required this.subtitle,
    required this.features,
    required this.badgeText,
    required this.badgeColor,
    required this.onTap,
    this.sessionInfo,
  });

  @override
  Widget build(BuildContext context) {
    final xc = context.xc;
    final cs = Theme.of(context).colorScheme;

    return Card(
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: accent.withValues(alpha: .32), width: 1.2),
      ),
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(14),
        child: Padding(
          padding: const EdgeInsets.all(18),
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            // Header row
            Row(children: [
              Container(
                width: 44, height: 44,
                decoration: BoxDecoration(
                  color: accent.withValues(alpha: .14),
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: accent.withValues(alpha: .32)),
                ),
                child: Icon(icon, color: accent, size: 22),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  Text(title, style: TextStyle(color: xc.text1,
                      fontSize: 16.5, fontWeight: FontWeight.w700)),
                  const SizedBox(height: 2),
                  Text(subtitle, style: TextStyle(color: xc.text2, fontSize: 12)),
                ]),
              ),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                decoration: BoxDecoration(
                  color: badgeColor.withValues(alpha: .14),
                  borderRadius: BorderRadius.circular(6),
                  border: Border.all(color: badgeColor.withValues(alpha: .4)),
                ),
                child: Text(badgeText,
                    style: TextStyle(color: badgeColor, fontSize: 9.5,
                        fontWeight: FontWeight.w700, letterSpacing: .5)),
              ),
            ]),

            const SizedBox(height: 14),
            Divider(color: xc.border, height: 1),
            const SizedBox(height: 12),

            // Features
            ...features.map((f) => Padding(
              padding: const EdgeInsets.only(bottom: 7),
              child: Row(children: [
                Icon(Icons.check_circle_outline, size: 14, color: accent),
                const SizedBox(width: 8),
                Expanded(child: Text(f, style: TextStyle(color: xc.text2, fontSize: 12.5))),
              ]),
            )),

            // Session info
            if (sessionInfo != null) ...[
              const SizedBox(height: 8),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                decoration: BoxDecoration(
                  color: xc.bg3,
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: xc.border),
                ),
                child: Row(children: [
                  Icon(Icons.account_circle_outlined, size: 15, color: xc.success),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                      Text(sessionInfo!.email,
                          style: TextStyle(color: xc.success,
                              fontSize: 11.5, fontWeight: FontWeight.w600)),
                      Text(sessionInfo!.role,
                          style: TextStyle(color: xc.text2, fontSize: 10.5)),
                    ]),
                  ),
                  TextButton(
                    onPressed: sessionInfo!.onSignOut,
                    style: TextButton.styleFrom(
                      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                      minimumSize: Size.zero,
                      tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                    ),
                    child: Text('Sign out', style: TextStyle(color: xc.text2, fontSize: 11)),
                  ),
                ]),
              ),
            ],

            const SizedBox(height: 14),

            // CTA button
            SizedBox(
              width: double.infinity,
              child: FilledButton.icon(
                onPressed: onTap,
                icon: Icon(onTap == null ? Icons.hourglass_empty : Icons.arrow_forward, size: 16),
                label: Text(
                  title == 'Agent Mode'
                      ? 'Enter Agent Mode'
                      : sessionInfo != null
                          ? 'Resume Admin Session'
                          : 'Login to Admin Console',
                ),
                style: FilledButton.styleFrom(
                  backgroundColor: accent,
                  foregroundColor: accent == xc.accent ? cs.onPrimary : Colors.white,
                ),
              ),
            ),
          ]),
        ),
      ),
    );
  }
}
