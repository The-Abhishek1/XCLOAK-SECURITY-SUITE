import 'package:flutter/material.dart';

import '../theme/theme_controller.dart';
import '../theme/xcloak_theme.dart';

/// Shared XCloak Obsidian-to-Cyan brand header used across Setup, Mode Select,
/// Admin Login, and the Admin Drawer so every entry point shares one identity.
class XBrandHero extends StatelessWidget {
  final String title;
  final String subtitle;
  final IconData icon;
  final Widget? footer;
  final bool showThemeToggle;
  final EdgeInsetsGeometry padding;

  const XBrandHero({
    super.key,
    required this.title,
    required this.subtitle,
    this.icon = Icons.verified_user_outlined,
    this.footer,
    this.showThemeToggle = true,
    this.padding = const EdgeInsets.fromLTRB(24, 28, 24, 28),
  });

  @override
  Widget build(BuildContext context) {
    final xc = context.xc;
    final isDark = ThemeController.instance.isDark(context);
    return Container(
      width: double.infinity,
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: xc.heroGradient,
        ),
        border: Border(
          bottom: BorderSide(
            color: const Color(0xFF22D3EE).withValues(alpha: .22),
            width: 1,
          ),
        ),
      ),
      child: SafeArea(
        bottom: false,
        child: Padding(
          padding: padding,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Container(
                    width: 46,
                    height: 46,
                    decoration: BoxDecoration(
                      color: const Color(0xFF22D3EE).withValues(alpha: .14),
                      borderRadius: BorderRadius.circular(13),
                      border: Border.all(
                        color: const Color(0xFF22D3EE).withValues(alpha: .42),
                        width: 1.2,
                      ),
                    ),
                    child: Icon(icon, color: const Color(0xFF22D3EE), size: 24),
                  ),
                  const SizedBox(width: 14),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          title,
                          style: const TextStyle(
                            color: Color(0xFFF1F5F9),
                            fontSize: 21,
                            fontWeight: FontWeight.w800,
                            letterSpacing: -0.3,
                          ),
                        ),
                        const SizedBox(height: 2),
                        Text(
                          subtitle,
                          style: const TextStyle(
                            color: Color(0xFF94A3B8),
                            fontSize: 12.5,
                            fontWeight: FontWeight.w500,
                          ),
                        ),
                      ],
                    ),
                  ),
                  if (showThemeToggle)
                    IconButton(
                      tooltip: isDark ? 'Switch to light theme' : 'Switch to dark theme',
                      onPressed: () => ThemeController.instance.toggle(context),
                      icon: Icon(
                        isDark ? Icons.light_mode_outlined : Icons.dark_mode_outlined,
                        color: const Color(0xFFCBD5E1),
                        size: 20,
                      ),
                    ),
                ],
              ),
              if (footer != null) ...[
                const SizedBox(height: 16),
                footer!,
              ],
            ],
          ),
        ),
      ),
    );
  }
}

/// Compact XCloak brand mark for AppBar titles across AgentShell and AdminApp.
class XAppBarBrand extends StatelessWidget {
  final String title;
  final IconData icon;

  const XAppBarBrand({
    super.key,
    required this.title,
    this.icon = Icons.verified_user_outlined,
  });

  @override
  Widget build(BuildContext context) {
    final xc = context.xc;
    return Row(
      children: [
        Container(
          width: 28,
          height: 28,
          decoration: BoxDecoration(
            color: xc.accent.withValues(alpha: .14),
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: xc.accent.withValues(alpha: .35)),
          ),
          child: Icon(icon, color: xc.accent, size: 15),
        ),
        const SizedBox(width: 9),
        Expanded(
          child: Text(
            title,
            style: TextStyle(
              color: xc.text1,
              fontSize: 15.5,
              fontWeight: FontWeight.w700,
              letterSpacing: -0.2,
            ),
            overflow: TextOverflow.ellipsis,
          ),
        ),
      ],
    );
  }
}
