import 'package:flutter/material.dart';

/// Semantic design tokens for the unified XCloak Android design system
/// ("Obsidian & Electric Cyan"), aligned directly with XCloak's web console.
@immutable
class XCloakColors extends ThemeExtension<XCloakColors> {
  final Color bg0; // Primary scaffold background
  final Color bg1; // AppBar / NavigationBar / Drawer chrome
  final Color bg2; // Card & bottom sheet surface
  final Color bg3; // Input / chip / nested tile surface
  final Color border;
  final Color borderStrong;
  final Color text1;
  final Color text2;
  final Color text3;
  final Color accent; // Electric Cyan (dark) / Ocean Cyan (light)
  final Color accentSoft;
  final Color ai; // Dedicated AI / MITRE accent
  final Color critical;
  final Color high;
  final Color medium;
  final Color low;
  final Color success;
  final Color muted;
  final Color codeBg;
  final List<Color> heroGradient;

  const XCloakColors({
    required this.bg0,
    required this.bg1,
    required this.bg2,
    required this.bg3,
    required this.border,
    required this.borderStrong,
    required this.text1,
    required this.text2,
    required this.text3,
    required this.accent,
    required this.accentSoft,
    required this.ai,
    required this.critical,
    required this.high,
    required this.medium,
    required this.low,
    required this.success,
    required this.muted,
    required this.codeBg,
    required this.heroGradient,
  });

  static const dark = XCloakColors(
    bg0: Color(0xFF060A12),
    bg1: Color(0xFF0D1321),
    bg2: Color(0xFF111827),
    bg3: Color(0xFF1A2235),
    border: Color(0xFF1F2D45),
    borderStrong: Color(0xFF2C3E5E),
    text1: Color(0xFFE8EDF5),
    text2: Color(0xFF8A96AB),
    text3: Color(0xFF5A6B86),
    accent: Color(0xFF22D3EE),
    accentSoft: Color(0xFF0EA5E9),
    ai: Color(0xFF818CF8),
    critical: Color(0xFFF85149),
    high: Color(0xFFFB923C),
    medium: Color(0xFFFBBF24),
    low: Color(0xFF38BDF8),
    success: Color(0xFF34D399),
    muted: Color(0xFF64748B),
    codeBg: Color(0xFF0A0F1A),
    heroGradient: [Color(0xFF060A12), Color(0xFF0C192C), Color(0xFF0F2942)],
  );

  static const light = XCloakColors(
    bg0: Color(0xFFEEF2F7),
    bg1: Color(0xFFF8FAFC),
    bg2: Color(0xFFFFFFFF),
    bg3: Color(0xFFF1F5F9),
    border: Color(0xFFCBD5E1),
    borderStrong: Color(0xFF94A3B8),
    text1: Color(0xFF0F172A),
    text2: Color(0xFF475569),
    text3: Color(0xFF64748B),
    accent: Color(0xFF0284C7),
    accentSoft: Color(0xFF0369A1),
    ai: Color(0xFF4F46E5),
    critical: Color(0xFFDC2626),
    high: Color(0xFFEA580C),
    medium: Color(0xFFCA8A04),
    low: Color(0xFF0284C7),
    success: Color(0xFF16A34A),
    muted: Color(0xFF64748B),
    codeBg: Color(0xFF0F172A),
    heroGradient: [Color(0xFF0B1324), Color(0xFF0E243D), Color(0xFF0369A1)],
  );

  @override
  XCloakColors copyWith({
    Color? bg0,
    Color? bg1,
    Color? bg2,
    Color? bg3,
    Color? border,
    Color? borderStrong,
    Color? text1,
    Color? text2,
    Color? text3,
    Color? accent,
    Color? accentSoft,
    Color? ai,
    Color? critical,
    Color? high,
    Color? medium,
    Color? low,
    Color? success,
    Color? muted,
    Color? codeBg,
    List<Color>? heroGradient,
  }) =>
      XCloakColors(
        bg0: bg0 ?? this.bg0,
        bg1: bg1 ?? this.bg1,
        bg2: bg2 ?? this.bg2,
        bg3: bg3 ?? this.bg3,
        border: border ?? this.border,
        borderStrong: borderStrong ?? this.borderStrong,
        text1: text1 ?? this.text1,
        text2: text2 ?? this.text2,
        text3: text3 ?? this.text3,
        accent: accent ?? this.accent,
        accentSoft: accentSoft ?? this.accentSoft,
        ai: ai ?? this.ai,
        critical: critical ?? this.critical,
        high: high ?? this.high,
        medium: medium ?? this.medium,
        low: low ?? this.low,
        success: success ?? this.success,
        muted: muted ?? this.muted,
        codeBg: codeBg ?? this.codeBg,
        heroGradient: heroGradient ?? this.heroGradient,
      );

  @override
  XCloakColors lerp(ThemeExtension<XCloakColors>? other, double t) {
    if (other is! XCloakColors) return this;
    return XCloakColors(
      bg0: Color.lerp(bg0, other.bg0, t)!,
      bg1: Color.lerp(bg1, other.bg1, t)!,
      bg2: Color.lerp(bg2, other.bg2, t)!,
      bg3: Color.lerp(bg3, other.bg3, t)!,
      border: Color.lerp(border, other.border, t)!,
      borderStrong: Color.lerp(borderStrong, other.borderStrong, t)!,
      text1: Color.lerp(text1, other.text1, t)!,
      text2: Color.lerp(text2, other.text2, t)!,
      text3: Color.lerp(text3, other.text3, t)!,
      accent: Color.lerp(accent, other.accent, t)!,
      accentSoft: Color.lerp(accentSoft, other.accentSoft, t)!,
      ai: Color.lerp(ai, other.ai, t)!,
      critical: Color.lerp(critical, other.critical, t)!,
      high: Color.lerp(high, other.high, t)!,
      medium: Color.lerp(medium, other.medium, t)!,
      low: Color.lerp(low, other.low, t)!,
      success: Color.lerp(success, other.success, t)!,
      muted: Color.lerp(muted, other.muted, t)!,
      codeBg: Color.lerp(codeBg, other.codeBg, t)!,
      heroGradient: t < 0.5 ? heroGradient : other.heroGradient,
    );
  }
}

extension XCloakThemeContext on BuildContext {
  XCloakColors get xc =>
      Theme.of(this).extension<XCloakColors>() ??
      (Theme.of(this).brightness == Brightness.dark
          ? XCloakColors.dark
          : XCloakColors.light);
}

class XCloakTheme {
  static ThemeData dark() => _build(Brightness.dark, XCloakColors.dark);
  static ThemeData light() => _build(Brightness.light, XCloakColors.light);

  static ThemeData _build(Brightness brightness, XCloakColors xc) {
    final isDark = brightness == Brightness.dark;
    final cs = ColorScheme(
      brightness: brightness,
      primary: xc.accent,
      onPrimary: isDark ? const Color(0xFF060A12) : Colors.white,
      primaryContainer: xc.accent.withValues(alpha: isDark ? .16 : .12),
      onPrimaryContainer: xc.accent,
      secondary: xc.accentSoft,
      onSecondary: Colors.white,
      secondaryContainer: xc.accentSoft.withValues(alpha: .14),
      onSecondaryContainer: xc.accentSoft,
      tertiary: xc.ai,
      onTertiary: Colors.white,
      tertiaryContainer: xc.ai.withValues(alpha: .15),
      onTertiaryContainer: xc.ai,
      error: xc.critical,
      onError: Colors.white,
      surface: xc.bg2,
      onSurface: xc.text1,
      surfaceContainerLowest: xc.bg0,
      surfaceContainerLow: xc.bg2,
      surfaceContainer: xc.bg2,
      surfaceContainerHigh: xc.bg3,
      surfaceContainerHighest: xc.bg3,
      onSurfaceVariant: xc.text2,
      outline: xc.borderStrong,
      outlineVariant: xc.border,
    );

    return ThemeData(
      useMaterial3: true,
      brightness: brightness,
      colorScheme: cs,
      scaffoldBackgroundColor: xc.bg0,
      canvasColor: xc.bg1,
      extensions: [xc],
      appBarTheme: AppBarTheme(
        backgroundColor: xc.bg1,
        foregroundColor: xc.text1,
        surfaceTintColor: Colors.transparent,
        centerTitle: false,
        elevation: 0,
        scrolledUnderElevation: 0,
        shape: Border(bottom: BorderSide(color: xc.border, width: 1)),
        titleTextStyle: TextStyle(
          color: xc.text1,
          fontSize: 16,
          fontWeight: FontWeight.w700,
          letterSpacing: -0.2,
        ),
      ),
      drawerTheme: DrawerThemeData(
        backgroundColor: xc.bg1,
        surfaceTintColor: Colors.transparent,
      ),
      cardTheme: CardThemeData(
        color: xc.bg2,
        surfaceTintColor: Colors.transparent,
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
          side: BorderSide(color: xc.border),
        ),
        margin: EdgeInsets.zero,
      ),
      navigationBarTheme: NavigationBarThemeData(
        backgroundColor: xc.bg1,
        surfaceTintColor: Colors.transparent,
        indicatorColor: xc.accent.withValues(alpha: isDark ? .16 : .14),
        labelTextStyle: WidgetStateProperty.resolveWith((states) {
          final selected = states.contains(WidgetState.selected);
          return TextStyle(
            fontSize: 11.5,
            fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
            color: selected ? xc.accent : xc.text2,
          );
        }),
        iconTheme: WidgetStateProperty.resolveWith((states) {
          final selected = states.contains(WidgetState.selected);
          return IconThemeData(
            size: 22,
            color: selected ? xc.accent : xc.text2,
          );
        }),
      ),
      tabBarTheme: TabBarThemeData(
        labelColor: xc.accent,
        unselectedLabelColor: xc.text2,
        indicatorColor: xc.accent,
        dividerColor: xc.border,
        labelStyle: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w700),
        unselectedLabelStyle: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w500),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: xc.bg3,
        hintStyle: TextStyle(color: xc.text3, fontSize: 13.5),
        labelStyle: TextStyle(color: xc.text2, fontSize: 13.5),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: BorderSide(color: xc.border),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: BorderSide(color: xc.border),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: BorderSide(color: xc.accent, width: 1.8),
        ),
        contentPadding: const EdgeInsets.symmetric(horizontal: 14, vertical: 13),
      ),
      filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(
          backgroundColor: xc.accent,
          foregroundColor: cs.onPrimary,
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
          padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 14),
          textStyle: const TextStyle(fontSize: 14, fontWeight: FontWeight.w700, letterSpacing: .15),
        ),
      ),
      outlinedButtonTheme: OutlinedButtonThemeData(
        style: OutlinedButton.styleFrom(
          foregroundColor: xc.text1,
          side: BorderSide(color: xc.borderStrong),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 13),
          textStyle: const TextStyle(fontSize: 13.5, fontWeight: FontWeight.w600),
        ),
      ),
      textButtonTheme: TextButtonThemeData(
        style: TextButton.styleFrom(
          foregroundColor: xc.accent,
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
          textStyle: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
        ),
      ),
      floatingActionButtonTheme: FloatingActionButtonThemeData(
        backgroundColor: xc.accent,
        foregroundColor: cs.onPrimary,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14)),
      ),
      chipTheme: ChipThemeData(
        backgroundColor: xc.bg3,
        selectedColor: xc.accent.withValues(alpha: .18),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
        side: BorderSide(color: xc.border),
        padding: const EdgeInsets.symmetric(horizontal: 6),
        labelStyle: TextStyle(fontSize: 12, color: xc.text1),
      ),
      bottomSheetTheme: BottomSheetThemeData(
        backgroundColor: xc.bg2,
        surfaceTintColor: Colors.transparent,
        shape: const RoundedRectangleBorder(
          borderRadius: BorderRadius.vertical(top: Radius.circular(20)),
        ),
      ),
      dialogTheme: DialogThemeData(
        backgroundColor: xc.bg2,
        surfaceTintColor: Colors.transparent,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(16),
          side: BorderSide(color: xc.border),
        ),
      ),
      snackBarTheme: SnackBarThemeData(
        behavior: SnackBarBehavior.floating,
        backgroundColor: isDark ? xc.bg3 : const Color(0xFF0F172A),
        contentTextStyle: const TextStyle(color: Colors.white, fontSize: 13),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
      ),
      dividerTheme: DividerThemeData(space: 1, thickness: 1, color: xc.border),
      listTileTheme: ListTileThemeData(
        horizontalTitleGap: 12,
        iconColor: xc.text2,
        textColor: xc.text1,
      ),
      progressIndicatorTheme: ProgressIndicatorThemeData(color: xc.accent),
      switchTheme: SwitchThemeData(
        thumbColor: WidgetStateProperty.resolveWith((s) =>
            s.contains(WidgetState.selected) ? cs.onPrimary : xc.text2),
        trackColor: WidgetStateProperty.resolveWith((s) =>
            s.contains(WidgetState.selected) ? xc.accent : xc.bg3),
      ),
    );
  }
}
