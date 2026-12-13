import 'package:flutter/material.dart';

/// Mastercoin Blue brand palette matching Mastercoin-Qt (PR #187) and
/// mastercoin-desktop (PR #190).
class MastercoinColors {
  static const Color primaryBlue = Color(0xFF016FA2);
  static const Color deepBlue = Color(0xFF084987);
  static const Color brightCyan = Color(0xFF38BDF8);
  static const Color shieldedEmerald = Color(0xFF10B981);
  static const Color warningAmber = Color(0xFFF59E0B);
  static const Color dangerRed = Color(0xFFEF4444);

  static const Color darkBg = Color(0xFF091320);
  static const Color darkSurface = Color(0xFF102033);
  static const Color darkCard = Color(0xFF142942);
  static const Color lightBg = Color(0xFFF3F7FB);
  static const Color lightCard = Color(0xFFFFFFFF);
}

class MastercoinTheme {
  static ThemeData dark() {
    final scheme = ColorScheme.fromSeed(
      seedColor: MastercoinColors.primaryBlue,
      brightness: Brightness.dark,
      primary: MastercoinColors.brightCyan,
      secondary: MastercoinColors.shieldedEmerald,
      surface: MastercoinColors.darkSurface,
    );
    return ThemeData(
      useMaterial3: true,
      brightness: Brightness.dark,
      colorScheme: scheme,
      scaffoldBackgroundColor: MastercoinColors.darkBg,
      appBarTheme: const AppBarTheme(
        backgroundColor: MastercoinColors.deepBlue,
        foregroundColor: Colors.white,
        elevation: 0,
      ),
      cardTheme: CardThemeData(
        color: MastercoinColors.darkCard,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: BorderSide(color: MastercoinColors.primaryBlue.withValues(alpha: 0.35)),
        ),
        margin: const EdgeInsets.symmetric(vertical: 6),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: MastercoinColors.darkSurface,
        border: OutlineInputBorder(borderRadius: BorderRadius.circular(10)),
      ),
      filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(
          backgroundColor: MastercoinColors.primaryBlue,
          foregroundColor: Colors.white,
          padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 14),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
        ),
      ),
    );
  }

  static ThemeData light() {
    final scheme = ColorScheme.fromSeed(
      seedColor: MastercoinColors.primaryBlue,
      brightness: Brightness.light,
      primary: MastercoinColors.primaryBlue,
      secondary: MastercoinColors.shieldedEmerald,
    );
    return ThemeData(
      useMaterial3: true,
      brightness: Brightness.light,
      colorScheme: scheme,
      scaffoldBackgroundColor: MastercoinColors.lightBg,
      appBarTheme: const AppBarTheme(
        backgroundColor: MastercoinColors.deepBlue,
        foregroundColor: Colors.white,
        elevation: 0,
      ),
      cardTheme: CardThemeData(
        color: MastercoinColors.lightCard,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: BorderSide(color: MastercoinColors.primaryBlue.withValues(alpha: 0.18)),
        ),
        margin: const EdgeInsets.symmetric(vertical: 6),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: Colors.white,
        border: OutlineInputBorder(borderRadius: BorderRadius.circular(10)),
      ),
      filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(
          backgroundColor: MastercoinColors.primaryBlue,
          foregroundColor: Colors.white,
          padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 14),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
        ),
      ),
    );
  }
}
