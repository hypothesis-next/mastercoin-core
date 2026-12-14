import 'dart:io';

import 'package:flutter/material.dart';

import 'ffi/mastercoin_ffi.dart';
import 'screens/home_shell.dart';
import 'screens/onboarding_screen.dart';
import 'state/wallet_controller.dart';
import 'storage/vault_storage.dart';
import 'theme/mastercoin_theme.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  final ffi = MastercoinFfi.open();
  final homeDir = Platform.environment['HOME'] ?? Directory.systemTemp.path;
  final storage = LocalFileVaultStorage(Directory('$homeDir/.mastercoin-mobile'));
  final controller = WalletController(ffi: ffi, storage: storage);
  runApp(MastercoinMobileApp(controller: controller));
}

class MastercoinMobileApp extends StatefulWidget {
  final WalletController controller;
  const MastercoinMobileApp({super.key, required this.controller});

  @override
  State<MastercoinMobileApp> createState() => _MastercoinMobileAppState();
}

class _MastercoinMobileAppState extends State<MastercoinMobileApp> {
  @override
  void initState() {
    super.initState();
    widget.controller.init();
  }

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: widget.controller,
      builder: (context, _) {
        final ctrl = widget.controller;
        return MaterialApp(
          title: 'Mastercoin Mobile',
          debugShowCheckedModeBanner: false,
          theme: MastercoinTheme.light(),
          darkTheme: MastercoinTheme.dark(),
          themeMode: ctrl.darkMode ? ThemeMode.dark : ThemeMode.light,
          home: !ctrl.initialized
              ? const Scaffold(
                  body: Center(child: CircularProgressIndicator()),
                )
              : ctrl.isUnlocked
                  ? HomeShell(controller: ctrl)
                  : OnboardingScreen(controller: ctrl),
        );
      },
    );
  }
}
