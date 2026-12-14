import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:mastercoin_wallet/ffi/mastercoin_ffi.dart';
import 'package:mastercoin_wallet/main.dart';
import 'package:mastercoin_wallet/state/wallet_controller.dart';
import 'package:mastercoin_wallet/storage/vault_storage.dart';

void main() {
  late MastercoinFfi ffi;

  setUpAll(() {
    ffi = MastercoinFfi.open();
  });

  group('Mastercoin Mobile live Rust dart:ffi integration', () {
    test('version reports ABI v1 and core capabilities', () {
      final v = ffi.version();
      expect(v['abi_version'], 1);
      final caps = (v['capabilities'] as List).cast<String>();
      expect(caps, containsAll([
        'shielded_v1_msc1',
        'subaddress_v2_msc1',
        'mcw1_backup',
        'mscseed1_recovery',
        'l1_class_c_simple_send',
        'qsb_cloud_gpu_delegate',
      ]));
    });

    test('create -> subaddress -> backup MCW1 -> lock -> unlock & recovery roundtrip', () {
      final created = ffi.createWallet(passphrase: 'flutter-test-passphrase');
      expect(created.session.address, startsWith('msc1'));
      expect(created.recoveryCode, startsWith('mscseed1'));
      expect(created.mcwBase64, isNotEmpty);

      // Derive PQ subaddress (0, 1) and verify classifier detects v2
      final sub = ffi.deriveSubaddress(created.session.handle, 0, 1);
      expect(sub.address, startsWith('msc1'));
      expect(sub.address, isNot(equals(created.session.address)));

      final primCls = ffi.validateAddress(created.session.address);
      expect(primCls.valid, isTrue);
      expect(primCls.kind, 'shielded_msc1_v1');
      expect(primCls.isQuantumSafe, isTrue);
      expect(primCls.isPrivate, isTrue);

      final subCls = ffi.validateAddress(sub.address);
      expect(subCls.valid, isTrue);
      expect(subCls.kind, 'shielded_subaddress_v2');

      // Export fresh encrypted MCW1 backup
      final bak = ffi.backupMcw(created.session.handle, 'fresh-backup-pass');
      expect(bak['format'], 'MCW1');

      // Lock & zeroize session
      expect(ffi.lockWallet(created.session.handle), isTrue);
      expect(
        () => ffi.walletStatus(created.session.handle),
        throwsA(isA<MastercoinFfiException>()),
      );

      // Wrong passphrase rejected
      expect(
        () => ffi.unlockFromMcw(
          mcwBase64: bak['mcw_base64'] as String,
          passphrase: 'wrong-password',
        ),
        throwsA(isA<MastercoinFfiException>()),
      );

      // Unlock from fresh MCW1 restores exact primary address & fingerprint
      final unlocked = ffi.unlockFromMcw(
        mcwBase64: bak['mcw_base64'] as String,
        passphrase: 'fresh-backup-pass',
      );
      expect(unlocked.address, created.session.address);
      expect(unlocked.seedFingerprint, created.session.seedFingerprint);
      ffi.lockWallet(unlocked.handle);

      // Unlock from mscseed1... recovery code restores exact primary address
      final restored =
          ffi.unlockFromRecoveryCode(recoveryCode: created.recoveryCode);
      expect(restored.address, created.session.address);
      ffi.lockWallet(restored.handle);
    });

    test('Send Studio estimator & QSB zero-secret auditor enforce guardrails', () {
      final estBlocked = ffi.estimateSend(
        rail: 'public_l1',
        feeRateSatVb: 10,
        requireQuantumSafe: true,
        sourceIsShielded: true,
      );
      expect(estBlocked.blockedByQuantumGuard, isTrue);
      expect(estBlocked.privacyDowngradeWarning, isTrue);
      expect(estBlocked.estimatedFeeSats, 1970);

      final estPq = ffi.estimateSend(
        rail: 'shielded_pq',
        requireQuantumSafe: true,
        sourceIsShielded: true,
      );
      expect(estPq.blockedByQuantumGuard, isFalse);
      expect(estPq.privacyDowngradeWarning, isFalse);
      expect(estPq.estimatedFeeSats, 0);

      final safe = ffi.auditQsbBundle(
        bundleJson:
            '{"funding_txid":"aa","dest_address":"tb1q","pin_sig":"30","sig_r1":"30","sig_r2":"30","txin0_preimage_hex":"01","contains_preimages":false}',
        provider: 'morpheus',
      );
      expect(safe.safePublicOnly, isTrue);
      expect(safe.gpuCommand, contains('morpheus'));

      expect(
        () => ffi.auditQsbBundle(
          bundleJson:
              '{"funding_txid":"aa","dest_address":"tb1q","pin_sig":"30","sig_r1":"30","sig_r2":"30","hors_preimages":["deadbeef"]}',
          provider: 'colab',
        ),
        throwsA(isA<MastercoinFfiException>()),
      );
    });
  });

  testWidgets('Full Flutter wallet create -> Receive PQ subaddress -> Lock UI flow',
      (WidgetTester tester) async {
    final storage = InMemoryVaultStorage();
    final ctrl = WalletController(ffi: ffi, storage: storage);
    addTearDown(ctrl.dispose);

    await tester.pumpWidget(MastercoinMobileApp(controller: ctrl));
    await tester.pumpAndSettle();

    // Onboarding screen shows Create Encrypted MCW1 Wallet
    expect(find.text('Create Encrypted MCW1 Wallet'), findsOneWidget);
    await tester.enterText(
        find.byKey(const Key('vault-passphrase')), 'mobile-ui-test-pass');
    await tester.enterText(
        find.byKey(const Key('vault-passphrase-confirm')), 'mobile-ui-test-pass');
    final submitBtn = find.byKey(const Key('onboarding-submit'));
    await tester.ensureVisible(submitBtn);
    await tester.pumpAndSettle();
    await tester.tap(submitBtn);
    await tester.pumpAndSettle();

    // Recovery code backup modal appears
    expect(find.text('Back Up Your Shielded Recovery Code'), findsOneWidget);
    await tester.tap(find.text('I Saved It Offline'));
    await tester.pumpAndSettle();

    // Now inside HomeShell Vault tab
    expect(find.text('SHIELDED HYBRID-PQ VAULT'), findsOneWidget);

    // Switch to Receive tab and derive a PQ subaddress
    await tester.tap(find.text('Receive'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('primary-msc1-address')), findsOneWidget);
    final deriveBtn = find.byKey(const Key('btn-derive-subaddress'));
    await tester.ensureVisible(deriveBtn);
    await tester.pumpAndSettle();
    await tester.tap(deriveBtn);
    await tester.pumpAndSettle();
    expect(find.text('Account #0 / Index #1'), findsOneWidget);

    // Switch to QSB GPU tab and audit a public-only grind bundle
    await tester.tap(find.text('QSB GPU'));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('qsb-bundle-input')),
      '{"funding_txid":"aa","dest_address":"tb1q","pin_sig":"30","sig_r1":"30","sig_r2":"30","contains_preimages":false}',
    );
    final auditBtn = find.byKey(const Key('btn-audit-qsb'));
    await tester.ensureVisible(auditBtn);
    await tester.pumpAndSettle();
    await tester.tap(auditBtn);
    await tester.pumpAndSettle();
    expect(find.textContaining('SAFE PUBLIC-ONLY'), findsOneWidget);

    // Lock vault returns to Unlock screen (vault is saved in storage!)
    await tester.tap(find.byKey(const Key('btn-lock-vault')));
    await tester.pumpAndSettle();
    expect(find.text('Unlock Encrypted Vault'), findsOneWidget);
  });
}
