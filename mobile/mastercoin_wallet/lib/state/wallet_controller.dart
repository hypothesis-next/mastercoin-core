import 'package:flutter/foundation.dart';

import '../ffi/mastercoin_ffi.dart';
import '../models/wallet_models.dart';
import '../storage/vault_storage.dart';

/// Application state controller coordinating the Rust FFI wallet session,
/// encrypted-at-rest `MCW1` storage, contacts, and Send Studio guardrails.
class WalletController extends ChangeNotifier {
  final MastercoinFfi ffi;
  final VaultStorage storage;

  bool darkMode = true;
  bool initialized = false;
  bool hasSavedVault = false;
  MobileWalletSessionInfo? session;
  String? lastError;
  String? lastNotice;

  final List<SubaddressEntry> subaddresses = [];
  List<ContactEntry> contacts = [];

  WalletController({required this.ffi, required this.storage});

  bool get isUnlocked => session != null;

  Future<void> init() async {
    final saved = await storage.loadEncryptedMcwBase64();
    hasSavedVault = saved != null && saved.isNotEmpty;
    contacts = await storage.loadContacts();
    initialized = true;
    notifyListeners();
  }

  void toggleTheme() {
    darkMode = !darkMode;
    notifyListeners();
  }

  void clearMessages() {
    lastError = null;
    lastNotice = null;
    notifyListeners();
  }

  Future<CreatedWalletBundle?> createNewWallet({
    required String passphrase,
    String poolAddr = '127.0.0.1:18700',
    String socks5Proxy = '',
  }) async {
    lastError = null;
    int? openedHandle;
    try {
      final created = ffi.createWallet(
        passphrase: passphrase,
        poolAddr: poolAddr,
        socks5Proxy: socks5Proxy,
      );
      openedHandle = created.session.handle;
      await storage.saveEncryptedMcwBase64(created.mcwBase64);
      hasSavedVault = true;
      session = created.session;
      subaddresses.clear();
      lastNotice =
          'Created encrypted MCW1 vault (fingerprint ${created.session.seedFingerprint}). Back up your mscseed1... recovery code now!';
      notifyListeners();
      return created;
    } catch (e) {
      if (openedHandle != null) {
        try {
          ffi.lockWallet(openedHandle);
        } catch (_) {}
      }
      lastError = e.toString();
      notifyListeners();
      return null;
    }
  }

  Future<bool> unlockSavedVault({
    required String passphrase,
    String? poolAddr,
    String socks5Proxy = '',
  }) async {
    lastError = null;
    try {
      final mcw = await storage.loadEncryptedMcwBase64();
      if (mcw == null || mcw.isEmpty) {
        lastError = 'No encrypted MCW1 vault stored on this device.';
        notifyListeners();
        return false;
      }
      session = ffi.unlockFromMcw(
        mcwBase64: mcw,
        passphrase: passphrase,
        poolAddr: poolAddr,
        socks5Proxy: socks5Proxy,
      );
      subaddresses.clear();
      lastNotice = 'Vault unlocked (${session!.seedFingerprint}).';
      notifyListeners();
      return true;
    } catch (e) {
      lastError = e.toString();
      notifyListeners();
      return false;
    }
  }

  Future<bool> restoreFromRecoveryCode({
    required String recoveryCode,
    required String newVaultPassphrase,
    String poolAddr = '127.0.0.1:18700',
    String socks5Proxy = '',
  }) async {
    lastError = null;
    int? openedHandle;
    try {
      final unlocked = ffi.unlockFromRecoveryCode(
        recoveryCode: recoveryCode,
        poolAddr: poolAddr,
        socks5Proxy: socks5Proxy,
      );
      openedHandle = unlocked.handle;
      final bak = ffi.backupMcw(unlocked.handle, newVaultPassphrase);
      final mcwB64 = (bak['mcw_base64'] as String?) ?? '';
      if (mcwB64.isEmpty) {
        throw const MastercoinFfiException('Failed to seal restored vault');
      }
      await storage.saveEncryptedMcwBase64(mcwB64);
      hasSavedVault = true;
      session = unlocked;
      subaddresses.clear();
      lastNotice =
          'Restored wallet from mscseed1... & sealed locally (fingerprint ${unlocked.seedFingerprint}).';
      notifyListeners();
      return true;
    } catch (e) {
      if (openedHandle != null) {
        try {
          ffi.lockWallet(openedHandle);
        } catch (_) {}
      }
      lastError = e.toString();
      notifyListeners();
      return false;
    }
  }

  Future<bool> restoreFromMcwBackup({
    required String mcwBase64,
    required String passphrase,
    String? poolAddr,
    String socks5Proxy = '',
  }) async {
    lastError = null;
    int? openedHandle;
    try {
      final unlocked = ffi.unlockFromMcw(
        mcwBase64: mcwBase64.trim(),
        passphrase: passphrase,
        poolAddr: poolAddr,
        socks5Proxy: socks5Proxy,
      );
      openedHandle = unlocked.handle;
      await storage.saveEncryptedMcwBase64(mcwBase64.trim());
      hasSavedVault = true;
      session = unlocked;
      subaddresses.clear();
      lastNotice =
          'Restored encrypted MCW1 backup (fingerprint ${unlocked.seedFingerprint}).';
      notifyListeners();
      return true;
    } catch (e) {
      if (openedHandle != null) {
        try {
          ffi.lockWallet(openedHandle);
        } catch (_) {}
      }
      lastError = e.toString();
      notifyListeners();
      return false;
    }
  }

  void lockVault() {
    final s = session;
    if (s != null) {
      ffi.lockWallet(s.handle);
      session = null;
      subaddresses.clear();
      lastNotice = 'Vault locked & native key memory zeroized.';
      notifyListeners();
    }
  }

  void refreshStatus() {
    final s = session;
    if (s == null) return;
    try {
      session = ffi.walletStatus(s.handle);
      notifyListeners();
    } catch (e) {
      lastError = e.toString();
      notifyListeners();
    }
  }

  SubaddressEntry? generateNextSubaddress({int account = 0}) {
    final s = session;
    if (s == null) return null;
    lastError = null;
    try {
      final nextIndex = subaddresses
              .where((e) => e.account == account)
              .fold<int>(0, (m, e) => e.index > m ? e.index : m) +
          1;
      final sub = ffi.deriveSubaddress(s.handle, account, nextIndex);
      subaddresses.insert(0, sub);
      lastNotice =
          'Derived unlinkable PQ subaddress #$account/$nextIndex (msc1... v2).';
      notifyListeners();
      return sub;
    } catch (e) {
      lastError = e.toString();
      notifyListeners();
      return null;
    }
  }

  Map<String, dynamic>? syncPool() {
    final s = session;
    if (s == null) return null;
    lastError = null;
    try {
      final res = ffi.syncPool(s.handle);
      session = ffi.walletStatus(s.handle);
      lastNotice = 'Synced pool: ${res['new_notes']} new shielded note(s).';
      notifyListeners();
      return res;
    } catch (e) {
      lastError = e.toString();
      notifyListeners();
      return null;
    }
  }

  Map<String, dynamic>? sendShielded({
    required String address,
    required int assetId,
    required int amount,
    String memo = '',
    bool batched = true,
  }) {
    final s = session;
    if (s == null) return null;
    lastError = null;
    try {
      final res = ffi.sendShielded(
        handle: s.handle,
        address: address,
        assetId: assetId,
        amount: amount,
        memo: memo,
        batched: batched,
      );
      session = ffi.walletStatus(s.handle);
      lastNotice = 'Shielded transfer proved & queued: ${res['tx_digest']}';
      notifyListeners();
      return res;
    } catch (e) {
      lastError = e.toString();
      notifyListeners();
      return null;
    }
  }

  Map<String, dynamic>? sendCoverTraffic(int assetId) {
    final s = session;
    if (s == null) return null;
    lastError = null;
    try {
      final res = ffi.sendCoverTraffic(s.handle, assetId);
      lastNotice = 'Uniform 2-output cover traffic queued: ${res['tx_digest']}';
      notifyListeners();
      return res;
    } catch (e) {
      lastError = e.toString();
      notifyListeners();
      return null;
    }
  }

  Map<String, dynamic>? exportEncryptedBackup(String passphrase) {
    final s = session;
    if (s == null) return null;
    lastError = null;
    try {
      final res = ffi.backupMcw(s.handle, passphrase);
      lastNotice =
          'Encrypted MCW1 backup ready (${res['bytes']} B, SHA-256 ${(res['sha256'] as String).substring(0, 12)}…).';
      notifyListeners();
      return res;
    } catch (e) {
      lastError = e.toString();
      notifyListeners();
      return null;
    }
  }

  Map<String, dynamic>? revealRecoveryCode() {
    final s = session;
    if (s == null) return null;
    lastError = null;
    try {
      return ffi.exportRecoveryCode(s.handle);
    } catch (e) {
      lastError = e.toString();
      notifyListeners();
      return null;
    }
  }

  Map<String, dynamic>? exportAuditKey() {
    final s = session;
    if (s == null) return null;
    lastError = null;
    try {
      return ffi.exportAuditKey(s.handle);
    } catch (e) {
      lastError = e.toString();
      notifyListeners();
      return null;
    }
  }

  AddressClassification classifyAddress(String raw) => ffi.validateAddress(raw);

  SendEstimate estimateSend({
    required String rail,
    int feeRateSatVb = 5,
    bool requireQuantumSafe = false,
    bool sourceIsShielded = true,
  }) =>
      ffi.estimateSend(
        rail: rail,
        feeRateSatVb: feeRateSatVb,
        requireQuantumSafe: requireQuantumSafe,
        sourceIsShielded: sourceIsShielded,
      );

  QsbAuditResult? auditQsbBundle(String bundleJson, String provider) {
    lastError = null;
    try {
      return ffi.auditQsbBundle(bundleJson: bundleJson, provider: provider);
    } catch (e) {
      lastError = e.toString();
      notifyListeners();
      return null;
    }
  }

  Future<void> addContact(ContactEntry entry) async {
    contacts = [entry, ...contacts.where((c) => c.id != entry.id)];
    await storage.saveContacts(contacts);
    lastNotice = 'Saved contact ${entry.name}.';
    notifyListeners();
  }

  Future<void> deleteContact(String id) async {
    contacts = contacts.where((c) => c.id != id).toList();
    await storage.saveContacts(contacts);
    notifyListeners();
  }

  @override
  void dispose() {
    final s = session;
    if (s != null) {
      ffi.lockWallet(s.handle);
      session = null;
    }
    super.dispose();
  }
}
