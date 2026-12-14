import 'dart:convert';
import 'dart:io';

import '../models/wallet_models.dart';

/// Encrypted-at-rest vault storage abstraction.
///
/// Stores ONLY the authenticated passphrase-encrypted `MCW1` blob (never
/// plaintext seeds or passphrases) alongside non-secret contact cards.
///
/// On production iOS/Android builds, implement this interface backed by
/// iOS Keychain / Secure Enclave (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`)
/// and Android Keystore (`EncryptedSharedPreferences`).
abstract class VaultStorage {
  Future<String?> loadEncryptedMcwBase64();
  Future<void> saveEncryptedMcwBase64(String mcwBase64);
  Future<void> clearEncryptedMcw();

  Future<List<ContactEntry>> loadContacts();
  Future<void> saveContacts(List<ContactEntry> contacts);
}

class InMemoryVaultStorage implements VaultStorage {
  String? _mcw;
  List<ContactEntry> _contacts = const [];

  @override
  Future<String?> loadEncryptedMcwBase64() async => _mcw;

  @override
  Future<void> saveEncryptedMcwBase64(String mcwBase64) async {
    _mcw = mcwBase64;
  }

  @override
  Future<void> clearEncryptedMcw() async {
    _mcw = null;
  }

  @override
  Future<List<ContactEntry>> loadContacts() async => List.of(_contacts);

  @override
  Future<void> saveContacts(List<ContactEntry> contacts) async {
    _contacts = List.of(contacts);
  }
}

/// Local filesystem storage for Linux/macOS/dev runs (writes `MCW1` base64 &
/// contacts atomically inside the chosen directory).
class LocalFileVaultStorage implements VaultStorage {
  final Directory dir;
  LocalFileVaultStorage(this.dir);

  File get _mcwFile => File('${dir.path}/vault.mcw.b64');
  File get _contactsFile => File('${dir.path}/contacts.json');

  @override
  Future<String?> loadEncryptedMcwBase64() async {
    if (!await _mcwFile.exists()) return null;
    final raw = (await _mcwFile.readAsString()).trim();
    return raw.isEmpty ? null : raw;
  }

  @override
  Future<void> saveEncryptedMcwBase64(String mcwBase64) async {
    await dir.create(recursive: true);
    final tmp = File('${_mcwFile.path}.tmp');
    await tmp.writeAsString(mcwBase64.trim(), flush: true);
    await tmp.rename(_mcwFile.path);
  }

  @override
  Future<void> clearEncryptedMcw() async {
    if (await _mcwFile.exists()) {
      await _mcwFile.delete();
    }
  }

  @override
  Future<List<ContactEntry>> loadContacts() async {
    if (!await _contactsFile.exists()) return [];
    final decoded = jsonDecode(await _contactsFile.readAsString());
    if (decoded is! List) return [];
    return decoded
        .whereType<Map<String, dynamic>>()
        .map(ContactEntry.fromJson)
        .toList();
  }

  @override
  Future<void> saveContacts(List<ContactEntry> contacts) async {
    await dir.create(recursive: true);
    final tmp = File('${_contactsFile.path}.tmp');
    await tmp.writeAsString(
      jsonEncode(contacts.map((c) => c.toJson()).toList()),
      flush: true,
    );
    await tmp.rename(_contactsFile.path);
  }
}
