import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import '../models/wallet_models.dart';

typedef _AllocNative = Pointer<Uint8> Function(IntPtr len);
typedef _AllocDart = Pointer<Uint8> Function(int len);

typedef _FreeBytesNative = Void Function(Pointer<Uint8> ptr, IntPtr len);
typedef _FreeBytesDart = void Function(Pointer<Uint8> ptr, int len);

typedef _FreeStrNative = Void Function(Pointer<Uint8> ptr);
typedef _FreeStrDart = void Function(Pointer<Uint8> ptr);

typedef _NoArgStrNative = Pointer<Uint8> Function();
typedef _NoArgStrDart = Pointer<Uint8> Function();

typedef _StrArgNative = Pointer<Uint8> Function(Pointer<Uint8> arg);
typedef _StrArgDart = Pointer<Uint8> Function(Pointer<Uint8> arg);

typedef _HandleArgNative = Pointer<Uint8> Function(Uint64 handle);
typedef _HandleArgDart = Pointer<Uint8> Function(int handle);

typedef _HandleStrNative = Pointer<Uint8> Function(
    Uint64 handle, Pointer<Uint8> arg);
typedef _HandleStrDart = Pointer<Uint8> Function(
    int handle, Pointer<Uint8> arg);

typedef _HandleU32Native = Pointer<Uint8> Function(Uint64 handle, Uint32 val);
typedef _HandleU32Dart = Pointer<Uint8> Function(int handle, int val);

typedef _HandleU32U32Native = Pointer<Uint8> Function(
    Uint64 handle, Uint32 a, Uint32 b);
typedef _HandleU32U32Dart = Pointer<Uint8> Function(int handle, int a, int b);

class MastercoinFfiException implements Exception {
  final String message;
  const MastercoinFfiException(this.message);

  @override
  String toString() => message;
}

/// Direct `dart:ffi` binding to `libmastercoin_mobile` (`rust/crates/mastercoin-mobile-ffi`).
///
/// Uses zero external `pub.dev` dependencies: input buffers are allocated via
/// Rust's `mastercoin_mobile_alloc_bytes` and volatile-zeroized on release via
/// `mastercoin_mobile_free_bytes`.
class MastercoinFfi {
  final DynamicLibrary _lib;

  late final _AllocDart _allocBytes;
  late final _FreeBytesDart _freeBytes;
  late final _FreeStrDart _freeString;

  late final _NoArgStrDart _version;
  late final _StrArgDart _walletCreate;
  late final _StrArgDart _walletUnlock;
  late final _HandleArgDart _walletLock;
  late final _HandleArgDart _walletStatus;
  late final _HandleU32U32Dart _walletSubaddress;
  late final _HandleStrDart _walletBackupMcw;
  late final _HandleStrDart _walletExportRecovery;
  late final _HandleArgDart _walletSync;
  late final _HandleStrDart _walletSendShielded;
  late final _HandleU32Dart _walletSendCover;
  late final _HandleStrDart _walletExportAuditKey;
  late final _StrArgDart _validateAddress;
  late final _StrArgDart _estimateSend;
  late final _StrArgDart _buildL1SimpleSend;
  late final _StrArgDart _auditQsbBundle;

  MastercoinFfi(this._lib) {
    _allocBytes =
        _lib.lookupFunction<_AllocNative, _AllocDart>('mastercoin_mobile_alloc_bytes');
    _freeBytes = _lib.lookupFunction<_FreeBytesNative, _FreeBytesDart>(
        'mastercoin_mobile_free_bytes');
    _freeString = _lib.lookupFunction<_FreeStrNative, _FreeStrDart>(
        'mastercoin_mobile_free_string');

    _version = _lib.lookupFunction<_NoArgStrNative, _NoArgStrDart>(
        'mastercoin_mobile_version');
    _walletCreate = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_wallet_create');
    _walletUnlock = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_wallet_unlock');
    _walletLock = _lib.lookupFunction<_HandleArgNative, _HandleArgDart>(
        'mastercoin_mobile_wallet_lock');
    _walletStatus = _lib.lookupFunction<_HandleArgNative, _HandleArgDart>(
        'mastercoin_mobile_wallet_status');
    _walletSubaddress =
        _lib.lookupFunction<_HandleU32U32Native, _HandleU32U32Dart>(
            'mastercoin_mobile_wallet_subaddress');
    _walletBackupMcw = _lib.lookupFunction<_HandleStrNative, _HandleStrDart>(
        'mastercoin_mobile_wallet_backup_mcw');
    _walletExportRecovery =
        _lib.lookupFunction<_HandleStrNative, _HandleStrDart>(
            'mastercoin_mobile_wallet_export_recovery');
    _walletSync = _lib.lookupFunction<_HandleArgNative, _HandleArgDart>(
        'mastercoin_mobile_wallet_sync');
    _walletSendShielded =
        _lib.lookupFunction<_HandleStrNative, _HandleStrDart>(
            'mastercoin_mobile_wallet_send_shielded');
    _walletSendCover = _lib.lookupFunction<_HandleU32Native, _HandleU32Dart>(
        'mastercoin_mobile_wallet_send_cover');
    _walletExportAuditKey =
        _lib.lookupFunction<_HandleStrNative, _HandleStrDart>(
            'mastercoin_mobile_wallet_export_audit_key');
    _validateAddress = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_validate_address');
    _estimateSend = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_estimate_send');
    _buildL1SimpleSend = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_build_l1_simple_send');
    _auditQsbBundle = _lib.lookupFunction<_StrArgNative, _StrArgDart>(
        'mastercoin_mobile_audit_qsb_bundle');
  }

  /// Opens `libmastercoin_mobile` for the current platform (iOS staticlib,
  /// Android/Linux `.so`, macOS `.dylib`, Windows `.dll`).
  factory MastercoinFfi.open({String? explicitPath}) {
    if (explicitPath != null && explicitPath.isNotEmpty) {
      return MastercoinFfi(DynamicLibrary.open(explicitPath));
    }
    final envPath = Platform.environment['MASTERCOIN_MOBILE_LIB'];
    if (envPath != null && envPath.isNotEmpty && File(envPath).existsSync()) {
      return MastercoinFfi(DynamicLibrary.open(envPath));
    }
    if (Platform.isIOS) {
      return MastercoinFfi(DynamicLibrary.process());
    }
    if (Platform.isAndroid) {
      return MastercoinFfi(DynamicLibrary.open('libmastercoin_mobile.so'));
    }
    final libName = Platform.isMacOS
        ? 'libmastercoin_mobile.dylib'
        : Platform.isWindows
            ? 'mastercoin_mobile.dll'
            : 'libmastercoin_mobile.so';

    for (final candidate in [
      libName,
      '../../rust/target/release/$libName',
      '../../rust/target/debug/$libName',
      'rust/target/release/$libName',
      'rust/target/debug/$libName',
    ]) {
      if (File(candidate).existsSync()) {
        return MastercoinFfi(DynamicLibrary.open(candidate));
      }
    }
    return MastercoinFfi(DynamicLibrary.open(libName));
  }

  Map<String, dynamic> _decodeResult(Pointer<Uint8> ptr) {
    if (ptr == nullptr) {
      throw const MastercoinFfiException('FFI returned null pointer');
    }
    try {
      var len = 0;
      while (ptr[len] != 0) {
        len++;
      }
      final bytes = ptr.asTypedList(len);
      final text = utf8.decode(bytes);
      final parsed = jsonDecode(text);
      if (parsed is! Map<String, dynamic>) {
        throw const MastercoinFfiException('FFI returned non-object JSON');
      }
      if (parsed['ok'] != true) {
        throw MastercoinFfiException(
          (parsed['error'] as String?) ?? 'unknown Mastercoin FFI error',
        );
      }
      return parsed;
    } finally {
      _freeString(ptr);
    }
  }

  Map<String, dynamic> _callWithStr(
    String input,
    Pointer<Uint8> Function(Pointer<Uint8>) fn,
  ) {
    final encoded = utf8.encode(input);
    final totalLen = encoded.length + 1;
    final ptr = _allocBytes(totalLen);
    if (ptr == nullptr) {
      throw const MastercoinFfiException('failed to allocate FFI input buffer');
    }
    try {
      final view = ptr.asTypedList(totalLen);
      view.setAll(0, encoded);
      view[encoded.length] = 0;
      return _decodeResult(fn(ptr));
    } finally {
      _freeBytes(ptr, totalLen);
    }
  }

  Map<String, dynamic> version() => _decodeResult(_version());

  CreatedWalletBundle createWallet({
    required String passphrase,
    String poolAddr = '127.0.0.1:18700',
    String socks5Proxy = '',
  }) {
    final res = _callWithStr(
      jsonEncode({
        'passphrase': passphrase,
        'pool_addr': poolAddr,
        'socks5_proxy': socks5Proxy,
      }),
      _walletCreate,
    );
    return CreatedWalletBundle(
      session: MobileWalletSessionInfo.fromJson(res),
      recoveryCode: (res['recovery_code'] as String?) ?? '',
      mcwBase64: (res['mcw_base64'] as String?) ?? '',
      mcwSha256: (res['mcw_sha256'] as String?) ?? '',
      mcwBytes: (res['mcw_bytes'] as num?)?.toInt() ?? 0,
    );
  }

  MobileWalletSessionInfo unlockFromMcw({
    required String mcwBase64,
    required String passphrase,
    String? poolAddr,
    String socks5Proxy = '',
  }) {
    final payload = <String, dynamic>{
      'mcw_base64': mcwBase64,
      'passphrase': passphrase,
      'socks5_proxy': socks5Proxy,
    };
    if (poolAddr != null && poolAddr.trim().isNotEmpty) {
      payload['pool_addr'] = poolAddr.trim();
    }
    final res = _callWithStr(jsonEncode(payload), _walletUnlock);
    return MobileWalletSessionInfo.fromJson(res);
  }

  MobileWalletSessionInfo unlockFromRecoveryCode({
    required String recoveryCode,
    String poolAddr = '127.0.0.1:18700',
    String socks5Proxy = '',
  }) {
    final res = _callWithStr(
      jsonEncode({
        'recovery_code': recoveryCode.trim(),
        'pool_addr': poolAddr,
        'socks5_proxy': socks5Proxy,
      }),
      _walletUnlock,
    );
    return MobileWalletSessionInfo.fromJson(res);
  }

  bool lockWallet(int handle) {
    final res = _decodeResult(_walletLock(handle));
    return (res['locked'] as bool?) ?? false;
  }

  MobileWalletSessionInfo walletStatus(int handle) =>
      MobileWalletSessionInfo.fromJson(_decodeResult(_walletStatus(handle)));

  SubaddressEntry deriveSubaddress(int handle, int account, int index) =>
      SubaddressEntry.fromJson(
          _decodeResult(_walletSubaddress(handle, account, index)));

  Map<String, dynamic> backupMcw(int handle, String passphrase) =>
      _callWithStr(
        jsonEncode({'passphrase': passphrase, 'confirm': true}),
        (ptr) => _walletBackupMcw(handle, ptr),
      );

  Map<String, dynamic> exportRecoveryCode(int handle) => _callWithStr(
        jsonEncode({'confirm_reveal_secret': true}),
        (ptr) => _walletExportRecovery(handle, ptr),
      );

  Map<String, dynamic> syncPool(int handle) =>
      _decodeResult(_walletSync(handle));

  Map<String, dynamic> sendShielded({
    required int handle,
    required String address,
    required int assetId,
    required int amount,
    String memo = '',
    bool batched = true,
  }) =>
      _callWithStr(
        jsonEncode({
          'address': address.trim(),
          'asset_id': assetId,
          'amount': amount,
          'memo': memo,
          'batched': batched,
        }),
        (ptr) => _walletSendShielded(handle, ptr),
      );

  Map<String, dynamic> sendCoverTraffic(int handle, int assetId) =>
      _decodeResult(_walletSendCover(handle, assetId));

  Map<String, dynamic> exportAuditKey(int handle) => _callWithStr(
        jsonEncode({'confirm': true}),
        (ptr) => _walletExportAuditKey(handle, ptr),
      );

  AddressClassification validateAddress(String address) =>
      AddressClassification.fromJson(_callWithStr(address, _validateAddress));

  SendEstimate estimateSend({
    required String rail,
    int feeRateSatVb = 5,
    bool requireQuantumSafe = false,
    bool sourceIsShielded = true,
  }) =>
      SendEstimate.fromJson(
        _callWithStr(
          jsonEncode({
            'rail': rail,
            'fee_rate_sat_vb': feeRateSatVb,
            'require_quantum_safe': requireQuantumSafe,
            'source_is_shielded': sourceIsShielded,
          }),
          _estimateSend,
        ),
      );

  Map<String, dynamic> buildL1SimpleSend(Map<String, dynamic> params) =>
      _callWithStr(jsonEncode(params), _buildL1SimpleSend);

  QsbAuditResult auditQsbBundle({
    required String bundleJson,
    String provider = 'morpheus',
  }) =>
      QsbAuditResult.fromJson(
        _callWithStr(
          jsonEncode({'bundle_json': bundleJson, 'provider': provider}),
          _auditQsbBundle,
        ),
      );
}
