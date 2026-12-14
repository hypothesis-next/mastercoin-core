class MobileWalletSessionInfo {
  final int handle;
  final String address;
  final String seedFingerprint;
  final String poolAddr;
  final String socks5Proxy;
  final Map<String, int> balances;
  final int ownedNoteCount;
  final int syncedNoteCount;

  const MobileWalletSessionInfo({
    required this.handle,
    required this.address,
    required this.seedFingerprint,
    required this.poolAddr,
    this.socks5Proxy = '',
    this.balances = const {},
    this.ownedNoteCount = 0,
    this.syncedNoteCount = 0,
  });

  factory MobileWalletSessionInfo.fromJson(Map<String, dynamic> j) {
    final rawBals = j['balances'];
    final parsedBals = <String, int>{};
    if (rawBals is Map) {
      rawBals.forEach((k, v) {
        if (v is int) {
          parsedBals[k.toString()] = v;
        } else if (v is num) {
          parsedBals[k.toString()] = v.toInt();
        }
      });
    }
    return MobileWalletSessionInfo(
      handle: (j['handle'] as num?)?.toInt() ?? 0,
      address: (j['address'] as String?) ?? '',
      seedFingerprint: (j['seed_fingerprint'] as String?) ?? '',
      poolAddr: (j['pool_addr'] as String?) ?? '127.0.0.1:18700',
      socks5Proxy: (j['socks5_proxy'] as String?) ?? '',
      balances: parsedBals,
      ownedNoteCount: (j['owned_note_count'] as num?)?.toInt() ?? 0,
      syncedNoteCount: (j['synced_note_count'] as num?)?.toInt() ?? 0,
    );
  }
}

class CreatedWalletBundle {
  final MobileWalletSessionInfo session;
  final String recoveryCode;
  final String mcwBase64;
  final String mcwSha256;
  final int mcwBytes;

  const CreatedWalletBundle({
    required this.session,
    required this.recoveryCode,
    required this.mcwBase64,
    required this.mcwSha256,
    required this.mcwBytes,
  });
}

class SubaddressEntry {
  final int account;
  final int index;
  final String address;
  final String spendPk;
  final String viewPk;

  const SubaddressEntry({
    required this.account,
    required this.index,
    required this.address,
    required this.spendPk,
    required this.viewPk,
  });

  factory SubaddressEntry.fromJson(Map<String, dynamic> j) => SubaddressEntry(
        account: (j['account'] as num?)?.toInt() ?? 0,
        index: (j['index'] as num?)?.toInt() ?? 0,
        address: (j['address'] as String?) ?? '',
        spendPk: (j['spend_pk'] as String?) ?? '',
        viewPk: (j['view_pk'] as String?) ?? '',
      );
}

class AddressClassification {
  final bool valid;
  final String kind;
  final String recommendedRail;
  final bool isPrivate;
  final bool isQuantumSafe;
  final String label;
  final String? error;

  const AddressClassification({
    required this.valid,
    required this.kind,
    this.recommendedRail = 'shielded_pq',
    this.isPrivate = false,
    this.isQuantumSafe = false,
    this.label = '',
    this.error,
  });

  factory AddressClassification.fromJson(Map<String, dynamic> j) =>
      AddressClassification(
        valid: (j['valid'] as bool?) ?? false,
        kind: (j['kind'] as String?) ?? 'invalid',
        recommendedRail: (j['recommended_rail'] as String?) ?? 'shielded_pq',
        isPrivate: (j['private'] as bool?) ?? false,
        isQuantumSafe: (j['quantum_safe'] as bool?) ?? false,
        label: (j['label'] as String?) ?? '',
        error: j['error'] as String?,
      );
}

class SendEstimate {
  final String rail;
  final String privacyLevel;
  final bool quantumSafe;
  final int vsizeVb;
  final int estimatedFeeSats;
  final int dustSats;
  final bool blockedByQuantumGuard;
  final bool privacyDowngradeWarning;
  final String gpuNote;
  final String summary;

  const SendEstimate({
    required this.rail,
    required this.privacyLevel,
    required this.quantumSafe,
    required this.vsizeVb,
    required this.estimatedFeeSats,
    required this.dustSats,
    required this.blockedByQuantumGuard,
    required this.privacyDowngradeWarning,
    required this.gpuNote,
    required this.summary,
  });

  factory SendEstimate.fromJson(Map<String, dynamic> j) => SendEstimate(
        rail: (j['rail'] as String?) ?? 'shielded_pq',
        privacyLevel: (j['privacy_level'] as String?) ?? '',
        quantumSafe: (j['quantum_safe'] as bool?) ?? false,
        vsizeVb: (j['vsize_vb'] as num?)?.toInt() ?? 0,
        estimatedFeeSats: (j['estimated_fee_sats'] as num?)?.toInt() ?? 0,
        dustSats: (j['dust_sats'] as num?)?.toInt() ?? 0,
        blockedByQuantumGuard: (j['blocked_by_quantum_guard'] as bool?) ?? false,
        privacyDowngradeWarning:
            (j['privacy_downgrade_warning'] as bool?) ?? false,
        gpuNote: (j['gpu_note'] as String?) ?? '',
        summary: (j['summary'] as String?) ?? '',
      );
}

class QsbAuditResult {
  final bool safePublicOnly;
  final String provider;
  final String providerLabel;
  final String estimatedCost;
  final String gpuCommand;
  final String note;

  const QsbAuditResult({
    required this.safePublicOnly,
    required this.provider,
    required this.providerLabel,
    required this.estimatedCost,
    required this.gpuCommand,
    required this.note,
  });

  factory QsbAuditResult.fromJson(Map<String, dynamic> j) => QsbAuditResult(
        safePublicOnly: (j['safe_public_only'] as bool?) ?? false,
        provider: (j['provider'] as String?) ?? '',
        providerLabel: (j['provider_label'] as String?) ?? '',
        estimatedCost: (j['estimated_cost'] as String?) ?? '',
        gpuCommand: (j['gpu_command'] as String?) ?? '',
        note: (j['note'] as String?) ?? '',
      );
}

class ContactEntry {
  final String id;
  final String name;
  final String shieldedAddress;
  final String qsbAddress;
  final String l1Address;

  const ContactEntry({
    required this.id,
    required this.name,
    this.shieldedAddress = '',
    this.qsbAddress = '',
    this.l1Address = '',
  });

  Map<String, dynamic> toJson() => {
        'id': id,
        'name': name,
        'shielded_address': shieldedAddress,
        'qsb_address': qsbAddress,
        'l1_address': l1Address,
      };

  factory ContactEntry.fromJson(Map<String, dynamic> j) => ContactEntry(
        id: (j['id'] as String?) ?? '',
        name: (j['name'] as String?) ?? '',
        shieldedAddress: (j['shielded_address'] as String?) ?? '',
        qsbAddress: (j['qsb_address'] as String?) ?? '',
        l1Address: (j['l1_address'] as String?) ?? '',
      );
}
