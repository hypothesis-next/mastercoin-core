import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../models/wallet_models.dart';
import '../state/wallet_controller.dart';
import '../theme/mastercoin_theme.dart';

class HomeShell extends StatefulWidget {
  final WalletController controller;
  const HomeShell({super.key, required this.controller});

  @override
  State<HomeShell> createState() => _HomeShellState();
}

class _HomeShellState extends State<HomeShell> {
  int _tab = 0;

  // Send Studio controllers
  final _sendDestCtrl = TextEditingController();
  final _sendAssetCtrl = TextEditingController(text: '1');
  final _sendAmountCtrl = TextEditingController(text: '100000000');
  final _sendMemoCtrl = TextEditingController();
  String _selectedRail = 'shielded_pq';
  bool _requireQuantumSafe = true;
  bool _batchedEpoch = true;
  AddressClassification? _destClassification;

  // QSB Cloud-GPU Delegate controllers
  final _qsbBundleCtrl = TextEditingController();
  String _qsbProvider = 'morpheus';
  QsbAuditResult? _qsbAudit;

  // Contacts controllers
  final _ctNameCtrl = TextEditingController();
  final _ctShieldedCtrl = TextEditingController();
  final _ctQsbCtrl = TextEditingController();
  final _ctL1Ctrl = TextEditingController();

  // Backup controllers
  final _bakPassCtrl = TextEditingController();
  String? _backupOutput;

  @override
  void dispose() {
    _sendDestCtrl.dispose();
    _sendAssetCtrl.dispose();
    _sendAmountCtrl.dispose();
    _sendMemoCtrl.dispose();
    _qsbBundleCtrl.dispose();
    _ctNameCtrl.dispose();
    _ctShieldedCtrl.dispose();
    _ctQsbCtrl.dispose();
    _ctL1Ctrl.dispose();
    _bakPassCtrl.dispose();
    super.dispose();
  }

  void _copy(String text, String label) {
    Clipboard.setData(ClipboardData(text: text));
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text('Copied $label to clipboard.')),
    );
  }

  void _onDestChanged(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) {
      setState(() => _destClassification = null);
      return;
    }
    final cls = widget.controller.classifyAddress(trimmed);
    setState(() {
      _destClassification = cls;
      if (cls.valid && cls.recommendedRail.isNotEmpty) {
        _selectedRail = cls.recommendedRail;
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    final sess = ctrl.session!;
    final estimate = ctrl.estimateSend(
      rail: _selectedRail,
      requireQuantumSafe: _requireQuantumSafe,
      sourceIsShielded: true,
    );

    final pages = [
      _buildVaultTab(ctrl, sess),
      _buildReceiveTab(ctrl, sess),
      _buildSendStudioTab(ctrl, estimate),
      _buildQsbGpuTab(ctrl),
      _buildSecurityAndContactsTab(ctrl, sess),
    ];

    return Scaffold(
      appBar: AppBar(
        title: const Text('Mastercoin Mobile'),
        actions: [
          IconButton(
            tooltip: 'Toggle Theme',
            icon: Icon(ctrl.darkMode ? Icons.light_mode : Icons.dark_mode),
            onPressed: ctrl.toggleTheme,
          ),
          IconButton(
            key: const Key('btn-lock-vault'),
            tooltip: 'Lock Vault & Zeroize Keys',
            icon: const Icon(Icons.lock),
            onPressed: ctrl.lockVault,
          ),
        ],
      ),
      body: Column(
        children: [
          if (ctrl.lastError != null)
            MaterialBanner(
              backgroundColor:
                  MastercoinColors.dangerRed.withValues(alpha: 0.16),
              content: Text(ctrl.lastError!),
              actions: [
                TextButton(
                  onPressed: ctrl.clearMessages,
                  child: const Text('Dismiss'),
                ),
              ],
            )
          else if (ctrl.lastNotice != null)
            MaterialBanner(
              backgroundColor:
                  MastercoinColors.shieldedEmerald.withValues(alpha: 0.16),
              content: Text(ctrl.lastNotice!),
              actions: [
                TextButton(
                  onPressed: ctrl.clearMessages,
                  child: const Text('OK'),
                ),
              ],
            ),
          Expanded(child: pages[_tab]),
        ],
      ),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _tab,
        onDestinationSelected: (idx) => setState(() => _tab = idx),
        destinations: const [
          NavigationDestination(
              icon: Icon(Icons.account_balance_wallet), label: 'Vault'),
          NavigationDestination(icon: Icon(Icons.qr_code_2), label: 'Receive'),
          NavigationDestination(icon: Icon(Icons.send), label: 'Send'),
          NavigationDestination(icon: Icon(Icons.memory), label: 'QSB GPU'),
          NavigationDestination(icon: Icon(Icons.security), label: 'Security'),
        ],
      ),
    );
  }

  Widget _buildVaultTab(WalletController ctrl, MobileWalletSessionInfo sess) {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Container(
          padding: const EdgeInsets.all(18),
          decoration: BoxDecoration(
            gradient: const LinearGradient(
              colors: [MastercoinColors.primaryBlue, MastercoinColors.deepBlue],
            ),
            borderRadius: BorderRadius.circular(16),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  const Text(
                    'SHIELDED HYBRID-PQ VAULT',
                    style: TextStyle(
                      color: Colors.white70,
                      fontSize: 12,
                      letterSpacing: 1.2,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  Container(
                    padding:
                        const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                    decoration: BoxDecoration(
                      color: MastercoinColors.shieldedEmerald,
                      borderRadius: BorderRadius.circular(20),
                    ),
                    child: const Text(
                      'MCW1 Encrypted',
                      style: TextStyle(
                        color: Colors.white,
                        fontSize: 11,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              Text(
                'Seed Fingerprint: ${sess.seedFingerprint}',
                style: const TextStyle(
                  color: Colors.white,
                  fontFamily: 'monospace',
                  fontSize: 15,
                  fontWeight: FontWeight.bold,
                ),
              ),
              const SizedBox(height: 4),
              Text(
                'Pool: ${sess.poolAddr} · Notes: ${sess.ownedNoteCount} · Synced: ${sess.syncedNoteCount}',
                style: const TextStyle(color: Colors.white70, fontSize: 12),
              ),
              const SizedBox(height: 14),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  FilledButton.icon(
                    onPressed: ctrl.syncPool,
                    icon: const Icon(Icons.sync),
                    label: const Text('Sync Pool'),
                  ),
                  OutlinedButton.icon(
                    style: OutlinedButton.styleFrom(
                      foregroundColor: Colors.white,
                      side: const BorderSide(color: Colors.white54),
                    ),
                    onPressed: () => setState(() => _tab = 1),
                    icon: const Icon(Icons.qr_code),
                    label: const Text('Receive msc1…'),
                  ),
                  OutlinedButton.icon(
                    style: OutlinedButton.styleFrom(
                      foregroundColor: Colors.white,
                      side: const BorderSide(color: Colors.white54),
                    ),
                    onPressed: () => setState(() => _tab = 2),
                    icon: const Icon(Icons.send),
                    label: const Text('Send'),
                  ),
                ],
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Shielded Balances (0 vB L1)',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 8),
                if (sess.balances.isEmpty)
                  const Text(
                    'No shielded notes yet. Tap Receive to share your universal msc1... address or Sync Pool.',
                  )
                else
                  ...sess.balances.entries.map(
                    (e) => ListTile(
                      contentPadding: EdgeInsets.zero,
                      title: Text(e.key == '0'
                          ? 'Native BTC / sBTC (Asset #0)'
                          : e.key == '1'
                              ? 'Mastercoin MSC (Asset #1)'
                              : 'Property #${e.key}'),
                      trailing: Text(
                        '${e.value} base units',
                        style: const TextStyle(fontFamily: 'monospace'),
                      ),
                    ),
                  ),
                const Divider(),
                Align(
                  alignment: Alignment.centerLeft,
                  child: OutlinedButton.icon(
                    onPressed: () => ctrl.sendCoverTraffic(1),
                    icon: const Icon(Icons.shuffle),
                    label: const Text('Queue Uniform 2-Output Cover Traffic'),
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildReceiveTab(WalletController ctrl, MobileWalletSessionInfo sess) {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Universal Shielded Address (msc1...)',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 6),
                const Text(
                  '100% interoperable with Mastercoin Desktop, Mastercoin-Qt, and CLI. '
                  'Hybrid ML-KEM-768 + X25519 post-quantum encrypted (zero JSON).',
                ),
                const SizedBox(height: 10),
                Container(
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: Colors.black26,
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: SelectableText(
                    sess.address.length > 120
                        ? '${sess.address.substring(0, 64)}…${sess.address.substring(sess.address.length - 32)} (${sess.address.length} chars)'
                        : sess.address,
                    key: const Key('primary-msc1-address'),
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                  ),
                ),
                const SizedBox(height: 10),
                FilledButton.icon(
                  onPressed: () =>
                      _copy(sess.address, 'universal msc1... address'),
                  icon: const Icon(Icons.copy),
                  label: const Text('Copy Universal msc1... Address'),
                ),
              ],
            ),
          ),
        ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Unlinkable PQ Subaddresses (msc1... v2)',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 6),
                const Text(
                  'Hand out a fresh Monero-style PQ subaddress per invoice or person — '
                  'off-chain unlinkable with O(1) scanning from your single seed.',
                ),
                const SizedBox(height: 10),
                FilledButton.icon(
                  key: const Key('btn-derive-subaddress'),
                  onPressed: () => ctrl.generateNextSubaddress(),
                  icon: const Icon(Icons.add_circle_outline),
                  label: const Text('Generate Fresh PQ Subaddress'),
                ),
                const SizedBox(height: 10),
                ...ctrl.subaddresses.map(
                  (sub) => ListTile(
                    contentPadding: EdgeInsets.zero,
                    title: Text('Account #${sub.account} / Index #${sub.index}'),
                    subtitle: Text(
                      '${sub.address.substring(0, 28)}…${sub.address.substring(sub.address.length - 16)}',
                      style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                    ),
                    trailing: IconButton(
                      icon: const Icon(Icons.copy),
                      onPressed: () => _copy(
                        sub.address,
                        'subaddress #${sub.account}/${sub.index}',
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildSendStudioTab(WalletController ctrl, SendEstimate est) {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Unified Send Studio',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 8),
                if (ctrl.contacts.isNotEmpty) ...[
                  DropdownButtonFormField<ContactEntry>(
                    decoration: const InputDecoration(
                      labelText: 'Pick a Contact (Auto-fills Address)',
                    ),
                    items: ctrl.contacts
                        .map((c) => DropdownMenuItem(
                              value: c,
                              child: Text(c.name),
                            ))
                        .toList(),
                    onChanged: (c) {
                      if (c == null) return;
                      final chosen = c.shieldedAddress.isNotEmpty
                          ? c.shieldedAddress
                          : c.qsbAddress.isNotEmpty
                              ? c.qsbAddress
                              : c.l1Address;
                      _sendDestCtrl.text = chosen;
                      _onDestChanged(chosen);
                    },
                  ),
                  const SizedBox(height: 10),
                ],
                TextField(
                  key: const Key('send-dest-input'),
                  controller: _sendDestCtrl,
                  onChanged: _onDestChanged,
                  maxLines: 2,
                  decoration: const InputDecoration(
                    labelText: 'Recipient (msc1…, qsbt1…, or tb1q…/bc1…)',
                    hintText: 'Auto-detects rail & quantum safety',
                  ),
                ),
                if (_destClassification != null) ...[
                  const SizedBox(height: 8),
                  Chip(
                    avatar: Icon(
                      _destClassification!.valid
                          ? Icons.verified
                          : Icons.error_outline,
                      size: 18,
                    ),
                    label: Text(
                      _destClassification!.valid
                          ? _destClassification!.label
                          : (_destClassification!.error ?? 'Invalid address'),
                    ),
                  ),
                ],
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    for (final pair in const [
                      ('shielded_pq', 'Shielded PQ'),
                      ('qsb_l1', 'QSB L1'),
                      ('gasless_sponsor', 'Gasless'),
                      ('public_l1', 'Public L1'),
                    ])
                      ChoiceChip(
                        label: Text(pair.$2),
                        selected: _selectedRail == pair.$1,
                        onSelected: (_) =>
                            setState(() => _selectedRail = pair.$1),
                      ),
                  ],
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _sendAssetCtrl,
                        keyboardType: TextInputType.number,
                        decoration:
                            const InputDecoration(labelText: 'Asset ID (0=BTC, 1=MSC)'),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: TextField(
                        controller: _sendAmountCtrl,
                        keyboardType: TextInputType.number,
                        decoration: const InputDecoration(
                            labelText: 'Amount (base units)'),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: _sendMemoCtrl,
                  decoration: const InputDecoration(
                    labelText: 'Encrypted Memo (off-chain for Shielded PQ)',
                  ),
                ),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: const Text('Require Quantum-Safe Rail'),
                  subtitle:
                      const Text('Blocks classical ECDSA transfers automatically'),
                  value: _requireQuantumSafe,
                  onChanged: (v) => setState(() => _requireQuantumSafe = v),
                ),
                if (_selectedRail == 'shielded_pq')
                  SwitchListTile(
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Shuffled Epoch Batching (Default)'),
                    subtitle: const Text('Hides submission timing'),
                    value: _batchedEpoch,
                    onChanged: (v) => setState(() => _batchedEpoch = v),
                  ),
              ],
            ),
          ),
        ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Live Pre-Send Security & Cost Receipt',
                  style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 8),
                Text('Privacy: ${est.privacyLevel}'),
                Text(
                    'Quantum Safe: ${est.quantumSafe ? "YES (Post-Quantum)" : "NO (Classical ECDSA)"}'),
                Text(
                    'L1 Size & Fee: ${est.vsizeVb} vB · ${est.estimatedFeeSats} sat (+ ${est.dustSats} sat dust)'),
                Text('GPU / Compute: ${est.gpuNote}'),
                if (est.privacyDowngradeWarning) ...[
                  const SizedBox(height: 8),
                  const Text(
                    'WARNING: Moving from Shielded PQ to a Public L1 rail reveals amounts & addresses on-chain.',
                    style: TextStyle(
                      color: MastercoinColors.warningAmber,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                ],
                if (est.blockedByQuantumGuard) ...[
                  const SizedBox(height: 8),
                  const Text(
                    'BLOCKED: Require Quantum-Safe is ON — switch to Shielded PQ or QSB L1.',
                    style: TextStyle(
                      color: MastercoinColors.dangerRed,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                ],
                const SizedBox(height: 12),
                FilledButton.icon(
                  onPressed: est.blockedByQuantumGuard
                      ? null
                      : () {
                          if (_selectedRail == 'shielded_pq') {
                            ctrl.sendShielded(
                              address: _sendDestCtrl.text.trim(),
                              assetId: int.tryParse(_sendAssetCtrl.text) ?? 1,
                              amount: int.tryParse(_sendAmountCtrl.text) ?? 0,
                              memo: _sendMemoCtrl.text,
                              batched: _batchedEpoch,
                            );
                          } else if (_selectedRail == 'qsb_l1') {
                            setState(() => _tab = 3);
                          } else {
                            ScaffoldMessenger.of(context).showSnackBar(
                              const SnackBar(
                                content: Text(
                                  'L1 / Gasless tx signing ready via mastercoin_mobile_build_l1_simple_send once proxy UTXOs are synced.',
                                ),
                              ),
                            );
                          }
                        },
                  icon: const Icon(Icons.bolt),
                  label: Text(_selectedRail == 'shielded_pq'
                      ? 'Prove & Send Privately (0 vB L1)'
                      : _selectedRail == 'qsb_l1'
                          ? 'Open QSB Cloud-GPU Delegate'
                          : 'Prepare L1 / Gasless Send'),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildQsbGpuTab(WalletController ctrl) {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'QSB Cloud-GPU Delegate (Zero Secrets Leave Phone)',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 6),
                const Text(
                  'Phones never burn battery grinding 6.1×10¹³ hashes. Paste a public-only '
                  'exportqsbgrind JSON bundle to audit for zero secrets and generate a cloud-GPU job.',
                ),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  children: [
                    for (final p in const [
                      ('morpheus', 'Morpheus'),
                      ('runpod', 'RunPod'),
                      ('colab', 'Colab'),
                      ('local_gpu', 'Local GPU'),
                    ])
                      ChoiceChip(
                        label: Text(p.$2),
                        selected: _qsbProvider == p.$1,
                        onSelected: (_) => setState(() => _qsbProvider = p.$1),
                      ),
                  ],
                ),
                const SizedBox(height: 10),
                TextField(
                  key: const Key('qsb-bundle-input'),
                  controller: _qsbBundleCtrl,
                  maxLines: 5,
                  decoration: const InputDecoration(
                    labelText: 'Public-Only grind_bundle.json',
                    hintText:
                        '{"funding_txid":"...","dest_address":"tb1q...","pin_sig":"...","sig_r1":"...","sig_r2":"...","contains_preimages":false}',
                  ),
                ),
                const SizedBox(height: 10),
                FilledButton.icon(
                  key: const Key('btn-audit-qsb'),
                  onPressed: () {
                    final res = ctrl.auditQsbBundle(
                        _qsbBundleCtrl.text, _qsbProvider);
                    setState(() => _qsbAudit = res);
                  },
                  icon: const Icon(Icons.verified_user),
                  label: const Text('Audit Bundle (Verify Zero Secrets)'),
                ),
                if (_qsbAudit != null) ...[
                  const SizedBox(height: 12),
                  Container(
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: MastercoinColors.shieldedEmerald
                          .withValues(alpha: 0.14),
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          'SAFE PUBLIC-ONLY · ${_qsbAudit!.providerLabel}',
                          style: const TextStyle(fontWeight: FontWeight.bold),
                        ),
                        Text('Estimate: ${_qsbAudit!.estimatedCost}'),
                        const SizedBox(height: 6),
                        SelectableText(
                          _qsbAudit!.gpuCommand,
                          style: const TextStyle(
                              fontFamily: 'monospace', fontSize: 12),
                        ),
                        const SizedBox(height: 6),
                        Text(_qsbAudit!.note, style: const TextStyle(fontSize: 12)),
                      ],
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildSecurityAndContactsTab(
      WalletController ctrl, MobileWalletSessionInfo sess) {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Encrypted Backup & Recovery',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 6),
                Text(
                    'Active Vault Fingerprint: ${sess.seedFingerprint} (sealed in MCW1).'),
                const SizedBox(height: 10),
                TextField(
                  controller: _bakPassCtrl,
                  obscureText: true,
                  decoration: const InputDecoration(
                    labelText: 'Backup Passphrase (min 8 chars)',
                  ),
                ),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    FilledButton.icon(
                      onPressed: () {
                        final res =
                            ctrl.exportEncryptedBackup(_bakPassCtrl.text);
                        _bakPassCtrl.clear();
                        if (res != null) {
                          setState(() {
                            _backupOutput =
                                'MCW1 Backup (${res['bytes']} B)\nSHA-256: ${res['sha256']}\nBase64:\n${res['mcw_base64']}';
                          });
                        }
                      },
                      icon: const Icon(Icons.download),
                      label: const Text('Export Encrypted MCW1'),
                    ),
                    OutlinedButton.icon(
                      onPressed: () {
                        final res = ctrl.revealRecoveryCode();
                        if (res != null) {
                          setState(() {
                            _backupOutput =
                                'KEEP OFFLINE — Checksummed Recovery Code:\n${res['recovery_code']}\nFingerprint: ${res['seed_fingerprint']}';
                          });
                        }
                      },
                      icon: const Icon(Icons.key),
                      label: const Text('Reveal mscseed1…'),
                    ),
                    OutlinedButton.icon(
                      onPressed: () {
                        final res = ctrl.exportAuditKey();
                        if (res != null) {
                          setState(() {
                            _backupOutput =
                                'Read-Only Auditor View Key (Cannot Spend):\nspend_pk: ${res['spend_pk']}\nx25519_sk: ${res['x25519_sk']}';
                          });
                        }
                      },
                      icon: const Icon(Icons.visibility),
                      label: const Text('Auditor View Key'),
                    ),
                  ],
                ),
                if (_backupOutput != null) ...[
                  const SizedBox(height: 10),
                  SelectableText(
                    _backupOutput!,
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                  ),
                  TextButton(
                    onPressed: () => setState(() => _backupOutput = null),
                    child: const Text('Clear Secret Display'),
                  ),
                ],
              ],
            ),
          ),
        ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Unified Contacts (L1 + Shielded msc1… + QSB)',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _ctNameCtrl,
                  decoration: const InputDecoration(labelText: 'Contact Name'),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _ctShieldedCtrl,
                  decoration:
                      const InputDecoration(labelText: 'Shielded msc1... Address'),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _ctQsbCtrl,
                  decoration: const InputDecoration(
                      labelText: 'QSB Payment Code (qsbt1... / qsb1...)'),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _ctL1Ctrl,
                  decoration: const InputDecoration(
                      labelText: 'Public L1 Address (tb1q... / bc1...)'),
                ),
                const SizedBox(height: 10),
                FilledButton.icon(
                  onPressed: () async {
                    final name = _ctNameCtrl.text.trim();
                    if (name.isEmpty) return;
                    await ctrl.addContact(ContactEntry(
                      id: DateTime.now().microsecondsSinceEpoch.toString(),
                      name: name,
                      shieldedAddress: _ctShieldedCtrl.text.trim(),
                      qsbAddress: _ctQsbCtrl.text.trim(),
                      l1Address: _ctL1Ctrl.text.trim(),
                    ));
                    _ctNameCtrl.clear();
                    _ctShieldedCtrl.clear();
                    _ctQsbCtrl.clear();
                    _ctL1Ctrl.clear();
                  },
                  icon: const Icon(Icons.person_add),
                  label: const Text('Save Unified Contact'),
                ),
                const SizedBox(height: 8),
                ...ctrl.contacts.map(
                  (c) => ListTile(
                    contentPadding: EdgeInsets.zero,
                    title: Text(c.name),
                    subtitle: Text([
                      if (c.shieldedAddress.isNotEmpty) 'PQ msc1…',
                      if (c.qsbAddress.isNotEmpty) 'QSB',
                      if (c.l1Address.isNotEmpty) 'L1',
                    ].join(' · ')),
                    trailing: IconButton(
                      icon: const Icon(Icons.delete_outline),
                      onPressed: () => ctrl.deleteContact(c.id),
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}
