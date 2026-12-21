//! `mastercoin-dlc` — Zero-dependency CLI for Mode A1 L2 Conditional Contracts (DLCs)
//! and `t`-of-`n` Schnorr Oracle Quorums with automatic equivocation key extraction.
//!
//! Normative specification: `doc/mastercoin/L2-CONDITIONAL-CONTRACTS.md`
//! (§2, §3.1–§3.3, §5; zero L1 consensus changes).

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{compiler_fence, Ordering};

use mastercoin_escrow::privacy::fill_os_random;
use mastercoin_escrow::{
    build_single_party_refund_tx, build_split_payout_cets, build_winner_take_all_cet,
    decode_adaptor_sig, encode_adaptor_sig, extract_equivocated_oracle_key,
    finalize_dlc_input_regular, finalize_dlc_input_with_oracle_scalar, sign_dlc_input_adaptor,
    sign_dlc_input_regular, verify_dlc_input_adaptor, DlcFundingOutpoint, DlcFundingScript,
    OracleAnnouncement, OracleAttestation, OracleQuorum, MAX_DLC_JSON_BYTES,
};
use mastercoin_tx::crypto::{secp_point_from_scalar, SecretKey};
use mastercoin_wire::single_use::{NoncePoint33, SingleUseStore};
use mastercoin_wire::address::{Address, Network};
use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction, MAX_MONEY_SATS};

const MAX_SECRET_FILE_BYTES: usize = 4096;

struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    fn new(v: Vec<u8>) -> Self {
        Self(v)
    }
    fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

struct ZeroizingScalar([u8; 32]);

impl ZeroizingScalar {
    fn new(b: [u8; 32]) -> Self {
        Self(b)
    }
    fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for ZeroizingScalar {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

struct ZeroizingString(String);

impl ZeroizingString {
    fn new(s: String) -> Self {
        Self(s)
    }
    fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        // SAFETY: zeroize the underlying UTF-8 bytes right before the String is dropped.
        unsafe { zeroize_slice(self.0.as_bytes_mut()) };
    }
}

fn zeroize_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return;
    }
    let cmd = args[0].as_str();
    let rest = &args[1..];
    let res = match cmd {
        "keygen" => cmd_keygen(rest),
        "oracle-announce" => cmd_oracle_announce(rest),
        "oracle-attest" => cmd_oracle_attest(rest),
        "oracle-verify" => cmd_oracle_verify(rest),
        "oracle-quorum-point" => cmd_oracle_quorum_point(rest),
        "oracle-quorum-combine" => cmd_oracle_quorum_combine(rest),
        "oracle-extract-equivocation" => cmd_oracle_extract_equivocation(rest),
        "funding-script" => cmd_funding_script(rest),
        "refund-build" => cmd_refund_build(rest),
        "cet-wta-build" => cmd_cet_wta_build(rest),
        "cet-split-build" => cmd_cet_split_build(rest),
        "sign-regular" => cmd_sign_regular(rest),
        "finalize-regular" => cmd_finalize_regular(rest),
        "sign-adaptor" => cmd_sign_adaptor(rest),
        "verify-adaptor" => cmd_verify_adaptor(rest),
        "finalize-adaptor" => cmd_finalize_adaptor(rest),
        _ => Err(format!("unknown subcommand '{}' (run --help)", cmd)),
    };
    if let Err(e) = res {
        eprintln!("error: {}", e);
        std::process::exit(1);
    }
}

fn print_usage() {
    println!(
        "mastercoin-dlc — Mode A1 L2 Conditional Contracts (DLCs) & Schnorr Oracle Quorums\n\
         \n\
         SUBCOMMANDS:\n\
         \x20 keygen [--network mainnet|testnet|regtest]\n\
         \x20 oracle-announce (--wif <wif> | --wif-file <path>)\n\
         \x20                 (--nonce-hex <64hex> | --nonce-file <path> | --nonce-out <path>)\n\
         \x20                 [--nonce-registry <path>] [--create-nonce-registry] --event-id <str> --outcomes <o1,o2,...> --maturity-height <u32>\n\
         \x20 oracle-attest (--wif <wif> | --wif-file <path>)\n\
         \x20               (--nonce-hex <64hex> | --nonce-file <path>) [--nonce-registry <path>] [--create-nonce-registry]\n\
         \x20               --announcement-file <path> --outcome <str>\n\
         \x20 oracle-verify --announcement-file <path> --attestation-file <path>\n\
         \x20 oracle-quorum-point --threshold <t> --announcements <f1,f2,...>\n\
         \x20                     --indices <i1,i2,...> --outcome <str>\n\
         \x20 oracle-quorum-combine --threshold <t> --announcements <f1,f2,...>\n\
         \x20                       --attestations <a1,a2,...>\n\
         \x20 oracle-extract-equivocation --announcement-file <path>\n\
         \x20                             --att1-file <path> --att2-file <path>\n\
         \x20 funding-script --pk-a <66hex> --pk-b <66hex> [--network mainnet|testnet|regtest]\n\
         \x20 refund-build --pk-a <66hex> --pk-b <66hex> --network <net> --property-id <u32>\n\
         \x20              --amount <u64> --utxo <txid:vout> --utxo-sats <u64>\n\
         \x20              --refund-address <addr> --locktime <u32> --fee-sats <u64>\n\
         \x20 cet-wta-build --pk-a <66hex> --pk-b <66hex> --network <net> --property-id <u32>\n\
         \x20               --amount <u64> --utxo-a <txid:vout> --sats-a <u64>\n\
         \x20               --utxo-b <txid:vout> --sats-b <u64>\n\
         \x20               --winner-address <addr> --fee-sats <u64>\n\
         \x20 cet-split-build --pk-a <66hex> --pk-b <66hex> --network <net> --property-id <u32>\n\
         \x20                 --payout-a <u64> --payout-b <u64>\n\
         \x20                 --utxo-a <txid:vout> --sats-a <u64>\n\
         \x20                 --utxo-b <txid:vout> --sats-b <u64>\n\
         \x20                 --addr-a <addr> --addr-b <addr>\n\
         \x20                 --leg1-fee-sats <u64> --leg2-fee-sats <u64>\n\
         \x20 sign-regular --tx-hex <hex> --input-index <usize> --amount-sats <u64>\n\
         \x20              --pk-a <66hex> --pk-b <66hex> --network <net>\n\
         \x20              (--wif <wif> | --wif-file <path>)\n\
         \x20 finalize-regular --tx-hex <hex> --input-index <usize> --amount-sats <u64>\n\
         \x20                  --pk-a <66hex> --pk-b <66hex> --network <net>\n\
         \x20                  --sig-pk-1 <66hex> --sig-1 <hex>\n\
         \x20                  --sig-pk-2 <66hex> --sig-2 <hex>\n\
         \x20 sign-adaptor --tx-hex <hex> --input-index <usize> --amount-sats <u64>\n\
         \x20              --pk-a <66hex> --pk-b <66hex> --network <net>\n\
         \x20              (--wif <wif> | --wif-file <path>) --adaptor-point <66hex>\n\
         \x20 verify-adaptor --tx-hex <hex> --input-index <usize> --amount-sats <u64>\n\
         \x20                --pk-a <66hex> --pk-b <66hex> --network <net>\n\
         \x20                --peer-pubkey <66hex> --adaptor-point <66hex> --adaptor-sig <324hex>\n\
         \x20 finalize-adaptor --tx-hex <hex> --input-index <usize> --amount-sats <u64>\n\
         \x20                  --pk-a <66hex> --pk-b <66hex> --network <net>\n\
         \x20                  (--wif <wif> | --wif-file <path>) --peer-pubkey <66hex>\n\
         \x20                  --peer-adaptor-sig <324hex> --adaptor-point <66hex>\n\
         \x20                  --oracle-scalar <64hex>"
    );
}

fn parse_flags(args: &[String], allowed: &[&str]) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    let mut i = 0usize;
    while i < args.len() {
        let key = args[i].as_str();
        if !key.starts_with("--") {
            return Err(format!("unexpected positional argument '{}'", key));
        }
        if !allowed.contains(&key) {
            return Err(format!("unknown option '{}'", key));
        }
        if i + 1 >= args.len() {
            return Err(format!("option '{}' requires a value", key));
        }
        if map.contains_key(key) {
            return Err(format!("duplicate option '{}'", key));
        }
        map.insert(key.to_string(), args[i + 1].clone());
        i += 2;
    }
    Ok(map)
}

fn req<'a>(flags: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str, String> {
    flags
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| format!("missing required option {}", key))
}

fn parse_network(s: &str) -> Result<Network, String> {
    match s {
        "mainnet" => Ok(Network::Mainnet),
        "testnet" | "signet" => Ok(Network::Testnet),
        "regtest" => Ok(Network::Regtest),
        _ => Err(format!(
            "invalid network '{}' (expected mainnet|testnet|regtest)",
            s
        )),
    }
}

fn network_name(n: Network) -> &'static str {
    match n {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Regtest => "regtest",
    }
}

fn read_bounded_utf8(path: &Path, max_bytes: usize) -> Result<String, String> {
    let file =
        File::open(path).map_err(|e| format!("failed to open '{}': {}", path.display(), e))?;
    let mut buf = Vec::new();
    file.take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read '{}': {}", path.display(), e))?;
    if buf.len() > max_bytes {
        zeroize_slice(&mut buf);
        return Err(format!(
            "'{}' exceeds maximum size of {} bytes",
            path.display(),
            max_bytes
        ));
    }
    let s = String::from_utf8(buf)
        .map_err(|_| format!("'{}' is not valid UTF-8", path.display()))?;
    Ok(s)
}

fn write_secret_file(path: &Path, content: &str) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("failed to create secret file '{}': {}", path.display(), e))?;
    if let Err(e) = f.write_all(content.as_bytes()).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(format!("failed to write '{}': {}", path.display(), e));
    }
    Ok(())
}

fn load_wif(flags: &BTreeMap<String, String>) -> Result<SecretKey, String> {
    let inline = flags.get("--wif");
    let file = flags.get("--wif-file");
    let raw = match (inline, file) {
        (Some(v), None) => ZeroizingString::new(v.trim().to_string()),
        (None, Some(p)) => {
            let file_txt = ZeroizingString::new(read_bounded_utf8(Path::new(p), MAX_SECRET_FILE_BYTES)?);
            ZeroizingString::new(file_txt.as_str().trim().to_string())
        }
        (Some(_), Some(_)) => return Err("pass either --wif or --wif-file, not both".to_string()),
        (None, None) => return Err("missing --wif or --wif-file".to_string()),
    };
    let sk = SecretKey::from_wif(raw.as_str())?;
    if !sk.compressed {
        return Err(
            "compressed WIF required (Mode A1 P2SH-P2WSH and Schnorr oracles require compressed pubkeys)"
                .to_string(),
        );
    }
    Ok(sk)
}

fn validate_wif_network(sk: &SecretKey, expected: Network) -> Result<(), String> {
    let sk_is_main = sk.network == Network::Mainnet;
    let exp_is_main = expected == Network::Mainnet;
    if sk_is_main != exp_is_main {
        return Err(format!(
            "WIF network {:?} does not match --network {}",
            sk.network,
            network_name(expected)
        ));
    }
    Ok(())
}

fn validate_amount_sats(sats: u64, label: &str) -> Result<(), String> {
    if sats > MAX_MONEY_SATS {
        return Err(format!(
            "{} {} exceeds Bitcoin MAX_MONEY_SATS ({})",
            label, sats, MAX_MONEY_SATS
        ));
    }
    Ok(())
}

fn parse_hex_33(s: &str, label: &str) -> Result<[u8; 33], String> {
    let raw = hex::decode(s).map_err(|e| format!("invalid {} hex: {}", label, e))?;
    if raw.len() != 33 {
        return Err(format!("{} must be 33 bytes (66 hex), got {}", label, raw.len()));
    }
    let mut out = [0u8; 33];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn parse_hex_32(s: &str, label: &str) -> Result<ZeroizingScalar, String> {
    let raw = ZeroizingBytes::new(
        hex::decode(s).map_err(|e| format!("invalid {} hex: {}", label, e))?,
    );
    if raw.as_slice().len() != 32 {
        return Err(format!(
            "{} must be 32 bytes (64 hex), got {}",
            label,
            raw.as_slice().len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(raw.as_slice());
    Ok(ZeroizingScalar::new(out))
}

fn load_nonce_scalar(flags: &BTreeMap<String, String>) -> Result<Option<ZeroizingScalar>, String> {
    let inline = flags.get("--nonce-hex");
    let file = flags.get("--nonce-file");
    match (inline, file) {
        (Some(v), None) => Ok(Some(parse_hex_32(v.trim(), "--nonce-hex")?)),
        (None, Some(p)) => {
            let txt = ZeroizingString::new(read_bounded_utf8(Path::new(p), MAX_SECRET_FILE_BYTES)?);
            Ok(Some(parse_hex_32(txt.as_str().trim(), "--nonce-file")?))
        }
        (Some(_), Some(_)) => {
            Err("pass either --nonce-hex or --nonce-file, not both".to_string())
        }
        (None, None) => Ok(None),
    }
}

fn sibling_su_path(file_path: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("{}.su", file_path))
}

/// `--create-nonce-registry` is a valueless explicit-create switch; strip it before
/// the value-taking flag parser runs (same pattern as `mastercoin-wot blind-sign`).
fn strip_create_registry(args: &[String]) -> (bool, Vec<String>) {
    let create = args.iter().any(|a| a == "--create-nonce-registry");
    let filtered = args
        .iter()
        .filter(|a| a.as_str() != "--create-nonce-registry")
        .cloned()
        .collect();
    (create, filtered)
}

/// Open the oracle nonce-burn registry bound to `oracle_pk`. The store is never
/// auto-created empty here: a missing, corrupt, unbound, or foreign-bound registry
/// refuses, because an empty registry resurrects a burned nonce and a second
/// signature under one nonce leaks the oracle key (703-F1). Creation happens only
/// at `oracle-announce` time for a freshly generated nonce, or when the operator
/// passes the explicit `--create-nonce-registry` switch.
fn open_bound_store(
    path: &Path,
    oracle_pk: [u8; 33],
    create_registry: bool,
) -> Result<SingleUseStore, String> {
    if create_registry && !path.exists() {
        SingleUseStore::create_for_issuer(path, oracle_pk)
    } else {
        SingleUseStore::open_for_issuer(path, oracle_pk)
    }
    .map_err(|e| e.to_string())
}

fn nonce_registry_path(
    flags: &BTreeMap<String, String>,
    inline_required_msg: &str,
) -> Result<Option<std::path::PathBuf>, String> {
    if let Some(p) = flags.get("--nonce-registry") {
        return Ok(Some(std::path::PathBuf::from(p)));
    }
    if let Some(p) = flags.get("--nonce-file") {
        return Ok(Some(sibling_su_path(p)));
    }
    if flags.contains_key("--nonce-hex") {
        return Err(inline_required_msg.to_string());
    }
    Ok(flags.get("--nonce-out").map(|p| sibling_su_path(p)))
}

fn generate_random_scalar() -> Result<ZeroizingScalar, String> {
    for _ in 0..32 {
        let mut buf = [0u8; 32];
        fill_os_random(&mut buf)?;
        if secp_point_from_scalar(&buf).is_ok() {
            return Ok(ZeroizingScalar::new(buf));
        }
        zeroize_slice(&mut buf);
    }
    Err("CSPRNG failed to generate valid secp256k1 scalar".to_string())
}

fn parse_outpoint(spec: &str, label: &str) -> Result<OutPoint, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 2 {
        return Err(format!(
            "invalid {} '{}' (expected <64hex_txid>:<vout>)",
            label, spec
        ));
    }
    let vout = parts[1]
        .parse::<u32>()
        .map_err(|_| format!("invalid vout in {} '{}'", label, spec))?;
    OutPoint::from_display_hex(parts[0], vout).map_err(|e| format!("invalid {}: {}", label, e))
}

fn parse_u64_flag(flags: &BTreeMap<String, String>, key: &str) -> Result<u64, String> {
    req(flags, key)?
        .parse::<u64>()
        .map_err(|_| format!("invalid u64 for {}", key))
}

fn parse_u32_flag(flags: &BTreeMap<String, String>, key: &str) -> Result<u32, String> {
    req(flags, key)?
        .parse::<u32>()
        .map_err(|_| format!("invalid u32 for {}", key))
}

fn parse_usize_flag(flags: &BTreeMap<String, String>, key: &str) -> Result<usize, String> {
    req(flags, key)?
        .parse::<usize>()
        .map_err(|_| format!("invalid usize for {}", key))
}

fn parse_funding_from_flags(
    flags: &BTreeMap<String, String>,
    require_network: bool,
) -> Result<DlcFundingScript, String> {
    let pk_a = parse_hex_33(req(flags, "--pk-a")?, "--pk-a")?;
    let pk_b = parse_hex_33(req(flags, "--pk-b")?, "--pk-b")?;
    let net = if require_network {
        parse_network(req(flags, "--network")?)?
    } else {
        match flags.get("--network") {
            Some(s) => parse_network(s)?,
            None => Network::Mainnet,
        }
    };
    DlcFundingScript::new(pk_a, pk_b, net)
}

fn parse_tx_hex(s: &str) -> Result<Transaction, String> {
    let raw = hex::decode(s).map_err(|e| format!("invalid --tx-hex: {}", e))?;
    Transaction::deserialize(&raw).map_err(|e| format!("invalid transaction bytes: {}", e))
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn split_nonempty_csv(s: &str, label: &str) -> Result<Vec<String>, String> {
    if s.is_empty() {
        return Err(format!("{} must not be empty", label));
    }
    let parts: Vec<String> = s.split(',').map(|p| p.to_string()).collect();
    if parts.iter().any(|p| p.is_empty()) {
        return Err(format!(
            "{} contains an empty item (check for leading/trailing/double commas)",
            label
        ));
    }
    Ok(parts)
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--network"])?;
    let net = match flags.get("--network") {
        Some(s) => parse_network(s)?,
        None => Network::Mainnet,
    };
    let scalar = generate_random_scalar()?;
    let sk = SecretKey::from_bytes(*scalar.as_bytes(), net)?;
    let pk = sk.compressed_pubkey();
    let addr = Address::p2pkh_from_pubkey(&pk, net);
    let wif = ZeroizingString::new(sk.to_wif());
    let sec_hex = ZeroizingString::new(hex::encode(scalar.as_bytes()));
    println!(
        "{{\"network\":\"{}\",\"p2pkh_address\":\"{}\",\"pubkey\":\"{}\",\"secret_hex\":\"{}\",\"wif\":\"{}\"}}",
        network_name(net),
        addr.encode(),
        hex::encode(&pk),
        sec_hex.as_str(),
        wif.as_str(),
    );
    Ok(())
}

fn cmd_oracle_announce(args: &[String]) -> Result<(), String> {
    let (create_registry, filtered) = strip_create_registry(args);
    let flags = parse_flags(
        &filtered,
        &[
            "--wif",
            "--wif-file",
            "--nonce-hex",
            "--nonce-file",
            "--nonce-out",
            "--nonce-registry",
            "--event-id",
            "--outcomes",
            "--maturity-height",
        ],
    )?;
    let sk = load_wif(&flags)?;
    let event_id = req(&flags, "--event-id")?.to_string();
    let outcomes = split_nonempty_csv(req(&flags, "--outcomes")?, "--outcomes")?;
    let maturity_height = parse_u32_flag(&flags, "--maturity-height")?;

    let mut fresh_nonce = false;
    let nonce_sk = match load_nonce_scalar(&flags)? {
        Some(s) => {
            if flags.contains_key("--nonce-out") {
                return Err(
                    "--nonce-out cannot be combined with --nonce-hex or --nonce-file".to_string(),
                );
            }
            s
        }
        None => {
            if !flags.contains_key("--nonce-out") {
                return Err(
                    "generating a fresh oracle nonce requires --nonce-out <path> (secret nonce is never printed in public announcement JSON)"
                        .to_string(),
                );
            }
            fresh_nonce = true;
            generate_random_scalar()?
        }
    };
    let nonce_pubkey = secp_point_from_scalar(nonce_sk.as_bytes())?;
    let ann = OracleAnnouncement {
        oracle_pubkey: sk.compressed_pubkey(),
        nonce_pubkey,
        event_id,
        outcomes,
        maturity_height,
    };
    ann.validate()?;

    // Honour --nonce-registry (703-F1: it was parsed and ignored). The burn
    // registry is bound to the oracle pubkey; announcing a nonce that is already
    // burned is refused. The registry is created (bound) only for a freshly
    // generated nonce or with explicit --create-nonce-registry; announcing a
    // pre-existing nonce whose registry is missing refuses rather than silently
    // starting an empty burn history for it.
    let registry_path = nonce_registry_path(
        &flags,
        "--nonce-registry <path> is required when --nonce-hex is inline (oracle nonce burn must persist across restarts)",
    )?;
    if let Some(registry_path) = registry_path {
        let store = open_bound_store(
            &registry_path,
            sk.compressed_pubkey(),
            create_registry || (fresh_nonce && !registry_path.exists()),
        )?;
        let nonce_point = NoncePoint33::from_array(nonce_pubkey).map_err(|e| e.to_string())?;
        if store
            .is_nonce_burned(nonce_point)
            .map_err(|e| e.to_string())?
        {
            return Err(
                "oracle nonce is already burned in the nonce registry; refusing to announce it"
                    .to_string(),
            );
        }
    }

    let mut pts_json = Vec::with_capacity(ann.outcomes.len());
    for o in &ann.outcomes {
        let pt = ann.anticipated_outcome_point(o)?;
        pts_json.push(format!("\"{}\":\"{}\"", escape_json(o), hex::encode(&pt)));
    }
    let outcomes_json: Vec<String> = ann
        .outcomes
        .iter()
        .map(|o| format!("\"{}\"", escape_json(o)))
        .collect();

    if let Some(out_path) = flags.get("--nonce-out") {
        let nonce_hex = ZeroizingString::new(format!("{}\n", hex::encode(nonce_sk.as_bytes())));
        write_secret_file(Path::new(out_path), nonce_hex.as_str())?;
    }

    println!(
        "{{\"event_id\":\"{}\",\"maturity_height\":{},\"nonce_pubkey\":\"{}\",\"oracle_pubkey\":\"{}\",\"outcomes\":[{}],\"anticipated_points\":{{{}}}}}",
        escape_json(&ann.event_id),
        ann.maturity_height,
        hex::encode(&ann.nonce_pubkey),
        hex::encode(&ann.oracle_pubkey),
        outcomes_json.join(","),
        pts_json.join(","),
    );
    Ok(())
}

fn cmd_oracle_attest(args: &[String]) -> Result<(), String> {
    let (create_registry, filtered) = strip_create_registry(args);
    let flags = parse_flags(
        &filtered,
        &[
            "--wif",
            "--wif-file",
            "--nonce-hex",
            "--nonce-file",
            "--nonce-registry",
            "--announcement-file",
            "--outcome",
        ],
    )?;
    let sk = load_wif(&flags)?;
    let nonce_sk = load_nonce_scalar(&flags)?.ok_or("missing --nonce-hex or --nonce-file")?;
    // Persistent burn registry: explicit --nonce-registry, else sibling of the nonce
    // file. Inline --nonce-hex has no file to sibling, so it requires the explicit
    // registry; the burn must survive this process or a second outcome leaks the key.
    let registry_path = nonce_registry_path(
        &flags,
        "--nonce-registry <path> is required when --nonce-hex is inline (oracle nonce burn must persist across restarts)",
    )?
    .ok_or("missing --nonce-hex or --nonce-file")?;
    let ann_txt = read_bounded_utf8(
        Path::new(req(&flags, "--announcement-file")?),
        MAX_DLC_JSON_BYTES,
    )?;
    let ann = OracleAnnouncement::from_json(&ann_txt)?;
    let outcome = req(&flags, "--outcome")?;
    // 703-F1: the registry must already exist and be bound to this oracle key
    // (created bound at oracle-announce time, or explicitly via
    // --create-nonce-registry). A copied nonce file whose sibling registry is
    // absent, a deleted registry, or a substituted unbound/foreign store all
    // refuse here instead of signing a second outcome under one nonce.
    let store = open_bound_store(&registry_path, sk.compressed_pubkey(), create_registry)?;
    let att = OracleAttestation::sign_guarded(&store, &ann, nonce_sk.as_bytes(), &sk, outcome)?;
    println!("{}", att.to_json());
    Ok(())
}

fn cmd_oracle_verify(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--announcement-file", "--attestation-file"])?;
    let ann_txt = read_bounded_utf8(
        Path::new(req(&flags, "--announcement-file")?),
        MAX_DLC_JSON_BYTES,
    )?;
    let att_txt = read_bounded_utf8(
        Path::new(req(&flags, "--attestation-file")?),
        MAX_DLC_JSON_BYTES,
    )?;
    let ann = OracleAnnouncement::from_json(&ann_txt)?;
    let att = OracleAttestation::from_json(&att_txt)?;
    att.verify(&ann)?;
    let pt = ann.anticipated_outcome_point(&att.outcome)?;
    println!(
        "{{\"valid\":true,\"event_id\":\"{}\",\"outcome\":\"{}\",\"oracle_pubkey\":\"{}\",\"anticipated_point\":\"{}\"}}",
        escape_json(&ann.event_id),
        escape_json(&att.outcome),
        hex::encode(&att.oracle_pubkey),
        hex::encode(&pt),
    );
    Ok(())
}

fn load_quorum_announcements(csv: &str) -> Result<Vec<OracleAnnouncement>, String> {
    let paths = split_nonempty_csv(csv, "--announcements")?;
    let mut anns = Vec::with_capacity(paths.len());
    for p in paths {
        let txt = read_bounded_utf8(Path::new(&p), MAX_DLC_JSON_BYTES)?;
        anns.push(OracleAnnouncement::from_json(&txt)?);
    }
    Ok(anns)
}

fn cmd_oracle_quorum_point(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &["--threshold", "--announcements", "--indices", "--outcome"],
    )?;
    let threshold = parse_usize_flag(&flags, "--threshold")?;
    let anns = load_quorum_announcements(req(&flags, "--announcements")?)?;
    let quorum = OracleQuorum::new(threshold, anns)?;
    let idx_parts = split_nonempty_csv(req(&flags, "--indices")?, "--indices")?;
    let mut indices = Vec::with_capacity(idx_parts.len());
    for part in idx_parts {
        indices.push(
            part.parse::<usize>()
                .map_err(|_| format!("invalid oracle index '{}'", part))?,
        );
    }
    let outcome = req(&flags, "--outcome")?;
    let pt = quorum.subset_anticipated_point(&indices, outcome)?;
    let idx_json: Vec<String> = indices.iter().map(|i| i.to_string()).collect();
    println!(
        "{{\"threshold\":{},\"quorum_size\":{},\"single_oracle_warning\":{},\"indices\":[{}],\"outcome\":\"{}\",\"anticipated_point\":\"{}\"}}",
        quorum.threshold,
        quorum.announcements.len(),
        quorum.has_single_oracle_warning(),
        idx_json.join(","),
        escape_json(outcome),
        hex::encode(&pt),
    );
    Ok(())
}

fn cmd_oracle_quorum_combine(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--threshold", "--announcements", "--attestations"])?;
    let threshold = parse_usize_flag(&flags, "--threshold")?;
    let anns = load_quorum_announcements(req(&flags, "--announcements")?)?;
    let quorum = OracleQuorum::new(threshold, anns)?;
    let att_paths = split_nonempty_csv(req(&flags, "--attestations")?, "--attestations")?;
    let mut atts = Vec::with_capacity(att_paths.len());
    for p in att_paths {
        let txt = read_bounded_utf8(Path::new(&p), MAX_DLC_JSON_BYTES)?;
        atts.push(OracleAttestation::from_json(&txt)?);
    }
    let (indices, outcome, combined_s) = quorum.combine_attestations(&atts)?;
    let pt = quorum.subset_anticipated_point(&indices, &outcome)?;
    let idx_json: Vec<String> = indices.iter().map(|i| i.to_string()).collect();
    println!(
        "{{\"threshold\":{},\"quorum_size\":{},\"single_oracle_warning\":{},\"indices\":[{}],\"outcome\":\"{}\",\"combined_scalar_s\":\"{}\",\"anticipated_point\":\"{}\"}}",
        quorum.threshold,
        quorum.announcements.len(),
        quorum.has_single_oracle_warning(),
        idx_json.join(","),
        escape_json(&outcome),
        hex::encode(&combined_s),
        hex::encode(&pt),
    );
    Ok(())
}

fn cmd_oracle_extract_equivocation(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &["--announcement-file", "--att1-file", "--att2-file"],
    )?;
    let ann_txt = read_bounded_utf8(
        Path::new(req(&flags, "--announcement-file")?),
        MAX_DLC_JSON_BYTES,
    )?;
    let att1_txt = read_bounded_utf8(Path::new(req(&flags, "--att1-file")?), MAX_DLC_JSON_BYTES)?;
    let att2_txt = read_bounded_utf8(Path::new(req(&flags, "--att2-file")?), MAX_DLC_JSON_BYTES)?;
    let ann = OracleAnnouncement::from_json(&ann_txt)?;
    let att1 = OracleAttestation::from_json(&att1_txt)?;
    let att2 = OracleAttestation::from_json(&att2_txt)?;
    let extracted = ZeroizingScalar::new(extract_equivocated_oracle_key(&ann, &att1, &att2)?);
    let extracted_hex = ZeroizingString::new(hex::encode(extracted.as_bytes()));
    println!(
        "{{\"equivocation_proven\":true,\"event_id\":\"{}\",\"oracle_pubkey\":\"{}\",\"outcome_1\":\"{}\",\"outcome_2\":\"{}\",\"extracted_secret_hex\":\"{}\"}}",
        escape_json(&ann.event_id),
        hex::encode(&ann.oracle_pubkey),
        escape_json(&att1.outcome),
        escape_json(&att2.outcome),
        extracted_hex.as_str(),
    );
    Ok(())
}

fn cmd_funding_script(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--pk-a", "--pk-b", "--network"])?;
    let funding = parse_funding_from_flags(&flags, false)?;
    println!(
        "{{\"network\":\"{}\",\"address\":\"{}\",\"sorted_pubkeys\":[\"{}\",\"{}\"],\"witness_script_hex\":\"{}\",\"p2sh_redeem_script_hex\":\"{}\",\"script_sig_hex\":\"{}\",\"script_pubkey_hex\":\"{}\"}}",
        network_name(funding.address.network),
        funding.address.encode(),
        hex::encode(&funding.sorted_pubkeys[0]),
        hex::encode(&funding.sorted_pubkeys[1]),
        hex::encode(&funding.witness_script),
        hex::encode(&funding.p2sh_redeem_script),
        hex::encode(&funding.script_sig()),
        hex::encode(&funding.address.script_pubkey()),
    );
    Ok(())
}

fn cmd_refund_build(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--pk-a",
            "--pk-b",
            "--network",
            "--property-id",
            "--amount",
            "--utxo",
            "--utxo-sats",
            "--refund-address",
            "--locktime",
            "--fee-sats",
        ],
    )?;
    let funding = parse_funding_from_flags(&flags, true)?;
    let property_id = parse_u32_flag(&flags, "--property-id")?;
    let amount = parse_u64_flag(&flags, "--amount")?;
    let outpoint = parse_outpoint(req(&flags, "--utxo")?, "--utxo")?;
    let value_sats = parse_u64_flag(&flags, "--utxo-sats")?;
    let refund_addr = Address::parse(req(&flags, "--refund-address")?)
        .map_err(|e| format!("invalid --refund-address: {}", e))?;
    let locktime = parse_u32_flag(&flags, "--locktime")?;
    let fee_sats = parse_u64_flag(&flags, "--fee-sats")?;

    let utxo = DlcFundingOutpoint {
        outpoint,
        value_sats,
    };
    let tx = build_single_party_refund_tx(
        property_id,
        amount,
        &funding,
        &utxo,
        &refund_addr,
        locktime,
        fee_sats,
    )?;
    println!(
        "{{\"txid\":\"{}\",\"tx_hex\":\"{}\",\"funding_address\":\"{}\",\"locktime\":{},\"input_sats\":{}}}",
        tx.txid_hex(),
        hex::encode(&tx.serialize()),
        funding.address.encode(),
        tx.lock_time,
        value_sats,
    );
    Ok(())
}

fn cmd_cet_wta_build(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--pk-a",
            "--pk-b",
            "--network",
            "--property-id",
            "--amount",
            "--utxo-a",
            "--sats-a",
            "--utxo-b",
            "--sats-b",
            "--winner-address",
            "--fee-sats",
        ],
    )?;
    let funding = parse_funding_from_flags(&flags, true)?;
    let property_id = parse_u32_flag(&flags, "--property-id")?;
    let amount = parse_u64_flag(&flags, "--amount")?;
    let fund_a = DlcFundingOutpoint {
        outpoint: parse_outpoint(req(&flags, "--utxo-a")?, "--utxo-a")?,
        value_sats: parse_u64_flag(&flags, "--sats-a")?,
    };
    let fund_b = DlcFundingOutpoint {
        outpoint: parse_outpoint(req(&flags, "--utxo-b")?, "--utxo-b")?,
        value_sats: parse_u64_flag(&flags, "--sats-b")?,
    };
    let winner = Address::parse(req(&flags, "--winner-address")?)
        .map_err(|e| format!("invalid --winner-address: {}", e))?;
    let fee_sats = parse_u64_flag(&flags, "--fee-sats")?;
    let tx = build_winner_take_all_cet(
        property_id,
        amount,
        &funding,
        &fund_a,
        &fund_b,
        &winner,
        fee_sats,
    )?;
    println!(
        "{{\"txid\":\"{}\",\"tx_hex\":\"{}\",\"funding_address\":\"{}\"}}",
        tx.txid_hex(),
        hex::encode(&tx.serialize()),
        funding.address.encode(),
    );
    Ok(())
}

fn cmd_cet_split_build(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--pk-a",
            "--pk-b",
            "--network",
            "--property-id",
            "--payout-a",
            "--payout-b",
            "--utxo-a",
            "--sats-a",
            "--utxo-b",
            "--sats-b",
            "--addr-a",
            "--addr-b",
            "--leg1-fee-sats",
            "--leg2-fee-sats",
        ],
    )?;
    let funding = parse_funding_from_flags(&flags, true)?;
    let property_id = parse_u32_flag(&flags, "--property-id")?;
    let payout_a = parse_u64_flag(&flags, "--payout-a")?;
    let payout_b = parse_u64_flag(&flags, "--payout-b")?;
    let fund_a = DlcFundingOutpoint {
        outpoint: parse_outpoint(req(&flags, "--utxo-a")?, "--utxo-a")?,
        value_sats: parse_u64_flag(&flags, "--sats-a")?,
    };
    let fund_b = DlcFundingOutpoint {
        outpoint: parse_outpoint(req(&flags, "--utxo-b")?, "--utxo-b")?,
        value_sats: parse_u64_flag(&flags, "--sats-b")?,
    };
    let addr_a = Address::parse(req(&flags, "--addr-a")?)
        .map_err(|e| format!("invalid --addr-a: {}", e))?;
    let addr_b = Address::parse(req(&flags, "--addr-b")?)
        .map_err(|e| format!("invalid --addr-b: {}", e))?;
    let leg1_fee_sats = parse_u64_flag(&flags, "--leg1-fee-sats")?;
    let leg2_fee_sats = parse_u64_flag(&flags, "--leg2-fee-sats")?;
    let (leg1, leg2, leg1_cont_sats) = build_split_payout_cets(
        property_id,
        payout_a,
        payout_b,
        &funding,
        &fund_a,
        &fund_b,
        &addr_a,
        &addr_b,
        leg1_fee_sats,
        leg2_fee_sats,
    )?;
    println!(
        "{{\"leg1_txid\":\"{}\",\"leg1_tx_hex\":\"{}\",\"leg2_txid\":\"{}\",\"leg2_tx_hex\":\"{}\",\"leg1_continuation_sats\":{},\"funding_address\":\"{}\"}}",
        leg1.txid_hex(),
        hex::encode(&leg1.serialize()),
        leg2.txid_hex(),
        hex::encode(&leg2.serialize()),
        leg1_cont_sats,
        funding.address.encode(),
    );
    Ok(())
}

fn cmd_sign_regular(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--tx-hex",
            "--input-index",
            "--amount-sats",
            "--pk-a",
            "--pk-b",
            "--network",
            "--wif",
            "--wif-file",
        ],
    )?;
    let tx = parse_tx_hex(req(&flags, "--tx-hex")?)?;
    let input_index = parse_usize_flag(&flags, "--input-index")?;
    let amount_sats = parse_u64_flag(&flags, "--amount-sats")?;
    validate_amount_sats(amount_sats, "--amount-sats")?;
    let funding = parse_funding_from_flags(&flags, true)?;
    let sk = load_wif(&flags)?;
    validate_wif_network(&sk, funding.address.network)?;
    let der = sign_dlc_input_regular(&tx, input_index, amount_sats, &funding, &sk)?;
    println!(
        "{{\"input_index\":{},\"pubkey\":\"{}\",\"der_sig_hex\":\"{}\"}}",
        input_index,
        hex::encode(&sk.compressed_pubkey()),
        hex::encode(&der),
    );
    Ok(())
}

fn cmd_finalize_regular(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--tx-hex",
            "--input-index",
            "--amount-sats",
            "--pk-a",
            "--pk-b",
            "--network",
            "--sig-pk-1",
            "--sig-1",
            "--sig-pk-2",
            "--sig-2",
        ],
    )?;
    let mut tx = parse_tx_hex(req(&flags, "--tx-hex")?)?;
    let input_index = parse_usize_flag(&flags, "--input-index")?;
    let amount_sats = parse_u64_flag(&flags, "--amount-sats")?;
    validate_amount_sats(amount_sats, "--amount-sats")?;
    let funding = parse_funding_from_flags(&flags, true)?;
    let pk1 = parse_hex_33(req(&flags, "--sig-pk-1")?, "--sig-pk-1")?;
    let der1 = hex::decode(req(&flags, "--sig-1")?)
        .map_err(|e| format!("invalid --sig-1 hex: {}", e))?;
    let pk2 = parse_hex_33(req(&flags, "--sig-pk-2")?, "--sig-pk-2")?;
    let der2 = hex::decode(req(&flags, "--sig-2")?)
        .map_err(|e| format!("invalid --sig-2 hex: {}", e))?;
    finalize_dlc_input_regular(
        &mut tx,
        input_index,
        amount_sats,
        &funding,
        &pk1,
        &der1,
        &pk2,
        &der2,
    )?;
    println!(
        "{{\"txid\":\"{}\",\"tx_hex\":\"{}\",\"verified\":true}}",
        tx.txid_hex(),
        hex::encode(&tx.serialize()),
    );
    Ok(())
}

fn cmd_sign_adaptor(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--tx-hex",
            "--input-index",
            "--amount-sats",
            "--pk-a",
            "--pk-b",
            "--network",
            "--wif",
            "--wif-file",
            "--adaptor-point",
        ],
    )?;
    let tx = parse_tx_hex(req(&flags, "--tx-hex")?)?;
    let input_index = parse_usize_flag(&flags, "--input-index")?;
    let amount_sats = parse_u64_flag(&flags, "--amount-sats")?;
    validate_amount_sats(amount_sats, "--amount-sats")?;
    let funding = parse_funding_from_flags(&flags, true)?;
    let sk = load_wif(&flags)?;
    validate_wif_network(&sk, funding.address.network)?;
    let adaptor_point = parse_hex_33(req(&flags, "--adaptor-point")?, "--adaptor-point")?;
    let sig = sign_dlc_input_adaptor(&tx, input_index, amount_sats, &funding, &sk, &adaptor_point)?;
    let enc = encode_adaptor_sig(&sig);
    println!(
        "{{\"input_index\":{},\"pubkey\":\"{}\",\"adaptor_point\":\"{}\",\"adaptor_sig_hex\":\"{}\"}}",
        input_index,
        hex::encode(&sk.compressed_pubkey()),
        hex::encode(&adaptor_point),
        hex::encode(&enc),
    );
    Ok(())
}

fn cmd_verify_adaptor(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--tx-hex",
            "--input-index",
            "--amount-sats",
            "--pk-a",
            "--pk-b",
            "--network",
            "--peer-pubkey",
            "--adaptor-point",
            "--adaptor-sig",
        ],
    )?;
    let tx = parse_tx_hex(req(&flags, "--tx-hex")?)?;
    let input_index = parse_usize_flag(&flags, "--input-index")?;
    let amount_sats = parse_u64_flag(&flags, "--amount-sats")?;
    validate_amount_sats(amount_sats, "--amount-sats")?;
    let funding = parse_funding_from_flags(&flags, true)?;
    let peer_pk = parse_hex_33(req(&flags, "--peer-pubkey")?, "--peer-pubkey")?;
    let adaptor_point = parse_hex_33(req(&flags, "--adaptor-point")?, "--adaptor-point")?;
    let raw_sig = hex::decode(req(&flags, "--adaptor-sig")?)
        .map_err(|e| format!("invalid --adaptor-sig hex: {}", e))?;
    let sig = decode_adaptor_sig(&raw_sig)?;
    let ok = verify_dlc_input_adaptor(
        &tx,
        input_index,
        amount_sats,
        &funding,
        &peer_pk,
        &adaptor_point,
        &sig,
    )?;
    if !ok {
        return Err("adaptor signature / DLEQ verification failed".to_string());
    }
    println!(
        "{{\"valid\":true,\"input_index\":{},\"peer_pubkey\":\"{}\",\"adaptor_point\":\"{}\"}}",
        input_index,
        hex::encode(&peer_pk),
        hex::encode(&adaptor_point),
    );
    Ok(())
}

fn cmd_finalize_adaptor(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--tx-hex",
            "--input-index",
            "--amount-sats",
            "--pk-a",
            "--pk-b",
            "--network",
            "--wif",
            "--wif-file",
            "--peer-pubkey",
            "--peer-adaptor-sig",
            "--adaptor-point",
            "--oracle-scalar",
        ],
    )?;
    let mut tx = parse_tx_hex(req(&flags, "--tx-hex")?)?;
    let input_index = parse_usize_flag(&flags, "--input-index")?;
    let amount_sats = parse_u64_flag(&flags, "--amount-sats")?;
    validate_amount_sats(amount_sats, "--amount-sats")?;
    let funding = parse_funding_from_flags(&flags, true)?;
    let sk = load_wif(&flags)?;
    validate_wif_network(&sk, funding.address.network)?;
    let peer_pk = parse_hex_33(req(&flags, "--peer-pubkey")?, "--peer-pubkey")?;
    let raw_sig = hex::decode(req(&flags, "--peer-adaptor-sig")?)
        .map_err(|e| format!("invalid --peer-adaptor-sig hex: {}", e))?;
    let peer_sig = decode_adaptor_sig(&raw_sig)?;
    let adaptor_point = parse_hex_33(req(&flags, "--adaptor-point")?, "--adaptor-point")?;
    let oracle_scalar = parse_hex_32(req(&flags, "--oracle-scalar")?, "--oracle-scalar")?;
    finalize_dlc_input_with_oracle_scalar(
        &mut tx,
        input_index,
        amount_sats,
        &funding,
        &sk,
        &peer_pk,
        &peer_sig,
        &adaptor_point,
        oracle_scalar.as_bytes(),
    )?;
    println!(
        "{{\"txid\":\"{}\",\"tx_hex\":\"{}\",\"verified\":true}}",
        tx.txid_hex(),
        hex::encode(&tx.serialize()),
    );
    Ok(())
}
