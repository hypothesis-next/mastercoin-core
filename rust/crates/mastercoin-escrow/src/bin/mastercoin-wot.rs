//! `mastercoin-wot` — Zero-dependency CLI for Mastercoin Private Web of Trust.
//!
//! Supports key generation, signed IdentityCards, Vouches, Emergency Revocations, Blinded Trade
//! Receipts, 3-step anti-retaliation Blind Schnorr Anonymous Reviews, atomic local WOT store
//! management, portable Passport Bundle export/import, and Tor-aware Revocation Mirror sync.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use mastercoin_escrow::privacy::fill_os_random;
use mastercoin_escrow::{
    broadcast_artifact_to_mirrors, export_passport_bundle_json, ingest_bundle_or_artifact_json,
    load_or_new_mirror_cursors, load_or_new_wot_graph, parse_pq_wot_artifact_json,
    parse_verified_artifact_json, save_mirror_cursors, save_wot_graph, sync_mirrors_into_graph,
    AnonymousReview, AttestationKind, BlindReviewToken, BlindedTradeProof, BondCapacityLedger,
    BondDelegationProof, BondRevocationProof, IdentityCard, MirrorCursorBook, PostAlgebraicMode,
    PqIdentityBinding, PqWotArtifact, PqWotAttestation, ReceiptOutcome, WotAttestation,
    WotMirrorClient, WotMirrorServer, WotRole,
    MAX_BUNDLE_BYTES, MAX_PQ_ARTIFACT_JSON_BYTES,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::address::Network;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::pq_hash::{HashMerkleKeypair, ZeroizingSeed};
use mastercoin_wire::single_use::SingleUseStore;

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
        "card-create" => cmd_card_create(rest),
        "vouch" => cmd_vouch(rest),
        "revoke" => cmd_revoke(rest),
        "receipt" => cmd_receipt(rest),
        "blind-nonce" => cmd_blind_nonce(rest),
        "blind-request" => cmd_blind_request(rest),
        "blind-sign" => cmd_blind_sign(rest),
        "blind-review" => cmd_blind_review(rest),
        "seed-add" => cmd_seed_add(rest),
        "seed-remove" => cmd_seed_remove(rest),
        "ingest" => cmd_ingest(rest),
        "evaluate" => cmd_evaluate(rest),
        "bundle-export" => cmd_bundle_export(rest),
        "mirror-serve" => cmd_mirror_serve(rest),
        "mirror-submit" => cmd_mirror_submit(rest),
        "mirror-sync" => cmd_mirror_sync(rest),
        "pq-bind" => cmd_pq_bind(rest),
        "pq-rotate" => cmd_pq_rotate(rest),
        "pq-vouch" => cmd_pq_vouch(rest),
        "pq-revoke" => cmd_pq_revoke(rest),
        "bond-delegate" => cmd_bond_delegate(rest),
        "bond-revoke" => cmd_bond_revoke(rest),
        "bond-credit" => cmd_bond_credit(rest),
        "pq-verify" => cmd_pq_verify(rest),
        _ => Err(format!("unknown subcommand '{}' (run --help)", cmd)),
    };
    if let Err(e) = res {
        eprintln!("error: {}", e);
        std::process::exit(1);
    }
}

fn print_usage() {
    println!(
        "mastercoin-wot — Private Web-of-Trust CLI & Tor Revocation Mirror\n\
         \n\
         SUBCOMMANDS:\n\
         \x20 keygen [--network mainnet|testnet|regtest]\n\
         \x20 card-create (--wif <wif> | --wif-file <path>) --role <role> --name <str>\n\
         \x20             [--onion <host:port>] [--shielded-hash <64hex>] [--fee-bps <u16>]\n\
         \x20             [--bond <addr>] [--timestamp <u64>]\n\
         \x20 vouch (--wif <wif> | --wif-file <path>) --subject <66hex> --role <role>\n\
         \x20       --weight <1..100> [--note <str> | --note-hash <64hex>] [--timestamp <u64>]\n\
         \x20 revoke (--wif <wif> | --wif-file <path>) --subject <66hex> --role <role>\n\
         \x20        [--reason <str> | --reason-hash <64hex>] [--timestamp <u64>]\n\
         \x20 receipt (--wif <wif> | --wif-file <path>) --subject <66hex> --role <seller|arbiter>\n\
         \x20         --commitment <64hex> [--tier <0..4>] [--outcome <outcome>] [--timestamp <u64>]\n\
         \x20 blind-nonce [--network mainnet|testnet|regtest]\n\
         \x20 blind-request --issuer <66hex> --subject <66hex> --role <role> --issuer-r <66hex>\n\
         \x20               [--token-id <64hex>] [--network mainnet|testnet|regtest]\n\
         \x20 blind-sign (--wif <wif> | --wif-file <path>)\n\
         \x20            (--nonce-wif <wif> | --nonce-wif-file <path>) --blinded-challenge <64hex>\n\
         \x20            --nonce-registry <path> [--create-nonce-registry]\n\
         \x20 blind-review --issuer <66hex> --subject <66hex> --role <role> --token-id <64hex>\n\
         \x20              (--reviewer-wif <wif> | --reviewer-wif-file <path>)\n\
         \x20              --blind-r <66hex> --blind-s <64hex> (--alpha <64hex> | --alpha-file <path>)\n\
         \x20              --rating <1..5> [--comment <str> | --comment-hash <64hex>] [--timestamp <u64>]\n\
         \x20 seed-add --store <path> --pubkey <66hex> [--weight <1..100>]\n\
         \x20 seed-remove --store <path> --pubkey <66hex>\n\
         \x20 ingest --store <path> --file <artifact_or_bundle.json>\n\
         \x20 evaluate --store <path> --pubkey <66hex> --role <role>\n\
         \x20 bundle-export --store <path> --pubkey <66hex> --role <role>\n\
         \x20 mirror-serve --bind <127.0.0.1:port> [--feed <path>]\n\
         \x20 mirror-submit (--mirror <host:port> | --mirrors <m1,m2,...>) [--socks5 <127.0.0.1:9050>]\n\
         \x20               --file <artifact.json>\n\
         \x20 mirror-sync --store <path> (--mirror <host:port> | --mirrors <m1,m2,...>)\n\
         \x20             [--socks5 <127.0.0.1:9050>] [--since <u64> | --cursors <path>] [--min-mirrors <N>]\n\
         \x20 pq-bind (--wif <wif> | --wif-file <path>) (--pq-seed-file <path> | --pq-seed-hex <64hex>)\n\
         \x20         [--pq-height <1..10>] [--pq-leaf <u32>] [--pq-registry <path>] --role <role> [--timestamp <u64>]\n\
         \x20 pq-rotate [--wif <wif> | --wif-file <path> | --pubkey <66hex>]\n\
         \x20           (--prev-pq-seed-file <path> | --prev-pq-seed-hex <64hex>) [--prev-pq-height <1..10>] --prev-pq-leaf <u32>\n\
         \x20           (--new-pq-seed-file <path> | --new-pq-seed-hex <64hex>) [--new-pq-height <1..10>] [--new-pq-leaf <u32>]\n\
         \x20           [--pq-registry <path>] --role <role> [--timestamp <u64>]\n\
         \x20 pq-vouch [--wif <wif> | --wif-file <path> | --issuer <66hex>]\n\
         \x20          (--pq-seed-file <path> | --pq-seed-hex <64hex>) [--pq-height <1..10>] --pq-leaf <u32> [--pq-registry <path>]\n\
         \x20          --subject <66hex> [--subject-pq-root <64hex>] --role <role> --weight <1..100>\n\
         \x20          [--note <str> | --note-hash <64hex>] [--timestamp <u64>]\n\
         \x20 pq-revoke [--wif <wif> | --wif-file <path> | --issuer <66hex>]\n\
         \x20           (--pq-seed-file <path> | --pq-seed-hex <64hex>) [--pq-height <1..10>] --pq-leaf <u32> [--pq-registry <path>]\n\
         \x20           --subject <66hex> [--subject-pq-root <64hex>] --role <role>\n\
         \x20           [--reason <str> | --reason-hash <64hex>] [--timestamp <u64>]\n\
         \x20 bond-delegate (--wif <wif> | --wif-file <path>)\n\
         \x20               [--pq-seed-file <path> | --pq-seed-hex <64hex>] [--pq-height <1..10>] [--pq-leaf <u32>] [--pq-registry <path>]\n\
         \x20               --network <mainnet|testnet|signet|regtest> --bond-address <addr>\n\
         \x20               --operator <66hex> --role <role> --share-bps <1..10000>\n\
         \x20               [--timestamp <u64>] [--expires-at <u64>]\n\
         \x20 bond-revoke [--wif <wif> | --wif-file <path> | --bond-pubkey <66hex>]\n\
         \x20             [--pq-seed-file <path> | --pq-seed-hex <64hex>] [--pq-height <1..10>] [--pq-leaf <u32>] [--pq-registry <path>]\n\
         \x20             --network <mainnet|testnet|signet|regtest> --bond-address <addr>\n\
         \x20             --operator <66hex> --role <role> [--timestamp <u64>]\n\
         \x20 bond-credit --file <delegation.json> [--revocation-file <revocation.json>]\n\
         \x20             --network <mainnet|testnet|signet|regtest> --bond-address <addr>\n\
         \x20             --operator <66hex> --role <role> --confirmed-willets <u64>\n\
         \x20             [--alpha-bps <u32>] [--timestamp <u64>] [--mode <hybrid|hash-only>]\n\
         \x20             [--mcqr-root <64hex>]\n\
         \x20 pq-verify --file <artifact.json> [--mode <hybrid|hash-only>]\n\
         \x20           [--expected-pq-root <64hex> | --mcqr-root <64hex>]"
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

fn req_flag<'a>(flags: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str, String> {
    flags
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| format!("missing required option '{}'", name))
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf {
        // SAFETY: `b` is a valid aligned mutable reference to `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn generate_random_secret_key(network: Network) -> Result<SecretKey, String> {
    for _ in 0..16 {
        let mut raw = [0u8; 32];
        fill_os_random(&mut raw)?;
        let res = SecretKey::from_bytes(raw, network);
        zeroize_bytes(&mut raw);
        if let Ok(sk) = res {
            return Ok(sk);
        }
    }
    Err("CSPRNG failed to produce a valid secp256k1 scalar".to_string())
}

fn generate_random_nonzero_scalar() -> Result<[u8; 32], String> {
    for _ in 0..16 {
        let mut raw = [0u8; 32];
        fill_os_random(&mut raw)?;
        if SecretKey::from_bytes(raw, Network::Regtest).is_ok() {
            return Ok(raw);
        }
        zeroize_bytes(&mut raw);
    }
    Err("CSPRNG failed to produce a valid non-zero scalar".to_string())
}

fn load_secret_key_from_flags(
    flags: &BTreeMap<String, String>,
    wif_flag: &str,
    file_flag: &str,
) -> Result<SecretKey, String> {
    match (flags.get(wif_flag), flags.get(file_flag)) {
        (Some(_), Some(_)) => Err(format!(
            "specify only one of '{}' or '{}'",
            wif_flag, file_flag
        )),
        (Some(w), None) => SecretKey::from_wif(w.trim()).map_err(|_| {
            format!(
                "invalid WIF provided via '{}' (value redacted)",
                wif_flag
            )
        }),
        (None, Some(path)) => {
            let f = File::open(path).map_err(|e| format!("open {}: {}", file_flag, e))?;
            let mut raw = Vec::new();
            let read_res = f.take(256).read_to_end(&mut raw);
            if let Err(e) = read_res {
                zeroize_bytes(&mut raw);
                return Err(format!("read {}: {}", file_flag, e));
            }
            let res = std::str::from_utf8(&raw)
                .map_err(|_| format!("{} is not valid UTF-8", file_flag))
                .and_then(|s| {
                    SecretKey::from_wif(s.trim()).map_err(|_| {
                        format!(
                            "invalid WIF in '{}' (value redacted)",
                            file_flag
                        )
                    })
                });
            zeroize_bytes(&mut raw);
            res
        }
        (None, None) => Err(format!(
            "missing required '{}' or '{}'",
            wif_flag, file_flag
        )),
    }
}

fn load_bytes_32_secret_from_flags(
    flags: &BTreeMap<String, String>,
    val_flag: &str,
    file_flag: &str,
) -> Result<[u8; 32], String> {
    match (flags.get(val_flag), flags.get(file_flag)) {
        (Some(_), Some(_)) => Err(format!(
            "specify only one of '{}' or '{}'",
            val_flag, file_flag
        )),
        (Some(v), None) => parse_bytes_32(v, val_flag),
        (None, Some(path)) => {
            let f = File::open(path).map_err(|e| format!("open {}: {}", file_flag, e))?;
            let mut raw = Vec::new();
            if let Err(e) = f.take(256).read_to_end(&mut raw) {
                zeroize_bytes(&mut raw);
                return Err(format!("read {}: {}", file_flag, e));
            }
            let res = std::str::from_utf8(&raw)
                .map_err(|_| format!("{} is not valid UTF-8", file_flag))
                .and_then(|s| parse_bytes_32(s, file_flag));
            zeroize_bytes(&mut raw);
            res
        }
        (None, None) => Err(format!(
            "missing required '{}' or '{}'",
            val_flag, file_flag
        )),
    }
}

fn parse_network(s: Option<&str>) -> Result<(Network, &'static str), String> {
    match s.unwrap_or("mainnet").trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Ok((Network::Mainnet, "mainnet")),
        "testnet" | "test" => Ok((Network::Testnet, "testnet")),
        "regtest" => Ok((Network::Regtest, "regtest")),
        other => Err(format!(
            "unsupported --network '{}' (use mainnet, testnet, or regtest)",
            other
        )),
    }
}

fn parse_pubkey_33(s: &str, label: &str) -> Result<[u8; 33], String> {
    let t = s.trim();
    if t.len() != 66 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{} must be 66 hex chars (33 bytes)", label));
    }
    let bytes = hex::decode(t).map_err(|_| format!("invalid hex for {}", label))?;
    bytes
        .try_into()
        .map_err(|_| format!("{} decoded length mismatch", label))
}

fn parse_bytes_32(s: &str, label: &str) -> Result<[u8; 32], String> {
    let t = s.trim();
    if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{} must be 64 hex chars (32 bytes)", label));
    }
    let bytes = hex::decode(t).map_err(|_| format!("invalid hex for {}", label))?;
    bytes
        .try_into()
        .map_err(|_| format!("{} decoded length mismatch", label))
}

fn now_unix_secs() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| format!("system clock before UNIX epoch: {}", e))
}

fn parse_timestamp(flags: &BTreeMap<String, String>) -> Result<u64, String> {
    match flags.get("--timestamp") {
        Some(s) => s
            .trim()
            .parse::<u64>()
            .map_err(|_| "invalid --timestamp (expected u64 unix seconds)".to_string()),
        None => now_unix_secs(),
    }
}

fn parse_hash_or_text(
    flags: &BTreeMap<String, String>,
    text_flag: &str,
    hash_flag: &str,
) -> Result<[u8; 32], String> {
    match (flags.get(text_flag), flags.get(hash_flag)) {
        (Some(_), Some(_)) => Err(format!(
            "specify only one of '{}' or '{}'",
            text_flag, hash_flag
        )),
        (Some(text), None) => Ok(sha256(text.as_bytes())),
        (None, Some(h)) => parse_bytes_32(h, hash_flag),
        (None, None) => Ok([0u8; 32]),
    }
}

fn parse_outcome(s: &str) -> Result<ReceiptOutcome, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "happy_path" | "happy" => Ok(ReceiptOutcome::HappyPath),
        "dispute_buyer" => Ok(ReceiptOutcome::DisputeBuyer),
        "dispute_seller" => Ok(ReceiptOutcome::DisputeSeller),
        "dispute_split" => Ok(ReceiptOutcome::DisputeSplit),
        "timeout_refund" => Ok(ReceiptOutcome::TimeoutRefund),
        _ => Err("invalid --outcome (use happy_path, dispute_buyer, dispute_seller, dispute_split, or timeout_refund)".to_string()),
    }
}

fn read_capped_utf8(path: &Path, max_bytes: usize) -> Result<String, String> {
    let f = File::open(path).map_err(|e| format!("open '{}': {}", path.display(), e))?;
    let mut raw = Vec::new();
    f.take((max_bytes + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read '{}': {}", path.display(), e))?;
    if raw.len() > max_bytes {
        return Err(format!(
            "file '{}' exceeds {} byte cap",
            path.display(),
            max_bytes
        ));
    }
    String::from_utf8(raw).map_err(|_| format!("file '{}' is not valid UTF-8", path.display()))
}

fn parse_optional_socks5(flags: &BTreeMap<String, String>) -> Result<Option<SocketAddr>, String> {
    match flags.get("--socks5") {
        Some(s) => {
            let addr: SocketAddr = s
                .trim()
                .parse()
                .map_err(|_| "invalid --socks5 address (expected ip:port, e.g. 127.0.0.1:9050)".to_string())?;
            Ok(Some(addr))
        }
        None => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// Subcommand implementations
// ---------------------------------------------------------------------------

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--network"])?;
    let (net, net_name) = parse_network(flags.get("--network").map(String::as_str))?;
    let sk = generate_random_secret_key(net)?;
    let wif = sk.to_wif();
    let pk = hex::encode(&sk.compressed_pubkey());
    println!(
        "{{\"network\":\"{}\",\"wif\":\"{}\",\"pubkey\":\"{}\"}}",
        net_name, wif, pk
    );
    Ok(())
}

fn cmd_card_create(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--wif",
            "--wif-file",
            "--role",
            "--name",
            "--onion",
            "--shielded-hash",
            "--fee-bps",
            "--bond",
            "--timestamp",
        ],
    )?;
    let sk = load_secret_key_from_flags(&flags, "--wif", "--wif-file")?;
    let role = WotRole::parse(req_flag(&flags, "--role")?)?;
    let name = req_flag(&flags, "--name")?.to_string();
    let onion = flags.get("--onion").cloned();
    let shielded_hash = match flags.get("--shielded-hash") {
        Some(h) => Some(parse_bytes_32(h, "--shielded-hash")?),
        None => None,
    };
    let fee_bps = match flags.get("--fee-bps") {
        Some(v) => v
            .trim()
            .parse::<u16>()
            .map_err(|_| "invalid --fee-bps".to_string())?,
        None => 0,
    };
    let bond = flags.get("--bond").cloned();
    let ts = parse_timestamp(&flags)?;
    let card = IdentityCard::create_signed(&sk, role, name, onion, shielded_hash, fee_bps, bond, ts)?;
    println!("{}", card.to_ingest_json());
    Ok(())
}

fn cmd_vouch(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--wif",
            "--wif-file",
            "--subject",
            "--role",
            "--weight",
            "--note",
            "--note-hash",
            "--timestamp",
        ],
    )?;
    let sk = load_secret_key_from_flags(&flags, "--wif", "--wif-file")?;
    let subject = parse_pubkey_33(req_flag(&flags, "--subject")?, "--subject")?;
    let role = WotRole::parse(req_flag(&flags, "--role")?)?;
    let weight = req_flag(&flags, "--weight")?
        .trim()
        .parse::<u8>()
        .map_err(|_| "invalid --weight (expected 1..=100)".to_string())?;
    let note_hash = parse_hash_or_text(&flags, "--note", "--note-hash")?;
    let ts = parse_timestamp(&flags)?;
    let att = WotAttestation::create_signed(
        &sk,
        subject,
        role,
        AttestationKind::Vouch { weight },
        ts,
        note_hash,
    )?;
    println!("{}", att.to_json());
    Ok(())
}

fn cmd_revoke(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--wif",
            "--wif-file",
            "--subject",
            "--role",
            "--reason",
            "--reason-hash",
            "--timestamp",
        ],
    )?;
    let sk = load_secret_key_from_flags(&flags, "--wif", "--wif-file")?;
    let subject = parse_pubkey_33(req_flag(&flags, "--subject")?, "--subject")?;
    let role = WotRole::parse(req_flag(&flags, "--role")?)?;
    let reason_hash = parse_hash_or_text(&flags, "--reason", "--reason-hash")?;
    let ts = parse_timestamp(&flags)?;
    let att = WotAttestation::create_signed(
        &sk,
        subject,
        role,
        AttestationKind::Revoke { reason_hash },
        ts,
        [0u8; 32],
    )?;
    println!("{}", att.to_json());
    Ok(())
}

fn cmd_receipt(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--wif",
            "--wif-file",
            "--subject",
            "--role",
            "--commitment",
            "--tier",
            "--outcome",
            "--timestamp",
        ],
    )?;
    let sk = load_secret_key_from_flags(&flags, "--wif", "--wif-file")?;
    let subject = parse_pubkey_33(req_flag(&flags, "--subject")?, "--subject")?;
    let role = WotRole::parse(req_flag(&flags, "--role")?)?;
    let commitment = parse_bytes_32(req_flag(&flags, "--commitment")?, "--commitment")?;
    let tier = match flags.get("--tier") {
        Some(v) => v
            .trim()
            .parse::<u8>()
            .map_err(|_| "invalid --tier (expected 0..=4)".to_string())?,
        None => 1,
    };
    let outcome = match flags.get("--outcome") {
        Some(s) => parse_outcome(s)?,
        None => ReceiptOutcome::HappyPath,
    };
    let ts = parse_timestamp(&flags)?;
    let proof = BlindedTradeProof::create_signed(&sk, subject, role, commitment, tier, outcome, ts)?;
    println!("{}", proof.to_json());
    Ok(())
}

fn cmd_blind_nonce(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--network"])?;
    let (net, _) = parse_network(flags.get("--network").map(String::as_str))?;
    let nonce_sk = generate_random_secret_key(net)?;
    println!(
        "{{\"nonce_wif\":\"{}\",\"issuer_r\":\"{}\"}}",
        nonce_sk.to_wif(),
        hex::encode(&nonce_sk.compressed_pubkey())
    );
    Ok(())
}

fn cmd_blind_request(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--issuer",
            "--subject",
            "--role",
            "--issuer-r",
            "--token-id",
            "--network",
        ],
    )?;
    let issuer = parse_pubkey_33(req_flag(&flags, "--issuer")?, "--issuer")?;
    let subject = parse_pubkey_33(req_flag(&flags, "--subject")?, "--subject")?;
    let role = WotRole::parse(req_flag(&flags, "--role")?)?;
    let issuer_r = parse_pubkey_33(req_flag(&flags, "--issuer-r")?, "--issuer-r")?;
    let (net, _) = parse_network(flags.get("--network").map(String::as_str))?;
    let token_id = match flags.get("--token-id") {
        Some(s) => parse_bytes_32(s, "--token-id")?,
        None => {
            let mut id = [0u8; 32];
            fill_os_random(&mut id)?;
            id
        }
    };

    let reviewer_eph = generate_random_secret_key(net)?;
    let mut alpha = generate_random_nonzero_scalar()?;
    let mut beta = generate_random_nonzero_scalar()?;

    let res = BlindReviewToken::prepare_blind_request(
        &issuer,
        &subject,
        role,
        &token_id,
        &reviewer_eph.compressed_pubkey(),
        &issuer_r,
        &alpha,
        &beta,
    );
    zeroize_bytes(&mut beta);
    let (blind_r, blinded_c) = match res {
        Ok(v) => v,
        Err(e) => {
            zeroize_bytes(&mut alpha);
            return Err(e);
        }
    };
    let alpha_hex = hex::encode(&alpha);
    zeroize_bytes(&mut alpha);

    println!(
        "{{\"blinded_challenge\":\"{}\",\"unblind_state\":{{\"issuer_pubkey\":\"{}\",\"subject_pubkey\":\"{}\",\"subject_role\":\"{}\",\"token_id\":\"{}\",\"reviewer_wif\":\"{}\",\"reviewer_ephemeral_pubkey\":\"{}\",\"blind_r\":\"{}\",\"alpha\":\"{}\"}}}}",
        hex::encode(&blinded_c),
        hex::encode(&issuer),
        hex::encode(&subject),
        role.as_str(),
        hex::encode(&token_id),
        reviewer_eph.to_wif(),
        hex::encode(&reviewer_eph.compressed_pubkey()),
        hex::encode(&blind_r),
        alpha_hex
    );
    Ok(())
}

fn sibling_su_path(file_path: &str) -> PathBuf {
    PathBuf::from(format!("{}.su", file_path))
}

/// SR-1 made `SingleUseStore::open` refuse a missing registry (explicit create
/// only). SR-2's WOTS+ leaf registry is created on first use, so create it when
/// it is absent and open the existing store otherwise. The blind-sign issuer
/// registry below keeps SR-1's explicit `--create-nonce-registry` instead.
fn open_or_create_store(path: &Path) -> Result<SingleUseStore, String> {
    if path.exists() {
        SingleUseStore::open(path)
    } else {
        SingleUseStore::create(path).or_else(|_| SingleUseStore::open(path))
    }
    .map_err(|e| e.to_string())
}

/// Open the persistent WOTS+ leaf registry: explicit `--pq-registry`, else the sibling
/// `<seed-file>.su` of the first seed-file flag present. Inline seed hex has no file to
/// sibling, so it requires the explicit registry — an in-memory pin cannot stop leaf
/// reuse across separate command runs.
fn pq_registry_store(
    flags: &BTreeMap<String, String>,
    seed_file_flags: &[&str],
) -> Result<SingleUseStore, String> {
    if let Some(p) = flags.get("--pq-registry") {
        return open_or_create_store(Path::new(p));
    }
    for f in seed_file_flags {
        if let Some(p) = flags.get(*f) {
            return open_or_create_store(&sibling_su_path(p));
        }
    }
    Err("--pq-registry <path> is required when the PQ seed is inline hex (WOTS+ leaf pin must persist across restarts)".to_string())
}

fn burn_secret_file(path: &Path) -> Result<(), String> {
    use std::io::Write;
    let len = std::fs::metadata(path)
        .map_err(|e| format!("stat secret file '{}': {}", path.display(), e))?
        .len() as usize;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|e| format!("open secret file '{}': {}", path.display(), e))?;
    f.write_all(&vec![0u8; len])
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("overwrite secret file '{}': {}", path.display(), e))?;
    drop(f);
    std::fs::remove_file(path)
        .map_err(|e| format!("remove secret file '{}': {}", path.display(), e))
}

fn cmd_blind_sign(args: &[String]) -> Result<(), String> {
    // `--create-nonce-registry` is a valueless explicit-create switch; strip it before
    // the value-taking flag parser runs.
    let create_registry = args.iter().any(|a| a == "--create-nonce-registry");
    let filtered: Vec<String> = args
        .iter()
        .filter(|a| a.as_str() != "--create-nonce-registry")
        .cloned()
        .collect();
    let flags = parse_flags(
        &filtered,
        &[
            "--wif",
            "--wif-file",
            "--nonce-wif",
            "--nonce-wif-file",
            "--nonce-registry",
            "--blinded-challenge",
        ],
    )?;
    // One registry per issuer key, named by the operator via --nonce-registry and bound
    // to the issuer pubkey inside the store. It is never derived from the nonce file's
    // path, so a copied nonce file cannot reach a fresh empty registry, and a missing
    // registry is an error unless --create-nonce-registry was given explicitly.
    let registry_path = PathBuf::from(req_flag(&flags, "--nonce-registry")?);
    let issuer_sk = load_secret_key_from_flags(&flags, "--wif", "--wif-file")?;
    let nonce_sk = load_secret_key_from_flags(&flags, "--nonce-wif", "--nonce-wif-file")?;
    let blinded_c = parse_bytes_32(req_flag(&flags, "--blinded-challenge")?, "--blinded-challenge")?;
    let issuer_pk = issuer_sk.compressed_pubkey();
    let store = if create_registry && !registry_path.exists() {
        SingleUseStore::create_for_issuer(&registry_path, issuer_pk)
    } else {
        SingleUseStore::open_for_issuer(&registry_path, issuer_pk)
    }
    .map_err(|e| e.to_string())?;
    let blind_s =
        BlindReviewToken::issue_blind_signature_guarded(&store, &issuer_sk, nonce_sk, &blinded_c)?;
    if let Some(p) = flags.get("--nonce-wif-file") {
        burn_secret_file(Path::new(p))?;
    }
    println!("{{\"blind_s\":\"{}\"}}", hex::encode(&blind_s));
    Ok(())
}

fn cmd_blind_review(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--issuer",
            "--subject",
            "--role",
            "--token-id",
            "--reviewer-wif",
            "--reviewer-wif-file",
            "--blind-r",
            "--blind-s",
            "--alpha",
            "--alpha-file",
            "--rating",
            "--comment",
            "--comment-hash",
            "--timestamp",
        ],
    )?;
    let issuer = parse_pubkey_33(req_flag(&flags, "--issuer")?, "--issuer")?;
    let subject = parse_pubkey_33(req_flag(&flags, "--subject")?, "--subject")?;
    let role = WotRole::parse(req_flag(&flags, "--role")?)?;
    let token_id = parse_bytes_32(req_flag(&flags, "--token-id")?, "--token-id")?;
    let reviewer_sk =
        load_secret_key_from_flags(&flags, "--reviewer-wif", "--reviewer-wif-file")?;
    let blind_r = parse_pubkey_33(req_flag(&flags, "--blind-r")?, "--blind-r")?;
    let blind_s = parse_bytes_32(req_flag(&flags, "--blind-s")?, "--blind-s")?;
    let rating = req_flag(&flags, "--rating")?
        .trim()
        .parse::<u8>()
        .map_err(|_| "invalid --rating (expected 1..=5)".to_string())?;
    let comment_hash = parse_hash_or_text(&flags, "--comment", "--comment-hash")?;
    let ts = parse_timestamp(&flags)?;
    let mut alpha = load_bytes_32_secret_from_flags(&flags, "--alpha", "--alpha-file")?;

    let tok_res = BlindReviewToken::finalize_unblinded(
        issuer,
        subject,
        role,
        token_id,
        reviewer_sk.compressed_pubkey(),
        blind_r,
        &blind_s,
        &alpha,
    );
    zeroize_bytes(&mut alpha);
    let token = tok_res?;
    let review = AnonymousReview::create_signed(&reviewer_sk, token, rating, comment_hash, ts)?;
    println!("{}", review.to_json());
    Ok(())
}

fn cmd_seed_add(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--store", "--pubkey", "--weight"])?;
    let store_path = PathBuf::from(req_flag(&flags, "--store")?);
    let pk = parse_pubkey_33(req_flag(&flags, "--pubkey")?, "--pubkey")?;
    let weight = match flags.get("--weight") {
        Some(v) => v
            .trim()
            .parse::<u8>()
            .map_err(|_| "invalid --weight (expected 1..=100)".to_string())?,
        None => 100,
    };
    let mut graph = load_or_new_wot_graph(&store_path)?;
    graph.add_trusted_seed(pk, weight)?;
    save_wot_graph(&store_path, &graph)?;
    println!(
        "{{\"ok\":true,\"seed\":\"{}\",\"weight\":{},\"total_seeds\":{}}}",
        hex::encode(&pk),
        weight,
        graph.trusted_seeds().len()
    );
    Ok(())
}

fn cmd_seed_remove(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--store", "--pubkey"])?;
    let store_path = PathBuf::from(req_flag(&flags, "--store")?);
    let pk = parse_pubkey_33(req_flag(&flags, "--pubkey")?, "--pubkey")?;
    let mut graph = load_or_new_wot_graph(&store_path)?;
    let removed = graph.remove_trusted_seed(&pk);
    if removed {
        save_wot_graph(&store_path, &graph)?;
    }
    println!(
        "{{\"ok\":true,\"removed\":{},\"total_seeds\":{}}}",
        removed,
        graph.trusted_seeds().len()
    );
    Ok(())
}

fn cmd_ingest(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--store", "--file"])?;
    let store_path = PathBuf::from(req_flag(&flags, "--store")?);
    let file_path = PathBuf::from(req_flag(&flags, "--file")?);
    let text = read_capped_utf8(&file_path, MAX_BUNDLE_BYTES)?;
    let mut graph = load_or_new_wot_graph(&store_path)?;
    let report = ingest_bundle_or_artifact_json(&mut graph, &text)?;
    save_wot_graph(&store_path, &graph)?;
    println!("{}", report.to_json());
    Ok(())
}

fn cmd_evaluate(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--store", "--pubkey", "--role"])?;
    let store_path = PathBuf::from(req_flag(&flags, "--store")?);
    let pk = parse_pubkey_33(req_flag(&flags, "--pubkey")?, "--pubkey")?;
    let role = WotRole::parse(req_flag(&flags, "--role")?)?;
    let graph = load_or_new_wot_graph(&store_path)?;
    let ev = graph.evaluate(pk, role)?;
    println!("{}", ev.to_json());
    Ok(())
}

fn cmd_bundle_export(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--store", "--pubkey", "--role"])?;
    let store_path = PathBuf::from(req_flag(&flags, "--store")?);
    let pk = parse_pubkey_33(req_flag(&flags, "--pubkey")?, "--pubkey")?;
    let role = WotRole::parse(req_flag(&flags, "--role")?)?;
    let graph = load_or_new_wot_graph(&store_path)?;
    println!("{}", export_passport_bundle_json(&graph, &pk, role));
    Ok(())
}

fn cmd_mirror_serve(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--bind", "--feed"])?;
    let bind_addr: SocketAddr = req_flag(&flags, "--bind")?
        .trim()
        .parse()
        .map_err(|_| "invalid --bind address (expected 127.0.0.1:port or [::1]:port)".to_string())?;
    let feed_path = flags.get("--feed").map(PathBuf::from);
    let server = WotMirrorServer::bind(bind_addr, feed_path)?;
    eprintln!(
        "mastercoin-wot mirror listening on {} (loopback-only; expose via Tor HiddenServicePort)",
        server.local_addr()
    );
    server.wait();
    Ok(())
}

fn parse_mirror_list(csv: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for raw in csv.split(',') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("empty entry in --mirrors list".to_string());
        }
        out.push(trimmed.to_string());
    }
    if out.is_empty() {
        return Err("--mirrors must contain at least one host:port".to_string());
    }
    Ok(out)
}

fn cmd_mirror_submit(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--mirror", "--mirrors", "--socks5", "--file"])?;
    let socks5 = parse_optional_socks5(&flags)?;
    let file_path = PathBuf::from(req_flag(&flags, "--file")?);
    let text = read_capped_utf8(&file_path, MAX_BUNDLE_BYTES)?;
    let artifact = parse_verified_artifact_json(&text)?;

    match (flags.get("--mirror"), flags.get("--mirrors")) {
        (Some(_), Some(_)) => Err("specify only one of '--mirror' or '--mirrors'".to_string()),
        (Some(mirror), None) => {
            let client = WotMirrorClient::new(mirror, socks5)?;
            let seq = client.submit_artifact(&artifact)?;
            println!("{{\"ok\":true,\"seq\":{}}}", seq);
            Ok(())
        }
        (None, Some(csv)) => {
            let mirrors = parse_mirror_list(csv)?;
            let report = broadcast_artifact_to_mirrors(&mirrors, socks5, &artifact)?;
            println!("{}", report.to_json());
            Ok(())
        }
        (None, None) => Err("missing required '--mirror' or '--mirrors'".to_string()),
    }
}

fn parse_strict_cli_u64(s: &str, flag: &str) -> Result<u64, String> {
    let t = s.trim();
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {} (expected non-negative integer)", flag));
    }
    t.parse::<u64>()
        .map_err(|_| format!("invalid {} (u64 overflow)", flag))
}

fn parse_strict_cli_usize(s: &str, flag: &str) -> Result<usize, String> {
    let t = s.trim();
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {} (expected positive integer)", flag));
    }
    t.parse::<usize>()
        .map_err(|_| format!("invalid {} (integer overflow)", flag))
}

fn cmd_mirror_sync(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--store",
            "--mirror",
            "--mirrors",
            "--socks5",
            "--since",
            "--cursors",
            "--min-mirrors",
        ],
    )?;
    let store_path = PathBuf::from(req_flag(&flags, "--store")?);
    let socks5 = parse_optional_socks5(&flags)?;

    if flags.contains_key("--cursors") && flags.contains_key("--since") {
        return Err("specify only one of '--cursors' or '--since'".to_string());
    }

    let mirrors = match (flags.get("--mirror"), flags.get("--mirrors")) {
        (Some(_), Some(_)) => {
            return Err("specify only one of '--mirror' or '--mirrors'".to_string());
        }
        (Some(m), None) => {
            // Preserve exact single-mirror JSON output when --cursors and --min-mirrors are omitted.
            if !flags.contains_key("--cursors") && !flags.contains_key("--min-mirrors") {
                let since = match flags.get("--since") {
                    Some(s) => parse_strict_cli_u64(s, "--since")?,
                    None => 0,
                };
                let client = WotMirrorClient::new(m, socks5)?;
                let mut graph = load_or_new_wot_graph(&store_path)?;
                let report = client.sync_into_graph(&mut graph, since)?;
                save_wot_graph(&store_path, &graph)?;
                println!("{}", report.to_json());
                return Ok(());
            }
            vec![m.trim().to_string()]
        }
        (None, Some(csv)) => parse_mirror_list(csv)?,
        (None, None) => return Err("missing required '--mirror' or '--mirrors'".to_string()),
    };

    let min_mirrors = match flags.get("--min-mirrors") {
        Some(s) => parse_strict_cli_usize(s, "--min-mirrors")?,
        None => 1,
    };

    let cursor_path = flags.get("--cursors").map(PathBuf::from);
    let mut cursors = match cursor_path.as_ref() {
        Some(p) => load_or_new_mirror_cursors(p)?,
        None => {
            let mut book = MirrorCursorBook::new();
            if let Some(since_str) = flags.get("--since") {
                let since = parse_strict_cli_u64(since_str, "--since")?;
                for m in &mirrors {
                    book.set(m, since)?;
                }
            }
            book
        }
    };

    let mut graph = load_or_new_wot_graph(&store_path)?;
    let report = sync_mirrors_into_graph(&mirrors, socks5, &mut graph, &mut cursors, min_mirrors)?;
    save_wot_graph(&store_path, &graph)?;
    if let Some(p) = cursor_path.as_ref() {
        save_mirror_cursors(p, &cursors)?;
    }
    println!("{}", report.to_json());
    Ok(())
}

fn load_pq_keypair_from_flags(
    flags: &BTreeMap<String, String>,
    file_flag: &str,
    hex_flag: &str,
    height_flag: &str,
    required: bool,
) -> Result<Option<HashMerkleKeypair>, String> {
    let seed = match (flags.get(file_flag), flags.get(hex_flag)) {
        (Some(_), Some(_)) => {
            return Err(format!(
                "specify only one of '{}' or '{}'",
                file_flag, hex_flag
            ))
        }
        (Some(p), None) => Some(
            ZeroizingSeed::from_file(Path::new(p))
                .map_err(|e| format!("invalid {}: {}", file_flag, e))?,
        ),
        (None, Some(h)) => Some(
            ZeroizingSeed::from_hex_str(h)
                .map_err(|_| format!("invalid {} (value redacted)", hex_flag))?,
        ),
        (None, None) => {
            if required {
                return Err(format!(
                    "missing required '{}' or '{}'",
                    file_flag, hex_flag
                ));
            }
            if flags.contains_key(height_flag) {
                return Err(format!(
                    "'{}' cannot be used without '{}' or '{}'",
                    height_flag, file_flag, hex_flag
                ));
            }
            None
        }
    };
    let Some(seed) = seed else {
        return Ok(None);
    };
    let height: u8 = match flags.get(height_flag) {
        Some(s) => {
            let t = s.trim();
            if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("invalid {} (expected integer 1..=10)", height_flag));
            }
            t.parse::<u8>()
                .map_err(|_| format!("invalid {} (u8 overflow)", height_flag))?
        }
        None => 4,
    };
    let kp = HashMerkleKeypair::from_zeroizing_seed(&seed, height).map_err(|e| e.to_string())?;
    drop(seed);
    Ok(Some(kp))
}

fn parse_strict_cli_u32(s: &str, flag: &str) -> Result<u32, String> {
    let t = s.trim();
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {} (expected non-negative u32)", flag));
    }
    t.parse::<u32>()
        .map_err(|_| format!("invalid {} (u32 overflow)", flag))
}

fn load_optional_sk_or_pubkey(
    flags: &BTreeMap<String, String>,
    wif_flag: &str,
    wif_file_flag: &str,
    pubkey_flag: &str,
) -> Result<(Option<SecretKey>, [u8; 33]), String> {
    let has_wif = flags.contains_key(wif_flag) || flags.contains_key(wif_file_flag);
    let has_pk = flags.contains_key(pubkey_flag);
    if has_wif && has_pk {
        return Err(format!(
            "specify either '{}/{}' or '{}', not both",
            wif_flag, wif_file_flag, pubkey_flag
        ));
    }
    if has_wif {
        let sk = load_secret_key_from_flags(flags, wif_flag, wif_file_flag)?;
        let pk = sk.compressed_pubkey();
        Ok((Some(sk), pk))
    } else if let Some(pk_str) = flags.get(pubkey_flag) {
        let pk = parse_pubkey_33(pk_str, pubkey_flag)?;
        Ok((None, pk))
    } else {
        Err(format!(
            "missing signer identity: specify '{}', '{}', or '{}'",
            wif_flag, wif_file_flag, pubkey_flag
        ))
    }
}

fn cmd_pq_bind(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--wif",
            "--wif-file",
            "--pq-seed-file",
            "--pq-seed-hex",
            "--pq-height",
            "--pq-leaf",
            "--pq-registry",
            "--role",
            "--timestamp",
        ],
    )?;
    let sk = load_secret_key_from_flags(&flags, "--wif", "--wif-file")?;
    let kp = load_pq_keypair_from_flags(
        &flags,
        "--pq-seed-file",
        "--pq-seed-hex",
        "--pq-height",
        true,
    )?
    .ok_or_else(|| "missing PQ seed".to_string())?;
    let pq_leaf = match flags.get("--pq-leaf") {
        Some(s) => parse_strict_cli_u32(s, "--pq-leaf")?,
        None => 0,
    };
    let role = WotRole::parse(req_flag(&flags, "--role")?)?;
    let bound_at = parse_timestamp(&flags)?;
    let store = pq_registry_store(&flags, &["--pq-seed-file"])?;
    let binding =
        PqIdentityBinding::create_initial_at_leaf_guarded(&store, &sk, &kp, pq_leaf, role, bound_at)?;
    println!("{}", binding.to_json());
    Ok(())
}

fn cmd_pq_rotate(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--wif",
            "--wif-file",
            "--pubkey",
            "--prev-pq-seed-file",
            "--prev-pq-seed-hex",
            "--prev-pq-height",
            "--prev-pq-leaf",
            "--new-pq-seed-file",
            "--new-pq-seed-hex",
            "--new-pq-height",
            "--new-pq-leaf",
            "--pq-registry",
            "--role",
            "--timestamp",
        ],
    )?;
    let (opt_sk, pk) =
        load_optional_sk_or_pubkey(&flags, "--wif", "--wif-file", "--pubkey")?;
    let prev_kp = load_pq_keypair_from_flags(
        &flags,
        "--prev-pq-seed-file",
        "--prev-pq-seed-hex",
        "--prev-pq-height",
        true,
    )?
    .ok_or_else(|| "missing previous PQ seed".to_string())?;
    let prev_leaf = parse_strict_cli_u32(req_flag(&flags, "--prev-pq-leaf")?, "--prev-pq-leaf")?;
    let new_kp = load_pq_keypair_from_flags(
        &flags,
        "--new-pq-seed-file",
        "--new-pq-seed-hex",
        "--new-pq-height",
        true,
    )?
    .ok_or_else(|| "missing new PQ seed".to_string())?;
    let new_leaf = match flags.get("--new-pq-leaf") {
        Some(s) => parse_strict_cli_u32(s, "--new-pq-leaf")?,
        None => 0,
    };
    let role = WotRole::parse(req_flag(&flags, "--role")?)?;
    let bound_at = parse_timestamp(&flags)?;
    let store = pq_registry_store(&flags, &["--prev-pq-seed-file", "--new-pq-seed-file"])?;
    let binding = PqIdentityBinding::create_rotation_at_leaves_guarded(
        &store,
        pk,
        opt_sk.as_ref(),
        &prev_kp,
        prev_leaf,
        &new_kp,
        new_leaf,
        role,
        bound_at,
    )?;
    println!("{}", binding.to_json());
    Ok(())
}

fn cmd_pq_vouch(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--wif",
            "--wif-file",
            "--issuer",
            "--pq-seed-file",
            "--pq-seed-hex",
            "--pq-height",
            "--pq-leaf",
            "--pq-registry",
            "--subject",
            "--subject-pq-root",
            "--role",
            "--weight",
            "--note",
            "--note-hash",
            "--timestamp",
        ],
    )?;
    let (opt_sk, issuer_pk) =
        load_optional_sk_or_pubkey(&flags, "--wif", "--wif-file", "--issuer")?;
    let kp = load_pq_keypair_from_flags(
        &flags,
        "--pq-seed-file",
        "--pq-seed-hex",
        "--pq-height",
        true,
    )?
    .ok_or_else(|| "missing PQ seed".to_string())?;
    let pq_leaf = parse_strict_cli_u32(req_flag(&flags, "--pq-leaf")?, "--pq-leaf")?;
    let subject_pk = parse_pubkey_33(req_flag(&flags, "--subject")?, "--subject")?;
    let subject_pq_root = match flags.get("--subject-pq-root") {
        Some(s) => Some(parse_bytes_32(s, "--subject-pq-root")?),
        None => None,
    };
    let role = WotRole::parse(req_flag(&flags, "--role")?)?;
    let weight_raw = req_flag(&flags, "--weight")?.trim();
    if weight_raw.is_empty() || !weight_raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid --weight (expected integer 1..=100)".to_string());
    }
    let weight: u8 = weight_raw
        .parse()
        .map_err(|_| "invalid --weight (u8 overflow)".to_string())?;
    let note_hash = parse_hash_or_text(&flags, "--note", "--note-hash")?;
    let issued_at = parse_timestamp(&flags)?;
    let store = pq_registry_store(&flags, &["--pq-seed-file"])?;
    let att = PqWotAttestation::create_signed_at_leaf_guarded(
        &store,
        issuer_pk,
        opt_sk.as_ref(),
        &kp,
        pq_leaf,
        subject_pk,
        subject_pq_root,
        role,
        AttestationKind::Vouch { weight },
        issued_at,
        note_hash,
    )?;
    println!("{}", att.to_json());
    Ok(())
}

fn cmd_pq_revoke(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--wif",
            "--wif-file",
            "--issuer",
            "--pq-seed-file",
            "--pq-seed-hex",
            "--pq-height",
            "--pq-leaf",
            "--pq-registry",
            "--subject",
            "--subject-pq-root",
            "--role",
            "--reason",
            "--reason-hash",
            "--timestamp",
        ],
    )?;
    let (opt_sk, issuer_pk) =
        load_optional_sk_or_pubkey(&flags, "--wif", "--wif-file", "--issuer")?;
    let kp = load_pq_keypair_from_flags(
        &flags,
        "--pq-seed-file",
        "--pq-seed-hex",
        "--pq-height",
        true,
    )?
    .ok_or_else(|| "missing PQ seed".to_string())?;
    let pq_leaf = parse_strict_cli_u32(req_flag(&flags, "--pq-leaf")?, "--pq-leaf")?;
    let subject_pk = parse_pubkey_33(req_flag(&flags, "--subject")?, "--subject")?;
    let subject_pq_root = match flags.get("--subject-pq-root") {
        Some(s) => Some(parse_bytes_32(s, "--subject-pq-root")?),
        None => None,
    };
    let role = WotRole::parse(req_flag(&flags, "--role")?)?;
    let reason_hash = parse_hash_or_text(&flags, "--reason", "--reason-hash")?;
    let issued_at = parse_timestamp(&flags)?;
    let store = pq_registry_store(&flags, &["--pq-seed-file"])?;
    let att = PqWotAttestation::create_signed_at_leaf_guarded(
        &store,
        issuer_pk,
        opt_sk.as_ref(),
        &kp,
        pq_leaf,
        subject_pk,
        subject_pq_root,
        role,
        AttestationKind::Revoke { reason_hash },
        issued_at,
        [0u8; 32],
    )?;
    println!("{}", att.to_json());
    Ok(())
}

fn cmd_bond_delegate(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--wif",
            "--wif-file",
            "--pq-seed-file",
            "--pq-seed-hex",
            "--pq-height",
            "--pq-leaf",
            "--pq-registry",
            "--network",
            "--bond-address",
            "--operator",
            "--role",
            "--share-bps",
            "--timestamp",
            "--expires-at",
        ],
    )?;
    let sk = load_secret_key_from_flags(&flags, "--wif", "--wif-file")?;
    let opt_kp = load_pq_keypair_from_flags(
        &flags,
        "--pq-seed-file",
        "--pq-seed-hex",
        "--pq-height",
        false,
    )?;
    if opt_kp.is_none() && flags.contains_key("--pq-leaf") {
        return Err("'--pq-leaf' requires '--pq-seed-file' or '--pq-seed-hex'".to_string());
    }
    let pq_leaf = match flags.get("--pq-leaf") {
        Some(s) => parse_strict_cli_u32(s, "--pq-leaf")?,
        None => 0,
    };
    let network = req_flag(&flags, "--network")?;
    let bond_addr = req_flag(&flags, "--bond-address")?.to_string();
    let operator_pk = parse_pubkey_33(req_flag(&flags, "--operator")?, "--operator")?;
    let role = WotRole::parse(req_flag(&flags, "--role")?)?;
    let bps_raw = req_flag(&flags, "--share-bps")?.trim();
    if bps_raw.is_empty() || !bps_raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid --share-bps (expected integer 1..=10000)".to_string());
    }
    let share_bps: u16 = bps_raw
        .parse()
        .map_err(|_| "invalid --share-bps (u16 overflow)".to_string())?;
    let issued_at = parse_timestamp(&flags)?;
    let expires_at = match flags.get("--expires-at") {
        Some(s) => Some(parse_strict_cli_u64(s, "--expires-at")?),
        None => None,
    };
    let bond_pq = opt_kp.as_ref().map(|kp| (kp, pq_leaf));
    let proof = match bond_pq {
        Some(bp) => {
            let store = pq_registry_store(&flags, &["--pq-seed-file"])?;
            BondDelegationProof::create_signed_at_leaf_guarded(
                &store,
                network,
                bond_addr,
                &sk,
                Some(bp),
                operator_pk,
                role,
                share_bps,
                issued_at,
                expires_at,
            )?
        }
        None => {
            if flags.contains_key("--pq-registry") {
                return Err("'--pq-registry' requires '--pq-seed-file' or '--pq-seed-hex'".to_string());
            }
            BondDelegationProof::create_signed_at_leaf(
                network,
                bond_addr,
                &sk,
                None,
                operator_pk,
                role,
                share_bps,
                issued_at,
                expires_at,
            )?
        }
    };
    println!("{}", proof.to_json());
    Ok(())
}

fn cmd_bond_revoke(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--wif",
            "--wif-file",
            "--bond-pubkey",
            "--pq-seed-file",
            "--pq-seed-hex",
            "--pq-height",
            "--pq-leaf",
            "--pq-registry",
            "--network",
            "--bond-address",
            "--operator",
            "--role",
            "--timestamp",
        ],
    )?;
    let (opt_sk, bond_pk) =
        load_optional_sk_or_pubkey(&flags, "--wif", "--wif-file", "--bond-pubkey")?;
    let opt_kp = load_pq_keypair_from_flags(
        &flags,
        "--pq-seed-file",
        "--pq-seed-hex",
        "--pq-height",
        false,
    )?;
    if opt_kp.is_none() && flags.contains_key("--pq-leaf") {
        return Err("'--pq-leaf' requires '--pq-seed-file' or '--pq-seed-hex'".to_string());
    }
    let pq_leaf = match flags.get("--pq-leaf") {
        Some(s) => parse_strict_cli_u32(s, "--pq-leaf")?,
        None => 0,
    };
    let network = req_flag(&flags, "--network")?;
    let bond_addr = req_flag(&flags, "--bond-address")?.to_string();
    let operator_pk = parse_pubkey_33(req_flag(&flags, "--operator")?, "--operator")?;
    let role = WotRole::parse(req_flag(&flags, "--role")?)?;
    let revoked_at = parse_timestamp(&flags)?;
    let bond_pq = opt_kp.as_ref().map(|kp| (kp, pq_leaf));
    let rev = match bond_pq {
        Some(bp) => {
            let store = pq_registry_store(&flags, &["--pq-seed-file"])?;
            BondRevocationProof::create_signed_at_leaf_guarded(
                &store,
                network,
                bond_addr,
                opt_sk.as_ref(),
                bond_pk,
                Some(bp),
                operator_pk,
                role,
                revoked_at,
            )?
        }
        None => {
            if flags.contains_key("--pq-registry") {
                return Err("'--pq-registry' requires '--pq-seed-file' or '--pq-seed-hex'".to_string());
            }
            BondRevocationProof::create_signed_at_leaf(
                network,
                bond_addr,
                opt_sk.as_ref(),
                bond_pk,
                None,
                operator_pk,
                role,
                revoked_at,
            )?
        }
    };
    println!("{}", rev.to_json());
    Ok(())
}


fn cmd_bond_credit(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--file",
            "--revocation-file",
            "--network",
            "--bond-address",
            "--operator",
            "--role",
            "--confirmed-willets",
            "--alpha-bps",
            "--timestamp",
            "--mode",
            "--mcqr-root",
        ],
    )?;
    let (mode, mode_label) = match flags
        .get("--mode")
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        None | Some("hybrid") | Some("hybrid-dual") => (PostAlgebraicMode::HybridDual, "hybrid"),
        Some("hash-only") | Some("emergency") => {
            (PostAlgebraicMode::HashOnlyEmergency, "hash-only")
        }
        Some(other) => {
            return Err(format!(
                "unsupported --mode '{}' (use hybrid or hash-only)",
                other
            ))
        }
    };
    let mcqr_root = match flags.get("--mcqr-root") {
        Some(s) => Some(parse_bytes_32(s, "--mcqr-root")?),
        None => None,
    };
    if mode == PostAlgebraicMode::HashOnlyEmergency && mcqr_root.is_none() {
        return Err(
            "'--mode hash-only' bond-credit requires '--mcqr-root <64hex>' to anchor the bond signer's PQ root"
                .to_string(),
        );
    }
    let raw = read_capped_utf8(
        Path::new(req_flag(&flags, "--file")?),
        MAX_PQ_ARTIFACT_JSON_BYTES,
    )?;
    let delegation = match parse_pq_wot_artifact_json(&raw)? {
        PqWotArtifact::BondDelegation(d) => d,
        other => {
            return Err(format!(
                "--file must contain a bond_delegation artifact, got '{}'",
                other.kind_str()
            ))
        }
    };
    let now = parse_timestamp(&flags)?;
    let mut ledger = BondCapacityLedger::new();
    ledger.ingest_delegation(delegation, now, mode, mcqr_root.as_ref())?;
    if let Some(rev_path) = flags.get("--revocation-file") {
        let raw_rev = read_capped_utf8(Path::new(rev_path), MAX_PQ_ARTIFACT_JSON_BYTES)?;
        let rev = match parse_pq_wot_artifact_json(&raw_rev)? {
            PqWotArtifact::BondRevocation(r) => r,
            other => {
                return Err(format!(
                    "--revocation-file must contain a bond_revocation artifact, got '{}'",
                    other.kind_str()
                ))
            }
        };
        ledger.ingest_revocation(rev, mode, mcqr_root.as_ref())?;
    }
    let network = req_flag(&flags, "--network")?;
    let bond_addr = req_flag(&flags, "--bond-address")?;
    let operator_pk = parse_pubkey_33(req_flag(&flags, "--operator")?, "--operator")?;
    let role = WotRole::parse(req_flag(&flags, "--role")?)?;
    let confirmed = parse_strict_cli_u64(
        req_flag(&flags, "--confirmed-willets")?,
        "--confirmed-willets",
    )?;
    let credited = ledger.credited_bond_willets(
        network,
        bond_addr,
        &operator_pk,
        role,
        confirmed,
        now,
        mcqr_root.as_ref(),
    );
    match flags.get("--alpha-bps") {
        Some(s) => {
            let alpha_raw = parse_strict_cli_u64(s, "--alpha-bps")?;
            let alpha_bps: u32 = alpha_raw
                .try_into()
                .map_err(|_| "invalid --alpha-bps (u32 overflow)".to_string())?;
            let max_trade = ledger.max_trade_exposure_willets(
                network,
                bond_addr,
                &operator_pk,
                role,
                confirmed,
                alpha_bps,
                now,
                mcqr_root.as_ref(),
            );
            println!(
                "{{\"credited_willets\":{},\"max_trade_willets\":{},\"alpha_bps\":{},\"mode\":\"{}\"}}",
                credited, max_trade, alpha_bps, mode_label
            );
        }
        None => {
            println!(
                "{{\"credited_willets\":{},\"mode\":\"{}\"}}",
                credited, mode_label
            );
        }
    }
    Ok(())
}

fn cmd_pq_verify(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &["--file", "--mode", "--mcqr-root", "--expected-pq-root"],
    )?;
    let path = Path::new(req_flag(&flags, "--file")?);
    let raw = read_capped_utf8(path, MAX_PQ_ARTIFACT_JSON_BYTES)?;
    let (mode, mode_label) = match flags
        .get("--mode")
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        None | Some("hybrid") | Some("hybrid-dual") => (PostAlgebraicMode::HybridDual, "hybrid"),
        Some("hash-only") | Some("emergency") => {
            (PostAlgebraicMode::HashOnlyEmergency, "hash-only")
        }
        Some(other) => {
            return Err(format!(
                "unsupported --mode '{}' (use hybrid or hash-only)",
                other
            ))
        }
    };
    let expected_pq_root = match (flags.get("--mcqr-root"), flags.get("--expected-pq-root")) {
        (Some(_), Some(_)) => {
            return Err(
                "specify only one of '--mcqr-root' or '--expected-pq-root'".to_string(),
            )
        }
        (Some(s), None) => Some(parse_bytes_32(s, "--mcqr-root")?),
        (None, Some(s)) => Some(parse_bytes_32(s, "--expected-pq-root")?),
        (None, None) => None,
    };
    if mode == PostAlgebraicMode::HashOnlyEmergency && expected_pq_root.is_none() {
        return Err(
            "stateless '--mode hash-only' verification requires '--expected-pq-root <64hex>' (or '--mcqr-root <64hex>') to anchor signer identity"
                .to_string(),
        );
    }
    let artifact = parse_pq_wot_artifact_json(&raw)?;
    if !artifact.verify(mode, expected_pq_root.as_ref())? {
        return Err(format!(
            "{} cryptographic verification FAILED under mode '{}'",
            artifact.kind_str(),
            mode_label
        ));
    }
    println!(
        "{{\"verified\":true,\"kind\":\"{}\",\"mode\":\"{}\"}}",
        artifact.kind_str(),
        mode_label
    );
    Ok(())
}
