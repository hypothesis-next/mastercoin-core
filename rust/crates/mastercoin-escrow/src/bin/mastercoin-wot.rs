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
    load_or_new_mirror_cursors, load_or_new_wot_graph, parse_verified_artifact_json,
    save_mirror_cursors, save_wot_graph, sync_mirrors_into_graph, AnonymousReview,
    AttestationKind, BlindReviewToken, BlindedTradeProof, IdentityCard, MirrorCursorBook,
    ReceiptOutcome, WotAttestation, WotMirrorClient, WotMirrorServer, WotRole, MAX_BUNDLE_BYTES,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::address::Network;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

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
         \x20             [--socks5 <127.0.0.1:9050>] [--since <u64> | --cursors <path>] [--min-mirrors <N>]"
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

fn cmd_blind_sign(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &[
            "--wif",
            "--wif-file",
            "--nonce-wif",
            "--nonce-wif-file",
            "--blinded-challenge",
        ],
    )?;
    let issuer_sk = load_secret_key_from_flags(&flags, "--wif", "--wif-file")?;
    let nonce_sk = load_secret_key_from_flags(&flags, "--nonce-wif", "--nonce-wif-file")?;
    let blinded_c = parse_bytes_32(req_flag(&flags, "--blinded-challenge")?, "--blinded-challenge")?;
    let blind_s = BlindReviewToken::issue_blind_signature(&issuer_sk, nonce_sk, &blinded_c)?;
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
