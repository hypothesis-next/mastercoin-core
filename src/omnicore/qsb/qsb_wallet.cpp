// Copyright (c) 2026 The Omni Core developers
// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <omnicore/qsb/qsb_wallet.h>
#include <omnicore/qsb/qsb_script_assembler.h>
#include <omnicore/qsb/qsb_spend_builder.h>

#include <omnicore/qsb/qsb_job_builder.h>
#include <omnicore/qsb/qsb_local_verifier.h>

#include <bech32.h>
#include <chainparams.h>
#include <hash.h>
#include <interfaces/wallet.h>
#include <key_io.h>
#include <omnicore/omnicore.h>
#include <omnicore/rules.h>
#include <omnicore/utilsbitcoin.h>
#include <omnicore/validationinterface.h>
#include <omnicore/walletutils.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <script/interpreter.h>
#include <script/standard.h>
#include <serialize.h>
#include <streams.h>
#include <uint256.h>
#ifdef ENABLE_WALLET
#include <boost/signals2/connection.hpp>
#include <clientversion.h>
#include <random.h>
#include <support/cleanse.h>
#include <wallet/crypter.h>
#include <wallet/ismine.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>
#endif

#include <algorithm>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <variant>

// Static constexpr member definitions
constexpr int QSBWallet::DEFAULT_MIN_POOL_SIZE;
constexpr int QSBWallet::DEFAULT_MAX_POOL_SIZE;
constexpr int QSBWallet::DEFAULT_HORS_NUM_KEYS;
constexpr size_t QSBWallet::MAX_PENDING_MATERIAL;

// ---------------------------------------------------------------------------
// Construction / Initialization
// ---------------------------------------------------------------------------

QSBWallet::QSBWallet()
{
    QSBPoolConfig pool_config;
    pool_config.min_size = DEFAULT_MIN_POOL_SIZE;
    pool_config.max_size = DEFAULT_MAX_POOL_SIZE;
    pool_config.hors_num_keys = DEFAULT_HORS_NUM_KEYS;

    m_pool = std::make_unique<QSBPreGenPool>(pool_config);
    m_transport = std::make_unique<QSBLumerinTransport>();
    m_client = std::make_unique<QSBMorpheusClient>();
}

QSBWallet::~QSBWallet()
{
    Shutdown();
}

void QSBWallet::Initialize()
{
    bool expected = false;
    if (!m_initialized.compare_exchange_strong(expected, true)) {
        return;
    }

    // Connect Lumerin transport to Morpheus client
    m_transport->InstallOn(*m_client);

    // Start the pre-gen pool worker thread
    m_pool->Start();
}

void QSBWallet::Shutdown()
{
    if (!m_initialized.exchange(false)) {
        return;
    }

    if (m_pool) {
        m_pool->Stop();
    }
    // Wipe in-RAM secret HORS preimages on shutdown (HORSKeyMaterial::~HORSKeyMaterial cleanses).
    {
        std::lock_guard<std::mutex> lock(m_material_mutex);
        m_pending_material.clear();
        m_material_store.clear();
#ifdef ENABLE_WALLET
        m_cwallet = nullptr;
#endif
    }
}

#ifdef ENABLE_WALLET
namespace {

struct WalletEncryptionSnapshot {
    bool attached{false};
    bool is_crypted{false};
    bool is_locked{false};
    wallet::CKeyingMaterial master_key;
};

WalletEncryptionSnapshot SnapshotWalletEncryption(wallet::CWallet* cwallet)
{
    WalletEncryptionSnapshot snap;
    if (!cwallet) {
        return snap;
    }
    LOCK(cwallet->cs_wallet);
    snap.attached = true;
    snap.is_crypted = cwallet->IsCrypted();
    snap.is_locked = cwallet->IsLocked();
    if (snap.is_crypted && !snap.is_locked) {
        snap.master_key = cwallet->GetEncryptionKey();
    }
    return snap;
}

struct OptionalWalletLock {
    std::optional<UniqueLock<RecursiveMutex>> lock;
    explicit OptionalWalletLock(wallet::CWallet* cwallet)
    {
        if (cwallet) {
            lock.emplace(cwallet->cs_wallet, "cwallet->cs_wallet", __FILE__, __LINE__);
        }
    }
};

void StripSecretsFromMaterial(QSBScriptMaterial& mat) noexcept
{
    for (auto& r : mat.rounds) {
        r.Cleanse();
        r.preimages.clear();
    }
    memory_cleanse(mat.pin_k.begin(), mat.pin_k.size());
    mat.pin_k.SetNull();
    memory_cleanse(mat.r1_k.begin(), mat.r1_k.size());
    mat.r1_k.SetNull();
    memory_cleanse(mat.r2_k.begin(), mat.r2_k.size());
    mat.r2_k.SetNull();
}

uint256 ComputeQSBSecretIntegrityTag(const CScript& script,
                                     const std::vector<std::vector<unsigned char>>& r0_pre,
                                     const std::vector<std::vector<unsigned char>>& r1_pre,
                                     const uint256& pin_k,
                                     const uint256& r1_k,
                                     const uint256& r2_k)
{
    CHashWriter hw(SER_DISK, CLIENT_VERSION);
    hw << std::string("Mastercoin-QSB-Secret-v1") << script << r0_pre << r1_pre << pin_k << r1_k << r2_k;
    return hw.GetSHA256();
}

bool SerializeQSBPublicPayload(const QSBScriptMaterial& mat,
                               const QSBConfig& cfg,
                               const CScript& script,
                               CAmount amount,
                               bool spend_built,
                               std::vector<unsigned char>& out)
{
    if (mat.rounds.size() != 2 || script.empty()) {
        return false;
    }
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    const uint8_t pub_ver = 1;
    const uint8_t hash_mode = static_cast<uint8_t>(cfg.hash_mode);
    ss << pub_ver
       << static_cast<int32_t>(cfg.n)
       << static_cast<int32_t>(cfg.t1_signed)
       << static_cast<int32_t>(cfg.t1_bonus)
       << static_cast<int32_t>(cfg.t2_signed)
       << static_cast<int32_t>(cfg.t2_bonus)
       << hash_mode
       << script
       << amount
       << spend_built
       << mat.pin_sig
       << mat.sig_r1
       << mat.sig_r2
       << mat.pin_r
       << mat.pin_s
       << mat.r1_r
       << mat.r1_s
       << mat.r2_r
       << mat.r2_s;
    for (int r = 0; r < 2; ++r) {
        ss << static_cast<int32_t>(mat.rounds[r].num_keys)
           << mat.rounds[r].commitments
           << mat.rounds[r].scriptcode_midstate
           << mat.rounds[r].dummy_sigs;
    }
    const unsigned char* p = UCharCast(ss.data());
    out.assign(p, p + ss.size());
    return true;
}

bool DeserializeQSBPublicPayload(const std::vector<unsigned char>& blob,
                                 QSBScriptMaterial& mat,
                                 QSBConfig& cfg,
                                 CScript& script,
                                 CAmount& amount,
                                 bool& spend_built)
{
    if (blob.empty()) {
        return false;
    }
    try {
        CDataStream ss(blob, SER_DISK, CLIENT_VERSION);
        uint8_t pub_ver = 0;
        int32_t n = 0, t1s = 0, t1b = 0, t2s = 0, t2b = 0;
        uint8_t hash_mode = 0;
        ss >> pub_ver >> n >> t1s >> t1b >> t2s >> t2b >> hash_mode;
        if (pub_ver != 1 || hash_mode > 2 || n <= 0 || n > 1024) {
            return false;
        }
        cfg = QSBConfig(n, t1s, t1b, t2s, t2b, static_cast<QSBHashMode>(hash_mode));
        mat = QSBScriptMaterial();
        mat.rounds.resize(2);
        ss >> script
           >> amount
           >> spend_built
           >> mat.pin_sig
           >> mat.sig_r1
           >> mat.sig_r2
           >> mat.pin_r
           >> mat.pin_s
           >> mat.r1_r
           >> mat.r1_s
           >> mat.r2_r
           >> mat.r2_s;
        if (script.empty() || mat.pin_sig.size() != 9 || mat.sig_r1.size() != 9 || mat.sig_r2.size() != 9) {
            return false;
        }
        for (int r = 0; r < 2; ++r) {
            int32_t num_keys = 0;
            ss >> num_keys
               >> mat.rounds[r].commitments
               >> mat.rounds[r].scriptcode_midstate
               >> mat.rounds[r].dummy_sigs;
            mat.rounds[r].num_keys = num_keys;
            if (mat.rounds[r].commitments.size() != static_cast<size_t>(cfg.n) ||
                mat.rounds[r].dummy_sigs.size() != static_cast<size_t>(cfg.n)) {
                return false;
            }
        }
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

bool BuildWalletQSBRecord(const QSBScriptMaterial& mat,
                          const QSBConfig& cfg,
                          const CScript& script,
                          CAmount amount,
                          bool spend_built,
                          const WalletEncryptionSnapshot& snap,
                          wallet::WalletQSBRecord& out_rec)
{
    if (mat.rounds.size() != 2 ||
        mat.rounds[0].preimages.empty() ||
        mat.rounds[1].preimages.empty()) {
        return false;
    }
    out_rec = wallet::WalletQSBRecord{};
    out_rec.version = wallet::WalletQSBRecord::CURRENT_VERSION;
    if (!SerializeQSBPublicPayload(mat, cfg, script, amount, spend_built, out_rec.public_payload)) {
        return false;
    }

    const uint256 tag = ComputeQSBSecretIntegrityTag(
        script, mat.rounds[0].preimages, mat.rounds[1].preimages, mat.pin_k, mat.r1_k, mat.r2_k);

    wallet::CKeyingMaterial plain;
    {
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        const uint8_t sec_ver = 1;
        ss << sec_ver
           << mat.rounds[0].preimages
           << mat.rounds[1].preimages
           << mat.pin_k
           << mat.r1_k
           << mat.r2_k
           << tag;
        const unsigned char* p = UCharCast(ss.data());
        plain.assign(p, p + ss.size());
        if (!ss.empty()) {
            memory_cleanse(ss.data(), ss.size());
        }
    }

    if (snap.is_crypted) {
        if (snap.is_locked || snap.master_key.empty()) {
            return false;
        }
        GetStrongRandBytes(out_rec.iv);
        if (!wallet::EncryptSecret(snap.master_key, plain, out_rec.iv, out_rec.secret_payload)) {
            return false;
        }
        out_rec.encrypted = true;
    } else {
        out_rec.iv.SetNull();
        out_rec.secret_payload.assign(plain.begin(), plain.end());
        out_rec.encrypted = false;
    }
    return true;
}

bool UpdateWalletQSBRecordPublicOnly(const wallet::WalletQSBRecord& existing,
                                     const QSBScriptMaterial& mat,
                                     const QSBConfig& cfg,
                                     const CScript& script,
                                     CAmount amount,
                                     bool spend_built,
                                     wallet::WalletQSBRecord& out_rec)
{
    out_rec = existing;
    return SerializeQSBPublicPayload(mat, cfg, script, amount, spend_built, out_rec.public_payload);
}

bool PopulateMaterialSecretsFromRecord(const wallet::WalletQSBRecord& rec,
                                       const CScript& script,
                                       const WalletEncryptionSnapshot& snap,
                                       QSBScriptMaterial& mat,
                                       std::string* out_err = nullptr)
{
    if (mat.rounds.size() != 2) {
        if (out_err) *out_err = "Stored QSB material is incomplete";
        return false;
    }
    if (!mat.rounds[0].preimages.empty() && !mat.rounds[1].preimages.empty()) {
        return true;
    }

    wallet::CKeyingMaterial plain;
    if (rec.encrypted) {
        if (snap.is_locked || snap.master_key.empty()) {
            if (out_err) *out_err = "Wallet is locked; unlock with walletpassphrase to access encrypted QSB key material";
            return false;
        }
        if (!wallet::DecryptSecret(snap.master_key, rec.secret_payload, rec.iv, plain)) {
            if (out_err) *out_err = "Failed to decrypt QSB secret key material from wallet.dat";
            return false;
        }
    } else {
        plain.assign(rec.secret_payload.begin(), rec.secret_payload.end());
    }

    CDataStream ss(Span<const uint8_t>{plain.data(), plain.size()}, SER_DISK, CLIENT_VERSION);

    try {
        uint8_t sec_ver = 0;
        std::vector<std::vector<unsigned char>> r0_pre, r1_pre;
        uint256 pin_k, r1_k, r2_k, stored_tag;
        ss >> sec_ver >> r0_pre >> r1_pre >> pin_k >> r1_k >> r2_k >> stored_tag;
        if (sec_ver != 1) {
            if (out_err) *out_err = "Unsupported QSB secret record version";
            return false;
        }
        const uint256 expected_tag = ComputeQSBSecretIntegrityTag(script, r0_pre, r1_pre, pin_k, r1_k, r2_k);
        if (stored_tag != expected_tag) {
            if (out_err) *out_err = "QSB secret key material integrity verification failed";
            return false;
        }
        if (r0_pre.size() != mat.rounds[0].commitments.size() ||
            r1_pre.size() != mat.rounds[1].commitments.size()) {
            if (out_err) *out_err = "QSB secret preimage count does not match commitments";
            return false;
        }
        for (size_t i = 0; i < r0_pre.size(); ++i) {
            if (ComputeHash160(r0_pre[i]) != mat.rounds[0].commitments[i]) {
                if (out_err) *out_err = "QSB Round 1 preimage commitment verification failed";
                return false;
            }
        }
        for (size_t i = 0; i < r1_pre.size(); ++i) {
            if (ComputeHash160(r1_pre[i]) != mat.rounds[1].commitments[i]) {
                if (out_err) *out_err = "QSB Round 2 preimage commitment verification failed";
                return false;
            }
        }
        mat.rounds[0].preimages = std::move(r0_pre);
        mat.rounds[1].preimages = std::move(r1_pre);
        mat.pin_k = pin_k;
        mat.r1_k = r1_k;
        mat.r2_k = r2_k;
        return true;
    } catch (const std::exception&) {
        if (out_err) *out_err = "Corrupt QSB secret key material in wallet.dat";
        return false;
    }
}

} // namespace
#endif // ENABLE_WALLET

// ---------------------------------------------------------------------------
// Pool Operations
// ---------------------------------------------------------------------------

bool QSBWallet::AcquireReadyOutput(QSBPoolEntry& entry)
{
    if (!m_initialized.load()) {
        return false;
    }

    return m_pool->Acquire(entry);
}

bool QSBWallet::AcquireReadyOutputBlocking(QSBPoolEntry& entry, int timeout_ms)
{
    if (!m_initialized.load()) {
        return false;
    }

    return m_pool->AcquireBlocking(entry, static_cast<uint64_t>(timeout_ms));
}

void QSBWallet::GetPoolStatus(int& ready_count, int& target_count, bool& is_running)
{
    ready_count = static_cast<int>(m_pool->Size());
    target_count = DEFAULT_MAX_POOL_SIZE;
    is_running = m_pool->IsRunning();
}

// ---------------------------------------------------------------------------
// Address Encoding / Decoding
// ---------------------------------------------------------------------------

std::string QSBWallet::EncodeAddress(const CScript& script, const CChainParams& params)
{
    // Derive consensus QSBHash via ExtractDestination() and encode using
    // BIP 173 5-bit conversion (ConvertBits<8,5,true>) — never pass raw 8-bit
    // script bytes to bech32::Encode().
    CTxDestination dest;
    if (!ExtractDestination(script, dest) || !std::holds_alternative<QSBHash>(dest)) {
        return "";
    }
    const QSBHash& qsbHash = std::get<QSBHash>(dest);

    std::string hrp = "qs";
    const std::string& net = params.NetworkIDString();
    if (net == "test" || net == "signet") {
        hrp = "qst";
    } else if (net == "regtest") {
        hrp = "qsrt";
    }

    std::vector<unsigned char> data = {0}; // version 0
    ConvertBits<8, 5, true>([&](unsigned char c) { data.push_back(c); }, qsbHash.begin(), qsbHash.end());
    return bech32::Encode(bech32::Encoding::BECH32, hrp, data);
}

bool QSBWallet::DecodeAddress(const std::string& addr, CScript& script, std::string& error)
{
    script.clear();
    if (addr.empty()) {
        error = "Empty address";
        return false;
    }
    // A QSB Bech32 address (qs1/qst1/qsrt1...) carries only the 20-byte QSBHash,
    // not the ~9.78 KB bare scriptPubKey. Use DecodeDestination() + key_io to
    // validate QSBHash addresses and fundqsbaddress to fund pending material.
    error = "QSB Bech32 addresses encode a 20-byte QSBHash and cannot reconstruct a bare scriptPubKey";
    return false;
}

namespace {

constexpr char kBech32Alphabet[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
constexpr size_t kMaxQSBPaymentCodeChars = 17000;
constexpr uint8_t kQSBPaymentCodeVersion = 1;

std::string QSBPaymentCodeHrp(const CChainParams& params)
{
    const std::string& net = params.NetworkIDString();
    if (net == "test" || net == "signet") return "qsbt";
    if (net == "regtest") return "qsbrt";
    return "qsb";
}

std::array<unsigned char, 4> ComputeQSBPaymentCodeChecksum(const std::string& hrp,
                                                           const std::vector<unsigned char>& payload)
{
    static constexpr char kDomain[] = "Mastercoin:QSBPaymentCode:v1:";
    CHash256 hasher;
    hasher.Write(MakeUCharSpan(std::string(kDomain)));
    hasher.Write(MakeUCharSpan(hrp));
    const unsigned char sep = ':';
    hasher.Write(Span<const unsigned char>(&sep, 1));
    hasher.Write(payload);
    unsigned char digest[CHash256::OUTPUT_SIZE];
    hasher.Finalize(digest);
    return {digest[0], digest[1], digest[2], digest[3]};
}

std::string EncodeBech32AlphabetBytes(const std::vector<unsigned char>& raw)
{
    std::vector<unsigned char> five_bit;
    five_bit.reserve((raw.size() * 8 + 4) / 5);
    ConvertBits<8, 5, true>([&](unsigned char v) { five_bit.push_back(v); }, raw.begin(), raw.end());
    std::string out;
    out.reserve(five_bit.size());
    for (unsigned char v : five_bit) {
        out.push_back(kBech32Alphabet[v & 31]);
    }
    return out;
}

bool DecodeBech32AlphabetBytes(const std::string& dataPart, std::vector<unsigned char>& outRaw)
{
    outRaw.clear();
    if (dataPart.empty()) return false;

    static const std::array<int8_t, 128> rev = []() {
        std::array<int8_t, 128> t;
        t.fill(-1);
        for (int i = 0; i < 32; ++i) {
            t[static_cast<unsigned char>(kBech32Alphabet[i])] = static_cast<int8_t>(i);
        }
        return t;
    }();

    std::vector<unsigned char> five_bit;
    five_bit.reserve(dataPart.size());
    for (unsigned char ch : dataPart) {
        if (ch >= 128 || rev[ch] < 0) return false;
        five_bit.push_back(static_cast<unsigned char>(rev[ch]));
    }

    // Strict canonical 5->8 conversion: rejects trailing bits >= 5 or non-zero padding bits.
    if (!ConvertBits<5, 8, false>([&](unsigned char b) { outRaw.push_back(b); }, five_bit.begin(), five_bit.end())) {
        outRaw.clear();
        return false;
    }
    return true;
}

} // namespace

bool QSBWallet::IsPaymentCode(const std::string& str)
{
    std::string lower;
    lower.reserve(std::min<size_t>(str.size(), 8));
    for (size_t i = 0; i < str.size() && i < 8; ++i) {
        lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(str[i]))));
    }
    return lower.rfind("qsb1", 0) == 0 ||
           lower.rfind("qsbt1", 0) == 0 ||
           lower.rfind("qsbrt1", 0) == 0;
}

std::string QSBWallet::EncodePaymentCode(const CScript& script, const CChainParams& params)
{
    if (script.empty() || script.size() > 10000) {
        return "";
    }
    CTxDestination dest;
    if (!ExtractDestination(script, dest) || !std::holds_alternative<QSBHash>(dest)) {
        return "";
    }

    const std::string hrp = QSBPaymentCodeHrp(params);
    std::vector<unsigned char> payload;
    payload.reserve(3 + script.size());
    payload.push_back(kQSBPaymentCodeVersion);
    payload.push_back(static_cast<unsigned char>((script.size() >> 8) & 0xff));
    payload.push_back(static_cast<unsigned char>(script.size() & 0xff));
    payload.insert(payload.end(), script.begin(), script.end());

    const auto cksum = ComputeQSBPaymentCodeChecksum(hrp, payload);
    payload.insert(payload.end(), cksum.begin(), cksum.end());

    return hrp + "1" + EncodeBech32AlphabetBytes(payload);
}

bool QSBWallet::DecodePaymentCode(const std::string& code,
                                  const CChainParams& params,
                                  CScript& outScript,
                                  uint160& outQsbId,
                                  std::string& outError)
{
    outScript.clear();
    outQsbId.SetNull();

    if (code.empty() || code.size() > kMaxQSBPaymentCodeChars) {
        outError = "QSB payment code is empty or exceeds maximum allowed length";
        return false;
    }

    bool hasLower = false;
    bool hasUpper = false;
    std::string lower;
    lower.reserve(code.size());
    for (unsigned char c : code) {
        if (c >= 'a' && c <= 'z') hasLower = true;
        if (c >= 'A' && c <= 'Z') hasUpper = true;
        lower.push_back(static_cast<char>(std::tolower(c)));
    }
    if (hasLower && hasUpper) {
        outError = "QSB payment code must not mix uppercase and lowercase characters";
        return false;
    }

    const size_t sepPos = lower.find('1');
    if (sepPos == std::string::npos || sepPos == 0 || sepPos + 1 >= lower.size()) {
        outError = "QSB payment code is missing valid HRP separator '1'";
        return false;
    }
    const std::string hrp = lower.substr(0, sepPos);
    const std::string expectedHrp = QSBPaymentCodeHrp(params);
    if (hrp != expectedHrp) {
        outError = "QSB payment code network mismatch: expected prefix '" + expectedHrp +
                   "1...' for active network, got '" + hrp + "1...'";
        return false;
    }

    std::vector<unsigned char> wire;
    if (!DecodeBech32AlphabetBytes(lower.substr(sepPos + 1), wire)) {
        outError = "QSB payment code contains invalid base32 characters or non-canonical padding";
        return false;
    }
    if (wire.size() < 8) { // 1B version + 2B len + >=1B script + 4B checksum
        outError = "QSB payment code payload is truncated";
        return false;
    }

    std::vector<unsigned char> payload(wire.begin(), wire.end() - 4);
    const auto expectedCksum = ComputeQSBPaymentCodeChecksum(hrp, payload);
    if (!std::equal(expectedCksum.begin(), expectedCksum.end(), wire.end() - 4)) {
        outError = "QSB payment code checksum verification failed (corrupted or mistyped)";
        return false;
    }

    if (payload[0] != kQSBPaymentCodeVersion) {
        outError = "Unsupported QSB payment code version: " + std::to_string(payload[0]);
        return false;
    }
    const size_t scriptLen = (static_cast<size_t>(payload[1]) << 8) | static_cast<size_t>(payload[2]);
    if (scriptLen == 0 || scriptLen > 10000 || payload.size() != 3 + scriptLen) {
        outError = "QSB payment code script length mismatch";
        return false;
    }

    CScript candidate(payload.begin() + 3, payload.end());
    CTxDestination dest;
    if (!ExtractDestination(candidate, dest) || !std::holds_alternative<QSBHash>(dest)) {
        outError = "QSB payment code does not contain a valid consensus bare QSB scriptPubKey";
        return false;
    }

    outScript = std::move(candidate);
    outQsbId = uint160(std::get<QSBHash>(dest));
    return true;
}

// ---------------------------------------------------------------------------
// Job Creation / Verification
// ---------------------------------------------------------------------------

bool QSBWallet::CreateQSBJob(const QSBPoolEntry& entry, const QSBJobConfig& config, QSBJob& job)
{
    if (!m_initialized.load()) {
        return false;
    }

    QSBVerifyError verr;
    if (!ValidateKeyMaterial(entry.keys, verr)) {
        return false;
    }

    std::vector<QSBJob> jobs = BuildQSBJobs(entry.keys, config);
    if (jobs.empty()) {
        return false;
    }

    job = jobs[0];
    return true;
}

bool QSBWallet::VerifyResult(const QSBJob& job, const MorpheusJobResult& result, const HORSKeyMaterial& keys)
{
    // Always re-verify locally rather than trusting result.verified.
    QSBVerifyError err;
    if (job.type == "qsb_pinning") {
        QSBHashMode mode = QSBHashMode::SHA256;
        if (job.payload.isObject() && job.payload.exists("params") && job.payload["params"].isObject()) {
            const UniValue& params = job.payload["params"];
            if (params.exists("target") && params["target"].isStr() &&
                params["target"].get_str().find("ripemd160") != std::string::npos) {
                mode = QSBHashMode::RIPEMD160;
            }
        }
        return VerifyPinningResult(result.pinning, keys.scriptcode_midstate, err, mode);
    } else if (job.type == "qsb_digest") {
        int expected_subset = 9;
        if (job.payload.isObject() && job.payload.exists("params") && job.payload["params"].isObject()) {
            const UniValue& params = job.payload["params"];
            if (params.exists("subset_size") && params["subset_size"].isNum()) {
                expected_subset = params["subset_size"].getInt<int>();
            }
            if (params.exists("round") && params["round"].isNum() &&
                result.digest.round != params["round"].getInt<int>()) {
                return false;
            }
        }
        return VerifyDigestResult(result.digest, keys, expected_subset, err);
    }

    return false;
}

// ---------------------------------------------------------------------------
// QSB Output Assembly — Production Implementation
// ---------------------------------------------------------------------------

bool QSBWallet::AssembleQSBOutput(const QSBPoolEntry& entry, CScript& script, QSBScriptMaterial* out_material)
{
    // Config A: n=150, t1_signed=8, t1_bonus=1, t2_signed=7, t2_bonus=2, SHA256
    QSBConfig config = QSBConfig::ConfigA();
    QSBScriptMaterial material = QSBScriptAssembler::GenerateMaterial(config, false);

    // Use pool-provided CSPRNG HORS commitments & preimages for BOTH rounds while
    // preserving the globally disjoint dummy_sigs generated by QSBScriptAssembler
    // (pair_idx = i + round * n), so FindAndDelete never collides across rounds.
    if (static_cast<int>(entry.keys.commitments.size()) == config.n &&
        static_cast<int>(entry.keys.preimages.size()) == config.n) {
        material.rounds[0].num_keys = config.n;
        material.rounds[0].commitments = entry.keys.commitments;
        material.rounds[0].preimages = entry.keys.preimages;
    }
    if (static_cast<int>(entry.round2_keys.commitments.size()) == config.n &&
        static_cast<int>(entry.round2_keys.preimages.size()) == config.n) {
        material.rounds[1].num_keys = config.n;
        material.rounds[1].commitments = entry.round2_keys.commitments;
        material.rounds[1].preimages = entry.round2_keys.preimages;
    }

    script = QSBScriptAssembler::Assemble(material, config);

    if (script.size() < 5000 || script.size() > 10000) {
        script.clear();
        return false;
    }

    // Replace placeholder midstates with real SHA-256 digests of the assembled
    // scriptCode after FindAndDelete so GPU solvers & local verifiers bind to
    // the exact scriptPubKey.
    material.rounds[0].scriptcode_midstate = ComputeScriptCodeDigest(script, material.pin_sig);
    material.rounds[1].scriptcode_midstate = ComputeScriptCodeDigest(script, material.sig_r2);

    if (out_material) {
        *out_material = material;
    }

    return true;
}

bool QSBWallet::CreateQSBAddress(uint160& qsbId, CScript& script, int timeout_ms)
{
    if (!m_initialized.load()) {
        return false;
    }

#ifdef ENABLE_WALLET
    wallet::CWallet* cwallet = nullptr;
    {
        std::lock_guard<std::mutex> lock(m_material_mutex);
        cwallet = m_cwallet;
        if (m_pending_material.size() >= MAX_PENDING_MATERIAL) {
            return false;
        }
    }
    const WalletEncryptionSnapshot snap = SnapshotWalletEncryption(cwallet);
    if (snap.attached && snap.is_crypted && (snap.is_locked || snap.master_key.empty())) {
        return false;
    }
#else
    {
        std::lock_guard<std::mutex> lock(m_material_mutex);
        if (m_pending_material.size() >= MAX_PENDING_MATERIAL) {
            return false;
        }
    }
#endif

    QSBPoolEntry entry;
    bool acquired = false;

    if (timeout_ms > 0) {
        acquired = m_pool->AcquireBlocking(entry, static_cast<uint64_t>(timeout_ms));
    } else {
        acquired = m_pool->Acquire(entry);
    }

    if (!acquired) {
        return false;
    }

    QSBScriptMaterial material;
    if (!AssembleQSBOutput(entry, script, &material)) {
        return false;
    }

    if (entry.keys.commitments.empty()) {
        return false;
    }

    // Derive QSB ID through consensus ExtractDestination() so the returned
    // address always matches Solver() / QSBHash derivation.
    CTxDestination dest;
    if (!ExtractDestination(script, dest) || !std::holds_alternative<QSBHash>(dest)) {
        return false;
    }
    qsbId = static_cast<uint160>(std::get<QSBHash>(dest));

    PendingMaterial pm;
    pm.material = std::move(material);
    pm.config = QSBConfig::ConfigA();
    pm.script = script;
    pm.in_flight = false;

#ifdef ENABLE_WALLET
    OptionalWalletLock wlock(snap.attached ? cwallet : nullptr);
    if (snap.attached && cwallet) {
        auto rec = std::make_shared<wallet::WalletQSBRecord>();
        if (!BuildWalletQSBRecord(pm.material, pm.config, pm.script, /*amount=*/0, /*spend_built=*/false, snap, *rec)) {
            return false;
        }
        if (!wallet::WalletBatch(cwallet->GetDatabase()).WriteQSBPending(qsbId, *rec)) {
            return false;
        }
        if (snap.is_crypted) {
            StripSecretsFromMaterial(pm.material);
        }
        pm.persisted_record = std::move(rec);
    }
#endif

    {
        std::lock_guard<std::mutex> lock(m_material_mutex);
        if (m_pending_material.size() >= MAX_PENDING_MATERIAL) {
#ifdef ENABLE_WALLET
            if (snap.attached && cwallet) {
                wallet::WalletBatch(cwallet->GetDatabase()).EraseQSBPending(qsbId);
            }
#endif
            return false;
        }
        m_pending_material[qsbId] = std::move(pm);
    }

    return true;
}

bool QSBWallet::TakePendingMaterial(const uint160& qsbId,
                                     QSBScriptMaterial& material,
                                     CScript& script)
{
#ifdef ENABLE_WALLET
    wallet::CWallet* cwallet = nullptr;
    {
        std::lock_guard<std::mutex> lock(m_material_mutex);
        cwallet = m_cwallet;
    }
    OptionalWalletLock wlock(cwallet);
    const WalletEncryptionSnapshot snap = SnapshotWalletEncryption(cwallet);
#endif

    std::lock_guard<std::mutex> lock(m_material_mutex);
    auto it = m_pending_material.find(qsbId);
    if (it == m_pending_material.end() || it->second.in_flight) {
        return false;
    }
    QSBScriptMaterial resolved = it->second.material;
#ifdef ENABLE_WALLET
    if (it->second.persisted_record) {
        if (!PopulateMaterialSecretsFromRecord(*it->second.persisted_record, it->second.script, snap, resolved)) {
            return false;
        }
    }
    if (cwallet) {
        if (!wallet::WalletBatch(cwallet->GetDatabase()).EraseQSBPending(qsbId)) {
            return false;
        }
    }
#endif
    material = std::move(resolved);
    script = std::move(it->second.script);
    m_pending_material.erase(it);
    return true;
}

bool QSBWallet::ReservePendingMaterial(const uint160& qsbId,
                                        QSBScriptMaterial& material,
                                        CScript& script)
{
#ifdef ENABLE_WALLET
    wallet::CWallet* cwallet = nullptr;
    {
        std::lock_guard<std::mutex> lock(m_material_mutex);
        cwallet = m_cwallet;
    }
    OptionalWalletLock wlock(cwallet);
    const WalletEncryptionSnapshot snap = SnapshotWalletEncryption(cwallet);
#endif

    std::lock_guard<std::mutex> lock(m_material_mutex);
    auto it = m_pending_material.find(qsbId);
    if (it == m_pending_material.end() || it->second.in_flight) {
        return false;
    }
    QSBScriptMaterial resolved = it->second.material;
#ifdef ENABLE_WALLET
    if (it->second.persisted_record) {
        if (!PopulateMaterialSecretsFromRecord(*it->second.persisted_record, it->second.script, snap, resolved)) {
            return false;
        }
    }
#endif
    it->second.in_flight = true;
    material = std::move(resolved);
    script = it->second.script;
    return true;
}

void QSBWallet::ReleasePendingMaterial(const uint160& qsbId)
{
    std::lock_guard<std::mutex> lock(m_material_mutex);
    auto it = m_pending_material.find(qsbId);
    if (it != m_pending_material.end()) {
        it->second.in_flight = false;
    }
}

bool QSBWallet::PeekPendingMaterial(const uint160& qsbId,
                                     QSBScriptMaterial& material,
                                     CScript& script) const
{
#ifdef ENABLE_WALLET
    wallet::CWallet* cwallet = nullptr;
    {
        std::lock_guard<std::mutex> lock(m_material_mutex);
        cwallet = m_cwallet;
    }
    OptionalWalletLock wlock(cwallet);
    const WalletEncryptionSnapshot snap = SnapshotWalletEncryption(cwallet);
#endif

    std::lock_guard<std::mutex> lock(m_material_mutex);
    auto it = m_pending_material.find(qsbId);
    if (it == m_pending_material.end() || it->second.in_flight) {
        return false;
    }
    QSBScriptMaterial resolved = it->second.material;
#ifdef ENABLE_WALLET
    if (it->second.persisted_record) {
        if (!PopulateMaterialSecretsFromRecord(*it->second.persisted_record, it->second.script, snap, resolved)) {
            return false;
        }
    }
#endif
    material = std::move(resolved);
    script = it->second.script;
    return true;
}

bool QSBWallet::PeekPendingScript(const uint160& qsbId, CScript& script) const
{
    std::lock_guard<std::mutex> lock(m_material_mutex);
    auto it = m_pending_material.find(qsbId);
    if (it == m_pending_material.end() || it->second.in_flight || it->second.script.empty()) {
        return false;
    }
    script = it->second.script;
    return true;
}

static std::string OutpointKey(const COutPoint& op)
{
    return op.hash.ToString() + ":" + std::to_string(op.n);
}

static bool IsOmniClassCPrefix(const std::vector<unsigned char>& payload)
{
    return payload.size() >= 4 &&
           payload[0] == 0x6f && payload[1] == 0x6d &&
           payload[2] == 0x6e && payload[3] == 0x69;
}

static bool IsQSBClassCAllowedOnActiveNetwork()
{
    if (!HasChainParams()) {
        return false;
    }
    const int qsb_block = mastercore::ConsensusParams().QSB_BLOCK;
    if (qsb_block == mastercore::NEVER_ACTIVATED_BLOCK) {
        return false;
    }
    if (qsb_block <= 0) {
        return true;
    }
    if (::omniValidationInterface) {
        return mastercore::GetHeight() >= qsb_block;
    }
    return false;
}

static bool IsEligibleClassicalHelperScript(const CScript& scriptPubKey)
{
    CTxDestination dest;
    if (!ExtractDestination(scriptPubKey, dest)) return false;
    if (std::holds_alternative<QSBHash>(dest)) return false;
    if (std::holds_alternative<WitnessUnknown>(dest)) return false;
    return true;
}

bool QSBWallet::CommitReservedMaterial(const uint160& qsbId,
                                        const COutPoint& outpoint,
                                        CAmount amount)
{
#ifdef ENABLE_WALLET
    wallet::CWallet* cwallet = nullptr;
    {
        std::lock_guard<std::mutex> lock(m_material_mutex);
        cwallet = m_cwallet;
    }
    OptionalWalletLock wlock(cwallet);
    const WalletEncryptionSnapshot snap = SnapshotWalletEncryption(cwallet);
#endif

    std::lock_guard<std::mutex> lock(m_material_mutex);
    auto it = m_pending_material.find(qsbId);
    if (it == m_pending_material.end() || !it->second.in_flight) {
        return false;
    }

    StoredMaterial sm;
    sm.outpoint = outpoint;
    sm.material = it->second.material;
    sm.config = it->second.config;
    sm.script = it->second.script;
    sm.amount = amount;
    sm.spend_built = false;
    sm.spend_in_flight = false;

#ifdef ENABLE_WALLET
    if (cwallet) {
        auto funded_rec = std::make_shared<wallet::WalletQSBRecord>();
        if (it->second.persisted_record) {
            if (!UpdateWalletQSBRecordPublicOnly(*it->second.persisted_record, sm.material, sm.config, sm.script, sm.amount, sm.spend_built, *funded_rec)) {
                return false;
            }
        } else if (!BuildWalletQSBRecord(sm.material, sm.config, sm.script, sm.amount, sm.spend_built, snap, *funded_rec)) {
            return false;
        }
        wallet::WalletBatch batch(cwallet->GetDatabase());
        if (!batch.TxnBegin()) {
            return false;
        }
        if (!batch.WriteQSBFunded(outpoint, *funded_rec) || !batch.EraseQSBPending(qsbId)) {
            batch.TxnAbort();
            return false;
        }
        if (!batch.TxnCommit()) {
            return false;
        }
        if (snap.is_crypted || funded_rec->encrypted) {
            StripSecretsFromMaterial(sm.material);
        }
        sm.persisted_record = std::move(funded_rec);
    }
#endif

    m_pending_material.erase(it);
    m_material_store[OutpointKey(outpoint)] = std::move(sm);
    return true;
}

bool QSBWallet::RegisterFunding(const uint160& qsbId, const COutPoint& outpoint, CAmount amount)
{
#ifdef ENABLE_WALLET
    wallet::CWallet* cwallet = nullptr;
    {
        std::lock_guard<std::mutex> lock(m_material_mutex);
        cwallet = m_cwallet;
    }
    OptionalWalletLock wlock(cwallet);
    const WalletEncryptionSnapshot snap = SnapshotWalletEncryption(cwallet);
#endif

    std::lock_guard<std::mutex> lock(m_material_mutex);
    auto it = m_pending_material.find(qsbId);
    if (it == m_pending_material.end() || it->second.in_flight) {
        return false;
    }

    StoredMaterial sm;
    sm.outpoint = outpoint;
    sm.material = it->second.material;
    sm.config = it->second.config;
    sm.script = it->second.script;
    sm.amount = amount;
    sm.spend_built = false;
    sm.spend_in_flight = false;

#ifdef ENABLE_WALLET
    if (cwallet) {
        auto funded_rec = std::make_shared<wallet::WalletQSBRecord>();
        if (it->second.persisted_record) {
            if (!UpdateWalletQSBRecordPublicOnly(*it->second.persisted_record, sm.material, sm.config, sm.script, sm.amount, sm.spend_built, *funded_rec)) {
                return false;
            }
        } else if (!BuildWalletQSBRecord(sm.material, sm.config, sm.script, sm.amount, sm.spend_built, snap, *funded_rec)) {
            return false;
        }
        wallet::WalletBatch batch(cwallet->GetDatabase());
        if (!batch.TxnBegin()) {
            return false;
        }
        if (!batch.WriteQSBFunded(outpoint, *funded_rec) || !batch.EraseQSBPending(qsbId)) {
            batch.TxnAbort();
            return false;
        }
        if (!batch.TxnCommit()) {
            return false;
        }
        if (snap.is_crypted || funded_rec->encrypted) {
            StripSecretsFromMaterial(sm.material);
        }
        sm.persisted_record = std::move(funded_rec);
    }
#endif

    m_pending_material.erase(it);
    m_material_store[OutpointKey(outpoint)] = std::move(sm);
    return true;
}

// ---------------------------------------------------------------------------
// Spend Side (Segment 7)
// ---------------------------------------------------------------------------

void QSBWallet::StoreMaterial(const COutPoint& outpoint,
                               const QSBScriptMaterial& material,
                               const QSBConfig& config,
                               const CScript& script,
                               CAmount amount)
{
#ifdef ENABLE_WALLET
    wallet::CWallet* cwallet = nullptr;
    {
        std::lock_guard<std::mutex> lock(m_material_mutex);
        cwallet = m_cwallet;
    }
    OptionalWalletLock wlock(cwallet);
    const WalletEncryptionSnapshot snap = SnapshotWalletEncryption(cwallet);
#endif

    std::lock_guard<std::mutex> lock(m_material_mutex);
    StoredMaterial sm;
    sm.outpoint = outpoint;
    sm.material = material;
    sm.config = config;
    sm.script = script;
    sm.amount = amount;
    sm.spend_built = false;
    sm.spend_in_flight = false;

#ifdef ENABLE_WALLET
    if (cwallet) {
        auto rec = std::make_shared<wallet::WalletQSBRecord>();
        if (BuildWalletQSBRecord(sm.material, sm.config, sm.script, sm.amount, sm.spend_built, snap, *rec) &&
            wallet::WalletBatch(cwallet->GetDatabase()).WriteQSBFunded(outpoint, *rec)) {
            if (snap.is_crypted) {
                StripSecretsFromMaterial(sm.material);
            }
            sm.persisted_record = std::move(rec);
        }
    }
#endif

    m_material_store[OutpointKey(outpoint)] = std::move(sm);
}

bool QSBWallet::GetStoredUTXO(const COutPoint& outpoint, CTxOut& outTxOut) const
{
    std::lock_guard<std::mutex> lock(m_material_mutex);
    auto it = m_material_store.find(OutpointKey(outpoint));
    if (it == m_material_store.end()) {
        return false;
    }
    const CScript script = it->second.script.empty()
        ? QSBScriptAssembler::Assemble(it->second.material, it->second.config)
        : it->second.script;
    if (script.empty() || it->second.amount <= 0) {
        return false;
    }
    outTxOut = CTxOut(it->second.amount, script);
    return true;
}

bool QSBWallet::CommitSpendBuilt(const COutPoint& outpoint)
{
#ifdef ENABLE_WALLET
    wallet::CWallet* cwallet = nullptr;
    {
        std::lock_guard<std::mutex> lock(m_material_mutex);
        cwallet = m_cwallet;
    }
    OptionalWalletLock wlock(cwallet);
    const WalletEncryptionSnapshot snap = SnapshotWalletEncryption(cwallet);
#endif

    std::lock_guard<std::mutex> lock(m_material_mutex);
    auto it = m_material_store.find(OutpointKey(outpoint));
    if (it == m_material_store.end()) {
        return false;
    }
#ifdef ENABLE_WALLET
    if (cwallet && !it->second.spend_built) {
        auto updated_rec = std::make_shared<wallet::WalletQSBRecord>();
        bool rec_ok = false;
        if (it->second.persisted_record) {
            rec_ok = UpdateWalletQSBRecordPublicOnly(
                *it->second.persisted_record, it->second.material, it->second.config,
                it->second.script, it->second.amount, /*spend_built=*/true, *updated_rec);
        } else {
            rec_ok = BuildWalletQSBRecord(
                it->second.material, it->second.config, it->second.script,
                it->second.amount, /*spend_built=*/true, snap, *updated_rec);
        }
        if (!rec_ok || !wallet::WalletBatch(cwallet->GetDatabase()).WriteQSBFunded(outpoint, *updated_rec)) {
            it->second.spend_in_flight = false;
            return false;
        }
        it->second.persisted_record = std::move(updated_rec);
    }
#endif
    it->second.spend_built = true;
    it->second.spend_in_flight = false;
    return true;
}

void QSBWallet::ReleaseSpendReservation(const COutPoint& outpoint)
{
    std::lock_guard<std::mutex> lock(m_material_mutex);
    auto it = m_material_store.find(OutpointKey(outpoint));
    if (it != m_material_store.end()) {
        it->second.spend_in_flight = false;
    }
}

bool QSBWallet::CreateQSBSpendTx(interfaces::Wallet* iWallet,
                                   const COutPoint& qsbOutpoint,
                                   const CScript& destScript,
                                   const std::vector<unsigned char>& omniPayload,
                                   uint32_t locktime,
                                   const std::vector<int>& r1_indices,
                                   const std::vector<int>& r2_indices,
                                   CMutableTransaction& outTx,
                                   std::string& outError,
                                   const std::optional<COutPoint>& helperOutpoint,
                                   uint32_t qsbSequence,
                                   CAmount feeSat,
                                   bool allowReuse,
                                   bool requireSolvedPuzzles,
                                   const std::optional<COutPoint>& helper2Outpoint,
                                   bool commitImmediately)
{
    if (!m_initialized.load()) {
        outError = "QSB wallet not initialized";
        return false;
    }
    if (destScript.empty()) {
        outError = "destination script cannot be empty";
        return false;
    }
    if (feeSat < 0) {
        outError = "QSB: fee_sat cannot be negative";
        return false;
    }
    if (omniPayload.size() > 80) {
        outError = "QSB: omni_payload exceeds standard 80-byte OP_RETURN relay limit (" +
                   std::to_string(omniPayload.size()) + " bytes)";
        return false;
    }
    if (IsOmniClassCPrefix(omniPayload)) {
        if (omniPayload.size() < 8) {
            outError = "QSB: Omni Class C ('omni') OP_RETURN payload is truncated (< 8 bytes)";
            return false;
        }
        if (!IsQSBClassCAllowedOnActiveNetwork()) {
            outError = "QSB: Omni Class C ('omni' / 6f6d6e69) OP_RETURN payloads are rejected while "
                       "QSB_BLOCK is inactive (NEVER_ACTIVATED_BLOCK on mainnet) because v0.12.0.1 "
                       "attributes Class C sender to vin[0] (helper0).";
            return false;
        }
    }
    if (omniPayload.empty() && helper2Outpoint.has_value()) {
        outError = "QSB: helper2_txid/helper2_vout is only used when omni_payload is non-empty";
        return false;
    }

    const std::string key = OutpointKey(qsbOutpoint);

#ifdef ENABLE_WALLET
    wallet::CWallet* cwallet = nullptr;
    {
        std::lock_guard<std::mutex> lock(m_material_mutex);
        cwallet = m_cwallet;
    }
    const WalletEncryptionSnapshot snap = SnapshotWalletEncryption(cwallet);
#endif

    // Atomically reserve stored material under lock to prevent concurrent
    // TOCTOU two-time HORS reveals and enforce one-time spend protection.
    StoredMaterial sm;
    {
        std::lock_guard<std::mutex> lock(m_material_mutex);
        auto it = m_material_store.find(key);
        if (it == m_material_store.end()) {
            outError = "No QSB material found for outpoint " + key;
            return false;
        }
        if (it->second.spend_in_flight) {
            outError = "QSB spend is already in flight for outpoint " + key +
                       "; refusing concurrent spend to protect one-time HORS material";
            return false;
        }
        if (it->second.spend_built && !allowReuse) {
            outError = "QSB one-time HORS material for outpoint " + key +
                       " was already used to build a spend transaction; refusing to reuse "
                       "(pass allow_reuse=true only if the prior spend was never broadcast)";
            return false;
        }
        it->second.spend_in_flight = true;
        sm = it->second;
    }

    // Automatically release spend_in_flight if decryption, validation, or build fails.
    struct LocalReservationRelease {
        QSBWallet* self;
        COutPoint op;
        bool release{true};
        ~LocalReservationRelease()
        {
            if (release && self) self->ReleaseSpendReservation(op);
        }
    } localGuard{this, qsbOutpoint, true};

#ifdef ENABLE_WALLET
    if (sm.persisted_record) {
        if (!PopulateMaterialSecretsFromRecord(*sm.persisted_record, sm.script, snap, sm.material, &outError)) {
            return false;
        }
    }
#endif

    // Validate index counts match config
    if ((int)r1_indices.size() != sm.config.T1Total()) {
        outError = "Round 1 index count mismatch: expected " +
                   std::to_string(sm.config.T1Total()) + ", got " +
                   std::to_string(r1_indices.size());
        return false;
    }
    if ((int)r2_indices.size() != sm.config.T2Total()) {
        outError = "Round 2 index count mismatch: expected " +
                   std::to_string(sm.config.T2Total()) + ", got " +
                   std::to_string(r2_indices.size());
        return false;
    }

    // Build spend params
    QSBSpendParams params;
    params.locktime = locktime;
    params.helper_sequence = 0xfffffffe;
    params.helper2_sequence = 0xfffffffe;
    params.qsb_sequence = qsbSequence;
    params.round1_indices = r1_indices;
    params.round2_indices = r2_indices;
    params.funding_outpoint = qsbOutpoint;
    params.funding_amount = sm.amount;
    params.require_solved_puzzles = requireSolvedPuzzles;

    interfaces::Wallet* activeWallet = iWallet ? iWallet : m_wallet;
    const bool need_two_helpers = !omniPayload.empty();
    COutPoint helperPoint;
    CAmount helperAmount = 0;
    std::optional<COutPoint> helper2Point;
    CAmount helper2Amount = 0;

    if (need_two_helpers) {
        if (helperOutpoint.has_value() && helper2Outpoint.has_value()) {
            helperPoint = *helperOutpoint;
            helper2Point = *helper2Outpoint;
            if (helperPoint == qsbOutpoint || *helper2Point == qsbOutpoint || helperPoint == *helper2Point) {
                outError = "helper, helper2, and QSB outpoints must all be distinct";
                return false;
            }
            if (!GetUTXOValue(activeWallet, helperPoint, helperAmount)) {
                outError = "helper outpoint not found, non-classical, immature, abandoned, or already spent: " + OutpointKey(helperPoint);
                return false;
            }
            if (!GetUTXOValue(activeWallet, *helper2Point, helper2Amount)) {
                outError = "helper2 outpoint not found, non-classical, immature, abandoned, or already spent: " + OutpointKey(*helper2Point);
                return false;
            }
        } else if (helperOutpoint.has_value()) {
            helperPoint = *helperOutpoint;
            if (helperPoint == qsbOutpoint) {
                outError = "helper outpoint must differ from the QSB outpoint";
                return false;
            }
            if (!GetUTXOValue(activeWallet, helperPoint, helperAmount)) {
                outError = "helper outpoint not found, non-classical, immature, abandoned, or already spent: " + OutpointKey(helperPoint);
                return false;
            }
            COutPoint h2;
            if (!SelectHelperUTXO(activeWallet, qsbOutpoint, h2, helper2Amount, helperPoint)) {
                outError = "OP_RETURN QSB spend requires 2 distinct classical helper UTXOs (could not auto-select helper2)";
                return false;
            }
            helper2Point = h2;
        } else if (helper2Outpoint.has_value()) {
            helper2Point = *helper2Outpoint;
            if (*helper2Point == qsbOutpoint) {
                outError = "helper2 outpoint must differ from the QSB outpoint";
                return false;
            }
            if (!GetUTXOValue(activeWallet, *helper2Point, helper2Amount)) {
                outError = "helper2 outpoint not found, non-classical, immature, abandoned, or already spent: " + OutpointKey(*helper2Point);
                return false;
            }
            if (!SelectHelperUTXO(activeWallet, qsbOutpoint, helperPoint, helperAmount, helper2Point)) {
                outError = "OP_RETURN QSB spend requires 2 distinct classical helper UTXOs (could not auto-select helper0)";
                return false;
            }
        } else {
            std::vector<std::pair<COutPoint, CAmount>> helpers;
            if (!SelectHelperUTXOs(activeWallet, qsbOutpoint, 2, helpers)) {
                outError = "no available helper UTXO pair in wallet: OP_RETURN QSB spend requires 2 distinct classical helper UTXOs";
                return false;
            }
            helperPoint = helpers[0].first;
            helperAmount = helpers[0].second;
            helper2Point = helpers[1].first;
            helper2Amount = helpers[1].second;
        }
    } else {
        if (helperOutpoint.has_value()) {
            helperPoint = *helperOutpoint;
            if (!GetUTXOValue(activeWallet, helperPoint, helperAmount)) {
                outError = "helper outpoint not found, non-classical, immature, abandoned, or already spent: " + OutpointKey(helperPoint);
                return false;
            }
            if (helperPoint == qsbOutpoint) {
                outError = "helper outpoint must differ from the QSB outpoint";
                return false;
            }
        } else if (!SelectHelperUTXO(activeWallet, qsbOutpoint, helperPoint, helperAmount)) {
            outError = "no available helper UTXO in wallet: fund a wallet output "
                       "or pass helper_txid/helper_vout explicitly";
            return false;
        }
    }

    params.helper_outpoint = helperPoint;
    params.helper_amount = helperAmount;
    params.helper2_outpoint = helper2Point;
    params.helper2_amount = helper2Amount;

    // Default fee: ~1,550 vB Config A spend at 20 sat/vB = 31,000 sats (or caller-supplied)
    const CAmount effectiveFee = (feeSat > 0) ? feeSat : 31000;

    std::string buildError;
    outTx = QSBSpendBuilder::BuildSpendTx(
        sm.material, sm.config, params, destScript, omniPayload, effectiveFee, &buildError);
    if (!buildError.empty() || outTx.vin.empty()) {
        outError = buildError.empty() ? "QSB spend transaction assembly failed" : buildError;
        outTx = CMutableTransaction();
        return false;
    }

    // Either commit spend_built immediately (persisting durably to wallet.dat for
    // direct C++ callers) or hand off the active spend_in_flight reservation to
    // the RPC caller to commit only after wallet helper signing and VerifyScript pass.
    localGuard.release = false;
    if (commitImmediately) {
        if (!CommitSpendBuilt(qsbOutpoint)) {
            outError = "Failed to persist QSB one-time spend state to wallet.dat";
            outTx = CMutableTransaction();
            return false;
        }
    }

    return true;
}

bool QSBWallet::ExportGrindBundle(interfaces::Wallet* iWallet,
                                  const COutPoint& qsbOutpoint,
                                  const CScript& destScript,
                                  const std::vector<unsigned char>& omniPayload,
                                  QSBGrindBundle& outBundle,
                                  std::string& outError,
                                  const std::optional<COutPoint>& helperOutpoint,
                                  CAmount feeSat,
                                  const std::optional<COutPoint>& helper2Outpoint)
{
    if (!m_initialized.load()) {
        outError = "QSB wallet not initialized";
        return false;
    }
    if (destScript.empty()) {
        outError = "destination script cannot be empty";
        return false;
    }
    if (feeSat < 0) {
        outError = "QSB: fee_sat cannot be negative";
        return false;
    }
    if (omniPayload.size() > 80) {
        outError = "QSB: omni_payload exceeds standard 80-byte OP_RETURN relay limit (" +
                   std::to_string(omniPayload.size()) + " bytes)";
        return false;
    }
    if (IsOmniClassCPrefix(omniPayload)) {
        if (omniPayload.size() < 8) {
            outError = "QSB: Omni Class C ('omni') OP_RETURN payload is truncated (< 8 bytes)";
            return false;
        }
        if (!IsQSBClassCAllowedOnActiveNetwork()) {
            outError = "QSB: Omni Class C ('omni' / 6f6d6e69) OP_RETURN payloads are rejected while "
                       "QSB_BLOCK is inactive (NEVER_ACTIVATED_BLOCK on mainnet) because v0.12.0.1 "
                       "attributes Class C sender to vin[0] (helper0).";
            return false;
        }
    }
    if (omniPayload.empty() && helper2Outpoint.has_value()) {
        outError = "QSB: helper2_txid/helper2_vout is only used when omni_payload is non-empty";
        return false;
    }

    const std::string key = OutpointKey(qsbOutpoint);

    // Copy ONLY public fields under lock — never copy or expose secret HORS preimages.
    QSBConfig cfg;
    CScript full_script;
    CAmount funding_amount = 0;
    std::vector<unsigned char> pin_sig, sig_r1, sig_r2;
    std::vector<std::vector<unsigned char>> r1_dummies, r2_dummies;
    {
        std::lock_guard<std::mutex> lock(m_material_mutex);
        auto it = m_material_store.find(key);
        if (it == m_material_store.end()) {
            outError = "No QSB material found for outpoint " + key;
            return false;
        }
        const StoredMaterial& sm = it->second;
        if (sm.material.rounds.size() < 2) {
            outError = "Stored QSB material is incomplete";
            return false;
        }
        cfg = sm.config;
        full_script = sm.script.empty() ? QSBScriptAssembler::Assemble(sm.material, sm.config) : sm.script;
        funding_amount = sm.amount;
        pin_sig = sm.material.pin_sig;
        sig_r1 = sm.material.sig_r1;
        sig_r2 = sm.material.sig_r2;
        r1_dummies = sm.material.rounds[0].dummy_sigs;
        r2_dummies = sm.material.rounds[1].dummy_sigs;
    }

    if (full_script.empty()) {
        outError = "Failed to obtain full QSB scriptPubKey";
        return false;
    }

    // Fail closed if Round 1 and Round 2 dummy signatures share any collision
    // (which would cause FindAndDelete to excise 20 bytes instead of 10 and
    // break parity with offset-based external CUDA GPU solvers).
    {
        std::set<std::vector<unsigned char>> unique_dummies;
        for (const auto& s : r1_dummies) unique_dummies.insert(s);
        for (const auto& s : r2_dummies) unique_dummies.insert(s);
        if (unique_dummies.size() != r1_dummies.size() + r2_dummies.size()) {
            outError = "QSB: duplicate dummy_sigs detected across Round 1 and Round 2; refusing to export grind bundle";
            return false;
        }
    }

    interfaces::Wallet* activeWallet = iWallet ? iWallet : m_wallet;
    const bool need_two_helpers = !omniPayload.empty();
    COutPoint helperPoint;
    CAmount helperAmount = 0;
    std::optional<COutPoint> helper2Point;
    CAmount helper2Amount = 0;

    if (need_two_helpers) {
        if (helperOutpoint.has_value() && helper2Outpoint.has_value()) {
            helperPoint = *helperOutpoint;
            helper2Point = *helper2Outpoint;
            if (helperPoint == qsbOutpoint || *helper2Point == qsbOutpoint || helperPoint == *helper2Point) {
                outError = "helper, helper2, and QSB outpoints must all be distinct";
                return false;
            }
            if (!GetUTXOValue(activeWallet, helperPoint, helperAmount)) {
                outError = "helper outpoint not found, non-classical, immature, abandoned, or already spent: " + OutpointKey(helperPoint);
                return false;
            }
            if (!GetUTXOValue(activeWallet, *helper2Point, helper2Amount)) {
                outError = "helper2 outpoint not found, non-classical, immature, abandoned, or already spent: " + OutpointKey(*helper2Point);
                return false;
            }
        } else if (helperOutpoint.has_value()) {
            helperPoint = *helperOutpoint;
            if (helperPoint == qsbOutpoint) {
                outError = "helper outpoint must differ from the QSB outpoint";
                return false;
            }
            if (!GetUTXOValue(activeWallet, helperPoint, helperAmount)) {
                outError = "helper outpoint not found, non-classical, immature, abandoned, or already spent: " + OutpointKey(helperPoint);
                return false;
            }
            COutPoint h2;
            if (!SelectHelperUTXO(activeWallet, qsbOutpoint, h2, helper2Amount, helperPoint)) {
                outError = "OP_RETURN QSB spend requires 2 distinct classical helper UTXOs (could not auto-select helper2)";
                return false;
            }
            helper2Point = h2;
        } else if (helper2Outpoint.has_value()) {
            helper2Point = *helper2Outpoint;
            if (*helper2Point == qsbOutpoint) {
                outError = "helper2 outpoint must differ from the QSB outpoint";
                return false;
            }
            if (!GetUTXOValue(activeWallet, *helper2Point, helper2Amount)) {
                outError = "helper2 outpoint not found, non-classical, immature, abandoned, or already spent: " + OutpointKey(*helper2Point);
                return false;
            }
            if (!SelectHelperUTXO(activeWallet, qsbOutpoint, helperPoint, helperAmount, helper2Point)) {
                outError = "OP_RETURN QSB spend requires 2 distinct classical helper UTXOs (could not auto-select helper0)";
                return false;
            }
        } else {
            std::vector<std::pair<COutPoint, CAmount>> helpers;
            if (!SelectHelperUTXOs(activeWallet, qsbOutpoint, 2, helpers)) {
                outError = "no available helper UTXO pair in wallet: OP_RETURN QSB spend requires 2 distinct classical helper UTXOs";
                return false;
            }
            helperPoint = helpers[0].first;
            helperAmount = helpers[0].second;
            helper2Point = helpers[1].first;
            helper2Amount = helpers[1].second;
        }
    } else {
        if (helperOutpoint.has_value()) {
            helperPoint = *helperOutpoint;
            if (!GetUTXOValue(activeWallet, helperPoint, helperAmount)) {
                outError = "helper outpoint not found, non-classical, immature, abandoned, or already spent: " + OutpointKey(helperPoint);
                return false;
            }
            if (helperPoint == qsbOutpoint) {
                outError = "helper outpoint must differ from the QSB outpoint";
                return false;
            }
        } else if (!SelectHelperUTXO(activeWallet, qsbOutpoint, helperPoint, helperAmount)) {
            outError = "no available helper UTXO in wallet: fund a wallet output "
                       "or pass helper_txid/helper_vout explicitly";
            return false;
        }
    }

    const CAmount effectiveFee = (feeSat > 0) ? feeSat : 31000;
    if (funding_amount <= 0 || helperAmount <= 0 || !MoneyRange(funding_amount) ||
        !MoneyRange(helperAmount) || !MoneyRange(effectiveFee) ||
        funding_amount > MAX_MONEY - helperAmount) {
        outError = "QSB: input/fee amounts out of valid money range";
        return false;
    }
    CAmount total_in = funding_amount + helperAmount;
    if (need_two_helpers) {
        if (helper2Amount <= 0 || !MoneyRange(helper2Amount) || total_in > MAX_MONEY - helper2Amount) {
            outError = "QSB: helper2_amount out of valid money range";
            return false;
        }
        total_in += helper2Amount;
    }
    if (effectiveFee >= total_in) {
        outError = "fee equals or exceeds total input value";
        return false;
    }
    const CAmount output_value = total_in - effectiveFee;
    CTxOut dest_out(output_value, destScript);
    if (IsDust(dest_out, CFeeRate(DUST_RELAY_TX_FEE))) {
        outError = "QSB: destination output value (" + std::to_string(output_value) +
                   " sats) is below dust threshold (" +
                   std::to_string(GetDustThreshold(dest_out, CFeeRate(DUST_RELAY_TX_FEE))) + " sats)";
        return false;
    }

    // Build canonical legacy SIGHASH_ALL preimage fragments matching
    // avihu28/Quantum-Safe-Bitcoin-Transactions/config_a/pipeline/qsb_pipeline.py
    // (2 inputs / 1 output for plain spend; 3 inputs / 2 outputs for Shielded OP_RETURN).
    const int32_t tx_version = 1;
    const uint32_t helper_seq = 0xfffffffe;
    const unsigned int input_count = need_two_helpers ? 3u : 2u;
    const unsigned int vout_count = need_two_helpers ? 2u : 1u;
    const unsigned int qsb_input_index = need_two_helpers ? 2u : 1u;

    CDataStream ss_in0(SER_NETWORK, PROTOCOL_VERSION);
    ss_in0 << helperPoint << CScript() << helper_seq;

    CDataStream ss_helpers(SER_NETWORK, PROTOCOL_VERSION);
    ss_helpers << helperPoint << CScript() << helper_seq;
    if (need_two_helpers) {
        ss_helpers << *helper2Point << CScript() << helper_seq;
    }

    CDataStream ss_in1_prefix(SER_NETWORK, PROTOCOL_VERSION);
    ss_in1_prefix << qsbOutpoint;

    CDataStream ss_out_single(SER_NETWORK, PROTOCOL_VERSION);
    ss_out_single << dest_out;

    CDataStream ss_outputs(SER_NETWORK, PROTOCOL_VERSION);
    if (need_two_helpers) {
        CTxOut op_return(0, CScript() << OP_RETURN << omniPayload);
        ss_outputs << op_return;
    }
    ss_outputs << dest_out;

    CScript pin_sc(full_script);
    {
        CScript pat;
        pat << pin_sig;
        FindAndDelete(pin_sc, pat);
    }

    CDataStream ss_pin_prefix(SER_NETWORK, PROTOCOL_VERSION);
    ss_pin_prefix << tx_version;
    WriteCompactSize(ss_pin_prefix, input_count);
    ss_pin_prefix << helperPoint << CScript() << helper_seq;
    if (need_two_helpers) {
        ss_pin_prefix << *helper2Point << CScript() << helper_seq;
    }
    ss_pin_prefix << qsbOutpoint << pin_sc;

    outBundle = QSBGrindBundle{};
    outBundle.funding_outpoint = qsbOutpoint;
    outBundle.funding_amount = funding_amount;
    outBundle.helper_outpoint = helperPoint;
    outBundle.helper_amount = helperAmount;
    outBundle.helper_sequence = helper_seq;
    outBundle.helper2_outpoint = helper2Point;
    outBundle.helper2_amount = helper2Amount;
    outBundle.helper2_sequence = helper_seq;
    outBundle.dest_script = destScript;
    outBundle.omni_payload = omniPayload;
    outBundle.output_value = output_value;
    outBundle.fee_sat = effectiveFee;
    outBundle.tx_version = tx_version;
    outBundle.input_count = input_count;
    outBundle.vout_count = vout_count;
    outBundle.qsb_input_index = qsb_input_index;
    outBundle.config = cfg;
    outBundle.full_script = full_script;
    outBundle.pin_sig = pin_sig;
    outBundle.sig_r1 = sig_r1;
    outBundle.sig_r2 = sig_r2;
    outBundle.pin_scriptcode_sha256 = ComputeScriptCodeDigest(full_script, pin_sig);
    outBundle.round1_dummy_sigs = std::move(r1_dummies);
    outBundle.round2_dummy_sigs = std::move(r2_dummies);
    auto stream_to_vec = [](const CDataStream& ss) {
        const unsigned char* p = UCharCast(ss.data());
        return std::vector<unsigned char>(p, p + ss.size());
    };
    outBundle.txin0_preimage = stream_to_vec(ss_in0);
    outBundle.helpers_preimage = stream_to_vec(ss_helpers);
    outBundle.txin1_prefix = stream_to_vec(ss_in1_prefix);
    outBundle.serialized_output = stream_to_vec(ss_out_single);
    outBundle.serialized_outputs = stream_to_vec(ss_outputs);
    outBundle.pin_prefix = stream_to_vec(ss_pin_prefix);
    return true;
}

// ---------------------------------------------------------------------------
// Helper-UTXO selection (classical non-QSB inputs before QSB input)
// ---------------------------------------------------------------------------

bool QSBWallet::SelectHelperUTXOs(interfaces::Wallet* iWallet,
                                  const COutPoint& qsbOutpoint,
                                  size_t count,
                                  std::vector<std::pair<COutPoint, CAmount>>& outHelpers,
                                  const std::optional<COutPoint>& excludeOutpoint)
{
    outHelpers.clear();
    if (count == 0) return true;
#ifdef ENABLE_WALLET
    if (!iWallet) {
        return false;
    }

    std::map<uint256, interfaces::WalletTxStatus> tx_status;
    const std::vector<interfaces::WalletTx> transactions = iWallet->getWalletTxsDetails(tx_status);

    std::vector<std::pair<COutPoint, CAmount>> candidates;
    for (const auto& wtx : transactions) {
        if (!wtx.tx) continue;
        const uint256& txid = wtx.tx->GetHash();

        auto status = tx_status.find(txid);
        if (status == tx_status.end() || !status->second.is_trusted) continue;
        if (status->second.is_abandoned || status->second.depth_in_main_chain < 0) continue;
        if (status->second.blocks_to_maturity > 0) continue;
        if (wtx.credit <= 0) continue;

        for (unsigned int n = 0; n < wtx.tx->vout.size(); ++n) {
            const COutPoint candidate(txid, n);
            if (candidate == qsbOutpoint) continue;
            if (excludeOutpoint.has_value() && candidate == *excludeOutpoint) continue;
            const CTxOut& txOut = wtx.tx->vout[n];
            if (txOut.nValue <= 0) continue;
            if (iWallet->isSpent(txid, n)) continue;
            if (iWallet->isLockedCoin(candidate)) continue;
            if (iWallet->txoutIsMine(txOut) != wallet::ISMINE_SPENDABLE) continue;
            if (!IsEligibleClassicalHelperScript(txOut.scriptPubKey)) continue;

            candidates.emplace_back(candidate, txOut.nValue);
        }
    }

    if (candidates.size() < count) {
        return false;
    }

    // Deterministic choice: SMALLEST spendable values win (ties broken by outpoint)
    // so we preserve larger UTXOs.
    std::sort(candidates.begin(), candidates.end(),
              [](const auto& a, const auto& b) {
                  if (a.second != b.second) return a.second < b.second;
                  return a.first < b.first;
              });

    outHelpers.assign(candidates.begin(), candidates.begin() + static_cast<std::ptrdiff_t>(count));
    return true;
#else
    (void)iWallet;
    (void)qsbOutpoint;
    (void)count;
    (void)excludeOutpoint;
    return false;
#endif
}

bool QSBWallet::SelectHelperUTXO(interfaces::Wallet* iWallet,
                                 const COutPoint& qsbOutpoint,
                                 COutPoint& helperOut,
                                 CAmount& helperAmount,
                                 const std::optional<COutPoint>& excludeOutpoint)
{
    std::vector<std::pair<COutPoint, CAmount>> helpers;
    if (!SelectHelperUTXOs(iWallet, qsbOutpoint, 1, helpers, excludeOutpoint)) {
        return false;
    }
    helperOut = helpers[0].first;
    helperAmount = helpers[0].second;
    return true;
}

bool QSBWallet::GetUTXOValue(interfaces::Wallet* iWallet,
                             const COutPoint& outpoint,
                             CAmount& amount) const
{
#ifdef ENABLE_WALLET
    if (!iWallet) return false;
    if (iWallet->isSpent(outpoint.hash, outpoint.n)) return false;
    if (iWallet->isLockedCoin(outpoint)) return false;

    interfaces::WalletTxStatus tx_status;
    interfaces::WalletOrderForm order_form;
    bool in_mempool = false;
    int num_blocks = 0;
    const interfaces::WalletTx wtx = iWallet->getWalletTxDetails(
        outpoint.hash, tx_status, order_form, in_mempool, num_blocks);
    if (!wtx.tx || outpoint.n >= wtx.tx->vout.size()) return false;

    if (!tx_status.is_trusted) return false;
    if (tx_status.is_abandoned || tx_status.depth_in_main_chain < 0) return false;
    if (tx_status.blocks_to_maturity > 0) return false;

    const CTxOut& txOut = wtx.tx->vout[outpoint.n];
    if (txOut.nValue <= 0) return false;
    if (iWallet->txoutIsMine(txOut) != wallet::ISMINE_SPENDABLE) return false;
    if (!IsEligibleClassicalHelperScript(txOut.scriptPubKey)) return false;

    amount = txOut.nValue;
    return true;
#else
    (void)iWallet;
    (void)outpoint;
    (void)amount;
    return false;
#endif
}

// ---------------------------------------------------------------------------
// Per-CWallet QSBWallet registry (decoupled from libbitcoin_wallet.a so
// standalone bitcoin-wallet links without libbitcoin_node.a)
// ---------------------------------------------------------------------------
#ifdef ENABLE_WALLET
bool QSBWallet::AttachWallet(wallet::CWallet& wallet)
{
    {
        std::lock_guard<std::mutex> lock(m_material_mutex);
        m_cwallet = &wallet;
    }
    return ReloadFromWalletDB();
}

bool QSBWallet::ReloadFromWalletDB()
{
    wallet::CWallet* cwallet = nullptr;
    {
        std::lock_guard<std::mutex> lock(m_material_mutex);
        cwallet = m_cwallet;
    }
    if (!cwallet) {
        return false;
    }

    OptionalWalletLock wlock(cwallet);
    const WalletEncryptionSnapshot snap = SnapshotWalletEncryption(cwallet);
    std::map<uint160, wallet::WalletQSBRecord> db_pending;
    std::map<COutPoint, wallet::WalletQSBRecord> db_funded;
    if (!wallet::WalletBatch(cwallet->GetDatabase()).LoadQSBRecords(db_pending, db_funded)) {
        return false;
    }

    std::map<uint160, PendingMaterial> loaded_pending;
    for (auto& [qsb_id, rec] : db_pending) {
        PendingMaterial pm;
        CAmount unused_amount = 0;
        bool unused_spend_built = false;
        if (!DeserializeQSBPublicPayload(rec.public_payload, pm.material, pm.config, pm.script, unused_amount, unused_spend_built)) {
            return false;
        }
        if (!rec.encrypted && !snap.is_crypted) {
            if (!PopulateMaterialSecretsFromRecord(rec, pm.script, snap, pm.material)) {
                return false;
            }
        } else {
            StripSecretsFromMaterial(pm.material);
        }
        pm.in_flight = false;
        pm.persisted_record = std::make_shared<wallet::WalletQSBRecord>(std::move(rec));
        loaded_pending[qsb_id] = std::move(pm);
    }

    std::map<std::string, StoredMaterial> loaded_funded;
    for (auto& [outpoint, rec] : db_funded) {
        StoredMaterial sm;
        sm.outpoint = outpoint;
        if (!DeserializeQSBPublicPayload(rec.public_payload, sm.material, sm.config, sm.script, sm.amount, sm.spend_built)) {
            return false;
        }
        if (!rec.encrypted && !snap.is_crypted) {
            if (!PopulateMaterialSecretsFromRecord(rec, sm.script, snap, sm.material)) {
                return false;
            }
        } else {
            StripSecretsFromMaterial(sm.material);
        }
        sm.persisted_record = std::make_shared<wallet::WalletQSBRecord>(std::move(rec));
        loaded_funded[OutpointKey(outpoint)] = std::move(sm);
    }

    {
        std::lock_guard<std::mutex> lock(m_material_mutex);
        m_pending_material.swap(loaded_pending);
        m_material_store.swap(loaded_funded);
    }
    return true;
}

void QSBWallet::OnWalletStatusChanged()
{
    wallet::CWallet* cwallet = nullptr;
    {
        std::lock_guard<std::mutex> lock(m_material_mutex);
        cwallet = m_cwallet;
    }
    if (!cwallet) {
        return;
    }
    const WalletEncryptionSnapshot snap = SnapshotWalletEncryption(cwallet);
    if (snap.is_crypted) {
        // Reload encrypted records (handling EncryptWallet migration) and ensure
        // no plaintext preimages remain resident in RAM when encrypted/locked.
        ReloadFromWalletDB();
    }
}

namespace {
struct QSBWalletEntry {
    std::shared_ptr<QSBWallet> qsb;
    boost::signals2::connection unload_conn;
    boost::signals2::connection status_conn;
};

std::mutex g_qsb_wallets_mutex;
std::unordered_map<const wallet::CWallet*, QSBWalletEntry> g_qsb_wallets;
} // namespace

std::shared_ptr<QSBWallet> GetOrCreateQSBWallet(wallet::CWallet& wallet)
{
    std::lock_guard<std::mutex> lock(g_qsb_wallets_mutex);
    auto it = g_qsb_wallets.find(&wallet);
    if (it != g_qsb_wallets.end()) {
        return it->second.qsb;
    }

    QSBWalletEntry entry;
    entry.qsb = std::make_shared<QSBWallet>();
    entry.qsb->Initialize();
    entry.qsb->AttachWallet(wallet);
    std::shared_ptr<QSBWallet> ret = entry.qsb;

    wallet::CWallet* wallet_ptr = &wallet;
    std::weak_ptr<QSBWallet> weak_qsb = entry.qsb;
    entry.status_conn = wallet.NotifyStatusChanged.connect([weak_qsb](wallet::CWallet*) {
        if (auto qsb = weak_qsb.lock()) {
            qsb->OnWalletStatusChanged();
        }
    });
    entry.unload_conn = wallet.NotifyUnload.connect([wallet_ptr]() {
        QSBWalletEntry removed;
        {
            std::lock_guard<std::mutex> unload_lock(g_qsb_wallets_mutex);
            auto found = g_qsb_wallets.find(wallet_ptr);
            if (found != g_qsb_wallets.end()) {
                removed = std::move(found->second);
                g_qsb_wallets.erase(found);
            }
        }
        removed.status_conn.disconnect();
        removed.unload_conn.disconnect();
        if (removed.qsb) {
            removed.qsb->Shutdown();
        }
    });

    g_qsb_wallets.emplace(&wallet, std::move(entry));
    return ret;
}

void ShutdownAllQSBWallets()
{
    std::unordered_map<const wallet::CWallet*, QSBWalletEntry> to_stop;
    {
        std::lock_guard<std::mutex> lock(g_qsb_wallets_mutex);
        to_stop.swap(g_qsb_wallets);
    }
    for (auto& [ptr, entry] : to_stop) {
        entry.status_conn.disconnect();
        entry.unload_conn.disconnect();
        if (entry.qsb) {
            entry.qsb->Shutdown();
        }
    }
}
#endif // ENABLE_WALLET