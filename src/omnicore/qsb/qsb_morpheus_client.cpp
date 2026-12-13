// Copyright (c) 2026 The Omni Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <omnicore/qsb/qsb_morpheus_client.h>

#include <util/strencodings.h>

#include <chrono>
#include <stdexcept>
#include <thread>

namespace {

static constexpr size_t MAX_DIGEST_ARRAY_ENTRIES = 256;
static constexpr size_t MAX_HEX_FIELD_CHARS = 130; // up to 65 bytes hex-encoded

static std::string StripHexPrefixAndValidate(const UniValue& field, const char* field_name)
{
    if (!field.isStr()) {
        throw std::runtime_error(std::string("Field '") + field_name + "' must be a hex string");
    }
    std::string hex = field.get_str();
    if (hex.size() >= 2 && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) {
        hex.erase(0, 2);
    }
    if (hex.empty() || hex.size() > MAX_HEX_FIELD_CHARS || (hex.size() % 2) != 0 || !IsHex(hex)) {
        throw std::runtime_error(std::string("Field '") + field_name + "' is not valid even-length hex");
    }
    return hex;
}

static QSBHashMode ExtractPinningHashMode(const QSBJob& job)
{
    if (job.payload.isObject() && job.payload.exists("params") && job.payload["params"].isObject()) {
        const UniValue& params = job.payload["params"];
        if (params.exists("target") && params["target"].isStr()) {
            const std::string target = params["target"].get_str();
            if (target.find("ripemd160") != std::string::npos) {
                return QSBHashMode::RIPEMD160;
            }
            if (target.find("sha256") != std::string::npos) {
                return QSBHashMode::SHA256;
            }
        }
    }
    if (job.payload.isObject() && job.payload.exists("metadata") && job.payload["metadata"].isObject()) {
        const UniValue& metadata = job.payload["metadata"];
        if (metadata.exists("qsb_config") && metadata["qsb_config"].isStr() &&
            metadata["qsb_config"].get_str() == "Config_Ar") {
            return QSBHashMode::RIPEMD160;
        }
    }
    return QSBHashMode::SHA256;
}

} // anonymous namespace

// ---------------------------------------------------------------------------
// Constructor
// ---------------------------------------------------------------------------

QSBMorpheusClient::QSBMorpheusClient()
    : m_stub_counter(0)
{
    // Default to stub transport (mock responses for testing)
    m_submit_fn = [this](const UniValue& payload) -> std::string {
        return StubSubmit(payload);
    };
    m_poll_fn = [this](const std::string& job_id) -> UniValue {
        return StubPoll(job_id);
    };
}

// ---------------------------------------------------------------------------
// Transport configuration
// ---------------------------------------------------------------------------

void QSBMorpheusClient::SetTransport(SubmitTransport submitFn, PollTransport pollFn)
{
    if (!submitFn || !pollFn) {
        throw std::invalid_argument("QSBMorpheusClient::SetTransport requires non-null callbacks");
    }
    m_submit_fn = std::move(submitFn);
    m_poll_fn = std::move(pollFn);
}

// ---------------------------------------------------------------------------
// Job submission
// ---------------------------------------------------------------------------

std::vector<QSBJob> QSBMorpheusClient::SubmitJobs(
    const HORSKeyMaterial& keys,
    const QSBJobConfig& config)
{
    auto jobs = BuildQSBJobs(keys, config);

    for (auto& job : jobs) {
        job.job_id = SubmitJob(job);
    }

    return jobs;
}

std::string QSBMorpheusClient::SubmitJob(const QSBJob& job)
{
    if (!m_submit_fn) {
        throw std::runtime_error("Morpheus submit transport is not configured");
    }
    return m_submit_fn(job.payload);
}

// ---------------------------------------------------------------------------
// Result polling + verification
// ---------------------------------------------------------------------------

std::vector<MorpheusJobResult> QSBMorpheusClient::AwaitResults(
    const std::vector<QSBJob>& jobs,
    const HORSKeyMaterial& keys,
    int expected_subset_size,
    int max_poll_attempts,
    int poll_interval_ms)
{
    std::vector<MorpheusJobResult> results;
    results.reserve(jobs.size());

    const int attempts = std::max(0, max_poll_attempts);
    const int sleep_ms = std::max(0, poll_interval_ms);

    for (const auto& job : jobs) {
        MorpheusJobResult res;
        res.job_id = job.job_id;
        res.type = job.type;
        res.status = QSBJobStatus::PENDING;
        res.verified = false;

        // Poll until we get a result, transport error, or hit max attempts
        UniValue raw;
        bool got_result = false;
        bool transport_failed = false;
        for (int attempt = 0; attempt < attempts; ++attempt) {
            try {
                raw = m_poll_fn(job.job_id);
            } catch (const std::exception& e) {
                res.status = QSBJobStatus::FAILED;
                res.error.code = "TRANSPORT_ERROR";
                res.error.message = std::string("Poll transport failed: ") + e.what();
                transport_failed = true;
                break;
            }
            if (!raw.isNull() && raw.isObject()) {
                got_result = true;
                break;
            }
            if (sleep_ms > 0 && attempt + 1 < attempts) {
                std::this_thread::sleep_for(std::chrono::milliseconds(sleep_ms));
            }
        }

        if (transport_failed) {
            results.push_back(res);
            continue;
        }

        if (!got_result) {
            res.status = QSBJobStatus::TIMEOUT;
            res.error.code = "POLL_TIMEOUT";
            res.error.message = "Max poll attempts (" + std::to_string(attempts)
                              + ") reached for job " + job.job_id;
            results.push_back(res);
            continue;
        }

        res.raw_result = raw;
        res.status = QSBJobStatus::COMPLETED;

        // Handle terminal provider statuses cleanly
        if (raw.exists("status") && raw["status"].isStr()) {
            const std::string provider_status = raw["status"].get_str();
            if (provider_status == "failed" || provider_status == "cancelled" || provider_status == "expired") {
                res.verified = false;
                res.status = QSBJobStatus::FAILED;
                res.error.code = "PROVIDER_FAILED";
                res.error.message = "Provider reported terminal job status: " + provider_status;
                results.push_back(res);
                continue;
            }
        }

        // Verify locally based on job type
        if (job.type == "qsb_pinning") {
            try {
                res.pinning = ParsePinningResult(raw);
                const QSBHashMode hash_mode = ExtractPinningHashMode(job);
                res.verified = VerifyPinningResult(res.pinning, keys.scriptcode_midstate, res.error, hash_mode);
            } catch (const std::exception& e) {
                res.verified = false;
                res.error.code = "PARSE_ERROR";
                res.error.message = std::string("Failed to parse pinning result: ") + e.what();
            }
        } else if (job.type == "qsb_digest") {
            try {
                res.digest = ParseDigestResult(raw);
                int expected_round = 0;
                if (job.payload.isObject() && job.payload.exists("params") && job.payload["params"].isObject()) {
                    const UniValue& params = job.payload["params"];
                    if (params.exists("round") && params["round"].isNum()) {
                        expected_round = params["round"].getInt<int>();
                    }
                }
                if (expected_round != 0 && res.digest.round != expected_round) {
                    res.verified = false;
                    res.error.code = "ROUND_MISMATCH";
                    res.error.message = "Digest result round (" + std::to_string(res.digest.round)
                                      + ") does not match job round (" + std::to_string(expected_round) + ")";
                } else {
                    res.verified = VerifyDigestResult(res.digest, keys, expected_subset_size, res.error);
                }
            } catch (const std::exception& e) {
                res.verified = false;
                res.error.code = "PARSE_ERROR";
                res.error.message = std::string("Failed to parse digest result: ") + e.what();
            }
        } else {
            res.verified = false;
            res.error.code = "UNKNOWN_JOB_TYPE";
            res.error.message = "Unknown job type: " + job.type;
        }

        res.status = res.verified ? QSBJobStatus::VERIFIED : QSBJobStatus::FAILED;
        results.push_back(res);
    }

    return results;
}

// ---------------------------------------------------------------------------
// Result parsing
// ---------------------------------------------------------------------------

QSBPinningResult QSBMorpheusClient::ParsePinningResult(const UniValue& raw)
{
    if (!raw.isObject() || !raw.exists("solution") || !raw["solution"].isObject()) {
        throw std::runtime_error("Missing or non-object 'solution' in pinning result");
    }

    const UniValue& sol = raw["solution"];
    QSBPinningResult result;

    if (!sol.exists("sequence") || !sol.exists("locktime") ||
        !sol.exists("recovered_pubkey") || !sol.exists("ripemd160_hash")) {
        throw std::runtime_error("Pinning solution missing required fields");
    }

    if (!sol["sequence"].isNum() || !sol["locktime"].isNum()) {
        throw std::runtime_error("Pinning solution sequence and locktime must be numeric");
    }

    // Use uint32_t directly so values >= 2^31 work and negative values are rejected.
    result.sequence = sol["sequence"].getInt<uint32_t>();
    result.locktime = sol["locktime"].getInt<uint32_t>();

    const std::string pubkey_hex = StripHexPrefixAndValidate(sol["recovered_pubkey"], "recovered_pubkey");
    result.recovered_pubkey = ParseHex(pubkey_hex);

    const std::string hash_hex = StripHexPrefixAndValidate(sol["ripemd160_hash"], "ripemd160_hash");
    result.ripemd160_hash = ParseHex(hash_hex);

    return result;
}

QSBDigestResult QSBMorpheusClient::ParseDigestResult(const UniValue& raw)
{
    if (!raw.isObject() || !raw.exists("solution") || !raw["solution"].isObject()) {
        throw std::runtime_error("Missing or non-object 'solution' in digest result");
    }

    const UniValue& sol = raw["solution"];
    QSBDigestResult result;

    if (!sol.exists("round") || !sol.exists("subset_indices") || !sol.exists("preimages")) {
        throw std::runtime_error("Digest solution missing required fields");
    }

    if (!sol["round"].isNum()) {
        throw std::runtime_error("Digest solution 'round' must be numeric");
    }
    if (!sol["subset_indices"].isArray() || !sol["preimages"].isArray()) {
        throw std::runtime_error("Digest solution 'subset_indices' and 'preimages' must be arrays");
    }

    result.round = sol["round"].getInt<int>();

    const UniValue& indices = sol["subset_indices"];
    const UniValue& preimages = sol["preimages"];
    if (indices.size() > MAX_DIGEST_ARRAY_ENTRIES || preimages.size() > MAX_DIGEST_ARRAY_ENTRIES) {
        throw std::runtime_error("Digest solution array exceeds maximum permitted length");
    }

    result.subset_indices.reserve(indices.size());
    for (size_t i = 0; i < indices.size(); ++i) {
        if (!indices[i].isNum()) {
            throw std::runtime_error("Digest subset_indices entry must be numeric");
        }
        result.subset_indices.push_back(indices[i].getInt<int>());
    }

    result.preimages.reserve(preimages.size());
    for (size_t i = 0; i < preimages.size(); ++i) {
        const std::string hex = StripHexPrefixAndValidate(preimages[i], "preimages[]");
        result.preimages.push_back(ParseHex(hex));
    }

    return result;
}

// ---------------------------------------------------------------------------
// Stub transport (mock responses for testing)
// ---------------------------------------------------------------------------

std::string QSBMorpheusClient::StubSubmit(const UniValue& payload)
{
    std::lock_guard<std::mutex> lock(m_stub_mutex);
    ++m_stub_counter;
    std::string job_id = "morpheus-stub-" + std::to_string(m_stub_counter);

    if (payload.isObject() && payload.exists("type") && payload["type"].isStr()) {
        const std::string type = payload["type"].get_str();
        if (type == "qsb_pinning") {
            m_stub_results[job_id] = GenerateMockPinningResult();
        }
    }

    return job_id;
}

UniValue QSBMorpheusClient::StubPoll(const std::string& job_id)
{
    std::lock_guard<std::mutex> lock(m_stub_mutex);
    auto it = m_stub_results.find(job_id);
    if (it != m_stub_results.end()) {
        return it->second;
    }
    return UniValue();
}

UniValue QSBMorpheusClient::GenerateMockPinningResult()
{
    // Public-only mock pinning result for pipeline testing. Uses the secp256k1
    // generator G (valid compressed pubkey) and its SHA-256 hash. It will not
    // pass strict BIP 66 DER verification — in production the GPU provider
    // searches for a nonce whose puzzle hash IS DER-valid.
    UniValue result(UniValue::VOBJ);
    UniValue solution(UniValue::VOBJ);

    solution.pushKV("sequence", 151205);
    solution.pushKV("locktime", 656535577);

    const std::string gen_hex =
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    std::vector<unsigned char> pubkey = ParseHex(gen_hex);
    solution.pushKV("recovered_pubkey", "0x" + gen_hex);

    auto hash = ComputeSHA256(pubkey);
    solution.pushKV("ripemd160_hash", "0x" + HexStr(hash));

    result.pushKV("solution", solution);
    return result;
}
