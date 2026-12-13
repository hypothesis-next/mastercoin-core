// Copyright (c) 2026 The Omni Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <omnicore/qsb/qsb_lumerin_transport.h>

#include <support/cleanse.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <thread>

namespace {

static bool IsLoopbackHost(const std::string& host_port)
{
    std::string host = host_port;
    // Strip IPv6 brackets if present: [::1]:3333 -> ::1
    if (!host.empty() && host.front() == '[') {
        const size_t close = host.find(']');
        if (close == std::string::npos) return false;
        host = host.substr(1, close - 1);
    } else {
        const size_t colon = host.find(':');
        if (colon != std::string::npos) {
            host = host.substr(0, colon);
        }
    }
    std::string lower;
    lower.reserve(host.size());
    for (unsigned char c : host) {
        lower.push_back(static_cast<char>(std::tolower(c)));
    }
    return lower == "localhost" || lower == "127.0.0.1" || lower == "::1";
}

} // anonymous namespace

// ---------------------------------------------------------------------------
// Static validation helpers
// ---------------------------------------------------------------------------

bool QSBLumerinTransport::IsValidJobId(const std::string& job_id)
{
    if (job_id.empty() || job_id.size() > MAX_JOB_ID_LEN) {
        return false;
    }
    for (unsigned char c : job_id) {
        if (!std::isalnum(c) && c != '-' && c != '_') {
            return false;
        }
    }
    return true;
}

bool QSBLumerinTransport::IsValidApiKey(const std::string& api_key)
{
    for (unsigned char c : api_key) {
        // Reject CR, LF, NUL, whitespace, and non-printable ASCII to prevent header injection.
        if (c <= 0x20 || c >= 0x7f) {
            return false;
        }
    }
    return true;
}

bool QSBLumerinTransport::IsValidBaseUrl(const std::string& url, std::string& reason)
{
    if (url.empty()) {
        reason = "base_url must not be empty";
        return false;
    }
    for (unsigned char c : url) {
        if (c <= 0x20 || c >= 0x7f) {
            reason = "base_url contains whitespace or control characters";
            return false;
        }
    }
    if (url.find('?') != std::string::npos || url.find('#') != std::string::npos) {
        reason = "base_url must not contain query or fragment components";
        return false;
    }

    bool is_https = false;
    size_t host_start = 0;
    if (url.rfind("https://", 0) == 0) {
        is_https = true;
        host_start = 8;
    } else if (url.rfind("http://", 0) == 0) {
        is_https = false;
        host_start = 7;
    } else {
        reason = "base_url must use https:// (or http:// for loopback only)";
        return false;
    }

    const size_t slash_pos = url.find('/', host_start);
    const std::string authority = (slash_pos == std::string::npos)
        ? url.substr(host_start)
        : url.substr(host_start, slash_pos - host_start);
    if (authority.empty() || authority.find('@') != std::string::npos) {
        reason = "base_url has empty authority or embedded credentials";
        return false;
    }

    if (!is_https && !IsLoopbackHost(authority)) {
        reason = "Plaintext http:// is only permitted for loopback hosts (localhost, 127.0.0.1, [::1]); use https:// for remote endpoints";
        return false;
    }

    return true;
}

// ---------------------------------------------------------------------------
// Constructor / Destructor
// ---------------------------------------------------------------------------

QSBLumerinTransport::QSBLumerinTransport(const LumerinTransportConfig& config)
    : m_config(config)
{
    // Strip trailing slashes from base_url before validating
    while (!m_config.base_url.empty() && m_config.base_url.back() == '/') {
        m_config.base_url.pop_back();
    }

    std::string reason;
    if (!IsValidBaseUrl(m_config.base_url, reason)) {
        throw std::invalid_argument("Invalid Lumerin transport base_url: " + reason);
    }
    if (!IsValidApiKey(m_config.api_key)) {
        throw std::invalid_argument("Invalid Lumerin transport api_key: must not contain whitespace or control characters");
    }

    m_config.max_retries = std::clamp(m_config.max_retries, 0, 20);
    m_config.initial_backoff_ms = std::max(0, m_config.initial_backoff_ms);
    m_config.max_backoff_ms = std::max(0, m_config.max_backoff_ms);

    // Default to mock HTTP backend
    m_http_post = [this](const std::string& url, const std::string& body, const std::string& auth)
        -> LumerinHTTPResponse {
        return MockPost(url, body, auth);
    };
    m_http_get = [this](const std::string& url, const std::string& auth)
        -> LumerinHTTPResponse {
        return MockGet(url, auth);
    };
}

QSBLumerinTransport::~QSBLumerinTransport()
{
    if (!m_config.api_key.empty()) {
        memory_cleanse(m_config.api_key.data(), m_config.api_key.size());
        m_config.api_key.clear();
    }
}

LumerinTransportConfig QSBLumerinTransport::GetConfig() const
{
    LumerinTransportConfig redacted = m_config;
    if (!redacted.api_key.empty()) {
        redacted.api_key = "[REDACTED]";
    }
    return redacted;
}

// ---------------------------------------------------------------------------
// HTTP backend configuration
// ---------------------------------------------------------------------------

void QSBLumerinTransport::SetHTTPBackend(HTTPPostFn postFn, HTTPGetFn getFn)
{
    if (!postFn || !getFn) {
        throw std::invalid_argument("QSBLumerinTransport::SetHTTPBackend requires non-null callbacks");
    }
    m_http_post = std::move(postFn);
    m_http_get = std::move(getFn);
}

void QSBLumerinTransport::InstallOn(QSBMorpheusClient& client)
{
    // Capture 'this' in transport callbacks for QSBMorpheusClient
    client.SetTransport(
        [this](const UniValue& payload) -> std::string {
            LumerinTransportError error;
            std::string job_id = SubmitJob(payload, error);
            if (job_id.empty()) {
                throw std::runtime_error("Lumerin submit failed: " + error.message);
            }
            return job_id;
        },
        [this](const std::string& job_id) -> UniValue {
            LumerinTransportError error;
            UniValue res = PollJob(job_id, error);
            if (res.isNull() && error.kind != LumerinErrorKind::NONE &&
                error.kind != LumerinErrorKind::TRANSIENT &&
                error.kind != LumerinErrorKind::TIMEOUT) {
                throw std::runtime_error("Lumerin poll failed: " + error.message);
            }
            return res;
        }
    );
}

// ---------------------------------------------------------------------------
// Job submission
// ---------------------------------------------------------------------------

std::string QSBLumerinTransport::SubmitJob(const UniValue& payload, LumerinTransportError& error)
{
    error = LumerinTransportError{};

    if (!payload.isObject()) {
        error.kind = LumerinErrorKind::PERMANENT;
        error.message = "Job payload must be a JSON object";
        return "";
    }

    // Enrich payload with escrow txid
    UniValue enriched = payload;
    if (payload.exists("payment") && payload["payment"].isObject()) {
        std::string mor_amount = "0";
        if (payload["payment"].exists("amount_per_solution") &&
            payload["payment"]["amount_per_solution"].isStr()) {
            mor_amount = payload["payment"]["amount_per_solution"].get_str();
        }
        enriched.pushKV("escrow_txid", CreateEscrow(mor_amount));
    }

    std::string url = m_config.base_url + "/v1/jobs";
    std::string body = enriched.write();

    LumerinHTTPResponse response = PostWithRetry(url, body);

    if (!response.IsSuccess()) {
        error.kind = ClassifyHTTPStatus(response.status_code);
        error.http_status = response.status_code;
        error.message = "HTTP POST " + url + " failed: " + std::to_string(response.status_code)
                      + " " + response.error;
        return "";
    }

    if (response.body.size() > MAX_RESPONSE_BODY_BYTES) {
        error.kind = LumerinErrorKind::PARSE_ERROR;
        error.message = "Submit response body exceeds maximum permitted size";
        return "";
    }

    // Parse job_id from response
    UniValue result;
    if (!result.read(response.body) || !result.isObject()) {
        error.kind = LumerinErrorKind::PARSE_ERROR;
        error.message = "Failed to parse JSON object response from " + url;
        return "";
    }

    if (!result.exists("job_id") || !result["job_id"].isStr()) {
        error.kind = LumerinErrorKind::PARSE_ERROR;
        error.message = "Response missing string 'job_id' field";
        return "";
    }

    const std::string job_id = result["job_id"].get_str();
    if (!IsValidJobId(job_id)) {
        error.kind = LumerinErrorKind::PARSE_ERROR;
        error.message = "Response contains invalid 'job_id'";
        return "";
    }

    return job_id;
}

// ---------------------------------------------------------------------------
// Job polling
// ---------------------------------------------------------------------------

UniValue QSBLumerinTransport::PollJob(const std::string& job_id, LumerinTransportError& error)
{
    error = LumerinTransportError{};

    if (!IsValidJobId(job_id)) {
        error.kind = LumerinErrorKind::PERMANENT;
        error.message = "Invalid job_id (must be 1..128 chars of [A-Za-z0-9_-])";
        return UniValue();
    }

    std::string url = m_config.base_url + "/v1/jobs/" + job_id;

    LumerinHTTPResponse response = GetWithRetry(url);

    if (!response.IsSuccess()) {
        // 404 means job still pending (not found yet)
        if (response.status_code == 404) {
            return UniValue();  // null = pending
        }

        error.kind = ClassifyHTTPStatus(response.status_code);
        error.http_status = response.status_code;
        error.message = "HTTP GET " + url + " failed: " + std::to_string(response.status_code)
                      + " " + response.error;
        return UniValue();
    }

    if (response.body.size() > MAX_RESPONSE_BODY_BYTES) {
        error.kind = LumerinErrorKind::PARSE_ERROR;
        error.message = "Poll response body exceeds maximum permitted size";
        return UniValue();
    }

    UniValue result;
    if (!result.read(response.body) || !result.isObject()) {
        error.kind = LumerinErrorKind::PARSE_ERROR;
        error.message = "Failed to parse poll response JSON object";
        return UniValue();
    }

    // Check job status
    if (result.exists("status")) {
        if (!result["status"].isStr()) {
            error.kind = LumerinErrorKind::PARSE_ERROR;
            error.message = "Poll response 'status' field must be a string";
            return UniValue();
        }
        const std::string status = result["status"].get_str();
        if (status == "pending" || status == "computing") {
            return UniValue();  // null = still working
        }
        if (status == "failed" || status == "cancelled" || status == "expired") {
            error.kind = LumerinErrorKind::PERMANENT;
            error.message = "Remote job terminated with status: " + status;
            return UniValue();
        }
    }

    return result;
}

// ---------------------------------------------------------------------------
// Escrow creation (stub)
// ---------------------------------------------------------------------------

std::string QSBLumerinTransport::CreateEscrow(const std::string& mor_amount)
{
    // Deterministic placeholder txid (exact 66 chars: "0x" + 64 hex chars).
    std::ostringstream oss;
    oss << "0x";
    const size_t limit = std::min<size_t>(mor_amount.size(), 64);
    for (size_t i = 0; i < limit; ++i) {
        oss << std::hex << ((static_cast<unsigned char>(mor_amount[i]) + i) % 16);
    }
    for (size_t i = limit; i < 64; ++i) {
        oss << std::hex << (i % 16);
    }
    return oss.str();
}

// ---------------------------------------------------------------------------
// Error classification
// ---------------------------------------------------------------------------

LumerinErrorKind QSBLumerinTransport::ClassifyHTTPStatus(int status_code)
{
    if (status_code >= 200 && status_code < 300) {
        return LumerinErrorKind::NONE;
    }
    if (status_code == 0) {
        return LumerinErrorKind::TIMEOUT;  // network error / no response
    }
    if (status_code == 429 || status_code == 500 || status_code == 502 ||
        status_code == 503 || status_code == 504) {
        return LumerinErrorKind::TRANSIENT;
    }
    return LumerinErrorKind::PERMANENT;  // 400, 401, 403, 404, etc.
}

// ---------------------------------------------------------------------------
// Backoff calculation
// ---------------------------------------------------------------------------

int QSBLumerinTransport::CalculateBackoff(int attempt, int initial_backoff_ms, int max_backoff_ms)
{
    if (initial_backoff_ms <= 0 || max_backoff_ms <= 0) {
        return 0;
    }
    if (attempt <= 0) {
        return std::min(initial_backoff_ms, max_backoff_ms);
    }
    int64_t delay = initial_backoff_ms;
    const int64_t cap = max_backoff_ms;
    for (int i = 0; i < attempt; ++i) {
        if (delay >= cap) {
            return max_backoff_ms;
        }
        delay *= 2;
    }
    return static_cast<int>(std::min(delay, cap));
}

// ---------------------------------------------------------------------------
// Retry logic
// ---------------------------------------------------------------------------

LumerinHTTPResponse QSBLumerinTransport::PostWithRetry(const std::string& url, const std::string& body)
{
    std::string auth = BuildAuthHeader();
    LumerinHTTPResponse last_response;
    const int retries = std::max(0, m_config.max_retries);

    for (int attempt = 0; attempt <= retries; ++attempt) {
        try {
            last_response = m_http_post(url, body, auth);
        } catch (const std::exception& e) {
            last_response = LumerinHTTPResponse{};
            last_response.status_code = 0;
            last_response.error = e.what();
        }

        if (last_response.IsSuccess() || !last_response.IsTransient()) {
            return last_response;
        }

        if (attempt < retries) {
            int delay = CalculateBackoff(attempt, m_config.initial_backoff_ms, m_config.max_backoff_ms);
            if (delay > 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds(delay));
            }
        }
    }

    return last_response;
}

LumerinHTTPResponse QSBLumerinTransport::GetWithRetry(const std::string& url)
{
    std::string auth = BuildAuthHeader();
    LumerinHTTPResponse last_response;
    const int retries = std::max(0, m_config.max_retries);

    for (int attempt = 0; attempt <= retries; ++attempt) {
        try {
            last_response = m_http_get(url, auth);
        } catch (const std::exception& e) {
            last_response = LumerinHTTPResponse{};
            last_response.status_code = 0;
            last_response.error = e.what();
        }

        if (last_response.IsSuccess() || !last_response.IsTransient()) {
            return last_response;
        }

        if (attempt < retries) {
            int delay = CalculateBackoff(attempt, m_config.initial_backoff_ms, m_config.max_backoff_ms);
            if (delay > 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds(delay));
            }
        }
    }

    return last_response;
}

// ---------------------------------------------------------------------------
// Auth header
// ---------------------------------------------------------------------------

std::string QSBLumerinTransport::BuildAuthHeader() const
{
    if (m_config.api_key.empty()) {
        return "";
    }
    return "Bearer " + m_config.api_key;
}

// ---------------------------------------------------------------------------
// Mock HTTP backend
// ---------------------------------------------------------------------------

LumerinHTTPResponse QSBLumerinTransport::MockPost(
    const std::string& /*url*/,
    const std::string& body,
    const std::string& /*auth*/)
{
    LumerinHTTPResponse resp;

    // Validate that body is valid JSON
    UniValue parsed;
    if (!parsed.read(body)) {
        resp.status_code = 400;
        resp.error = "Invalid JSON in request body";
        return resp;
    }

    const uint64_t id = ++m_mock_counter;

    // Return a mock job_id
    UniValue result(UniValue::VOBJ);
    result.pushKV("job_id", "lumerin-job-" + std::to_string(id));
    result.pushKV("status", "pending");

    resp.status_code = 201;
    resp.body = result.write();
    return resp;
}

LumerinHTTPResponse QSBLumerinTransport::MockGet(
    const std::string& url,
    const std::string& /*auth*/)
{
    LumerinHTTPResponse resp;

    // Extract job_id from URL: .../v1/jobs/{job_id}
    size_t last_slash = url.rfind('/');
    if (last_slash == std::string::npos) {
        resp.status_code = 404;
        resp.error = "Invalid URL format";
        return resp;
    }

    std::string job_id = url.substr(last_slash + 1);

    // Mock: return completed status with a minimal result
    UniValue result(UniValue::VOBJ);
    result.pushKV("job_id", job_id);
    result.pushKV("status", "completed");

    // Minimal solution stub
    UniValue solution(UniValue::VOBJ);
    solution.pushKV("found", true);
    result.pushKV("solution", solution);

    resp.status_code = 200;
    resp.body = result.write();
    return resp;
}
