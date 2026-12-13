// Copyright (c) 2026 The Omni Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef OMNICORE_QSB_MORPHEUS_CLIENT_H
#define OMNICORE_QSB_MORPHEUS_CLIENT_H

#include <omnicore/qsb/qsb_job_builder.h>
#include <omnicore/qsb/qsb_local_verifier.h>

#include <univalue.h>

#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <vector>

/**
 * QSB Morpheus Client — Segment 3 of Stage 3 (Morpheus Compute Integration)
 *
 * Submits QSB jobs to the Morpheus P2P marketplace (Lumerin proxy-router),
 * polls for results, and verifies them locally using the Segment 1 verifier.
 *
 * This implementation uses a pluggable transport layer:
 *   - Stub mode: returns mock results for testing (default)
 *   - Live mode: HTTP POST/GET to Lumerin router (future)
 *
 * The client never handles private key material. All verification is local.
 */

//! Job submission status
enum class QSBJobStatus {
    PENDING,     //!< Submitted, waiting for provider
    COMPUTING,   //!< Provider claimed job, compute in progress
    COMPLETED,   //!< Provider returned a result
    VERIFIED,    //!< Result passed local verification
    FAILED,      //!< Result failed verification or provider timed out
    TIMEOUT      //!< Escrow timeout reached, refund triggered
};

//! Result of a Morpheus job (pinning or digest)
struct MorpheusJobResult {
    std::string job_id;                      //!< Morpheus-assigned job identifier
    std::string type;                        //!< "qsb_pinning" or "qsb_digest"
    QSBJobStatus status{QSBJobStatus::PENDING}; //!< Current job status
    UniValue raw_result;                     //!< Raw result payload from provider
    QSBPinningResult pinning{};              //!< Parsed pinning result (when type == "qsb_pinning")
    QSBDigestResult digest{};                //!< Parsed digest result (when type == "qsb_digest")
    bool verified{false};                    //!< True if local verifier passed
    QSBVerifyError error;                    //!< Populated if verification failed
};

//! Transport callback type for job submission (returns job_id)
using SubmitTransport = std::function<std::string(const UniValue& payload)>;

//! Transport callback type for result polling (returns raw result or empty)
using PollTransport = std::function<UniValue(const std::string& job_id)>;

/**
 * Morpheus P2P compute client for QSB job orchestration.
 *
 * Non-copyable and non-movable because default transport lambdas capture `this`.
 */
class QSBMorpheusClient {
public:
    QSBMorpheusClient();
    QSBMorpheusClient(const QSBMorpheusClient&) = delete;
    QSBMorpheusClient& operator=(const QSBMorpheusClient&) = delete;
    QSBMorpheusClient(QSBMorpheusClient&&) = delete;
    QSBMorpheusClient& operator=(QSBMorpheusClient&&) = delete;

    /**
     * Replace the default stub transport with a live implementation.
     * Both callbacks must be non-null.
     */
    void SetTransport(SubmitTransport submitFn, PollTransport pollFn);

    /**
     * Submit all 3 QSB jobs to the Morpheus marketplace.
     */
    std::vector<QSBJob> SubmitJobs(
        const HORSKeyMaterial& keys,
        const QSBJobConfig& config = QSBJobConfig());

    /**
     * Submit a single job to the Morpheus marketplace.
     */
    std::string SubmitJob(const QSBJob& job);

    /**
     * Poll for results and verify locally.
     *
     * @param[in] jobs                  Submitted jobs (with job_ids)
     * @param[in] keys                  HORS key material (commitments + midstate)
     * @param[in] expected_subset_size  HORS subset size (default 9)
     * @param[in] max_poll_attempts     Maximum polling iterations before timeout
     * @param[in] poll_interval_ms      Sleep between empty poll attempts (default 5 ms)
     * @return Vector of verified (or failed) results
     */
    std::vector<MorpheusJobResult> AwaitResults(
        const std::vector<QSBJob>& jobs,
        const HORSKeyMaterial& keys,
        int expected_subset_size = 9,
        int max_poll_attempts = 100,
        int poll_interval_ms = 5);

    /**
     * Parse a raw pinning result from Morpheus provider JSON.
     *
     * @throws std::runtime_error if parsing or type/hex validation fails
     */
    static QSBPinningResult ParsePinningResult(const UniValue& raw);

    /**
     * Parse a raw digest result from Morpheus provider JSON.
     *
     * @throws std::runtime_error if parsing or type/hex/bounds validation fails
     */
    static QSBDigestResult ParseDigestResult(const UniValue& raw);

private:
    SubmitTransport m_submit_fn;   //!< Transport for job submission
    PollTransport m_poll_fn;       //!< Transport for result polling

    //! Synchronizes stub state
    mutable std::mutex m_stub_mutex;

    //! Internal job counter for stub mode
    uint64_t m_stub_counter;

    //! Default stub transport: generates mock results
    std::string StubSubmit(const UniValue& payload);
    UniValue StubPoll(const std::string& job_id);

    //! Mock result storage (stub mode only)
    std::map<std::string, UniValue> m_stub_results;

    //! Generate a mock pinning result (public-only)
    UniValue GenerateMockPinningResult();
};

#endif // OMNICORE_QSB_MORPHEUS_CLIENT_H
