// Copyright (c) 2026 The Omni Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <omnicore/qsb/qsb_pregen_pool.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <iomanip>
#include <sstream>

#include <crypto/sha256.h>
#include <random.h>
#include <span.h>
#include <util/time.h>

// ---------------------------------------------------------------------------
// Constructor / Destructor
// ---------------------------------------------------------------------------

QSBPreGenPool::QSBPreGenPool(const QSBPoolConfig& config)
    : m_config(config)
    , m_running(false)
    , m_stop_requested(false)
    , m_total_generated(0)
    , m_total_acquired(0)
    , m_last_generation_time_ms(0)
{
    if (m_config.hors_num_keys < 1) {
        m_config.hors_num_keys = 1;
    }
    if (m_config.min_size < 1) {
        m_config.min_size = 1;
    }
    if (m_config.max_size < m_config.min_size) {
        m_config.max_size = m_config.min_size;
    }
    if (m_config.refill_interval_ms < 1) {
        m_config.refill_interval_ms = 1;
    }
}

QSBPreGenPool::~QSBPreGenPool()
{
    Stop();
}

// ---------------------------------------------------------------------------
// Thread control
// ---------------------------------------------------------------------------

void QSBPreGenPool::Start()
{
    std::lock_guard<std::mutex> lifecycle_lock(m_lifecycle_mutex);
    if (m_running.load()) return;

    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_stop_requested.store(false);
        m_running.store(true);
    }
    m_worker = std::thread(&QSBPreGenPool::WorkerThread, this);
}

void QSBPreGenPool::Stop()
{
    std::lock_guard<std::mutex> lifecycle_lock(m_lifecycle_mutex);
    if (!m_running.load() && !m_worker.joinable()) return;

    {
        // Hold m_mutex while setting stop flag so waiters in AcquireBlocking /
        // WaitForFill can never miss the notification.
        std::lock_guard<std::mutex> lock(m_mutex);
        m_stop_requested.store(true);
    }
    m_cv.notify_all();

    if (m_worker.joinable()) {
        m_worker.join();
    }

    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_pool.clear(); // HORSKeyMaterial destructors wipe secret preimages
        m_running.store(false);
    }
}

bool QSBPreGenPool::IsRunning() const
{
    return m_running.load();
}

// ---------------------------------------------------------------------------
// Pool operations
// ---------------------------------------------------------------------------

bool QSBPreGenPool::Acquire(QSBPoolEntry& entry)
{
    std::unique_lock<std::mutex> lock(m_mutex);

    if (m_pool.empty()) {
        return false;
    }

    entry = std::move(m_pool.front());
    m_pool.pop_front();

    // Mark as acquired
    entry.acquired_time = GetTime();

    m_total_acquired.fetch_add(1);

    // Wake up worker to refill if needed
    m_cv.notify_one();

    return true;
}

bool QSBPreGenPool::AcquireBlocking(QSBPoolEntry& entry, uint64_t timeout_ms)
{
    std::unique_lock<std::mutex> lock(m_mutex);

    auto predicate = [this]() {
        return !m_pool.empty() || m_stop_requested.load();
    };

    if (timeout_ms > 0) {
        if (!m_cv.wait_for(lock, std::chrono::milliseconds(timeout_ms), predicate)) {
            return false;
        }
    } else {
        m_cv.wait(lock, predicate);
    }

    if (m_pool.empty()) {
        return false;  // stop_requested with empty pool
    }

    entry = std::move(m_pool.front());
    m_pool.pop_front();
    entry.acquired_time = GetTime();
    m_total_acquired.fetch_add(1);

    // Wake worker to refill
    m_cv.notify_one();

    return true;
}

size_t QSBPreGenPool::Size() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_pool.size();
}

bool QSBPreGenPool::WaitForFill(uint64_t timeout_ms)
{
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);

    std::unique_lock<std::mutex> lock(m_mutex);

    return m_cv.wait_until(lock, deadline, [this]() {
        return m_stop_requested.load() ||
               m_pool.size() >= static_cast<size_t>(m_config.min_size);
    }) && !m_stop_requested.load() && m_pool.size() >= static_cast<size_t>(m_config.min_size);
}

QSBPreGenPool::Stats QSBPreGenPool::GetStats() const
{
    Stats stats;
    stats.current_size = Size();
    stats.total_generated = m_total_generated.load();
    stats.total_acquired = m_total_acquired.load();
    stats.last_generation_time_ms = m_last_generation_time_ms.load();
    return stats;
}

// ---------------------------------------------------------------------------
// Key material generation
// ---------------------------------------------------------------------------

namespace {
// Deterministic domain-separated SHA-256 KDF strictly for test suites
// passing an explicit non-zero seed_entropy.
void DeriveTestBytes(uint64_t seed_entropy, uint64_t domain_seq, uint32_t counter, unsigned char out[32])
{
    static const unsigned char kTag[] = "QSB-TEST-KDF-v1";
    unsigned char buf[sizeof(uint64_t) * 2 + sizeof(uint32_t)];
    std::memcpy(buf, &seed_entropy, sizeof(uint64_t));
    std::memcpy(buf + 8, &domain_seq, sizeof(uint64_t));
    std::memcpy(buf + 16, &counter, sizeof(uint32_t));
    CSHA256()
        .Write(kTag, sizeof(kTag) - 1)
        .Write(buf, sizeof(buf))
        .Finalize(out);
}
} // namespace

HORSKeyMaterial QSBPreGenPool::GenerateHORSKeyMaterial(uint64_t seed_entropy, int num_keys, uint64_t domain_seq)
{
    if (num_keys < 1) {
        num_keys = 1;
    }

    HORSKeyMaterial keys;
    keys.num_keys = num_keys;

    // Generate scriptcode_midstate placeholder (32 bytes, refreshed from actual scriptCode at spend time)
    keys.scriptcode_midstate.resize(32);
    if (seed_entropy != 0) {
        DeriveTestBytes(seed_entropy, domain_seq, 0xFFFFFFFFu, keys.scriptcode_midstate.data());
    } else {
        GetStrongRandBytes(keys.scriptcode_midstate);
    }

    // Generate dummy signatures (minimal 9-byte DER with SIGHASH_SINGLE
    // byte 0x03, matching QSBScriptAssembler::GenerateMaterial's encoding).
    // r must be an on-curve x-coordinate for pubkey recovery to work.
    static const int kOnCurveSmallR[] = {
        1, 2, 3, 4, 6, 8, 12, 13, 14, 16, 20, 22, 25, 27, 32, 33, 38, 39,
        43, 44, 45, 47, 48, 52, 56, 57, 59, 61, 63, 64, 66, 69, 73, 74, 76,
        77, 81, 82, 83, 85, 88, 89, 90, 91, 95, 97, 102, 104, 106, 107, 110,
        111, 112, 115, 118, 119, 123, 126
    };
    constexpr size_t kNumOnCurve = sizeof(kOnCurveSmallR) / sizeof(kOnCurveSmallR[0]);
    keys.dummy_sigs.reserve(num_keys);
    for (int i = 0; i < num_keys; ++i) {
        std::vector<unsigned char> sig = {
            0x30, 0x06,  // DER sequence, 6 bytes
            0x02, 0x01, static_cast<unsigned char>(kOnCurveSmallR[i % kNumOnCurve]),  // R (on-curve)
            0x02, 0x01, static_cast<unsigned char>(((i / (int)kNumOnCurve) % 127) + 1),  // S
            0x03  // SIGHASH_SINGLE bug byte (matches assembler)
        };
        keys.dummy_sigs.push_back(std::move(sig));
    }

    // Generate HORS secret preimages using Bitcoin Core's CSPRNG (GetStrongRandBytes)
    // in production (seed_entropy == 0), and compute public Hash160 commitments.
    keys.preimages.reserve(num_keys);
    keys.commitments.reserve(num_keys);

    for (int i = 0; i < num_keys; ++i) {
        std::vector<unsigned char> preimage(32);
        if (seed_entropy != 0) {
            DeriveTestBytes(seed_entropy, domain_seq, static_cast<uint32_t>(i), preimage.data());
        } else {
            GetStrongRandBytes(preimage);
        }

        // Commitment: Hash160(preimage) = RIPEMD160(SHA256(preimage))
        std::vector<unsigned char> commitment = ComputeHash160(preimage);
        keys.preimages.push_back(std::move(preimage));
        keys.commitments.push_back(std::move(commitment));
    }

    return keys;
}

// ---------------------------------------------------------------------------
// Worker thread
// ---------------------------------------------------------------------------

void QSBPreGenPool::WorkerThread()
{
    while (!m_stop_requested.load()) {
        // Check if refill needed
        {
            std::unique_lock<std::mutex> lock(m_mutex);

            if (m_pool.size() >= static_cast<size_t>(m_config.max_size)) {
                // Pool is full, wait for notification or timeout
                m_cv.wait_for(lock, std::chrono::milliseconds(m_config.refill_interval_ms),
                    [this]() {
                        return m_stop_requested.load() ||
                               m_pool.size() < static_cast<size_t>(m_config.min_size);
                    });
                continue;
            }
        }

        // Generate new entry for BOTH rounds outside lock so Acquire isn't blocked.
        int64_t start = GetTimeMicros();
        uint64_t seq0 = m_gen_seq.fetch_add(2);

        QSBPoolEntry entry;
        entry.keys = GenerateHORSKeyMaterial(m_config.seed_entropy, m_config.hors_num_keys, seq0);
        entry.round2_keys = GenerateHORSKeyMaterial(m_config.seed_entropy, m_config.hors_num_keys, seq0 + 1);
        entry.created_time = GetTime();

        // Derive public entry_id from Hash160 of public commitments (never secret preimages)
        std::vector<unsigned char> commit_concat;
        commit_concat.reserve((entry.keys.commitments.size() + entry.round2_keys.commitments.size()) * 20);
        for (const auto& c : entry.keys.commitments) {
            commit_concat.insert(commit_concat.end(), c.begin(), c.end());
        }
        for (const auto& c : entry.round2_keys.commitments) {
            commit_concat.insert(commit_concat.end(), c.begin(), c.end());
        }
        std::vector<unsigned char> id_hash = ComputeHash160(commit_concat);
        std::ostringstream oss;
        oss << std::hex;
        for (unsigned char c : id_hash) {
            oss << std::setw(2) << std::setfill('0') << static_cast<int>(c);
        }
        entry.entry_id = oss.str();

        // Add to pool
        {
            std::unique_lock<std::mutex> lock(m_mutex);

            if (!m_stop_requested.load() && m_pool.size() < static_cast<size_t>(m_config.max_size)) {
                m_pool.push_back(std::move(entry));
                m_total_generated.fetch_add(1);

                int64_t elapsed_ms = (GetTimeMicros() - start) / 1000;
                m_last_generation_time_ms.store(elapsed_ms);
            }
        }

        // Notify any waiters
        m_cv.notify_all();
    }
}