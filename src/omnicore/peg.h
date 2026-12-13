#ifndef BITCOIN_OMNICORE_PEG_H
#define BITCOIN_OMNICORE_PEG_H

#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace mastercore
{

//! Decided defaults from doc/mastercoin/PEG-DESIGN.md §2 (12 Dec 2026)
static constexpr uint16_t PEG_MIN_COVERAGE_BUFFER_BPS = 10000;
static constexpr uint16_t PEG_DEFAULT_COVERAGE_BUFFER_BPS = 12000;
static constexpr uint16_t PEG_DEFAULT_EPOCH_BLOCKS = 6;
static constexpr int32_t PEG_DEFAULT_STALENESS_BLOCKS = 144;
static constexpr int32_t PEG_STALENESS_ESCALATION_MULT = 10; // 1440 blocks (~10 days)
static constexpr uint16_t PEG_DEFAULT_WITHDRAW_DELAY_BLOCKS = 144;
static constexpr int32_t PEG_DEFAULT_ATTEST_WINDOW_BLOCKS = 6;
static constexpr uint8_t PEG_MAX_ORACLES = 15;
static constexpr uint64_t PEG_PRICE_SCALE = 100000000ULL; // 10^8

enum PegMode : uint8_t {
    PEG_MODE_NONE = 0,
    PEG_MODE_PHASE_A = 1, // In-kind fixed ratio (never labeled "USD peg")
    PEG_MODE_PHASE_B = 2, // USD parity via t-of-n oracle heartbeat
};

enum class PegRegime : uint8_t {
    OPEN = 0,
    CUSHION = 1,
    RECOVERY = 2,
    STALE_EXIT = 3,
};

std::string PegRegimeToString(PegRegime regime);

/**
 * Checked 128-bit multiply-before-divide with floor truncation (PEG-DESIGN.md §6.1).
 * Returns false if any operand is negative, denom <= 0, or quotient > INT64_MAX.
 */
bool PegMulDivFloor(int64_t a, int64_t b, int64_t denom, int64_t& out);

/**
 * Unsigned 128-bit multiply-before-divide returning int64_t with INT64_MAX range check.
 */
bool PegMulDivFloorU64(uint64_t a, uint64_t b, uint64_t denom, int64_t& out);

/**
 * Phase A par payout in bond base-units: floor(amount * ratio_num / ratio_den).
 */
bool PegPhaseAPar(int64_t amount, uint64_t ratio_num, uint64_t ratio_den, int64_t& out);

/**
 * Phase B par payout in bond base-units (PEG-DESIGN.md §7.2):
 * Normalises `amount` by `peg_divisible` and converts USD value at `price_1e8`
 * (USD per whole bond unit * 10^8) into bond base-units scaled by `bond_divisible`, floor.
 */
bool PegPhaseBPar(int64_t amount, bool peg_divisible, uint64_t price_1e8, bool bond_divisible, int64_t& out);

/**
 * Pro-rata epoch payout (PEG-DESIGN.md §7.2):
 * pay = min(par, floor(bond_total * amount / supply)).
 * If bond_total == 0 or supply == 0, sets out = 0 and returns true.
 */
bool PegProRataPayout(int64_t bond_total, int64_t amount, int64_t supply, int64_t par, int64_t& out);

/**
 * Phase B coverage ratio in basis points (PEG-DESIGN.md §7.3), 128-bit multiply-first:
 * cov_bps = floor((price_1e8 * bond_total * 10000 * peg_scale) / (10^8 * supply * bond_scale))
 * Returns false if supply <= 0 or inputs negative.
 */
bool PegCoverageBps(int64_t bond_total, bool bond_divisible, uint64_t price_1e8, int64_t supply, bool peg_divisible, uint64_t& cov_bps_out);

/**
 * Curve-LLAMMA-inspired graduated issuance floor in basis points (PEG-DESIGN.md §7.3):
 * floor_bps(delta_s) = 10000 + floor((coverage_buffer_bps - 10000) * delta_s / (pre_supply + delta_s))
 */
uint64_t PegGraduatedFloorBps(uint16_t coverage_buffer_bps, int64_t pre_supply, int64_t delta_supply);

/**
 * Check whether Phase B issuance of `delta_supply` against `pre_supply` satisfies
 * the graduated floor rule (PEG-DESIGN.md §7.3).
 */
bool PegCheckPhaseBGraduatedIssuance(
    int64_t bond_total,
    bool bond_divisible,
    uint64_t price_1e8,
    int64_t pre_supply,
    int64_t delta_supply,
    bool peg_divisible,
    uint16_t coverage_buffer_bps);

/**
 * Check whether Phase A issuance of `delta_supply` against `pre_supply` satisfies
 * full backing: bond_total >= ceil_or_exact(ratio * (pre_supply + delta_supply)),
 * i.e. bond_total * ratio_den >= ratio_num * (pre_supply + delta_supply) in 128-bit.
 */
bool PegCheckPhaseAFullBacking(
    int64_t bond_total,
    int64_t pre_supply,
    int64_t delta_supply,
    uint64_t ratio_num,
    uint64_t ratio_den);

/**
 * Compute minimum bond base-units required in Phase B to maintain coverage >= coverage_buffer_bps
 * (ceil division using 256-bit intermediates so large supply/price/buffer never overflow).
 * Returns false if inputs are invalid or required bond exceeds INT64_MAX.
 */
bool PegComputePhaseBRequiredBond(
    int64_t supply,
    bool peg_divisible,
    uint16_t coverage_buffer_bps,
    uint64_t price_1e8,
    bool bond_divisible,
    int64_t& required_out);

/**
 * Compute named coverage regime (PEG-DESIGN.md §7.3 & §8.3):
 * - STALE_EXIT if (current_block - last_attestation_block > 10 * staleness_blocks) AND pending_block == 0
 * - OPEN if cov_bps >= coverage_buffer_bps
 * - CUSHION if 10000 <= cov_bps < coverage_buffer_bps
 * - RECOVERY if cov_bps < 10000
 */
PegRegime ComputePegRegime(
    uint64_t cov_bps,
    uint16_t coverage_buffer_bps,
    int32_t current_block,
    int32_t last_attestation_block,
    int32_t pending_block,
    int32_t staleness_blocks = PEG_DEFAULT_STALENESS_BLOCKS);

/**
 * Deterministic lower-median of a non-empty vector of uint64_t oracle values (§8.2, §8.5).
 */
uint64_t PegComputeMedian(std::vector<uint64_t> values);

/**
 * Circuit breaker (§8.2): true iff |new_price - prev_price| * 2 > prev_price (>50% move).
 */
bool PegExceedsBreaker50Pct(uint64_t prev_price, uint64_t new_price);

/**
 * Circuit breaker confirmation (§8.2): true iff |confirm_price - candidate_price| * 10 <= candidate_price (<=10%).
 */
bool PegWithinConfirmation10Pct(uint64_t candidate_price, uint64_t confirm_price);

/**
 * Bridge-bond backed_supply tripwire (§4.2 rule 8, §8.5):
 * For non-bridge bonds (active_backed_supply == 0 and !is_bridge_bond), returns true.
 * For bridge bonds, returns true iff total_bond_supply <= active_backed_supply.
 */
bool PegCheckBackedSupplyTripwire(int64_t total_bond_supply, uint64_t active_backed_supply, bool is_bridge_bond);

//! Runtime/derived epoch redemption queue entry (§7.1, §7.4)
struct PegRedeemKey {
    uint32_t property_id;
    uint64_t epoch;
    std::string address;

    bool operator<(const PegRedeemKey& o) const
    {
        if (property_id != o.property_id) return property_id < o.property_id;
        if (epoch != o.epoch) return epoch < o.epoch;
        return address < o.address;
    }
};

//! Runtime/derived timelocked bond withdrawal request (§5 Type 60)
struct PegWithdrawRequest {
    int64_t amount{0};
    int32_t executable_block{0};
};

//! Runtime/derived pending oracle attestation round (§8.2, §8.5)
struct PegOracleRound {
    int32_t first_block{0};
    // oracle address -> (price_1e8, backed_supply)
    std::map<std::string, std::pair<uint64_t, uint64_t>> attestations;
};

/**
 * Conservative Phase B valuation price for collateral-reducing actions (Type 58 issuance
 * and Type 60 withdrawal execution, PEG-DESIGN.md §8.2): returns min(last_price, pending_price)
 * whenever a pending price is active so issuers cannot front-run a pending price drop, while
 * redemption settlement continues to use last_price to preserve the 1-epoch cancel window.
 */
uint64_t PegConservativePrice(uint64_t last_price, uint64_t pending_price, int32_t pending_block);

//! Global derived peg runtime state (cleared on reorg/reindex per §6.2 and persisted via pegstate)
//! Per-peg depositor bond tranches: (pegged_property_id, depositor_address) -> bonded collateral amount.
//! Strictly isolates collateral bonded to each pegged property even when multiple pegs share
//! the same underlying bond_property. Sum across all pegs sharing bond_property B for address A
//! equals mp_tally_map[A].getMoney(B, BOND_RESERVE).
extern std::map<std::pair<uint32_t, std::string>, int64_t> g_peg_bond_tranches;
//! Per-depositor STALE_EXIT windfall-sink withdrawable caps (PEG-DESIGN.md §11.10):
//! (pegged_property_id, depositor_address) -> max withdrawable amount from pre-episode tranches
//! plus any subsequent fresh deposits. Absence from the map means no windfall cap applies.
extern std::map<std::pair<uint32_t, std::string>, int64_t> g_peg_windfall_caps;
extern std::map<PegRedeemKey, int64_t> g_peg_redeem_queue;
extern std::map<std::pair<uint32_t, std::string>, PegWithdrawRequest> g_peg_withdraw_queue;
extern std::map<uint32_t, PegOracleRound> g_peg_oracle_rounds;

int64_t GetPegBondTranche(uint32_t peggedPropertyId, const std::string& address);
void ClearPegRuntimeState();

/**
 * Block-boundary peg state processor (PEG-DESIGN.md §7.1, §7.2, §8.2, §8.3):
 * Activates timelocked oracle sets, promotes pending prices after one full epoch,
 * and settles completed redemption epochs pro-rata. Called at block begin ONLY when
 * FEATURE_PEGGED is active.
 */
void ProcessPegEpochSettlement(int nBlock);

} // namespace mastercore

#endif // BITCOIN_OMNICORE_PEG_H
