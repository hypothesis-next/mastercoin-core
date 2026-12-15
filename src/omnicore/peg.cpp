#include <omnicore/peg.h>

#include <omnicore/dbspinfo.h>
#include <omnicore/log.h>
#include <omnicore/omnicore.h>
#include <omnicore/sp.h>
#include <omnicore/tally.h>

#include <arith_uint256.h>

#include <algorithm>
#include <cassert>
#include <limits>

namespace mastercore
{

std::map<std::pair<uint32_t, std::string>, int64_t> g_peg_bond_tranches;
std::map<PegRedeemKey, int64_t> g_peg_redeem_queue;
std::map<std::pair<uint32_t, std::string>, PegWithdrawRequest> g_peg_withdraw_queue;
std::map<uint32_t, PegOracleRound> g_peg_oracle_rounds;

int64_t GetPegBondTranche(uint32_t peggedPropertyId, const std::string& address)
{
    auto it = g_peg_bond_tranches.find(std::make_pair(peggedPropertyId, address));
    return (it != g_peg_bond_tranches.end()) ? it->second : 0;
}

void ClearPegRuntimeState()
{
    g_peg_bond_tranches.clear();
    g_peg_redeem_queue.clear();
    g_peg_withdraw_queue.clear();
    g_peg_oracle_rounds.clear();
}

uint64_t PegConservativePrice(
    uint64_t last_price,
    uint64_t pending_price,
    int32_t pending_block,
    uint64_t next_pending_price,
    int32_t next_pending_block)
{
    uint64_t p = last_price;
    if (pending_block > 0 && pending_price > 0) {
        p = (p == 0) ? pending_price : std::min(p, pending_price);
    }
    if (next_pending_block > 0 && next_pending_price > 0) {
        p = (p == 0) ? next_pending_price : std::min(p, next_pending_price);
    }
    return p;
}

std::string PegRegimeToString(PegRegime regime)
{
    switch (regime) {
        case PegRegime::OPEN: return "OPEN";
        case PegRegime::CUSHION: return "CUSHION";
        case PegRegime::RECOVERY: return "RECOVERY";
        case PegRegime::STALE_EXIT: return "STALE_EXIT";
    }
    return "UNKNOWN";
}

bool PegMulDivFloor(int64_t a, int64_t b, int64_t denom, int64_t& out)
{
    if (a < 0 || b < 0 || denom <= 0) return false;
    unsigned __int128 prod = static_cast<unsigned __int128>(static_cast<uint64_t>(a)) *
                             static_cast<unsigned __int128>(static_cast<uint64_t>(b));
    unsigned __int128 q = prod / static_cast<unsigned __int128>(static_cast<uint64_t>(denom));
    if (q > static_cast<unsigned __int128>(std::numeric_limits<int64_t>::max())) {
        return false;
    }
    out = static_cast<int64_t>(q);
    return true;
}

bool PegMulDivFloorU64(uint64_t a, uint64_t b, uint64_t denom, int64_t& out)
{
    if (denom == 0) return false;
    unsigned __int128 prod = static_cast<unsigned __int128>(a) * static_cast<unsigned __int128>(b);
    unsigned __int128 q = prod / static_cast<unsigned __int128>(denom);
    if (q > static_cast<unsigned __int128>(std::numeric_limits<int64_t>::max())) {
        return false;
    }
    out = static_cast<int64_t>(q);
    return true;
}

bool PegPhaseAPar(int64_t amount, uint64_t ratio_num, uint64_t ratio_den, int64_t& out)
{
    if (amount < 0 || ratio_den == 0) return false;
    return PegMulDivFloorU64(static_cast<uint64_t>(amount), ratio_num, ratio_den, out);
}

bool PegPhaseBPar(int64_t amount, bool peg_divisible, uint64_t price_1e8, bool bond_divisible, int64_t& out)
{
    if (amount < 0 || price_1e8 == 0) return false;
    // Normalized whole peg units = amount / peg_scale
    // Whole bond units at par = (amount / peg_scale) * (10^8 / price_1e8)
    // Bond base-units = floor(amount * 10^8 * bond_scale / (price_1e8 * peg_scale))
    // When peg_divisible == bond_divisible, peg_scale == bond_scale and they cancel:
    //   floor(amount * 10^8 / price_1e8)
    // When !peg_divisible && bond_divisible:
    //   floor(amount * 10^16 / price_1e8)
    // When peg_divisible && !bond_divisible:
    //   floor(amount / price_1e8)
    unsigned __int128 num = static_cast<unsigned __int128>(static_cast<uint64_t>(amount));
    unsigned __int128 den = static_cast<unsigned __int128>(price_1e8);
    if (peg_divisible == bond_divisible) {
        num *= static_cast<unsigned __int128>(PEG_PRICE_SCALE);
    } else if (!peg_divisible && bond_divisible) {
        num *= static_cast<unsigned __int128>(PEG_PRICE_SCALE);
        num *= static_cast<unsigned __int128>(PEG_PRICE_SCALE);
    }
    // else (peg_divisible && !bond_divisible): 10^8 cancels with peg_scale = 10^8
    unsigned __int128 q = num / den;
    if (q > static_cast<unsigned __int128>(std::numeric_limits<int64_t>::max())) {
        return false;
    }
    out = static_cast<int64_t>(q);
    return true;
}

bool PegProRataPayout(int64_t bond_total, int64_t amount, int64_t supply, int64_t par, int64_t& out)
{
    if (bond_total < 0 || amount < 0 || supply < 0 || par < 0) return false;
    if (bond_total == 0 || supply == 0 || amount == 0) {
        out = 0;
        return true;
    }
    int64_t share = 0;
    if (!PegMulDivFloor(bond_total, amount, supply, share)) {
        return false;
    }
    out = std::min(par, share);
    return true;
}

bool PegCoverageBps(
    int64_t bond_total,
    bool bond_divisible,
    uint64_t price_1e8,
    int64_t supply,
    bool peg_divisible,
    uint64_t& cov_bps_out)
{
    if (bond_total < 0 || supply <= 0) return false;
    if (bond_total == 0 || price_1e8 == 0) {
        cov_bps_out = 0;
        return true;
    }
    // cov_bps = floor( (price_1e8 * bond_total / bond_scale) / (10^8 * supply / peg_scale) * 10000 )
    //         = floor( (price_1e8 * bond_total * 10000 * peg_scale) / (10^8 * supply * bond_scale) )
    // Use 256-bit unsigned intermediates (arith_uint256) so price_1e8 * bond_total * 10000
    // (up to ~2^140) can never overflow.
    arith_uint256 num(price_1e8);
    num *= arith_uint256(static_cast<uint64_t>(bond_total));
    num *= arith_uint256(10000ULL);

    arith_uint256 den(static_cast<uint64_t>(supply));
    if (peg_divisible == bond_divisible) {
        den *= arith_uint256(PEG_PRICE_SCALE);
    } else if (peg_divisible && !bond_divisible) {
        // peg_scale = 10^8 cancels with 10^8 in denominator
    } else {
        // !peg_divisible && bond_divisible: den *= 10^16
        den *= arith_uint256(PEG_PRICE_SCALE);
        den *= arith_uint256(PEG_PRICE_SCALE);
    }

    arith_uint256 q = num / den;
    if (q > arith_uint256(std::numeric_limits<uint64_t>::max())) {
        cov_bps_out = std::numeric_limits<uint64_t>::max();
    } else {
        cov_bps_out = q.GetLow64();
    }
    return true;
}

uint64_t PegGraduatedFloorBps(uint16_t coverage_buffer_bps, int64_t pre_supply, int64_t delta_supply)
{
    if (coverage_buffer_bps <= PEG_MIN_COVERAGE_BUFFER_BPS) {
        return PEG_MIN_COVERAGE_BUFFER_BPS;
    }
    if (pre_supply < 0 || delta_supply <= 0) {
        return coverage_buffer_bps;
    }
    unsigned __int128 post_supply = static_cast<unsigned __int128>(static_cast<uint64_t>(pre_supply)) +
                                    static_cast<unsigned __int128>(static_cast<uint64_t>(delta_supply));
    unsigned __int128 excess = static_cast<unsigned __int128>(coverage_buffer_bps - PEG_MIN_COVERAGE_BUFFER_BPS);
    unsigned __int128 step = (excess * static_cast<unsigned __int128>(static_cast<uint64_t>(delta_supply))) / post_supply;
    return static_cast<uint64_t>(PEG_MIN_COVERAGE_BUFFER_BPS + step);
}

bool PegCheckPhaseBGraduatedIssuance(
    int64_t bond_total,
    bool bond_divisible,
    uint64_t price_1e8,
    int64_t pre_supply,
    int64_t delta_supply,
    bool peg_divisible,
    uint16_t coverage_buffer_bps)
{
    if (bond_total < 0 || pre_supply < 0 || delta_supply <= 0 || price_1e8 == 0) return false;
    if (coverage_buffer_bps < PEG_MIN_COVERAGE_BUFFER_BPS) return false;
    if (pre_supply > std::numeric_limits<int64_t>::max() - delta_supply) return false;

    int64_t post_supply = pre_supply + delta_supply;
    uint64_t post_cov_bps = 0;
    if (!PegCoverageBps(bond_total, bond_divisible, price_1e8, post_supply, peg_divisible, post_cov_bps)) {
        return false;
    }
    if (post_cov_bps >= coverage_buffer_bps) {
        return true;
    }
    uint64_t floor_bps = PegGraduatedFloorBps(coverage_buffer_bps, pre_supply, delta_supply);
    return post_cov_bps >= std::max<uint64_t>(PEG_MIN_COVERAGE_BUFFER_BPS, floor_bps);
}

bool PegCheckPhaseAFullBacking(
    int64_t bond_total,
    int64_t pre_supply,
    int64_t delta_supply,
    uint64_t ratio_num,
    uint64_t ratio_den)
{
    if (bond_total < 0 || pre_supply < 0 || delta_supply <= 0 || ratio_den == 0) return false;
    if (pre_supply > std::numeric_limits<int64_t>::max() - delta_supply) return false;
    int64_t post_supply = pre_supply + delta_supply;
    unsigned __int128 lhs = static_cast<unsigned __int128>(static_cast<uint64_t>(bond_total)) *
                            static_cast<unsigned __int128>(ratio_den);
    unsigned __int128 rhs = static_cast<unsigned __int128>(ratio_num) *
                            static_cast<unsigned __int128>(static_cast<uint64_t>(post_supply));
    return lhs >= rhs;
}

bool PegComputePhaseBRequiredBond(
    int64_t supply,
    bool peg_divisible,
    uint16_t coverage_buffer_bps,
    uint64_t price_1e8,
    bool bond_divisible,
    int64_t& required_out)
{
    if (supply < 0 || price_1e8 == 0 || coverage_buffer_bps < PEG_MIN_COVERAGE_BUFFER_BPS) return false;
    if (supply == 0) {
        required_out = 0;
        return true;
    }
    // Need: price_1e8 * B * 10000 * peg_scale >= coverage_buffer_bps * 10^8 * supply * bond_scale
    // Use 256-bit unsigned intermediates so coverage_buffer_bps * supply * 10^16 never overflows.
    arith_uint256 rhs(coverage_buffer_bps);
    rhs *= arith_uint256(static_cast<uint64_t>(supply));
    if (peg_divisible == bond_divisible) {
        rhs *= arith_uint256(PEG_PRICE_SCALE);
    } else if (!peg_divisible && bond_divisible) {
        rhs *= arith_uint256(PEG_PRICE_SCALE);
        rhs *= arith_uint256(PEG_PRICE_SCALE);
    }
    // else (peg_divisible && !bond_divisible): peg_scale = 10^8 cancels with 10^8
    arith_uint256 denom(price_1e8);
    denom *= arith_uint256(10000ULL);

    arith_uint256 req = (rhs + denom - arith_uint256(1)) / denom;
    if (req > arith_uint256(static_cast<uint64_t>(std::numeric_limits<int64_t>::max()))) {
        return false;
    }
    required_out = static_cast<int64_t>(req.GetLow64());
    return true;
}

PegRegime ComputePegRegime(
    uint64_t cov_bps,
    uint16_t coverage_buffer_bps,
    int32_t current_block,
    int32_t last_attestation_block,
    int32_t pending_block,
    int32_t staleness_blocks)
{
    const int64_t escalation_blocks = static_cast<int64_t>(staleness_blocks) * PEG_STALENESS_ESCALATION_MULT;
    // Pending-round precedence (§8.3): if a round is pending, do not escalate to STALE_EXIT
    if (pending_block == 0 && last_attestation_block > 0 &&
        static_cast<int64_t>(current_block) - static_cast<int64_t>(last_attestation_block) > escalation_blocks) {
        return PegRegime::STALE_EXIT;
    }
    if (cov_bps >= coverage_buffer_bps) {
        return PegRegime::OPEN;
    }
    if (cov_bps >= PEG_MIN_COVERAGE_BUFFER_BPS) {
        return PegRegime::CUSHION;
    }
    return PegRegime::RECOVERY;
}

uint64_t PegComputeMedian(std::vector<uint64_t> values)
{
    if (values.empty()) return 0;
    std::sort(values.begin(), values.end());
    // Lower median for even count, exact middle for odd count (deterministic)
    return values[(values.size() - 1) / 2];
}

bool PegExceedsBreaker50Pct(uint64_t prev_price, uint64_t new_price)
{
    if (prev_price == 0) return false;
    unsigned __int128 diff = (new_price >= prev_price)
        ? static_cast<unsigned __int128>(new_price - prev_price)
        : static_cast<unsigned __int128>(prev_price - new_price);
    return diff * 2 > static_cast<unsigned __int128>(prev_price);
}

bool PegWithinConfirmation10Pct(uint64_t candidate_price, uint64_t confirm_price)
{
    if (candidate_price == 0) return false;
    unsigned __int128 diff = (confirm_price >= candidate_price)
        ? static_cast<unsigned __int128>(confirm_price - candidate_price)
        : static_cast<unsigned __int128>(candidate_price - confirm_price);
    return diff * 10 <= static_cast<unsigned __int128>(candidate_price);
}

bool PegCheckBackedSupplyTripwire(int64_t total_bond_supply, uint64_t active_backed_supply, bool is_bridge_bond)
{
    if (total_bond_supply < 0) return false;
    if (!is_bridge_bond) {
        return true;
    }
    return static_cast<uint64_t>(total_bond_supply) <= active_backed_supply;
}

void ProcessPegEpochSettlement(int nBlock, const uint256& blockHash)
{
    if (pDbSpInfo == nullptr) return;

    for (uint8_t ecosystem = 1; ecosystem <= 2; ++ecosystem) {
        const uint32_t startId = (ecosystem == 1) ? 1 : TEST_ECO_PROPERTY_1;
        const uint32_t endId = pDbSpInfo->peekNextSPID(ecosystem);

        for (uint32_t propId = startId; propId < endId; ++propId) {
            CMPSPInfo::Entry sp;
            if (!pDbSpInfo->getSP(propId, sp) || !sp.peg_flag || sp.epoch_blocks == 0) continue;
            if (nBlock <= sp.peg_creation_block) continue;

            bool dirty = false;

            // 1. Activate timelocked oracle-set update (§5 Type 62, §8.1)
            if (sp.pending_oracle_effective_block > 0 && nBlock >= sp.pending_oracle_effective_block) {
                sp.oracle_threshold = sp.pending_oracle_threshold;
                sp.oracles = sp.pending_oracles;
                sp.pending_oracle_threshold = 0;
                sp.pending_oracles.clear();
                sp.pending_oracle_effective_block = 0;
                g_peg_oracle_rounds.erase(propId);
                dirty = true;
            }

            const uint64_t blocksSinceCreation = static_cast<uint64_t>(nBlock - sp.peg_creation_block);
            const bool isEpochBoundary = (blocksSinceCreation % sp.epoch_blocks) == 0;
            const uint64_t currentEpoch = blocksSinceCreation / sp.epoch_blocks;

            // 2. Two-slot OSM promotion (§8.2): promote Slot 1 at first epoch boundary >= pending_block + epoch_blocks,
            //    then shift Slot 2 (next_pending_*) into Slot 1 so continuous heartbeats never starve promotion.
            if (isEpochBoundary && sp.pending_block > 0 &&
                nBlock >= sp.pending_block + static_cast<int32_t>(sp.epoch_blocks)) {
                sp.last_price = sp.pending_price;
                sp.last_attestation_block = sp.pending_block;
                sp.pending_price = sp.next_pending_price;
                sp.pending_block = sp.next_pending_block;
                sp.next_pending_price = 0;
                sp.next_pending_block = 0;
                dirty = true;
            }

            // 3. Settle completed epochs e < currentEpoch at epoch boundary (§7.1, §7.2, §8.3)
            if (isEpochBoundary && currentEpoch > 0) {
                std::vector<PegRedeemKey> dueKeys;
                for (const auto& kv : g_peg_redeem_queue) {
                    if (kv.first.property_id == propId && kv.first.epoch < currentEpoch && kv.second > 0) {
                        dueKeys.push_back(kv.first);
                    }
                }

                if (!dueKeys.empty()) {
                    bool canSettle = true;
                    bool isStaleExit = false;
                    if (sp.peg_mode == PEG_MODE_PHASE_B) {
                        if (sp.last_price == 0 || sp.last_attestation_block == 0) {
                            canSettle = false;
                        } else {
                            const int64_t age = static_cast<int64_t>(nBlock) - static_cast<int64_t>(sp.last_attestation_block);
                            const int64_t escalation = static_cast<int64_t>(PEG_DEFAULT_STALENESS_BLOCKS) * PEG_STALENESS_ESCALATION_MULT;
                            // Defer if stale unless escalated to STALE_EXIT (with pending-round precedence §8.3)
                            if (age > PEG_DEFAULT_STALENESS_BLOCKS) {
                                if (age > escalation && sp.pending_block == 0) {
                                    isStaleExit = true;
                                } else {
                                    canSettle = false;
                                }
                            }
                        }
                    }

                    if (canSettle) {
                        CMPSPInfo::Entry bondSP;
                        const bool hasBondSP = pDbSpInfo->getSP(sp.bond_property, bondSP);
                        const int64_t supply = getTotalTokens(propId);
                        const int64_t bondBefore = sp.bond_total;

                        // Pre-settlement excess for property-level STALE_EXIT windfall sink (§11.10)
                        int64_t preExcess = 0;
                        if (isStaleExit && hasBondSP && bondBefore > 0) {
                            int64_t reqBefore = 0;
                            if (PegComputePhaseBRequiredBond(
                                    supply, sp.isDivisible(), sp.coverage_buffer_bps,
                                    sp.last_price, bondSP.isDivisible(), reqBefore) &&
                                bondBefore > reqBefore) {
                                preExcess = bondBefore - reqBefore;
                            }
                        }

                        // Collect deterministic sorted list of depositors holding bond tranches
                        // specifically for this pegged property (propId), strictly isolated from
                        // any other pegged property sharing the same underlying bond_property.
                        std::map<std::string, int64_t> bondHolders;
                        int64_t trancheTotal = 0;
                        for (const auto& kv : g_peg_bond_tranches) {
                            if (kv.first.first == propId && kv.second > 0) {
                                bondHolders[kv.first.second] = kv.second;
                                trancheTotal += kv.second;
                            }
                        }

                        int64_t totalPaid = 0;
                        int64_t totalBurned = 0;

                        for (const auto& key : dueKeys) {
                            const int64_t reqAmt = g_peg_redeem_queue[key];
                            g_peg_redeem_queue.erase(key);
                            if (reqAmt <= 0) continue;

                            int64_t par = 0;
                            bool parOk = false;
                            if (sp.peg_mode == PEG_MODE_PHASE_A) {
                                parOk = PegPhaseAPar(reqAmt, sp.ratio_num, sp.ratio_den, par);
                                // Saturate on INT64_MAX overflow (never burn tokens for 0 when par > INT64_MAX)
                                if (!parOk && sp.ratio_num > 0 && sp.ratio_den > 0) {
                                    par = std::numeric_limits<int64_t>::max();
                                    parOk = true;
                                }
                            } else if (hasBondSP) {
                                parOk = PegPhaseBPar(reqAmt, sp.isDivisible(), sp.last_price, bondSP.isDivisible(), par);
                                if (!parOk && sp.last_price > 0) {
                                    par = std::numeric_limits<int64_t>::max();
                                    parOk = true;
                                }
                            }
                            if (!parOk) par = 0;

                            int64_t pay = 0;
                            if (!PegProRataPayout(bondBefore, reqAmt, supply, par, pay)) {
                                pay = 0;
                            }
                            // Clamp defensively against remaining bond pool and isolated tranches
                            const int64_t maxPay = std::min(sp.bond_total, trancheTotal) - totalPaid;
                            if (pay > maxPay) {
                                pay = maxPay;
                            }
                            if (pay < 0) {
                                pay = 0;
                            }

                            // Burn queued flagged units from REDEEM_RESERVE
                            assert(update_tally_map(key.address, propId, -reqAmt, REDEEM_RESERVE));
                            totalBurned += reqAmt;

                            // Credit bond payout directly to redeemer's BALANCE (freeze-proof §4.1),
                            // debiting depositor tranches pro-rata so lexicographical order never
                            // drains one depositor ahead of others.
                            if (pay > 0) {
                                int64_t rem = pay;
                                int64_t remainingPool = 0;
                                for (const auto& bh : bondHolders) {
                                    if (bh.second > 0) remainingPool += bh.second;
                                }
                                if (remainingPool > 0) {
                                    // Pass 1: pro-rata floor share from each depositor
                                    for (auto& bh : bondHolders) {
                                        if (rem <= 0) break;
                                        if (bh.second <= 0) continue;
                                        int64_t share = 0;
                                        if (!PegMulDivFloor(pay, bh.second, remainingPool, share)) {
                                            share = 0;
                                        }
                                        int64_t take = std::min({bh.second, rem, share});
                                        if (take <= 0) continue;
                                        auto trancheIt = g_peg_bond_tranches.find(std::make_pair(propId, bh.first));
                                        assert(trancheIt != g_peg_bond_tranches.end() && trancheIt->second >= take);
                                        trancheIt->second -= take;
                                        if (trancheIt->second == 0) {
                                            g_peg_bond_tranches.erase(trancheIt);
                                        }
                                        assert(update_tally_map(bh.first, sp.bond_property, -take, BOND_RESERVE));
                                        bh.second -= take;
                                        rem -= take;
                                    }
                                    // Pass 2: settle any small floor remainder deterministically
                                    for (auto& bh : bondHolders) {
                                        if (rem <= 0) break;
                                        if (bh.second <= 0) continue;
                                        int64_t take = std::min(bh.second, rem);
                                        auto trancheIt = g_peg_bond_tranches.find(std::make_pair(propId, bh.first));
                                        assert(trancheIt != g_peg_bond_tranches.end() && trancheIt->second >= take);
                                        trancheIt->second -= take;
                                        if (trancheIt->second == 0) {
                                            g_peg_bond_tranches.erase(trancheIt);
                                        }
                                        assert(update_tally_map(bh.first, sp.bond_property, -take, BOND_RESERVE));
                                        bh.second -= take;
                                        rem -= take;
                                    }
                                }
                                assert(rem == 0);
                                assert(update_tally_map(key.address, sp.bond_property, pay, BALANCE));
                                totalPaid += pay;
                            }

                            // §6.1 rule 6: only accrue rounding dust bound when pay > 0 and floor division
                            // left a non-zero remainder (prevents zero-payout dust griefing and exact-ratio lockup).
                            bool hadRoundingRemainder = false;
                            if (pay > 0 && supply > 0) {
                                int64_t proRataShare = 0;
                                if (PegMulDivFloor(bondBefore, reqAmt, supply, proRataShare) && pay == proRataShare) {
                                    unsigned __int128 prod = static_cast<unsigned __int128>(static_cast<uint64_t>(bondBefore)) *
                                                             static_cast<unsigned __int128>(static_cast<uint64_t>(reqAmt));
                                    hadRoundingRemainder = (prod % static_cast<uint64_t>(supply)) != 0;
                                } else if (sp.peg_mode == PEG_MODE_PHASE_A && sp.ratio_den > 0) {
                                    unsigned __int128 prod = static_cast<unsigned __int128>(static_cast<uint64_t>(reqAmt)) *
                                                             static_cast<unsigned __int128>(sp.ratio_num);
                                    hadRoundingRemainder = (prod % sp.ratio_den) != 0;
                                } else if (sp.peg_mode == PEG_MODE_PHASE_B && hasBondSP && sp.last_price > 0) {
                                    unsigned __int128 num = static_cast<unsigned __int128>(static_cast<uint64_t>(reqAmt));
                                    if (sp.isDivisible() == bondSP.isDivisible()) {
                                        num *= PEG_PRICE_SCALE;
                                    } else if (!sp.isDivisible() && bondSP.isDivisible()) {
                                        num *= PEG_PRICE_SCALE;
                                        num *= PEG_PRICE_SCALE;
                                    }
                                    hadRoundingRemainder = (num % sp.last_price) != 0;
                                }
                            }
                            if (hadRoundingRemainder && sp.rounding_dust_bound < std::numeric_limits<int64_t>::max()) {
                                sp.rounding_dust_bound += 1;
                            }
                        }

                        sp.bond_total -= totalPaid;
                        if (sp.num_tokens >= totalBurned) {
                            sp.num_tokens -= totalBurned;
                        } else {
                            sp.num_tokens = 0;
                        }

                        // §11.10 property-level STALE_EXIT windfall sink: any increase in excess
                        // collateral created by STALE_EXIT settlement becomes permanently sunk
                        // backing (excluded from both Type 58 issuance and Type 60 withdrawal).
                        if (isStaleExit && hasBondSP && totalBurned > 0) {
                            const int64_t supplyAfter = (supply >= totalBurned) ? (supply - totalBurned) : 0;
                            int64_t postExcess = 0;
                            if (supplyAfter == 0) {
                                postExcess = sp.bond_total;
                            } else {
                                int64_t reqAfter = 0;
                                if (PegComputePhaseBRequiredBond(
                                        supplyAfter, sp.isDivisible(), sp.coverage_buffer_bps,
                                        sp.last_price, bondSP.isDivisible(), reqAfter) &&
                                    sp.bond_total > reqAfter) {
                                    postExcess = sp.bond_total - reqAfter;
                                }
                            }
                            if (postExcess > preExcess) {
                                const int64_t deltaWindfall = postExcess - preExcess;
                                if (sp.sunk_windfall_bond > std::numeric_limits<int64_t>::max() - deltaWindfall) {
                                    sp.sunk_windfall_bond = std::numeric_limits<int64_t>::max();
                                } else {
                                    sp.sunk_windfall_bond += deltaWindfall;
                                }
                            }
                        }
                        dirty = true;
                    }
                }
            }

            if (dirty) {
                if (!blockHash.IsNull()) {
                    sp.update_block = blockHash;
                }
                pDbSpInfo->updateSP(propId, sp, nBlock);
            }
        }
    }
}

} // namespace mastercore
