#ifndef BITCOIN_OMNICORE_DBSPINFO_H
#define BITCOIN_OMNICORE_DBSPINFO_H

#include <omnicore/dbbase.h>
#include <omnicore/log.h>
#include <omnicore/omnicore.h>

#include <fs.h>
#include <serialize.h>
#include <uint256.h>

#include <stdint.h>

#include <map>
#include <string>
#include <type_traits>

/** LevelDB based storage for currencies, smart properties and tokens.
 *
 * DB Schema:
 *
 *  Key:
 *      char 'B'
 *  Value:
 *      uint256 hashBlock
 *
 *  Key:
 *      char 's'
 *      uint32_t propertyId
 *  Value:
 *      CMPSPInfo::Entry info
 *
 *  Key:
 *      char 't'
 *      uint256 hashTxid
 *  Value:
 *      uint32_t propertyId
 *
 *  Key:
 *      char 'b'
 *      uint256 hashBlock
 *      uint32_t propertyId
 *  Value:
 *      CMPSPInfo::Entry info
 *
 *  Key:
 *      char 'S'
 *  Value:
 *      int snapshot cutover height (only in snapshot-bootstrapped DBs)
 */
class CMPSPInfo : public CDBBase
{
public:
    struct Entry {
        // common SP data
        std::string issuer;
        std::string delegate;
        uint16_t prop_type;
        uint32_t prev_prop_id;
        std::string category;
        std::string subcategory;
        std::string name;
        std::string url;
        std::string data;
        int64_t num_tokens;

        // crowdsale generated SP
        uint32_t property_desired;
        int64_t deadline;
        uint8_t early_bird;
        uint8_t percentage;

        // closedearly states, if the SP was a crowdsale and closed due to MAXTOKENS or CLOSE command
        bool close_early;
        bool max_tokens;
        int64_t missedTokens;
        int64_t timeclosed;
        uint256 txid_close;

        // other information
        uint256 txid;
        uint256 creation_block;
        uint256 update_block;
        bool fixed;
        bool manual;
        bool unique;

        // For crowdsale properties:
        //   txid -> amount invested, crowdsale deadline, user issued tokens, issuer issued tokens
        // For managed properties:
        //   txid -> granted amount, revoked amount
        std::map<uint256, std::vector<int64_t> > historicalData;

        // Historical issuers:
        //   (block, idx) -> issuer
        std::map<std::pair<int, int>, std::string > historicalIssuers;

        // Historical delegates:
        //   (block, idx) -> delegate
        std::map<std::pair<int, int>, std::string > historicalDelegates;

        // Pegged currency fields (PEG-DESIGN.md §3, §8, §9.2; gated by FEATURE_PEGGED)
        bool peg_flag;
        int32_t last_grant_block; // Last block height of a Type 55 grant on this property (Rule 6 re-baseline guard)
        int32_t peg_creation_block;
        uint8_t peg_mode; // 0=none, 1=Phase A (in-kind), 2=Phase B (USD parity)
        uint32_t bond_property;
        uint64_t ratio_num;
        uint64_t ratio_den;
        uint16_t coverage_buffer_bps;
        uint16_t epoch_blocks;
        uint64_t min_redeem;
        uint16_t withdraw_delay_blocks;
        int64_t bond_total;
        int64_t bond_supply_at_deposit;
        int64_t rounding_dust_bound;
        int64_t sunk_windfall_bond;
        uint64_t last_price;
        int32_t last_attestation_block;
        uint64_t pending_price;
        int32_t pending_block;
        uint64_t next_pending_price;
        int32_t next_pending_block;
        uint64_t active_backed_supply;
        bool is_bridge_bond;
        bool issuance_breaker_active;
        uint64_t breaker_candidate_price;
        int32_t breaker_trigger_block;
        uint8_t oracle_threshold;
        std::vector<std::string> oracles;
        uint8_t pending_oracle_threshold;
        std::vector<std::string> pending_oracles;
        int32_t pending_oracle_effective_block;

        Entry();

        SERIALIZE_METHODS(Entry, obj) {
            READWRITE(obj.issuer);
            READWRITE(obj.delegate);
            READWRITE(VARINT(obj.prop_type));
            READWRITE(VARINT(obj.prev_prop_id));
            READWRITE(obj.category);
            READWRITE(obj.subcategory);
            READWRITE(obj.name);
            READWRITE(obj.url);
            READWRITE(obj.data);
            READWRITE(obj.num_tokens);
            READWRITE(VARINT(obj.property_desired));
            READWRITE(obj.deadline);
            READWRITE(obj.early_bird);
            READWRITE(obj.percentage);
            READWRITE(obj.close_early);
            READWRITE(obj.max_tokens);
            READWRITE(obj.missedTokens);
            READWRITE(obj.timeclosed);
            READWRITE(obj.txid_close);
            READWRITE(obj.txid);
            READWRITE(obj.creation_block);
            READWRITE(obj.update_block);
            READWRITE(obj.fixed);
            READWRITE(obj.manual);
            READWRITE(obj.unique);
            READWRITE(obj.historicalData);
            READWRITE(obj.historicalIssuers);
            READWRITE(obj.historicalDelegates);
            if constexpr (std::is_same_v<Operation, CSerActionUnserialize>) {
                // Legacy MP_spinfo records written prior to FEATURE_PEGGED end after
                // historicalDelegates. Guard peg_flag and optional last_grant_block
                // deserialization so existing DBs deserialize cleanly without EOF.
                if (!s.empty()) {
                    READWRITE(obj.peg_flag);
                } else {
                    obj.peg_flag = false;
                }
                if (!obj.peg_flag) {
                    obj.resetPegFields();
                    if (!s.empty()) {
                        READWRITE(obj.last_grant_block);
                    }
                }
            } else {
                READWRITE(obj.peg_flag);
                if (!obj.peg_flag && obj.last_grant_block != 0) {
                    READWRITE(obj.last_grant_block);
                }
            }
            if (obj.peg_flag) {
                READWRITE(obj.last_grant_block);
                READWRITE(obj.peg_creation_block);
                READWRITE(obj.peg_mode);
                READWRITE(VARINT(obj.bond_property));
                READWRITE(obj.ratio_num);
                READWRITE(obj.ratio_den);
                READWRITE(obj.coverage_buffer_bps);
                READWRITE(obj.epoch_blocks);
                READWRITE(obj.min_redeem);
                READWRITE(obj.withdraw_delay_blocks);
                READWRITE(obj.bond_total);
                READWRITE(obj.bond_supply_at_deposit);
                READWRITE(obj.rounding_dust_bound);
                READWRITE(obj.sunk_windfall_bond);
                READWRITE(obj.last_price);
                READWRITE(obj.last_attestation_block);
                READWRITE(obj.pending_price);
                READWRITE(obj.pending_block);
                READWRITE(obj.next_pending_price);
                READWRITE(obj.next_pending_block);
                READWRITE(obj.active_backed_supply);
                READWRITE(obj.is_bridge_bond);
                READWRITE(obj.issuance_breaker_active);
                READWRITE(obj.breaker_candidate_price);
                READWRITE(obj.breaker_trigger_block);
                READWRITE(obj.oracle_threshold);
                READWRITE(obj.oracles);
                READWRITE(obj.pending_oracle_threshold);
                READWRITE(obj.pending_oracles);
                READWRITE(obj.pending_oracle_effective_block);
            }
        }

        void resetPegFields();
        bool isDivisible() const;
        void print() const;

        /** Stores a new issuer in the DB. */
        void updateIssuer(int block, int idx, const std::string& newIssuer);

        /** Returns the issuer for the given block. */
        std::string getIssuer(int block) const;

        /** Stores a new delegate in the DB. */
        void addDelegate(int block, int idx, const std::string& newDelegate);

        /** Clears the delegate in the DB. */
        void removeDelegate(int block, int idx);

        /** Returns the delegate for the given block, if there is one. */
        std::string getDelegate(int block) const;
    };

private:
    // implied version of OMN and TOMN so they don't hit the leveldb
    const Entry implied_omni;
    const Entry implied_tomni;

    std::atomic<uint32_t> next_spid;
    std::atomic<uint32_t> next_test_spid;

public:
    CMPSPInfo(const fs::path& path, bool fWipe);
    virtual ~CMPSPInfo();

    /** Extends clearing of CDBBase. */
    void Clear();

    void init(uint32_t nextSPID = 0x3UL, uint32_t nextTestSPID = TEST_ECO_PROPERTY_1);

    uint32_t peekNextSPID(uint8_t ecosystem) const;
    bool updateSP(uint32_t propertyId, const Entry& info, int block);
    /** Restores an entry under an explicit property ID (snapshot import). */
    bool RestoreSP(uint32_t propertyId, const Entry& info, int block);
    uint32_t putSP(uint8_t ecosystem, const Entry& info, int block);
    bool getSP(uint32_t propertyId, Entry& info) const;
    bool hasSP(uint32_t propertyId) const;
    uint32_t findSPByTX(const uint256& txid) const;

    void deleteSPAboveBlock(int block);

    void setWatermark(const uint256& watermark, int block);
    bool getWatermark(uint256& watermark, int& block) const;

    /** Records that this database was bootstrapped from a verified
     *  state snapshot at the given cutover height (Fast sync Phase 2).
     *  The marker survives normal restarts so boot-time consistency
     *  checks know pre-cutover history databases (MP_txlist) are
     *  intentionally absent; Clear() removes it with the rest of the
     *  database, so a wipe or full reparse drops the exemption. */
    void setSnapshotCutover(int block);
    /** Returns the snapshot cutover height recorded by
     *  setSnapshotCutover(), or -1 when this database was not
     *  bootstrapped from a snapshot. */
    int getSnapshotCutover() const;

    void printAll() const;
};


#endif // BITCOIN_OMNICORE_DBSPINFO_H
