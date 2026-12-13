// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bech32.h>
#include <chainparams.h>
#include <key_io.h>
#include <rpc/util.h>
#include <script/descriptor.h>
#include <script/signingprovider.h>
#include <script/standard.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cctype>
#include <string>
#include <variant>
#include <vector>

namespace {

QSBHash MakeTestQSBHash(unsigned char seed)
{
    std::vector<unsigned char> raw(20);
    for (size_t i = 0; i < raw.size(); ++i) {
        raw[i] = static_cast<unsigned char>((seed + i * 13) & 0xFF);
    }
    return QSBHash(uint160(raw));
}

std::string EncodeRawBech32QSB(const std::string& hrp, unsigned char version,
                               const std::vector<unsigned char>& payload,
                               bech32::Encoding encoding = bech32::Encoding::BECH32)
{
    std::vector<unsigned char> data;
    data.push_back(version);
    ConvertBits<8, 5, true>([&](unsigned char c) { data.push_back(c); }, payload.begin(), payload.end());
    return bech32::Encode(encoding, hrp, data);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(omnicore_qsb_address_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(qsb_address_roundtrip_all_networks)
{
    const QSBHash hash = MakeTestQSBHash(0x42);

    struct NetCase {
        std::string chain;
        std::string expectedPrefix;
    };
    const std::vector<NetCase> cases = {
        {CBaseChainParams::MAIN, "qs1"},
        {CBaseChainParams::TESTNET, "qst1"},
        {CBaseChainParams::SIGNET, "qst1"},
        {CBaseChainParams::REGTEST, "qsrt1"},
    };

    for (const auto& tc : cases) {
        SelectParams(tc.chain);

        const std::string encoded = EncodeDestination(hash);
        BOOST_CHECK_EQUAL(encoded.substr(0, tc.expectedPrefix.size()), tc.expectedPrefix);

        std::string error_str;
        CTxDestination decoded = DecodeDestination(encoded, error_str);
        BOOST_CHECK(error_str.empty());
        BOOST_REQUIRE(std::holds_alternative<QSBHash>(decoded));
        BOOST_CHECK(std::get<QSBHash>(decoded) == hash);

        // Uppercase Bech32 must also decode identically and re-encode lowercase
        std::string upper = encoded;
        std::transform(upper.begin(), upper.end(), upper.begin(),
                       [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
        std::string upper_err;
        CTxDestination decoded_upper = DecodeDestination(upper, upper_err);
        BOOST_CHECK(upper_err.empty());
        BOOST_REQUIRE(std::holds_alternative<QSBHash>(decoded_upper));
        BOOST_CHECK(std::get<QSBHash>(decoded_upper) == hash);
        BOOST_CHECK_EQUAL(EncodeDestination(decoded_upper), encoded);
    }

    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(qsb_address_rejects_cross_network_hrps)
{
    const QSBHash hash = MakeTestQSBHash(0x11);

    SelectParams(CBaseChainParams::MAIN);
    const std::string mainAddr = EncodeDestination(hash);

    SelectParams(CBaseChainParams::TESTNET);
    const std::string testAddr = EncodeDestination(hash);

    SelectParams(CBaseChainParams::REGTEST);
    const std::string regAddr = EncodeDestination(hash);

    // Mainnet rejects testnet/regtest QSB HRPs
    SelectParams(CBaseChainParams::MAIN);
    std::string err;
    BOOST_CHECK(!IsValidDestination(DecodeDestination(testAddr, err)));
    BOOST_CHECK(!err.empty());
    BOOST_CHECK(!IsValidDestination(DecodeDestination(regAddr, err)));
    BOOST_CHECK(!err.empty());

    // Testnet rejects mainnet/regtest QSB HRPs
    SelectParams(CBaseChainParams::TESTNET);
    BOOST_CHECK(!IsValidDestination(DecodeDestination(mainAddr, err)));
    BOOST_CHECK(!err.empty());
    BOOST_CHECK(!IsValidDestination(DecodeDestination(regAddr, err)));
    BOOST_CHECK(!err.empty());

    // Signet shares testnet HRP (qst1) and rejects mainnet/regtest HRPs
    SelectParams(CBaseChainParams::SIGNET);
    BOOST_CHECK(IsValidDestination(DecodeDestination(testAddr, err)));
    BOOST_CHECK(!IsValidDestination(DecodeDestination(mainAddr, err)));
    BOOST_CHECK(!IsValidDestination(DecodeDestination(regAddr, err)));

    // Regtest rejects mainnet/testnet QSB HRPs
    SelectParams(CBaseChainParams::REGTEST);
    BOOST_CHECK(!IsValidDestination(DecodeDestination(mainAddr, err)));
    BOOST_CHECK(!err.empty());
    BOOST_CHECK(!IsValidDestination(DecodeDestination(testAddr, err)));
    BOOST_CHECK(!err.empty());

    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(qsb_address_rejects_malformed_payloads)
{
    SelectParams(CBaseChainParams::REGTEST);

    const std::vector<unsigned char> valid20(20, 0xAB);
    std::string err;

    // 1. Valid-checksum empty data section (checksum-only string — must not OOB read dec.data[0])
    const std::string emptyData = bech32::Encode(bech32::Encoding::BECH32, "qsrt", {});
    BOOST_CHECK(!IsValidDestination(DecodeDestination(emptyData, err)));
    BOOST_CHECK(!err.empty());

    // 2. Non-zero version bytes (v1, v16)
    const std::string v1Addr = EncodeRawBech32QSB("qsrt", 1, valid20, bech32::Encoding::BECH32);
    BOOST_CHECK(!IsValidDestination(DecodeDestination(v1Addr, err)));
    BOOST_CHECK(err.find("version") != std::string::npos);

    const std::string v16Addr = EncodeRawBech32QSB("qsrt", 16, valid20, bech32::Encoding::BECH32);
    BOOST_CHECK(!IsValidDestination(DecodeDestination(v16Addr, err)));
    BOOST_CHECK(err.find("version") != std::string::npos);

    // 3. Bech32m encoding must be rejected (QSB uses plain Bech32)
    const std::string bech32mAddr = EncodeRawBech32QSB("qsrt", 0, valid20, bech32::Encoding::BECH32M);
    BOOST_CHECK(!IsValidDestination(DecodeDestination(bech32mAddr, err)));
    BOOST_CHECK(err.find("Bech32") != std::string::npos);

    // 4. Wrong program sizes: 0, 19, 21, 32 bytes
    for (size_t badLen : {size_t{0}, size_t{19}, size_t{21}, size_t{32}}) {
        const std::string badLenAddr = EncodeRawBech32QSB("qsrt", 0, std::vector<unsigned char>(badLen, 0x55));
        err.clear();
        BOOST_CHECK(!IsValidDestination(DecodeDestination(badLenAddr, err)));
        BOOST_CHECK(err.find("program size") != std::string::npos);
    }

    // 5. Corrupted checksum
    std::string corrupted = EncodeDestination(MakeTestQSBHash(0x77));
    corrupted.back() = (corrupted.back() == 'q') ? 'p' : 'q';
    err.clear();
    BOOST_CHECK(!IsValidDestination(DecodeDestination(corrupted, err)));
    BOOST_CHECK(!err.empty());

    // 6. Mixed case must be rejected per BIP173
    std::string mixed = EncodeDestination(MakeTestQSBHash(0x77));
    mixed[0] = 'Q';
    err.clear();
    BOOST_CHECK(!IsValidDestination(DecodeDestination(mixed, err)));
    BOOST_CHECK(!err.empty());

    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(qsb_destination_describe_and_empty_script)
{
    SelectParams(CBaseChainParams::REGTEST);

    const QSBHash hash = MakeTestQSBHash(0x99);

    // GetScriptForDestination cannot reconstruct a ~9.6 KB bare QSB script from a 20-byte hash
    BOOST_CHECK(GetScriptForDestination(hash).empty());

    // DescribeAddress reports isqsb=true, isscript=false, iswitness=false, and qsb_hash
    const UniValue described = DescribeAddress(hash);
    BOOST_CHECK_EQUAL(described["isqsb"].get_bool(), true);
    BOOST_CHECK_EQUAL(described["isscript"].get_bool(), false);
    BOOST_CHECK_EQUAL(described["iswitness"].get_bool(), false);
    BOOST_CHECK_EQUAL(described["qsb_hash"].get_str(), HexStr(hash));

    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(qsb_descriptor_addr_rejected)
{
    SelectParams(CBaseChainParams::REGTEST);
    const std::string qsb_addr = EncodeDestination(MakeTestQSBHash(0x55));
    FlatSigningProvider provider;
    std::string error;
    auto desc = Parse("addr(" + qsb_addr + ")", provider, error, /*require_checksum=*/false);
    BOOST_CHECK(!desc);
    BOOST_CHECK(!error.empty());
    BOOST_CHECK(error.find("QSB") != std::string::npos);

    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_SUITE_END()
