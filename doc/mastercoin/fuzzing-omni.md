# Fuzzing the Omni Transaction Parser

Mastercoin Core includes three libFuzzer targets in `src/test/fuzz/` covering the
untrusted-input front door of `src/omnicore/`:

| Target | File | Entry Points Covered |
| --- | --- | --- |
| `omni_payload_parse` | `src/test/fuzz/omni_payload_parse.cpp` | `CMPTransaction::Set`, `CMPTransaction::interpret_Transaction` (all Omni transaction types & string/amount getters) |
| `omni_script_parse` | `src/test/fuzz/omni_script_parse.cpp` | `GetOutputType`, `SafeSolver`, `GetScriptPushes`, `SolverQSB`, `SerializeHORSCommitments`, `OmniGetDustThreshold`, `DecodeOmniDestination`, `TryEncodeOmniAddress`, `TryDecodeOmniAddress` |
| `omni_parse_tx` | `src/test/fuzz/omni_parse_tx.cpp` | `ParseTransaction` (Bitcoin tx deserialization, in-memory `CCoinsViewCache`, Class A/B/C extraction, `interpret_Transaction`) |

## Build (Clang + libFuzzer + ASan/UBSan)

```sh
./autogen.sh
./configure --enable-fuzz --with-sanitizers=address,fuzzer,undefined \
  CC=clang CXX=clang++ --disable-wallet --without-gui --disable-bench --disable-tests
make -j"$(nproc)" src/test/fuzz/fuzz
```

## Generate Seed Corpora

```sh
python3 contrib/mastercoin/tools/gen_omni_fuzz_corpus.py /tmp/omni-fuzz-corpus
```

## Run

```sh
FUZZ=omni_payload_parse src/test/fuzz/fuzz -max_total_time=60 /tmp/omni-fuzz-corpus/omni_payload_parse
FUZZ=omni_script_parse  src/test/fuzz/fuzz -max_total_time=60 /tmp/omni-fuzz-corpus/omni_script_parse
FUZZ=omni_parse_tx      src/test/fuzz/fuzz -max_total_time=60 /tmp/omni-fuzz-corpus/omni_parse_tx
```

To verify all three targets are registered in the binary:

```sh
PRINT_ALL_FUZZ_TARGETS_AND_ABORT=1 src/test/fuzz/fuzz | grep '^omni_'
```
