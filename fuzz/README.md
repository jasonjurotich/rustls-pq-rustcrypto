# Fuzzers (pure Rust engine `pure-fuzz`, never libFuzzer)

Targets: `keyload` (every private-key loader, ML-DSA `parts` included),
`verify` (every signature check; must never verify), `kx` (every key share).

Build (name the host target, or the coverage flags hit build scripts):

    RUSTFLAGS="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=3 -Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cdebug-assertions -Coverflow-checks" cargo build --release --bins --target aarch64-apple-darwin

Run one (one core, low priority):

    nice -n 19 target/aarch64-apple-darwin/release/keyload corpus/keyload --max-total-time=3600 --artifacts=artifacts/keyload

A file in `artifacts/` is a crash: keep it, it reproduces the bug.
