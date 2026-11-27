# sn46-miner-proxy

The proxy a miner runs in an attested enclave: it holds the miner's provider keys, checks each
request's signed envelope, calls the provider, cleans the answer and reports usage and timings back.
Pure cores so far, no service yet:

- `crates/sn46-wire`: stream splitting, classification, the one body rewrite, the answer cleaner.

Depends on `../sn46-shared` (by path until the repos have remotes). Style: `../sn46-shared/STYLE.md`.
Checks: `../scripts/check-rust-quality.py --repos sn46-miner-proxy`. Plan: `../PLAN.md`, part 2.
