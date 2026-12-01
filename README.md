# sn46-miner-proxy

The proxy a miner runs in an attested enclave: it holds the miner's provider keys, checks each
request's signed envelope, calls the provider, cleans the answer and reports usage and timings back.

- `crates/sn46-proxy`: the proxy binary (and its probe and fake provider).
- `crates/sn46-miner`: the miner's CLI. `images/`: the enclave images.

Libraries (ADR 0023) are their own repos, pinned by git revision in each crate's `Cargo.toml`:
- `Subnet46/v2-sn46-wire`: stream splitting, classification, the one body rewrite, the answer cleaner.
- `Subnet46/v2-sn46-providers`: the provider table.
- `Subnet46/v2-sn46-groups`: key groups.
- `Subnet46/v2-sn46-recall`: capacity learning.
- `Subnet46/v2-sn46-shared`: types, log, hop. Style: sn46-shared's `STYLE.md`.

Checks: `../scripts/check-rust-quality.py --repos sn46-miner-proxy`. Plan: `../PLAN.md`, part 2.
