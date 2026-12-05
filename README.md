# sn46-miner-proxy

Mining on SN46 means lending inference capacity: you hold API keys for the whitelisted providers,
and the subnet's router sends customers' OpenAI-compatible requests through them. The keys stay in
`sn46-proxy`, which runs in an attested Phala enclave from a published image, so nobody, not even
you, can read them out of it. `sn46-miner` is the CLI you run on your own machine to register the
proxy, check its status and keep it up to date.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/Subnet46/v2-sn46-miner-proxy/dev/install.sh | sh
```

This puts `sn46-miner` in `~/.local/bin` and the proxy's `compose.yml` in `~/.local/share/sn46/`
(Linux, x86_64 or aarch64; the download is checked against the release's `SHA256SUMS`). Add
`| sh -s -- --system` for `/usr/local/bin`, `SN46_VERSION=v0.1.1` for a given release. Running it
again upgrades.

## Run

You need a registered SN46 hotkey (a bittensor wallet), a Phala Cloud account with its CLI
(`npx phala`), and a key for one or more providers.

1. **Configure.** `compose.yml` already pins the current proxy release,
   `ghcr.io/subnet46/sn46-proxy@sha256:daf8bbf6b7d705f21f3603214d5e184b1235913231838d1ea54cc0d808a8c6ac`
   (every published digest: <https://github.com/orgs/Subnet46/packages/container/package/sn46-proxy>).
   Write a `.env` next to it with your hotkey's ss58 address and your keys; leave out the
   providers you do not use (several keys for one provider: comma-separated):
   ```sh
   SN46_HOTKEY=5...
   SN46_KEYS_DEEPINFRA=...
   SN46_KEYS_CHEAPERINFERENCE=...
   SN46_KEYS_SURPLUS=...
   SN46_KEYS_OPENSCALE=...
   SN46_KEYS_ENGY=...
   SN46_KEYS_REDPILL=...
   ```
   Each provider's keys serve every model SN46 whitelists at that provider. To serve fewer, name
   them, comma-separated, as customers do (optional):
   ```sh
   SN46_MODELS_ENGY=deepseek-v4.1-flash-1017,kimi-k3.1-pro
   ```
   At start the proxy asks each provider once per key and model; a model the provider refuses
   is left out for that key (logged as a provider error naming the model).
   These are the only variables the enclave accepts (`allowed_envs.txt`). Phala encrypts them
   for the enclave; they are never sent anywhere else.
2. **Deploy to Phala.**
   ```sh
   npx phala deploy -n sn46-proxy -c compose.yml -e .env
   ```
   The proxy listens on port 8443 with its own TLS; its public endpoint is the CVM's `-8443s`
   passthrough address (`npx phala cvms get`).
3. **Register.**
   ```sh
   sn46-miner register --endpoint <proxy url> --wallet ~/.bittensor/wallets/<wallet>/hotkeys/<hotkey>
   sn46-miner status --wallet ~/.bittensor/wallets/<wallet>/hotkeys/<hotkey>
   ```
   The hotkey file signs the registration; it is read, never sent or printed. The CLI talks to
   SN46's control plane at `https://control.instantnetwork.ai` (SN46 on mainnet, netuid 46);
   `--control <url>` points it elsewhere for testing.
4. **Stay current** (optional): make a template of the compose file, then run autoupdate:
   ```sh
   sed 's/@sha256:[0-9a-f]*/@{{image_digest}}/' compose.yml > compose.template.yml
   sn46-miner autoupdate --cvm <cvm id> --compose compose.template.yml --state autoupdate.state
   ```
   It redeploys the CVM whenever a newer proxy release signed by the SN46 fleet root is published,
   keeping its encrypted keys. Run it under systemd or cron, with your Phala CLI logged in. The
   fleet root's public key is built in (`--root <hex>` overrides it for testing):
   `2b9ddb2b5b3627edb3eda35d18c7296c1170be1d88af001c576f30c88e412e32`.

`sn46-miner deregister` takes the proxy out of rotation. `sn46-miner` with no arguments prints
every command and flag, and the defaults.

## Build from source

Rust 1.98 or later:

```sh
git clone https://github.com/Subnet46/v2-sn46-miner-proxy && cd v2-sn46-miner-proxy
# the libraries are pinned by ssh URL; without GitHub ssh keys, read them over https:
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=url.https://github.com/.insteadOf \
  GIT_CONFIG_VALUE_0=ssh://git@github.com/
cargo build --release --locked -p sn46-miner    # target/release/sn46-miner
```

The proxy image is built reproducibly by `images/build.sh release <out dir>` and published to
`ghcr.io/subnet46/sn46-proxy`, pinned by digest; `images/check-release.sh` compares two builds of
one commit, so anyone can check that a digest comes from this source.

Libraries, each its own repo: `v2-sn46-wire` (streams and the answer cleaner), `v2-sn46-providers`
(the provider table), `v2-sn46-groups` (key groups), `v2-sn46-recall` (capacity learning),
`v2-sn46-shared` (types, logs, the signed hop; house style in its `STYLE.md`).
