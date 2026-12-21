# sn46-miner-proxy

Mining on SN46 means lending inference capacity: you hold API keys for the whitelisted providers,
and the subnet's router sends customers' OpenAI-compatible requests through them. The keys stay in
`sn46-proxy`, which runs in an attested Phala enclave from a published image, so nobody, not even
you, can read them out of it. `sn46-miner` is the CLI you run on your own machine to register the
proxy, check its status, keep it up to date and alert you when it needs attention.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/Subnet46/v2-sn46-miner-proxy/dev/install.sh | sh
```

This puts `sn46-miner` in `~/.local/bin` and the proxy's `compose.yml` in `~/.local/share/sn46/`
(Linux, x86_64 or aarch64; the download is checked against the release's `SHA256SUMS`). Add
`| sh -s -- --system` for `/usr/local/bin`, `SN46_VERSION=v0.1.1` for a given release. Running it
again upgrades.

## Run

You need a hotkey registered on netuid 46 (a bittensor wallet), a Phala Cloud account, and a
funded key for one or more whitelisted providers (the `SN46_KEYS_*` lines below). Install the
Phala CLI at the version the subnet's attestation policy is measured with, and log in:

```sh
npm install -g phala@1.2.8
phala auth login
```

1. **Configure.** Use `compose.yml` exactly as installed: control accepts a proxy only when its
   compose is byte for byte the published one (it already pins the current proxy release,
   `ghcr.io/subnet46/sn46-proxy@sha256:0cf82b55d427b009c11a2a0c90f012aa618092f338760c96b61ebcf89200fc11`).
   Next to it write `.env` with **every** line below, in this order; leave the value empty for a
   provider you do not use (several keys for one provider: comma-separated):
   ```sh
   SN46_HOTKEY=5...
   SN46_KEYS_DEEPINFRA=...
   SN46_KEYS_CHEAPERINFERENCE=
   SN46_KEYS_SURPLUS=
   SN46_KEYS_OPENSCALE=
   SN46_KEYS_ENGY=
   SN46_KEYS_REDPILL=
   ```
   Each provider's keys serve every model SN46 whitelists at that provider. At start the proxy
   asks each provider once per key and model; a model the provider refuses is left out for that
   key (logged as a provider error naming the model). These are the only variables the enclave
   accepts (`allowed_envs.txt`). Phala encrypts them for the enclave; they are never sent anywhere
   else.
2. **Deploy to Phala**, without a pre-launch script (one would change the measured compose and
   registration would be refused):
   ```sh
   cd ~/.local/share/sn46
   phala deploy -n sn46-proxy -t tdx.small -c compose.yml -e .env --no-pre-launch-script --wait
   phala cvms get sn46-proxy
   ```
   The proxy listens on port 8443 with its own TLS; its public endpoint is the CVM's `-8443s`
   passthrough address (`https://<app id>-8443s.<node>.phala.network`).
3. **Register.**
   ```sh
   sn46-miner register --endpoint <proxy url> --wallet ~/.bittensor/wallets/<wallet>/hotkeys/<hotkey>
   sn46-miner status --wallet ~/.bittensor/wallets/<wallet>/hotkeys/<hotkey>
   ```
   The hotkey file signs the registration; it is read, never sent or printed. The CLI talks to
   SN46's control plane at `https://control.instantnetwork.ai` (SN46 on mainnet, netuid 46);
   `--control <url>` points it elsewhere for testing.
4. **Stay current** (recommended): make a template of the compose file, then run autoupdate:
   ```sh
   sed 's/@sha256:[0-9a-f]*/@{{image_digest}}/' compose.yml > compose.template.yml
   sn46-miner autoupdate --cvm <cvm id> --compose compose.template.yml --state autoupdate.state
   ```
   It redeploys the CVM (without a pre-launch script) whenever a newer proxy release signed by the
   SN46 fleet root is published, keeping its encrypted keys. Run it under systemd or cron, with
   your Phala CLI logged in. The fleet root's public key is built in (`--root <hex>` overrides it
   for testing): `2b9ddb2b5b3627edb3eda35d18c7296c1170be1d88af001c576f30c88e412e32`.

`sn46-miner deregister` takes the proxy out of rotation. `sn46-miner` with no arguments prints
every command and flag, and the defaults.

## Alerts

`sn46-miner watch` tells you on your phone when your miner stops earning or is at risk. It asks
SN46's control plane about your hotkey every 5 minutes and posts what needs your attention to an
[ntfy](https://ntfy.sh) topic of yours. SN46 stores no contact data: the topic lives only on your
machine and your phone.

1. **Make a topic and subscribe to it.**
   ```sh
   sn46-miner watch --new-topic
   ```
   This prints a private topic URL, `https://ntfy.sh/sn46-<22 random characters>`, once, and
   saves it to `~/.config/sn46-miner/ntfy.url` (mode 600; `$XDG_CONFIG_HOME` if set). Install the
   ntfy app (Google Play, F-Droid or the App Store), tap **+** / **Subscribe to topic**, and enter
   the topic name `sn46-...` on the default server `ntfy.sh`; or open the URL in a browser. Anyone
   holding the URL can read your alerts: keep it private. Your own ntfy server works too: pass
   `--ntfy https://ntfy.example.org/<topic>` or set `SN46_NTFY_URL`, and `SN46_NTFY_TOKEN` if the
   topic needs an access token. Only https is accepted.
2. **Check it.** `sn46-miner watch --hotkey <your hotkey ss58> --test` posts one test message.
   `--hotkey` needs only your public address; `--wallet <hotkey file>` works too, as for `status`.
3. **Run it under systemd** (it keeps its state in memory, so it runs continuously rather than
   from cron), for example as a user unit in `~/.config/systemd/user/sn46-watch.service`:
   ```ini
   [Unit]
   Description=SN46 miner alerts
   After=network-online.target

   [Service]
   ExecStart=%h/.local/bin/sn46-miner watch --hotkey <your hotkey ss58>
   # Only for your own ntfy server (and its access token, if the topic needs one):
   # Environment=SN46_NTFY_URL=https://ntfy.example.org/<topic>
   # Environment=SN46_NTFY_TOKEN=tk_...
   Restart=always
   RestartSec=30

   [Install]
   WantedBy=default.target
   ```
   ```sh
   systemctl --user daemon-reload
   systemctl --user enable --now sn46-watch
   loginctl enable-linger "$USER"     # keep it running while you are logged out
   journalctl --user -u sn46-watch -f # one line per message sent and per failed poll
   ```

What you get, each with what to do about it:

| level | when | in the app |
|---|---|---|
| urgent | earning stopped: deregistered or not registered, proxy unreachable, attestation failing, left out of the snapshot, every key of a provider refused, a group closed for low credit | max priority |
| warning | earning reduced or at risk: keys refused, provider credit low, a model excluded by the canary, SN46 control not answering | high priority |
| info | all clear, a reminder while a problem lasts, the start line, `--test` | default priority |

A problem alerts once two polls in a row show it (`--alert-after 2`), and clears once it has been
gone for 30 minutes (`--clear-after 30m`), so a problem that flickers alerts once. One still there
is reminded every 24 hours (`--remind-every 24h`). Three failed polls in a row
(`--control-down-after 3`) warn that SN46 control cannot be reached. `--every 5m` sets the poll
interval (at least 60s). `--min-level urgent` silences warnings; an alert you got is still
followed by its all-clear.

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
