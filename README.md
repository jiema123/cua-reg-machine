# urnet-residential

Zero-dependency Python 3 standard-library + Shell CLI tool for acquiring, verifying, and managing **URnetwork** hosted residential HTTPS proxies and exporting **FlClash / Clash Verge (Mihomo)** YAML and **Shadowrocket** subscriptions.

Designed for both human operators and AI agents (`muse` / cron automation), with strict `0600` credential storage and automatic secret redaction on stdout/stderr/`--json`.

## Features

- **Zero external dependencies**: Pure Python 3 standard library (macOS / Linux) + Bash launchers (`bin/urnet-residential`, `scripts/auto_residential.sh`), including native TLS-over-TLS (`ssl.MemoryBIO`) HTTPS proxy verification.
- **Isolated local state**: Stores state in `~/.config/urnet-residential/` (or `--state-dir` / `$URNET_RESIDENTIAL_STATE_DIR`) with `0700` dirs and `0600` files, completely isolated from `urnetd`.
- **Multi-account pool**:
  - Password login (`/auth/login-with-password`), one-time auth code (`/auth/code-login`), or JWT / `.auth_state` import.
  - Live verification (`/network/provider-locations` + `/network/user`) and JWT refresh (`/auth/network-refresh` / `/auth/refresh`).
- **Automated residential IP hunting**:
  - Location & quality-ranked provider search (`/network/provider-locations`, `/network/find-providers2`) with `--min-speed-kbps` (`--min-speed`) and `--exclude-client`.
  - Existing-proxy protection & 5-creates/minute rate-limit tracking across accounts (`--multi-account`).
  - 3-round initial check + configurable delayed retest (`--retest-interval 180` default, or `0` for fast mode): exit IP consistency, country match, HTTPS reachability, and ~1 MiB download check.
  - Automatic `/network/remove-client` release & provider exclusion on failed checks.
  - Optional `--auto-keep` and Ping0 / Scamalytics link generation + reputation recording.
- **Subscription & backup export**:
  - **FlClash / Clash Verge YAML**: Single-node or multi-account aggregated Mihomo config (`Proxy` `select`, `自动测速` `url-test`, `故障转移` `fallback`, deduplicated node names, and bundled Shadowrocket blacklist + adblock rules in `assets/mihomo_rules.yaml.gz`).
  - **Shadowrocket**: Standard `https://<base64>` node URIs, `shadowrocket://add/...` deep links, human-readable text, and Base64 remote subscription file.
  - **Family JSON**: Compatible with `urnetd-hosted-family` v1 (`merge` / `skip_existing`).

## Directory Structure

```text
urnet-residential/
├── assets/mihomo_rules.yaml.gz   # Bundled Mihomo blacklist & adblock rules
├── bin/urnet-residential         # Main CLI launcher
├── scripts/auto_residential.sh   # One-shot wrapper for muse / cron
├── urnet_residential/
│   ├── __init__.py
│   ├── __main__.py
│   ├── accounts_ops.py           # Login, multi-account pool, refresh/check
│   ├── api.py                    # URnetwork HTTP API client & error classification
│   ├── cli.py                    # Argparse CLI & JSON output
│   ├── exporter.py               # FlClash YAML, Shadowrocket & family JSON
│   ├── hunt.py                   # Proxy create/test/hunt/reputation/keep/remove
│   ├── proxy_client.py           # Stdlib TLS-over-TLS HTTPS proxy client
│   └── state.py                  # 0600 atomic state, JWT & redaction helpers
├── tests/                        # Unit & mock E2E integration tests
├── README.md
└── SKILL.md                      # Agent skill instructions for muse
```

## Quick Start

### 1. Login / Import Account

```bash
# Password login (reads password from stdin)
printf '%s\n' 'YOUR_PASSWORD' | bin/urnet-residential login --user you@example.com --password-stdin --alias main

# One-time App Auth Code
bin/urnet-residential login --code YOUR_AUTH_CODE --alias app1

# Import existing .auth_state or JWT
bin/urnet-residential login --import-file /path/to/.auth_state --alias imported
```

### 2. One-Click Automated Hunt & Export (`auto`)

```bash
bin/urnet-residential auto --country US --min-speed 1500 --out-dir ./out --json
```

Or using the shell wrapper:

```bash
scripts/auto_residential.sh --country US --min-speed 1500 --out-dir ./out
```

Generated files (mode `0600`):
- `./out/flclash.yaml` — FlClash / Clash Verge subscription config
- `./out/shadowrocket.txt` — Shadowrocket node URIs and `shadowrocket://add/...` deep links
- `./out/shadowrocket.sub.txt` — Base64-encoded Shadowrocket subscription payload
- `./out/family-ips.json` — `urnetd-hosted-family` v1 backup JSON

### 3. Step-by-Step Commands

```bash
# Account management
bin/urnet-residential accounts list --json
bin/urnet-residential accounts check --all --json
bin/urnet-residential accounts refresh --all --json

# Query locations & candidates
bin/urnet-residential locations --json
bin/urnet-residential providers --country US --min-speed-kbps 1500 --json

# Hunt candidate without auto-keeping (prints Ping0 & Scamalytics links)
bin/urnet-residential hunt --country US --min-speed-kbps 1500 --multi-account --json

# Record reputation & keep, or force keep
bin/urnet-residential reputation --ping0 5 --shared 2 --scamalytics 0 --residential
bin/urnet-residential keep --json

# Export configs from saved proxies
bin/urnet-residential export-flclash --scope kept --output ./out/flclash.yaml
bin/urnet-residential export-shadowrocket --scope kept --output ./out/shadowrocket.txt --base64-output ./out/shadowrocket.sub.txt
bin/urnet-residential export-all --scope kept --out-dir ./out --json

# Release remote proxy & remove local record
bin/urnet-residential remove --client-id <cid> --force-remote --json
```

## Security Model

- All files in `--state-dir` and exported config files are written atomically with mode `0600` (directories `0700`).
- Stdout, stderr, and `--json` responses redact passwords, JWTs (showing fingerprint only), `userAuth`, and `httpsProxyUrl` credentials (`https://***@host:port`).
- Only explicit file exports (`--output` / `--out-dir`) or explicit `--show-secret` include full proxy credentials.

## Testing

```bash
python3 -m unittest discover -s tests -v
bash -n bin/urnet-residential scripts/auto_residential.sh
```
