---
name: urnet-residential
description: Acquire verified URnetwork residential HTTPS proxies and generate FlClash/Clash Verge YAML and Shadowrocket subscriptions via zero-dependency Python 3 + Shell CLI.
---

# urnet-residential Skill (for muse / automated runners)

Use this skill when the user or scheduled workflow asks to:
- Check or refresh URnetwork accounts in the isolated pool.
- Hunt, speed-test, and verify a residential IP proxy in a target country (e.g., `US`, `JP`, `GB`).
- Export FlClash / Clash Verge YAML or Shadowrocket URIs / Base64 subscriptions.
- Release or import/export `urnetd-hosted-family` v1 proxy records.

`<repo-dir>` is the directory containing this repository, for example the path where you cloned it. Replace it with the real path before running any command.

## Important Safety Rules

1. **Isolation**: Never touch `<repo-dir>/../urnetd` or `~/Library/Application Support/urnetd/`. This tool uses its own state directory (`~/.config/urnet-residential/` or `--state-dir`).
2. **Secret Redaction**: Always pass `--json` without `--show-secret` when parsing CLI output in an agent context. Passwords, JWTs, and proxy URL passwords are automatically masked in `--json` stdout.
3. **File Permissions**: Exported configs (`flclash.yaml`, `shadowrocket.txt`, `shadowrocket.sub.txt`, `family-ips.json`) are written with `0600` permissions; never paste their raw contents into chat logs.
4. **Rate Limits & Existing Proxy Protection**: URnetwork enforces 1 hosted proxy per free account and 5 create calls per minute per account. Use `--multi-account` when multiple accounts are configured so the tool safely skips accounts with active proxies and rotates on rate limits.

## Standard `muse` Workflow

### 1. Pre-flight Check Accounts
```bash
<repo-dir>/bin/urnet-residential \
  accounts check --all --json
```
Verify at least one account has `enabled: true` and `status` in `("healthy", "expiring")`.

### 2. One-Shot Residential Acquisition + Export (`auto`)
```bash
<repo-dir>/bin/urnet-residential \
  auto --country US --min-speed 1500 --multi-account --out-dir ./out --json
```
Or via the wrapper script:
```bash
<repo-dir>/scripts/auto_residential.sh \
  --country US --min-speed 1500 --out-dir ./out -- --multi-account
```

Key flags for `auto` / `hunt`:
- `--country <CC>`: 2-letter ISO country code (`US`, `JP`, `SG`, `GB`, etc.).
- `--min-speed <KB/s>` / `--min-speed-kbps <KB/s>`: Filter candidates with estimated bandwidth above threshold.
- `--max-latency-ms <MS>`: Reject candidates whose initial/delayed check latency exceeds `<MS>`.
- `--retest-interval <SEC>`: Wait time before delayed 3-round retest (default `180` seconds; pass `0` for immediate fast retest).
- `--multi-account`: Rotate across enabled healthy accounts in the pool.
- `--out-dir <DIR>`: Directory receiving `flclash.yaml`, `shadowrocket.txt`, `shadowrocket.sub.txt`, `family-ips.json` (mode `0600`).

### 3. Expected `--json` Output Contract

On success (`exit 0`), `auto --json` returns:
```json
{
  "ok": true,
  "checkedAccounts": 1,
  "hunt": {
    "ok": true,
    "status": "kept",
    "triedCount": 2,
    "rejectedCount": 1,
    "candidate": {
      "accountId": "...",
      "clientId": "...",
      "exitIp": "203.0.113.10",
      "exitCountryCode": "US",
      "avgLatencyMs": 120,
      "avgDownloadKbps": 2400.5,
      "maskedHttpsUrl": "https://***@proxy.example:443",
      "ping0Url": "https://ping0.cc/ip/203.0.113.10",
      "ippureUrl": "https://ippure.com/?ip=203.0.113.10",
      "scamalyticsUrl": "https://scamalytics.com/ip/203.0.113.10"
    }
  },
  "exports": {
    "nodeCount": 1,
    "nodeNames": ["🇺🇸 US · ..."],
    "files": {
      "flclashYaml": ".../out/flclash.yaml",
      "shadowrocketText": ".../out/shadowrocket.txt",
      "shadowrocketBase64": ".../out/shadowrocket.sub.txt",
      "familyJson": ".../out/family-ips.json"
    }
  }
}
```
On failure (`exit 1`), stdout is `{"ok": false, "error": "<redacted message>"}`.

### 4. Reputation Check & Keep (`reputation` / `keep`)
When running `hunt` without `--auto-keep` (or `auto --no-keep`), `candidate` includes `ping0Url`, `ippureUrl`, and `scamalyticsUrl`.
Because `ping0.cc` frequently triggers human verification, `ippureUrl` (`https://ippure.com/?ip=<exitIp>`) is provided as a verification-friendly alternative alongside `ping0Url` and `scamalyticsUrl`.
```bash
<repo-dir>/bin/urnet-residential \
  reputation --ippure 5 --scamalytics 0 --residential --json
# Or with Ping0:
# reputation --ping0 5 --shared 2 --scamalytics 0 --residential --json
```

### 5. Releasing an Unwanted Proxy
```bash
<repo-dir>/bin/urnet-residential \
  remove --account <id_or_alias> --client-id <clientId> --force-remote --json
```
