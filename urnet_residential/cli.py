"""Zero-dependency CLI entrypoint for urnet-residential."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .accounts_ops import (
    check_or_refresh_all,
    list_accounts,
    login_account,
    refresh_account,
    remove_account,
    set_account_enabled,
    set_active_account,
)
from .api import UrnetAPIClient
from .exporter import (
    build_flclash_yaml,
    build_shadowrocket_bundle,
    collect_matching_proxies,
    export_family_json,
    import_family_json,
)
from .hunt import (
    create_hosted_proxy,
    hunt_residential,
    keep_hosted_proxy,
    record_reputation,
    redact_proxy_record,
    remove_hosted_proxy,
    test_hosted_proxy,
)
from .proxy_client import DEFAULT_MIN_DOWNLOAD_BYTES
from .state import StateStore, ensure_secure_dir, redact_remote_clients, redact_secrets, write_secure_file


def _emit_json(payload: Any) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _read_stdin_line() -> str:
    return sys.stdin.read().strip()


def _add_common_flags(p: argparse.ArgumentParser, *, is_subparser: bool = False) -> None:
    str_default: Any = argparse.SUPPRESS if is_subparser else None
    bool_default: Any = argparse.SUPPRESS if is_subparser else False
    p.add_argument("--state-dir", default=str_default, help="Isolated state directory (default ~/.config/urnet-residential)")
    p.add_argument("--api-url", default=str_default, help="URnetwork API base URL (default https://api.bringyour.com)")
    p.add_argument("--ca-file", default=str_default, help="Optional CA bundle PEM for HTTPS API/proxy verification")
    p.add_argument("--insecure-proxy", action="store_true", default=bool_default, help="Skip TLS verification to proxy (testing only)")
    p.add_argument("--insecure-target", action="store_true", default=bool_default, help="Skip TLS verification to target (testing only)")
    p.add_argument("--json", action="store_true", default=bool_default, help="Output structured JSON summary")
    p.add_argument("--show-secret", action="store_true", default=bool_default, help="Include raw proxy URLs/credentials in stdout output")


def _add_login_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--user", default="", help="Account email / user_auth for password login")
    p.add_argument("--password", default="", help="Password for password login")
    p.add_argument("--password-stdin", action="store_true", help="Read password from stdin")
    p.add_argument("--remember-password", action="store_true", help="Store password in 0600 state.json for auto-relogin")
    p.add_argument("--code", default="", help="One-time auth code from URnetwork App")
    p.add_argument("--code-stdin", action="store_true", help="Read auth code from stdin")
    p.add_argument("--jwt", default="", help="Raw JWT token string")
    p.add_argument("--import-file", default="", help="Path to .auth_state or JWT file")
    p.add_argument("--import-stdin", action="store_true", help="Read .auth_state or JWT from stdin")
    p.add_argument("--alias", default="", help="Account alias in pool")
    p.add_argument("--priority", type=int, default=0, help="Account priority (lower is preferred)")
    p.add_argument("--no-activate", action="store_true", help="Do not switch active account to this login")


def _add_hunt_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--country", required=True, help="2-letter country code (e.g. US, JP)")
    p.add_argument("--account", default="", help="Target account ID or alias")
    p.add_argument("--multi-account", action="store_true", help="Rotate across enabled healthy accounts in pool")
    p.add_argument("--min-speed-kbps", "--min-speed", dest="min_speed_kbps", type=float, default=0.0, help="Minimum estimated provider speed in KB/s")
    p.add_argument("--max-latency-ms", type=int, default=0, help="Maximum allowed check latency in ms (0 = unlimited)")
    p.add_argument("--min-download-bytes", type=int, default=DEFAULT_MIN_DOWNLOAD_BYTES, help="Minimum download test bytes (default 1 MiB)")
    p.add_argument("--max-candidates", type=int, default=20, help="Maximum candidates to try (default 20, max 50)")
    p.add_argument("--exclude-client", action="append", default=[], help="Provider client_id(s) to exclude (comma-separated or repeated)")
    p.add_argument("--retest-interval", type=float, default=180.0, help="Seconds to wait before delayed retest (default 180; 0 skips wait)")
    p.add_argument("--check-pause", type=float, default=1.0, help="Seconds pause between checks within a 3-check phase")
    p.add_argument("--rate-limit-window", type=float, default=60.0, help="Rate limit window in seconds (default 60)")
    p.add_argument("--my-ip-url", default=None, help="Override my-ip-info URL")
    p.add_argument("--https-check-url", default=None, help="Override HTTPS reachability check URL")
    p.add_argument("--download-url", default=None, help="Override download benchmark URL")


def _parse_excludes(raw_list: list[str]) -> list[str]:
    out: list[str] = []
    for item in raw_list:
        for part in item.split(","):
            s = part.strip()
            if s:
                out.append(s)
    return out


def build_parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="urnet-residential",
        description="URnetwork residential proxy hunter and FlClash / Shadowrocket exporter.",
    )
    _add_common_flags(root)
    sub = root.add_subparsers(dest="command", required=True)

    p_login = sub.add_parser("login", help="Login with password, auth code, or JWT/.auth_state")
    _add_common_flags(p_login, is_subparser=True)
    _add_login_flags(p_login)

    p_accts = sub.add_parser("accounts", help="Manage multi-account pool")
    _add_common_flags(p_accts, is_subparser=True)
    accts_sub = p_accts.add_subparsers(dest="accounts_cmd", required=True)

    p_al = accts_sub.add_parser("list", help="List accounts")
    _add_common_flags(p_al, is_subparser=True)

    p_aa = accts_sub.add_parser("add", help="Add or update an account")
    _add_common_flags(p_aa, is_subparser=True)
    _add_login_flags(p_aa)

    for cname, chelp in (("use", "Set active account"), ("enable", "Enable account"), ("disable", "Disable account"), ("remove", "Remove account")):
        cp = accts_sub.add_parser(cname, help=chelp)
        _add_common_flags(cp, is_subparser=True)
        cp.add_argument("target", help="Account ID or alias")

    for cname, chelp in (("check", "Verify account live & refresh if needed"), ("refresh", "Refresh account JWT")):
        cp = accts_sub.add_parser(cname, help=chelp)
        _add_common_flags(cp, is_subparser=True)
        cp.add_argument("target", nargs="?", default="", help="Account ID or alias")
        cp.add_argument("--all", action="store_true", help="Check/refresh all accounts")
        cp.add_argument("--force", action="store_true", help="Force JWT refresh even if not expiring")

    p_loc = sub.add_parser("locations", help="List available provider countries")
    _add_common_flags(p_loc, is_subparser=True)
    p_loc.add_argument("--account", default="", help="Account ID or alias")

    p_prov = sub.add_parser("providers", help="Query residential provider candidates")
    _add_common_flags(p_prov, is_subparser=True)
    p_prov.add_argument("--country", required=True, help="2-letter country code")
    p_prov.add_argument("--account", default="", help="Account ID or alias")
    p_prov.add_argument("--count", type=int, default=10, help="Candidate count (1-25)")
    p_prov.add_argument("--min-speed-kbps", "--min-speed", dest="min_speed_kbps", type=float, default=0.0, help="Minimum estimated speed in KB/s")
    p_prov.add_argument("--exclude-client", action="append", default=[], help="Client IDs to exclude")

    p_create = sub.add_parser("create", help="Create a hosted HTTPS proxy for a provider")
    _add_common_flags(p_create, is_subparser=True)
    p_create.add_argument("--country", required=True, help="2-letter country code")
    p_create.add_argument("--provider-id", required=True, help="Provider client_id")
    p_create.add_argument("--account", default="", help="Account ID or alias")
    p_create.add_argument("--min-download-bytes", type=int, default=DEFAULT_MIN_DOWNLOAD_BYTES)

    p_test = sub.add_parser("test", help="Run 3-round initial or delayed verification checks")
    _add_common_flags(p_test, is_subparser=True)
    p_test.add_argument("--account", default="", help="Account ID or alias")
    p_test.add_argument("--client-id", default="", help="Proxy client_id")
    p_test.add_argument("--phase", choices=("initial", "delayed"), default="initial")
    p_test.add_argument("--min-download-bytes", type=int, default=0)
    p_test.add_argument("--retest-interval", type=float, default=180.0)
    p_test.add_argument("--check-pause", type=float, default=1.0)
    p_test.add_argument("--my-ip-url", default=None)
    p_test.add_argument("--https-check-url", default=None)
    p_test.add_argument("--download-url", default=None)

    p_rep = sub.add_parser("reputation", help="Save Ping0 / IPPure / Scamalytics scores and risk flags")
    _add_common_flags(p_rep, is_subparser=True)
    p_rep.add_argument("--account", default="")
    p_rep.add_argument("--client-id", default="")
    p_rep.add_argument("--ping0", type=int, default=None)
    p_rep.add_argument("--shared", type=int, default=None)
    p_rep.add_argument("--ippure", type=int, default=None, help="IPPure risk score (0-100, verification-friendly alternative to Ping0)")
    p_rep.add_argument("--scamalytics", type=int, default=None)
    p_rep.add_argument("--flags", default="")
    p_rep.add_argument("--residential", action="store_true")
    p_rep.add_argument("--proxy", action="store_true")
    p_rep.add_argument("--vpn", action="store_true")
    p_rep.add_argument("--tor", action="store_true")
    p_rep.add_argument("--hosting", action="store_true")
    p_rep.add_argument("--blacklist", action="store_true")

    p_keep = sub.add_parser("keep", help="Mark a verified proxy candidate as kept")
    _add_common_flags(p_keep, is_subparser=True)
    p_keep.add_argument("--account", default="")
    p_keep.add_argument("--client-id", default="")
    p_keep.add_argument("--force", action="store_true", help="Bypass Ping0/IPPure/Scamalytics threshold when 6 checks passed")
    p_keep.add_argument("--max-latency-ms", type=int, default=0)

    for hname in ("hunt", "run"):
        ph = sub.add_parser(hname, help="Hunt & verify a residential IP candidate")
        _add_common_flags(ph, is_subparser=True)
        _add_hunt_flags(ph)
        ph.add_argument("--auto-keep", action="store_true", help="Automatically keep candidate when 6 checks pass")

    p_auto = sub.add_parser("auto", help="End-to-end automated pipeline (check -> hunt -> keep -> export)")
    _add_common_flags(p_auto, is_subparser=True)
    _add_hunt_flags(p_auto)
    p_auto.add_argument("--out-dir", default="./out", help="Output directory for FlClash & Shadowrocket files")
    p_auto.add_argument("--client", choices=("flclash", "clash", "mihomo"), default="flclash")
    p_auto.add_argument("--scope", choices=("kept", "all"), default="kept")
    p_auto.add_argument("--no-keep", action="store_true", help="Do not auto-keep candidate (forces scope=all if exported)")
    p_auto.add_argument("--skip-account-check", action="store_true", help="Skip pre-flight account check/refresh")

    p_list = sub.add_parser("list", help="List locally saved residential proxies")
    _add_common_flags(p_list, is_subparser=True)
    p_list.add_argument("--account", default="")
    p_list.add_argument("--scope", choices=("kept", "all"), default="all")
    p_list.add_argument("--query", default="")
    p_list.add_argument("--remote", action="store_true", help="Also query remote /network/proxies")

    p_rm = sub.add_parser("remove", help="Release remote hosted proxy and/or remove local record")
    _add_common_flags(p_rm, is_subparser=True)
    p_rm.add_argument("--account", default="")
    p_rm.add_argument("--client-id", default="")
    p_rm.add_argument("--local-only", action="store_true")
    p_rm.add_argument("--force-remote", action="store_true")

    p_exp = sub.add_parser("export", help="Export urnetd-hosted-family v1 JSON")
    _add_common_flags(p_exp, is_subparser=True)
    p_exp.add_argument("--account", default="")
    p_exp.add_argument("--client-id", default="")
    p_exp.add_argument("--output", required=True, help="Output JSON file path (written with 0600)")

    p_imp = sub.add_parser("import", help="Import urnetd-hosted-family v1 JSON")
    _add_common_flags(p_imp, is_subparser=True)
    p_imp.add_argument("file", help="JSON file path or '-' for stdin")
    p_imp.add_argument("--mode", choices=("merge", "skip_existing"), default="merge")

    p_ef = sub.add_parser("export-flclash", help="Export FlClash / Clash Verge Mihomo YAML")
    _add_common_flags(p_ef, is_subparser=True)
    p_ef.add_argument("--client", choices=("flclash", "clash", "mihomo"), default="flclash")
    p_ef.add_argument("--scope", choices=("kept", "all"), default="kept")
    p_ef.add_argument("--account", default="")
    p_ef.add_argument("--client-id", default="")
    p_ef.add_argument("--query", default="")
    p_ef.add_argument("--output", required=True, help="Output YAML path (written with 0600)")

    p_es = sub.add_parser("export-shadowrocket", help="Export Shadowrocket URIs, deep links, and Base64 subscription")
    _add_common_flags(p_es, is_subparser=True)
    p_es.add_argument("--scope", choices=("kept", "all"), default="kept")
    p_es.add_argument("--account", default="")
    p_es.add_argument("--client-id", default="")
    p_es.add_argument("--query", default="")
    p_es.add_argument("--output", required=True, help="Output Shadowrocket text path (written with 0600)")
    p_es.add_argument("--base64-output", default="", help="Optional Base64 subscription file path (written with 0600)")

    p_ea = sub.add_parser("export-all", help="Export FlClash YAML, Shadowrocket text, and Base64 subscription to a directory")
    _add_common_flags(p_ea, is_subparser=True)
    p_ea.add_argument("--out-dir", required=True, help="Output directory")
    p_ea.add_argument("--client", choices=("flclash", "clash", "mihomo"), default="flclash")
    p_ea.add_argument("--scope", choices=("kept", "all"), default="kept")
    p_ea.add_argument("--account", default="")
    p_ea.add_argument("--client-id", default="")
    p_ea.add_argument("--query", default="")
    p_ea.add_argument("--include-family-json", action="store_true", help="Also write family-ips.json")

    return root


def _write_exports_to_dir(
    store: StateStore,
    out_dir: Path,
    *,
    client: str = "flclash",
    scope: str = "kept",
    account: str = "",
    client_id: str = "",
    query: str = "",
    include_family_json: bool = False,
) -> dict[str, Any]:
    ensure_secure_dir(out_dir)
    fl = build_flclash_yaml(store, client=client, scope=scope, account=account, client_id=client_id, query=query)
    sr = build_shadowrocket_bundle(store, scope=scope, account=account, client_id=client_id, query=query)

    flclash_path = out_dir / "flclash.yaml"
    sr_txt_path = out_dir / "shadowrocket.txt"
    sr_b64_path = out_dir / "shadowrocket.sub.txt"
    write_secure_file(flclash_path, fl["yaml"], mode=0o600)
    write_secure_file(sr_txt_path, sr["importText"], mode=0o600)
    write_secure_file(sr_b64_path, sr["base64Subscription"], mode=0o600)

    files: dict[str, str] = {
        "flclashYaml": str(flclash_path),
        "shadowrocketText": str(sr_txt_path),
        "shadowrocketBase64": str(sr_b64_path),
    }
    if include_family_json:
        fam_path = out_dir / "family-ips.json"
        fam_payload = export_family_json(store, account=account, client_id=client_id)
        write_secure_file(fam_path, json.dumps(fam_payload, ensure_ascii=False, indent=2) + "\n", mode=0o600)
        files["familyJson"] = str(fam_path)
    return {
        "nodeCount": fl["count"],
        "nodeNames": fl["nodeNames"],
        "files": files,
    }


def _handle_login(args: argparse.Namespace, store: StateStore, api: UrnetAPIClient) -> dict[str, Any]:
    pw = args.password or (_read_stdin_line() if args.password_stdin else "")
    code = args.code or (_read_stdin_line() if args.code_stdin else "")
    jwt_txt = args.jwt or (_read_stdin_line() if args.import_stdin else "")
    acct = login_account(
        store,
        api,
        user=args.user,
        password=pw,
        remember_password=args.remember_password,
        auth_code=code,
        jwt_text=jwt_txt,
        import_file=args.import_file,
        alias=args.alias,
        priority=args.priority,
        activate=not args.no_activate,
        show_secret=args.show_secret,
    )
    return {"ok": True, "account": acct}


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    store = StateStore(args.state_dir)
    api = UrnetAPIClient(args.api_url, ca_file=args.ca_file, insecure=args.insecure_proxy)
    as_json = bool(args.json)
    show_secret = bool(args.show_secret)

    def _log(msg: str) -> None:
        if not as_json:
            print(redact_secrets(msg), file=sys.stderr)

    try:
        cmd = args.command
        result: Any
        if cmd == "login":
            result = _handle_login(args, store, api)
        elif cmd == "accounts":
            acmd = args.accounts_cmd
            if acmd == "list":
                result = list_accounts(store, show_secret=show_secret)
            elif acmd == "add":
                result = _handle_login(args, store, api)
            elif acmd == "use":
                result = {"ok": True, "account": set_active_account(store, args.target, show_secret=show_secret)}
            elif acmd == "enable":
                result = {"ok": True, "account": set_account_enabled(store, args.target, True, show_secret=show_secret)}
            elif acmd == "disable":
                result = {"ok": True, "account": set_account_enabled(store, args.target, False, show_secret=show_secret)}
            elif acmd == "remove":
                result = remove_account(store, args.target)
            elif acmd == "check":
                items = check_or_refresh_all(store, api, target=args.target, all_accounts=args.all, force=args.force, verify_live=True, show_secret=show_secret)
                result = {"ok": True, "accounts": items}
            elif acmd == "refresh":
                items = check_or_refresh_all(store, api, target=args.target, all_accounts=args.all, force=args.force, verify_live=False, show_secret=show_secret)
                result = {"ok": True, "accounts": items}
            else:
                raise ValueError(f"Unknown accounts subcommand: {acmd}")

        elif cmd == "locations":
            _, _, tok, _ = store.get_account_token(args.account)
            locs = api.provider_locations(tok)
            result = {"ok": True, "count": len(locs), "locations": locs}

        elif cmd == "providers":
            _, _, tok, _ = store.get_account_token(args.account)
            provs, sel, raw_cnt, inspected = api.find_providers(
                tok,
                args.country,
                count=args.count,
                excluded=_parse_excludes(args.exclude_client),
                min_speed_kbps=args.min_speed_kbps,
            )
            result = {
                "ok": True,
                "location": sel,
                "rawCount": raw_cnt,
                "filteredCount": len(provs),
                "minSpeedKbps": args.min_speed_kbps,
                "inspectedClientIds": inspected,
                "providers": provs,
            }

        elif cmd == "create":
            aid, alias, rec = create_hosted_proxy(
                store, api, account=args.account, provider_id=args.provider_id, country=args.country, min_download_bytes=args.min_download_bytes
            )
            result = {"ok": True, "proxy": redact_proxy_record(rec, acct_id=aid, acct_alias=alias, show_secret=show_secret)}

        elif cmd == "test":
            aid, rec, checks = test_hosted_proxy(
                store,
                account=args.account,
                client_id=args.client_id,
                phase=args.phase,
                min_download_bytes=args.min_download_bytes,
                retest_interval_sec=args.retest_interval,
                check_pause_sec=args.check_pause,
                my_ip_url=args.my_ip_url,
                https_check_url=args.https_check_url,
                download_url=args.download_url,
                ca_file=args.ca_file,
                insecure_proxy=args.insecure_proxy,
                insecure_target=args.insecure_target,
            )
            result = {"ok": True, "phase": args.phase, "checks": checks, "proxy": redact_proxy_record(rec, acct_id=aid, show_secret=show_secret)}

        elif cmd == "reputation":
            aid, rec = record_reputation(
                store,
                account=args.account,
                client_id=args.client_id,
                ping0=args.ping0,
                shared=args.shared,
                ippure=args.ippure,
                scam=args.scamalytics,
                flags=args.flags,
                residential=args.residential,
                proxy=args.proxy,
                vpn=args.vpn,
                tor=args.tor,
                hosting=args.hosting,
                blacklist=args.blacklist,
            )
            result = {"ok": True, "proxy": redact_proxy_record(rec, acct_id=aid, show_secret=show_secret)}

        elif cmd == "keep":
            aid, rec = keep_hosted_proxy(
                store, account=args.account, client_id=args.client_id, force=args.force, max_latency_ms=args.max_latency_ms
            )
            result = {"ok": True, "proxy": redact_proxy_record(rec, acct_id=aid, show_secret=show_secret)}

        elif cmd in ("hunt", "run"):
            result = hunt_residential(
                store,
                api,
                country=args.country,
                account=args.account,
                multi_account=args.multi_account,
                min_speed_kbps=args.min_speed_kbps,
                max_latency_ms=args.max_latency_ms,
                min_download_bytes=args.min_download_bytes,
                max_candidates=args.max_candidates,
                excluded=_parse_excludes(args.exclude_client),
                retest_interval_sec=args.retest_interval,
                check_pause_sec=args.check_pause,
                rate_limit_window_sec=args.rate_limit_window,
                auto_keep=args.auto_keep,
                show_secret=show_secret,
                my_ip_url=args.my_ip_url,
                https_check_url=args.https_check_url,
                download_url=args.download_url,
                ca_file=args.ca_file,
                insecure_proxy=args.insecure_proxy,
                insecure_target=args.insecure_target,
                log_fn=_log,
            )

        elif cmd == "auto":
            checked = []
            if not args.skip_account_check:
                _log("Checking/refreshing account pool...")
                checked = check_or_refresh_all(
                    store,
                    api,
                    target=args.account,
                    all_accounts=args.multi_account or not args.account,
                    verify_live=True,
                    show_secret=show_secret,
                )
            auto_keep = not args.no_keep
            hunt_res = hunt_residential(
                store,
                api,
                country=args.country,
                account=args.account,
                multi_account=args.multi_account,
                min_speed_kbps=args.min_speed_kbps,
                max_latency_ms=args.max_latency_ms,
                min_download_bytes=args.min_download_bytes,
                max_candidates=args.max_candidates,
                excluded=_parse_excludes(args.exclude_client),
                retest_interval_sec=args.retest_interval,
                check_pause_sec=args.check_pause,
                rate_limit_window_sec=args.rate_limit_window,
                auto_keep=auto_keep,
                show_secret=show_secret,
                my_ip_url=args.my_ip_url,
                https_check_url=args.https_check_url,
                download_url=args.download_url,
                ca_file=args.ca_file,
                insecure_proxy=args.insecure_proxy,
                insecure_target=args.insecure_target,
                log_fn=_log,
            )
            eff_scope = "all" if args.no_keep else args.scope
            exp_res = _write_exports_to_dir(
                store,
                Path(args.out_dir),
                client=args.client,
                scope=eff_scope,
                account=args.account,
                include_family_json=True,
            )
            result = {
                "ok": True,
                "checkedAccounts": len(checked),
                "hunt": hunt_res,
                "exports": exp_res,
            }

        elif cmd == "list":
            matched = collect_matching_proxies(store.load(), scope=args.scope, account=args.account, query=args.query)
            items = [
                redact_proxy_record(m["proxy"], acct_id=m["accountId"], acct_alias=m["accountAlias"], show_secret=show_secret)
                for m in matched
            ]
            result = {"ok": True, "total": len(items), "items": items}
            if args.remote:
                _, _, tok, _ = store.get_account_token(args.account)
                result["remoteClients"] = redact_remote_clients(api.remote_proxies(tok), show_secret=show_secret)

        elif cmd == "remove":
            aid, cid = remove_hosted_proxy(
                store, api, account=args.account, client_id=args.client_id, local_only=args.local_only, force_remote=args.force_remote
            )
            result = {"ok": True, "accountId": aid, "removedClientId": cid}

        elif cmd == "export":
            payload = export_family_json(store, account=args.account, client_id=args.client_id)
            out_path = Path(args.output)
            write_secure_file(out_path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n", mode=0o600)
            result = {"ok": True, "output": str(out_path), "recordCount": len(payload["records"])}

        elif cmd == "import":
            raw = sys.stdin.buffer.read() if args.file == "-" else Path(args.file).read_bytes()
            result = import_family_json(store, raw, mode=args.mode)

        elif cmd == "export-flclash":
            fl = build_flclash_yaml(
                store, client=args.client, scope=args.scope, account=args.account, client_id=args.client_id, query=args.query
            )
            out_path = Path(args.output)
            write_secure_file(out_path, fl["yaml"], mode=0o600)
            result = {"ok": True, "output": str(out_path), "count": fl["count"], "nodeNames": fl["nodeNames"]}

        elif cmd == "export-shadowrocket":
            sr = build_shadowrocket_bundle(
                store, scope=args.scope, account=args.account, client_id=args.client_id, query=args.query
            )
            out_path = Path(args.output)
            write_secure_file(out_path, sr["importText"], mode=0o600)
            files = {"shadowrocketText": str(out_path)}
            if args.base64_output:
                b64_path = Path(args.base64_output)
                write_secure_file(b64_path, sr["base64Subscription"], mode=0o600)
                files["shadowrocketBase64"] = str(b64_path)
            entries_out = []
            for e in sr["entries"]:
                row = {
                    "name": e["name"],
                    "accountId": e["accountId"],
                    "clientId": e["clientId"],
                    "exitIp": e["exitIp"],
                    "country": e["country"],
                    "maskedHttpsUrl": e["maskedHttpsUrl"],
                }
                if show_secret:
                    row["uri"] = e["uri"]
                    row["deepLink"] = e["deepLink"]
                    row["httpsProxyUrl"] = e["httpsProxyUrl"]
                entries_out.append(row)
            result = {"ok": True, "count": sr["count"], "files": files, "entries": entries_out}

        elif cmd == "export-all":
            exp = _write_exports_to_dir(
                store,
                Path(args.out_dir),
                client=args.client,
                scope=args.scope,
                account=args.account,
                client_id=args.client_id,
                query=args.query,
                include_family_json=args.include_family_json,
            )
            result = {"ok": True, **exp}
        else:
            raise ValueError(f"Unknown command: {cmd}")

        if as_json:
            _emit_json(result)
        else:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except Exception as exc:  # noqa: BLE001
        err_msg = redact_secrets(str(exc))
        if as_json:
            _emit_json({"ok": False, "error": err_msg})
        else:
            print(f"Error: {err_msg}", file=sys.stderr)
        return 1
