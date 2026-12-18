"""FlClash/Clash Verge Mihomo YAML, Shadowrocket URI/subscription, and urnetd-hosted-family JSON import/export."""

from __future__ import annotations

import base64
import copy
import gzip
import hashlib
import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .hunt import default_scam_flags
from .proxy_client import validate_https_proxy_url
from .state import (
    StateStore,
    all_hosted_proxies,
    find_account_index,
    find_hosted_proxy_in_state,
    format_rfc3339,
    get_hosted_account_state,
    mask_https_proxy_url,
    mask_user_auth,
    parse_rfc3339,
    save_hosted_proxy_in_state,
    set_hosted_account_state,
    summarize_hosted_proxy_checks,
)

HOSTED_FAMILY_FORMAT = "urnetd-hosted-family"
HOSTED_FAMILY_VERSION = 1
MAX_IMPORT_BYTES = 4 << 20
MAX_IMPORT_ROWS = 500

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "assets" / "mihomo_rules.yaml.gz"


def yaml_quote(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def country_flag_emoji(cc: str) -> str:
    code = (cc or "").strip().upper()
    if len(code) != 2 or not ("A" <= code[0] <= "Z" and "A" <= code[1] <= "Z"):
        return ""
    return chr(0x1F1E6 + ord(code[0]) - ord("A")) + chr(0x1F1E6 + ord(code[1]) - ord("A"))


def sanitize_label_part(s: str) -> str:
    return " ".join((s or "").replace("\r", " ").replace("\n", " ").replace("\t", " ").split())


def proxy_digest(proxy: dict[str, Any]) -> str:
    cid = str(proxy.get("clientId") or "")
    pid = str(proxy.get("providerId") or "")
    raw = f"{cid}\x00{pid}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def _client_tag(proxy: dict[str, Any]) -> str:
    cid = sanitize_label_part(str(proxy.get("clientId") or ""))
    if cid:
        return cid if len(cid) <= 10 else cid[-6:]
    return proxy_digest(proxy)[:6]


def reserve_unique_name(base: str, alt_suffix: str, used: set[str]) -> str:
    name = base
    if name in used:
        if alt_suffix and f"{base} · {alt_suffix}" not in used:
            name = f"{base} · {alt_suffix}"
        else:
            n = 2
            while f"{base} #{n}" in used:
                n += 1
            name = f"{base} #{n}"
    used.add(name)
    return name


def build_node_name(
    alias: str,
    country: str,
    city: str,
    exit_ip: str,
    proxy: dict[str, Any],
    used: set[str],
) -> str:
    cc = sanitize_label_part(country).upper()
    flag = country_flag_emoji(cc)
    if flag and cc:
        country_part = f"{flag} {cc}"
    elif cc:
        country_part = cc
    else:
        country_part = "NODE"

    parts = [country_part]
    for val in (alias, city, exit_ip, _client_tag(proxy)):
        cleaned = sanitize_label_part(val)
        if cleaned:
            parts.append(cleaned)
    base = " · ".join(parts)
    return reserve_unique_name(base, proxy_digest(proxy)[:6], used)


def ordered_accounts(state: dict[str, Any]) -> tuple[list[str], dict[str, dict[str, Any]]]:
    acct_map: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    seen: set[str] = set()
    accts = sorted(
        state.get("accounts") or [],
        key=lambda a: (int(a.get("priority") or 1), str(a.get("id") or "")),
    )
    for a in accts:
        aid = str(a.get("id") or "")
        if not aid:
            continue
        acct_map[aid] = a
        if aid not in seen:
            seen.add(aid)
            order.append(aid)
    for aid in sorted((state.get("hostedByAccount") or {}).keys()):
        if aid not in seen:
            seen.add(aid)
            order.append(aid)
    return order, acct_map


def collect_matching_proxies(
    state: dict[str, Any],
    *,
    scope: str = "kept",
    account: str = "",
    client_id: str = "",
    query: str = "",
) -> list[dict[str, Any]]:
    norm_scope = (scope or "kept").strip().lower()
    if norm_scope not in ("kept", "all"):
        raise ValueError("scope must be 'kept' or 'all'")
    acct_filter = (account or "").strip()
    cid_filter = (client_id or "").strip()
    search_q = (query or "").strip().lower()

    if acct_filter:
        idx = find_account_index(state.get("accounts") or [], acct_filter)
        if idx >= 0:
            acct_filter = str(state["accounts"][idx]["id"])

    order, acct_map = ordered_accounts(state)
    results: list[dict[str, Any]] = []
    for aid in order:
        if acct_filter and aid != acct_filter:
            continue
        st = get_hosted_account_state(state, aid)
        proxies = all_hosted_proxies(st)
        if not proxies:
            continue
        acct = acct_map.get(aid, {})
        for p in proxies:
            if norm_scope == "kept" and not p.get("kept"):
                continue
            if cid_filter and p.get("clientId") != cid_filter and p.get("proxyId") != cid_filter:
                continue
            alias = str(acct.get("alias") or p.get("accountAlias") or aid)
            net_name = str(acct.get("networkName") or p.get("networkName") or "")
            stats = summarize_hosted_proxy_checks(p)
            country = str(p.get("country") or stats["exitCountryCode"] or "").upper()
            if search_q:
                haystack = [
                    alias,
                    aid,
                    str(acct.get("userAuth") or ""),
                    mask_user_auth(str(acct.get("userAuth") or "")),
                    str(acct.get("networkId") or ""),
                    net_name,
                    country,
                    stats["exitIp"],
                    stats["exitCountry"],
                    stats["city"],
                    stats["isp"],
                    str(p.get("clientId") or ""),
                    str(p.get("proxyId") or ""),
                ]
                if not any(search_q in str(f).lower() for f in haystack if f):
                    continue
            results.append(
                {
                    "accountId": aid,
                    "accountAlias": alias,
                    "networkName": net_name,
                    "country": country,
                    "stats": stats,
                    "proxy": p,
                }
            )
    return results


def _load_mihomo_rules(rules_path: Path | None = None) -> str:
    path = rules_path or DEFAULT_RULES_PATH
    if path.exists():
        raw = path.read_bytes()
        if path.suffix == ".gz":
            return gzip.decompress(raw).decode("utf-8")
        return raw.decode("utf-8")
    return "rules:\n  - MATCH,Proxy\n"


def _mihomo_client_header(client: str) -> str:
    c = (client or "").strip().lower()
    if c == "clash":
        return "# Client: Clash Verge Rev"
    if c == "flclash":
        return "# Client: FlClash"
    return "# Client: Mihomo (Clash Verge Rev / FlClash)"


def _proxy_entry_yaml(node_name: str, proxy: dict[str, Any]) -> str:
    host, port, user, password, sni = validate_https_proxy_url(str(proxy.get("httpsProxyUrl") or ""))
    lines = [
        f"  - name: {yaml_quote(node_name)}",
        "    type: http",
        f"    server: {yaml_quote(host)}",
        f"    port: {port}",
    ]
    if user:
        lines.append(f"    username: {yaml_quote(user)}")
    if password:
        lines.append(f"    password: {yaml_quote(password)}")
    if sni:
        lines.append(f"    sni: {yaml_quote(sni)}")
    lines.append("    tls: true")
    return "\n".join(lines) + "\n"


def build_flclash_yaml(
    store: StateStore,
    *,
    client: str = "flclash",
    scope: str = "kept",
    account: str = "",
    client_id: str = "",
    query: str = "",
    rules_path: Path | None = None,
) -> dict[str, Any]:
    state = store.load()
    matched = collect_matching_proxies(
        state, scope=scope, account=account, client_id=client_id, query=query
    )
    if not matched:
        raise RuntimeError(f"No matching residential proxies found for export (scope={scope})")

    used_names = {"Proxy", "自动测速", "故障转移", "DIRECT", "REJECT"}
    nodes: list[tuple[str, str]] = []
    for item in matched:
        p = item["proxy"]
        name = build_node_name(
            item["accountAlias"],
            item["country"],
            item["stats"]["city"],
            item["stats"]["exitIp"],
            p,
            used_names,
        )
        try:
            entry_yaml = _proxy_entry_yaml(name, p)
        except ValueError:
            continue
        nodes.append((name, entry_yaml))

    if not nodes:
        raise RuntimeError("Matched proxies lack valid httpsProxyUrl values")

    proxies_yaml = "".join(entry for _, entry in nodes)
    groups = [
        "  - name: Proxy",
        "    type: select",
        "    proxies:",
        f"      - {yaml_quote('自动测速')}",
        f"      - {yaml_quote('故障转移')}",
    ]
    for name, _ in nodes:
        groups.append(f"      - {yaml_quote(name)}")
    groups.extend(["      - DIRECT", "      - REJECT"])

    groups.extend(
        [
            f"  - name: {yaml_quote('自动测速')}",
            "    type: url-test",
            '    url: "https://www.gstatic.com/generate_204"',
            "    interval: 1800",
            "    lazy: true",
            "    tolerance: 50",
            "    proxies:",
        ]
    )
    for name, _ in nodes:
        groups.append(f"      - {yaml_quote(name)}")

    groups.extend(
        [
            f"  - name: {yaml_quote('故障转移')}",
            "    type: fallback",
            '    url: "https://www.gstatic.com/generate_204"',
            "    interval: 1800",
            "    lazy: true",
            "    proxies:",
        ]
    )
    for name, _ in nodes:
        groups.append(f"      - {yaml_quote(name)}")
    groups_yaml = "\n".join(groups) + "\n"

    rules_text = _load_mihomo_rules(rules_path)
    subtitle = f"# 由 urnet-residential 生成 — 住宅出口节点汇总（{len(nodes)} 个节点）+ Shadowrocket 黑名单与去广告规则适配"
    parts = [
        _mihomo_client_header(client),
        subtitle,
        "",
        "mixed-port: 7897",
        "allow-lan: false",
        "mode: rule",
        "log-level: warning",
        "ipv6: false",
        "unified-delay: true",
        "",
        "profile:",
        "  store-selected: true",
        "  store-fake-ip: true",
        "",
        "dns:",
        "  enable: true",
        "  ipv6: false",
        "  enhanced-mode: fake-ip",
        "  respect-rules: true",
        "  default-nameserver:",
        "    - 223.5.5.5",
        "    - 119.29.29.29",
        "  nameserver:",
        "    - https://dns.alidns.com/dns-query",
        "    - https://doh.pub/dns-query",
        "  proxy-server-nameserver:",
        "    - 223.5.5.5",
        "    - 119.29.29.29",
        "",
        "proxies:",
        proxies_yaml.rstrip("\n"),
        "proxy-groups:",
        groups_yaml.rstrip("\n"),
        "",
        rules_text.rstrip("\n"),
        "",
    ]
    return {
        "yaml": "\n".join(parts),
        "count": len(nodes),
        "nodeNames": [name for name, _ in nodes],
        "scope": scope,
        "client": client,
    }


def hosted_shadowrocket_uri(proxy: dict[str, Any], node_name: str = "") -> tuple[str, str, str]:
    host, port, user, password, _ = validate_https_proxy_url(str(proxy.get("httpsProxyUrl") or ""))
    name = node_name or f"URnetwork-{proxy.get('country') or 'NODE'}-{proxy_digest(proxy)}"
    authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    if user or password:
        authority = f"{user}:{password}@{authority}"
    encoded = base64.urlsafe_b64encode(authority.encode("utf-8")).decode("ascii")
    remarks = quote(name, safe="-._~")
    sr_uri = f"https://{encoded}?remarks={remarks}"
    deep_link = f"shadowrocket://add/{sr_uri}"
    return name, sr_uri, deep_link


def build_shadowrocket_bundle(
    store: StateStore,
    *,
    scope: str = "kept",
    account: str = "",
    client_id: str = "",
    query: str = "",
) -> dict[str, Any]:
    state = store.load()
    matched = collect_matching_proxies(
        state, scope=scope, account=account, client_id=client_id, query=query
    )
    if not matched:
        raise RuntimeError(f"No matching residential proxies found for Shadowrocket export (scope={scope})")

    used_names: set[str] = set()
    entries: list[dict[str, str]] = []
    for item in matched:
        p = item["proxy"]
        name = build_node_name(
            item["accountAlias"],
            item["country"],
            item["stats"]["city"],
            item["stats"]["exitIp"],
            p,
            used_names,
        )
        try:
            _, sr_uri, deep_link = hosted_shadowrocket_uri(p, node_name=name)
        except ValueError:
            continue
        entries.append(
            {
                "name": name,
                "accountId": item["accountId"],
                "clientId": str(p.get("clientId") or ""),
                "exitIp": item["stats"]["exitIp"],
                "country": item["country"],
                "maskedHttpsUrl": mask_https_proxy_url(str(p.get("httpsProxyUrl") or "")),
                "uri": sr_uri,
                "deepLink": deep_link,
                "httpsProxyUrl": str(p.get("httpsProxyUrl") or ""),
            }
        )

    if not entries:
        raise RuntimeError("Matched proxies lack valid httpsProxyUrl values")

    uris_text = "\n".join(e["uri"] for e in entries) + "\n"
    deeplinks_text = "\n".join(e["deepLink"] for e in entries) + "\n"
    base64_sub = base64.b64encode(uris_text.strip().encode("utf-8")).decode("ascii") + "\n"

    lines = [
        "# URnetwork Residential Proxies for Shadowrocket",
        f"# Generated: {format_rfc3339()} | Nodes: {len(entries)}",
        "# Import via deep link (shadowrocket://add/...), node URI list, or Base64 subscription file.",
        "",
        "## Node URIs",
    ]
    lines.extend(e["uri"] for e in entries)
    lines.append("")
    lines.append("## Shadowrocket Deep Links")
    lines.extend(e["deepLink"] for e in entries)
    lines.append("")
    return {
        "count": len(entries),
        "entries": entries,
        "urisText": uris_text,
        "deepLinksText": deeplinks_text,
        "base64Subscription": base64_sub,
        "importText": "\n".join(lines),
    }


def export_family_json(
    store: StateStore,
    *,
    account: str = "",
    client_id: str = "",
) -> dict[str, Any]:
    state = store.load()
    acct_filter = (account or "").strip()
    cid_filter = (client_id or "").strip()
    if acct_filter:
        idx = find_account_index(state.get("accounts") or [], acct_filter)
        if idx >= 0:
            acct_filter = str(state["accounts"][idx]["id"])

    order, acct_map = ordered_accounts(state)
    records: list[dict[str, Any]] = []
    for aid in order:
        if acct_filter and aid != acct_filter:
            continue
        st = get_hosted_account_state(state, aid)
        proxies = all_hosted_proxies(st)
        if not proxies:
            continue
        acct = acct_map.get(aid, {})
        for p in proxies:
            if cid_filter and p.get("clientId") != cid_filter:
                continue
            alias = str(acct.get("alias") or p.get("accountAlias") or "")
            net_name = str(acct.get("networkName") or p.get("networkName") or "")
            rec: dict[str, Any] = {"accountId": aid, "proxy": copy.deepcopy(p)}
            if alias:
                rec["accountAlias"] = alias
            if acct.get("networkId"):
                rec["networkId"] = str(acct["networkId"])
            if net_name:
                rec["networkName"] = net_name
            records.append(rec)

    return {
        "format": HOSTED_FAMILY_FORMAT,
        "version": HOSTED_FAMILY_VERSION,
        "exportedAt": format_rfc3339(),
        "records": records,
    }


def _resolve_import_target_account(state: dict[str, Any], rec: dict[str, Any]) -> tuple[str, str, str]:
    accounts = state.get("accounts") or []
    raw_id = str(rec.get("accountId") or "").strip()
    if raw_id:
        if any(ch in raw_id for ch in ("/", "\\", " ", "\t", "\r", "\n")) or ".." in raw_id:
            raise ValueError("accountId contains invalid characters")
        idx = find_account_index(accounts, raw_id)
        if idx >= 0:
            a = accounts[idx]
            return str(a["id"]), str(a.get("alias") or ""), str(a.get("networkName") or "")

    net_id = str(rec.get("networkId") or "").strip()
    if net_id:
        for a in accounts:
            if a.get("networkId") and a["networkId"] == net_id:
                return str(a["id"]), str(a.get("alias") or ""), str(a.get("networkName") or "")

    if raw_id:
        return raw_id, str(rec.get("accountAlias") or "").strip(), str(rec.get("networkName") or "").strip()

    nn = str(rec.get("networkName") or "").strip()
    if nn:
        matches = [a for a in accounts if str(a.get("networkName") or "").lower() == nn.lower()]
        if len(matches) == 1:
            a = matches[0]
            return str(a["id"]), str(a.get("alias") or ""), str(a.get("networkName") or "")

    al = str(rec.get("accountAlias") or "").strip()
    if al:
        matches = [a for a in accounts if str(a.get("alias") or "").lower() == al.lower()]
        if len(matches) == 1:
            a = matches[0]
            return str(a["id"]), str(a.get("alias") or ""), str(a.get("networkName") or "")

    raise ValueError("Missing recognizable accountId or networkId")


def _merge_proxy_state(existing: dict[str, Any], imported: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(existing)
    merged["owned"] = bool(existing.get("owned")) or bool(imported.get("owned"))
    merged["kept"] = bool(existing.get("kept")) or bool(imported.get("kept"))
    for key in ("providerId", "proxyId", "country", "httpsProxyUrl"):
        if imported.get(key):
            merged[key] = imported[key]
    for key in ("accountAlias", "networkName"):
        if imported.get(key) and not merged.get(key):
            merged[key] = imported[key]
    ex_created = parse_rfc3339(str(merged.get("createdAt") or ""))
    im_created = parse_rfc3339(str(imported.get("createdAt") or ""))
    if ex_created is None or (im_created is not None and im_created < ex_created):
        if imported.get("createdAt"):
            merged["createdAt"] = imported["createdAt"]
    if imported.get("minDownloadBytes") and not merged.get("minDownloadBytes"):
        merged["minDownloadBytes"] = imported["minDownloadBytes"]

    ex_checks = list(merged.get("checks") or [])
    im_checks = list(imported.get("checks") or [])
    ex_del = parse_rfc3339(str(merged.get("delayedAt") or ""))
    im_del = parse_rfc3339(str(imported.get("delayedAt") or ""))
    if len(im_checks) > len(ex_checks) or (
        len(im_checks) == len(ex_checks) and im_del is not None and (ex_del is None or im_del > ex_del)
    ):
        merged["checks"] = copy.deepcopy(im_checks)
        if imported.get("delayedAt"):
            merged["delayedAt"] = imported["delayedAt"]

    for score_key in ("ping0Score", "ping0Shared", "ippureScore", "scamScore"):
        if imported.get(score_key) is not None:
            merged[score_key] = imported[score_key]

    if any(
        imported.get(k)
        for k in (
            "scamResidential",
            "scamProxy",
            "scamVpn",
            "scamTor",
            "scamHosting",
            "scamBlacklist",
            "scamFlags",
        )
    ):
        merged["scamResidential"] = bool(imported.get("scamResidential"))
        merged["scamProxy"] = bool(imported.get("scamProxy"))
        merged["scamVpn"] = bool(imported.get("scamVpn"))
        merged["scamTor"] = bool(imported.get("scamTor"))
        merged["scamHosting"] = bool(imported.get("scamHosting"))
        merged["scamBlacklist"] = bool(imported.get("scamBlacklist"))
        merged["scamFlags"] = default_scam_flags(
            str(imported.get("scamFlags") or ""),
            residential=merged["scamResidential"],
            proxy=merged["scamProxy"],
            vpn=merged["scamVpn"],
            tor=merged["scamTor"],
            hosting=merged["scamHosting"],
            blacklist=merged["scamBlacklist"],
        )
    return merged


def import_family_json(
    store: StateStore,
    raw_bytes: bytes,
    *,
    mode: str = "",
) -> dict[str, Any]:
    if len(raw_bytes) > MAX_IMPORT_BYTES:
        raise ValueError("Import payload exceeds 4 MiB limit")
    trimmed = raw_bytes.strip()
    if not trimmed:
        raise ValueError("Import payload is empty")

    parsed = json.loads(trimmed.decode("utf-8"))
    if isinstance(parsed, list):
        records = parsed
        fmt = ""
        ver = 0
        payload_mode = ""
    elif isinstance(parsed, dict):
        fmt = str(parsed.get("format") or "")
        ver = int(parsed.get("version") or 0)
        payload_mode = str(parsed.get("mode") or "")
        records = parsed.get("records") or []
    else:
        raise ValueError("Import JSON must be an object or array")

    if fmt and fmt != HOSTED_FAMILY_FORMAT:
        raise ValueError(f"Unsupported export format: {fmt}")
    if ver and ver != HOSTED_FAMILY_VERSION:
        raise ValueError(f"Unsupported export version: {ver}")
    eff_mode = (mode or payload_mode or "merge").strip()
    if eff_mode not in ("merge", "skip_existing"):
        raise ValueError("mode must be 'merge' or 'skip_existing'")
    if not isinstance(records, list) or not records:
        raise ValueError("Import payload has no records")
    if len(records) > MAX_IMPORT_ROWS:
        raise ValueError(f"Import exceeds maximum {MAX_IMPORT_ROWS} records")

    state_snap = store.load()
    validated: list[tuple[str, dict[str, Any]]] = []
    for idx, rec in enumerate(records, start=1):
        if not isinstance(rec, dict):
            raise ValueError(f"Record #{idx} must be an object")
        aid, alias, net_name = _resolve_import_target_account(state_snap, rec)
        p = copy.deepcopy(rec.get("proxy") or {})
        if not isinstance(p, dict):
            raise ValueError(f"Record #{idx} missing proxy object")
        p["clientId"] = str(p.get("clientId") or "").strip()
        p["providerId"] = str(p.get("providerId") or "").strip()
        p["proxyId"] = str(p.get("proxyId") or "").strip()
        p["country"] = str(p.get("country") or "").strip().upper()
        p["httpsProxyUrl"] = str(p.get("httpsProxyUrl") or "").strip()

        if not p["clientId"]:
            raise ValueError(f"Record #{idx} missing proxy.clientId")
        if len(p["country"]) != 2 or not p["country"].isalpha():
            raise ValueError(f"Record #{idx} (clientId={p['clientId']}) invalid 2-letter country")
        validate_https_proxy_url(p["httpsProxyUrl"])

        for sk in ("ping0Score", "ippureScore", "scamScore"):
            if p.get(sk) is not None and not (0 <= int(p[sk]) <= 100):
                raise ValueError(f"Record #{idx} {sk} must be 0..100")
        if p.get("ping0Shared") is not None and not (0 <= int(p["ping0Shared"]) <= 100000):
            raise ValueError(f"Record #{idx} ping0Shared out of range")

        p["scamFlags"] = default_scam_flags(
            str(p.get("scamFlags") or ""),
            residential=bool(p.get("scamResidential")),
            proxy=bool(p.get("scamProxy")),
            vpn=bool(p.get("scamVpn")),
            tor=bool(p.get("scamTor")),
            hosting=bool(p.get("scamHosting")),
            blacklist=bool(p.get("scamBlacklist")),
        )
        if not p.get("createdAt"):
            p["createdAt"] = format_rfc3339()
        if not p.get("accountAlias") and alias:
            p["accountAlias"] = alias
        if not p.get("networkName") and net_name:
            p["networkName"] = net_name
        validated.append((aid, p))

    def _apply(cur: dict[str, Any]) -> dict[str, Any]:
        added = 0
        updated = 0
        skipped = 0
        for aid, item in validated:
            st = get_hosted_account_state(cur, aid)
            existing = find_hosted_proxy_in_state(st, item["clientId"])
            if existing is not None:
                if eff_mode == "skip_existing":
                    skipped += 1
                    continue
                merged = _merge_proxy_state(existing, item)
                if merged == existing:
                    skipped += 1
                    continue
                st = save_hosted_proxy_in_state(st, merged)
                set_hosted_account_state(cur, aid, st)
                updated += 1
            else:
                all_items = all_hosted_proxies(st)
                all_items.append(item)
                new_st: dict[str, Any] = {"proxy": all_items[0]}
                if len(all_items) > 1:
                    new_st["proxies"] = all_items[1:]
                if st.get("createTimes"):
                    new_st["createTimes"] = st["createTimes"]
                set_hosted_account_state(cur, aid, new_st)
                added += 1
        return {
            "ok": True,
            "mode": eff_mode,
            "total": len(validated),
            "added": added,
            "updated": updated,
            "skipped": skipped,
        }

    return store.update(_apply)
