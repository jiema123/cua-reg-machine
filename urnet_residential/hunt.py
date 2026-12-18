"""Residential proxy hunting, creation, 3+3 verification, cleanup, and keep logic."""

from __future__ import annotations

import datetime as dt
import time
from typing import Any, Callable
from urllib.parse import quote

from .api import (
    ERR_AUTH_INVALID,
    ERR_BANNED,
    ERR_RATE_LIMITED,
    UrnetAPIClient,
    UrnetAPIError,
    classify_error_kind,
)
from .proxy_client import DEFAULT_MIN_DOWNLOAD_BYTES, FetchFn, run_proxy_checks, validate_https_proxy_url
from .state import (
    ACCT_STATUS_BANNED,
    ACCT_STATUS_ERROR,
    ACCT_STATUS_EXPIRED,
    ACCT_STATUS_RATE_LIMITED,
    StateStore,
    all_hosted_proxies,
    find_account_index,
    find_hosted_proxy_in_state,
    format_rfc3339,
    get_hosted_account_state,
    mask_https_proxy_url,
    parse_rfc3339,
    redact_secrets,
    remove_hosted_proxy_from_state,
    resolve_account_from_state,
    save_hosted_proxy_in_state,
    set_hosted_account_state,
    summarize_hosted_proxy_checks,
    utc_now,
)


class RateLimitWaitError(Exception):
    def __init__(self, message: str, wait_until: dt.datetime) -> None:
        super().__init__(message)
        self.wait_until = wait_until


def validate_hunt_checks(
    checks: list[dict[str, Any]],
    *,
    expected_ip: str = "",
    expected_country: str = "",
    min_download_bytes: int = DEFAULT_MIN_DOWNLOAD_BYTES,
    max_latency_ms: int = 0,
) -> tuple[str, int, int, int, str]:
    if len(checks) != 3:
        return "", 0, 0, 0, f"Expected 3 checks, got {len(checks)}"
    first_ip = expected_ip
    total_lat = 0
    max_lat = 0
    min_dl = 0
    for idx, chk in enumerate(checks):
        err = str(chk.get("error") or "")
        if err:
            return first_ip, 0, 0, 0, f"Check #{idx + 1} failed: {err}"
        ip = str(chk.get("ip") or "")
        if not ip:
            return first_ip, 0, 0, 0, f"Check #{idx + 1} returned empty exit IP"
        if not first_ip:
            first_ip = ip
        elif ip != first_ip:
            return first_ip, 0, 0, 0, f"Exit IP changed ({first_ip} -> {ip})"
        cc = str(chk.get("countryCode") or "").upper()
        if expected_country and cc != expected_country.upper():
            return first_ip, 0, 0, 0, f"Country mismatch (expected {expected_country.upper()}, got {cc})"
        status = int(chk.get("httpsStatus") or 0)
        if status < 200 or status >= 400:
            return first_ip, 0, 0, 0, f"HTTPS check unexpected HTTP {status}"
        dl_bytes = int(chk.get("downloadBytes") or 0)
        if dl_bytes < min_download_bytes:
            return first_ip, 0, 0, 0, f"Download too small ({dl_bytes} < {min_download_bytes})"
        lat = int(chk.get("latencyMs") or 0)
        if max_latency_ms > 0 and lat > max_latency_ms:
            return first_ip, 0, 0, 0, f"Latency exceeded ({lat} ms > {max_latency_ms} ms)"
        total_lat += lat
        max_lat = max(max_lat, lat)
        min_dl = dl_bytes if min_dl == 0 else min(min_dl, dl_bytes)
    return first_ip, total_lat // len(checks), max_lat, min_dl, ""


def default_scam_flags(
    flags: str = "",
    *,
    residential: bool = False,
    proxy: bool = False,
    vpn: bool = False,
    tor: bool = False,
    hosting: bool = False,
    blacklist: bool = False,
) -> str:
    if (flags or "").strip():
        return flags.strip()
    parts: list[str] = []
    if residential:
        parts.append("residential")
    if proxy:
        parts.append("proxy")
    if vpn:
        parts.append("vpn")
    if tor:
        parts.append("tor")
    if hosting:
        parts.append("hosting")
    if blacklist:
        parts.append("blacklist")
    return ",".join(parts)


def redact_proxy_record(
    proxy: dict[str, Any],
    *,
    acct_id: str = "",
    acct_alias: str = "",
    show_secret: bool = False,
) -> dict[str, Any]:
    stats = summarize_hosted_proxy_checks(proxy)
    ip = stats["exitIp"]
    out: dict[str, Any] = {
        "accountId": acct_id,
        "accountAlias": acct_alias or str(proxy.get("accountAlias") or ""),
        "networkName": str(proxy.get("networkName") or ""),
        "owned": bool(proxy.get("owned")),
        "kept": bool(proxy.get("kept")),
        "providerId": str(proxy.get("providerId") or ""),
        "proxyId": str(proxy.get("proxyId") or ""),
        "clientId": str(proxy.get("clientId") or ""),
        "country": str(proxy.get("country") or ""),
        "hasHttpsUrl": bool(proxy.get("httpsProxyUrl")),
        "maskedHttpsUrl": mask_https_proxy_url(str(proxy.get("httpsProxyUrl") or "")),
        "createdAt": str(proxy.get("createdAt") or ""),
        "checksCount": len(proxy.get("checks") or []),
        **stats,
    }
    if proxy.get("delayedAt"):
        out["delayedAt"] = str(proxy["delayedAt"])
    if ip:
        out["ping0Url"] = f"https://ping0.cc/ip/{quote(ip, safe='')}"
        out["ippureUrl"] = f"https://ippure.com/?ip={quote(ip, safe='')}"
        out["scamalyticsUrl"] = f"https://scamalytics.com/ip/{quote(ip, safe='')}"
    for key in (
        "ping0Score",
        "ping0Shared",
        "ippureScore",
        "scamScore",
        "scamFlags",
        "scamResidential",
        "scamProxy",
        "scamVpn",
        "scamTor",
        "scamHosting",
        "scamBlacklist",
    ):
        if key in proxy and proxy[key] is not None:
            out[key] = proxy[key]
    if show_secret and proxy.get("httpsProxyUrl"):
        out["httpsProxyUrl"] = str(proxy["httpsProxyUrl"])
    return out


def _recent_create_times(create_times: list[str], window_sec: float, now: dt.datetime) -> list[dt.datetime]:
    cutoff = now - dt.timedelta(seconds=window_sec)
    recent: list[dt.datetime] = []
    for raw in create_times:
        parsed = parse_rfc3339(raw)
        if parsed and parsed > cutoff:
            recent.append(parsed)
    recent.sort()
    return recent


def create_hosted_proxy(
    store: StateStore,
    api: UrnetAPIClient,
    *,
    account: str = "",
    provider_id: str,
    country: str,
    min_download_bytes: int = DEFAULT_MIN_DOWNLOAD_BYTES,
    rate_limit_window_sec: float = 60.0,
) -> tuple[str, str, dict[str, Any]]:
    pid = (provider_id or "").strip()
    cc = (country or "").strip().upper()
    if not pid or len(cc) != 2 or not cc.isalpha():
        raise ValueError("provider_id and 2-letter country code are required")

    acct_id, alias, tok, acct_rec = store.get_account_token(account)
    existing = api.remote_proxies(tok)

    def _prepare(state: dict[str, Any]) -> None:
        st = get_hosted_account_state(state, acct_id)
        local = st.get("proxy")
        if isinstance(local, dict) and local.get("owned") and local.get("clientId"):
            still_remote = any(c.get("client_id") == local["clientId"] for c in existing)
            if still_remote:
                raise RuntimeError("Account already has an unkept test proxy; keep or remove it first")
            if not local.get("kept"):
                st, _ = remove_hosted_proxy_from_state(st, str(local["clientId"]))
                set_hosted_account_state(state, acct_id, st)
        if existing:
            raise RuntimeError("Account already has a hosted proxy; aborting to protect existing proxy")

        now = utc_now()
        recent = _recent_create_times(st.get("createTimes") or [], rate_limit_window_sec, now)
        if len(recent) >= 5:
            wait_until = recent[0] + dt.timedelta(seconds=rate_limit_window_sec)
            raise RateLimitWaitError("Reached 5 hosted-proxy creations per minute; waiting for window", wait_until)
        recent.append(now)
        st["createTimes"] = [format_rfc3339(t) for t in recent]
        set_hosted_account_state(state, acct_id, st)

    store.update(_prepare)

    res = api.create_hosted_proxy(tok, pid)
    validate_https_proxy_url(res["https_proxy_url"])
    proxy_state: dict[str, Any] = {
        "owned": True,
        "kept": False,
        "accountAlias": alias,
        "networkName": str(acct_rec.get("networkName") or ""),
        "providerId": pid,
        "proxyId": res["proxy_id"],
        "clientId": res["client_id"],
        "country": cc,
        "httpsProxyUrl": res["https_proxy_url"],
        "createdAt": format_rfc3339(),
    }
    if min_download_bytes > 0 and min_download_bytes != DEFAULT_MIN_DOWNLOAD_BYTES:
        proxy_state["minDownloadBytes"] = int(min_download_bytes)

    def _save(state: dict[str, Any]) -> None:
        st = get_hosted_account_state(state, acct_id)
        st = save_hosted_proxy_in_state(st, proxy_state)
        set_hosted_account_state(state, acct_id, st)

    store.update(_save)
    return acct_id, alias, proxy_state


def test_hosted_proxy(
    store: StateStore,
    *,
    account: str = "",
    client_id: str = "",
    phase: str = "initial",
    min_download_bytes: int = 0,
    retest_interval_sec: float = 180.0,
    check_pause_sec: float = 1.0,
    my_ip_url: str | None = None,
    https_check_url: str | None = None,
    download_url: str | None = None,
    ca_file: str | None = None,
    insecure_proxy: bool = False,
    insecure_target: bool = False,
    fetch_fn: FetchFn | None = None,
) -> tuple[str, dict[str, Any], list[dict[str, Any]]]:
    if phase not in ("initial", "delayed"):
        raise ValueError("phase must be 'initial' or 'delayed'")

    state = store.load()
    acct_id, _, _ = resolve_account_from_state(state, account)
    st = get_hosted_account_state(state, acct_id)
    proxy = find_hosted_proxy_in_state(st, client_id)
    if not proxy or not proxy.get("clientId") or not proxy.get("httpsProxyUrl"):
        raise RuntimeError("No matching hosted proxy found in local state")

    existing_checks = list(proxy.get("checks") or [])
    if phase == "initial" and len(existing_checks) != 0:
        raise RuntimeError("Initial check already completed; run delayed check next")
    if phase == "delayed":
        if len(existing_checks) != 3:
            raise RuntimeError("Delayed check requires 3 completed initial checks first")
        last_at = parse_rfc3339(str(existing_checks[-1].get("at") or ""))
        if last_at and retest_interval_sec > 0:
            elapsed = (utc_now() - last_at).total_seconds()
            if elapsed < retest_interval_sec:
                remain = int(retest_interval_sec - elapsed)
                raise RuntimeError(f"Delayed check must wait {int(retest_interval_sec)}s after initial check ({remain}s remaining)")

    req_dl = min_download_bytes if min_download_bytes > 0 else int(proxy.get("minDownloadBytes") or DEFAULT_MIN_DOWNLOAD_BYTES)
    new_checks = run_proxy_checks(
        str(proxy["httpsProxyUrl"]),
        min_download_bytes=req_dl,
        check_pause_sec=check_pause_sec,
        my_ip_url=my_ip_url,
        https_check_url=https_check_url,
        download_url=download_url,
        ca_file=ca_file,
        insecure_proxy=insecure_proxy,
        insecure_target=insecure_target,
        fetch_fn=fetch_fn,
    )

    def _save(cur_state: dict[str, Any]) -> dict[str, Any]:
        cur_st = get_hosted_account_state(cur_state, acct_id)
        cur_proxy = find_hosted_proxy_in_state(cur_st, str(proxy["clientId"]))
        if not cur_proxy:
            raise RuntimeError("Proxy disappeared during test")
        cur_proxy["checks"] = list(cur_proxy.get("checks") or []) + new_checks
        if phase == "delayed":
            cur_proxy["delayedAt"] = format_rfc3339()
        cur_st = save_hosted_proxy_in_state(cur_st, cur_proxy)
        set_hosted_account_state(cur_state, acct_id, cur_st)
        return cur_proxy

    updated_proxy = store.update(_save)
    return acct_id, updated_proxy, new_checks


def remove_hosted_proxy(
    store: StateStore,
    api: UrnetAPIClient,
    *,
    account: str = "",
    client_id: str = "",
    local_only: bool = False,
    force_remote: bool = False,
) -> tuple[str, str]:
    state = store.load()
    acct_id, _, _ = resolve_account_from_state(state, account)
    st = get_hosted_account_state(state, acct_id)
    local = find_hosted_proxy_in_state(st, client_id)

    if local_only:
        if not local or not local.get("clientId"):
            raise RuntimeError("No local hosted proxy record to remove")
        if local.get("owned") and not local.get("kept"):
            raise RuntimeError("Unkept self-created proxy must try remote release first (omit --local-only)")
        target_cid = str(local["clientId"])

        def _rm_local(cur: dict[str, Any]) -> None:
            cur_st = get_hosted_account_state(cur, acct_id)
            cur_st, _ = remove_hosted_proxy_from_state(cur_st, target_cid)
            set_hosted_account_state(cur, acct_id, cur_st)

        store.update(_rm_local)
        return acct_id, target_cid

    target_cid = (client_id or "").strip()
    if local and local.get("clientId"):
        if not local.get("owned") and not force_remote:
            raise RuntimeError("Proxy is not owned by this tool; pass --force-remote to delete remotely")
        if local.get("kept") and not force_remote:
            raise RuntimeError("Proxy is marked kept; pass --force-remote to delete remotely or --local-only")
        target_cid = str(local["clientId"])
    elif not force_remote or not target_cid:
        raise RuntimeError("No removable proxy found locally (provide --client-id and --force-remote for remote-only)")

    _, _, tok, _ = store.get_account_token(acct_id)
    still_remote = True
    try:
        proxies = api.remote_proxies(tok)
        still_remote = any(c.get("client_id") == target_cid for c in proxies)
    except Exception:  # noqa: BLE001
        still_remote = True

    if still_remote:
        try:
            api.remove_client(tok, target_cid)
        except UrnetAPIError as exc:
            msg_l = str(exc).lower()
            if exc.status_code != 404 and "does not exist" not in msg_l and "not found" not in msg_l:
                raise

    if local:
        def _rm_done(cur: dict[str, Any]) -> None:
            cur_st = get_hosted_account_state(cur, acct_id)
            cur_st, _ = remove_hosted_proxy_from_state(cur_st, target_cid)
            set_hosted_account_state(cur, acct_id, cur_st)

        store.update(_rm_done)
    return acct_id, target_cid


def record_reputation(
    store: StateStore,
    *,
    account: str = "",
    client_id: str = "",
    ping0: int | None = None,
    shared: int | None = None,
    ippure: int | None = None,
    scam: int | None = None,
    flags: str = "",
    residential: bool = False,
    proxy: bool = False,
    vpn: bool = False,
    tor: bool = False,
    hosting: bool = False,
    blacklist: bool = False,
) -> tuple[str, dict[str, Any]]:
    if ping0 is not None and not (0 <= ping0 <= 100):
        raise ValueError("ping0 score must be between 0 and 100")
    if ippure is not None and not (0 <= ippure <= 100):
        raise ValueError("ippure score must be between 0 and 100")
    if scam is not None and not (0 <= scam <= 100):
        raise ValueError("scamalytics score must be between 0 and 100")
    if shared is not None and not (0 <= shared <= 100000):
        raise ValueError("ping0 shared count must be between 0 and 100000")

    acct_id, _, _ = resolve_account_from_state(store.load(), account)

    def _apply(state: dict[str, Any]) -> dict[str, Any]:
        st = get_hosted_account_state(state, acct_id)
        item = find_hosted_proxy_in_state(st, client_id)
        if not item or not item.get("clientId"):
            raise RuntimeError("No matching hosted proxy found")
        if ping0 is not None:
            item["ping0Score"] = ping0
        if shared is not None:
            item["ping0Shared"] = shared
        if ippure is not None:
            item["ippureScore"] = ippure
        if scam is not None:
            item["scamScore"] = scam
        item["scamResidential"] = residential
        item["scamProxy"] = proxy
        item["scamVpn"] = vpn
        item["scamTor"] = tor
        item["scamHosting"] = hosting
        item["scamBlacklist"] = blacklist
        item["scamFlags"] = default_scam_flags(
            flags,
            residential=residential,
            proxy=proxy,
            vpn=vpn,
            tor=tor,
            hosting=hosting,
            blacklist=blacklist,
        )
        st = save_hosted_proxy_in_state(st, item)
        set_hosted_account_state(state, acct_id, st)
        return item

    return acct_id, store.update(_apply)


def keep_hosted_proxy(
    store: StateStore,
    *,
    account: str = "",
    client_id: str = "",
    force: bool = False,
    max_latency_ms: int = 0,
) -> tuple[str, dict[str, Any]]:
    acct_id, _, _ = resolve_account_from_state(store.load(), account)

    def _apply(state: dict[str, Any]) -> dict[str, Any]:
        st = get_hosted_account_state(state, acct_id)
        p = find_hosted_proxy_in_state(st, client_id)
        if not p or not p.get("owned") or not p.get("clientId"):
            raise RuntimeError("No self-created hosted proxy found to keep")
        checks = list(p.get("checks") or [])
        if len(checks) != 6:
            raise RuntimeError("Must complete both 3 initial checks and 3 delayed checks (6 total)")
        req_dl = int(p.get("minDownloadBytes") or DEFAULT_MIN_DOWNLOAD_BYTES)
        first_ip, _, _, _, err1 = validate_hunt_checks(
            checks[:3],
            expected_country=str(p.get("country") or ""),
            min_download_bytes=req_dl,
            max_latency_ms=max_latency_ms,
        )
        if err1:
            raise RuntimeError(f"Initial checks did not pass: {err1}")
        _, _, _, _, err2 = validate_hunt_checks(
            checks[3:],
            expected_ip=first_ip,
            expected_country=str(p.get("country") or ""),
            min_download_bytes=req_dl,
            max_latency_ms=max_latency_ms,
        )
        if err2:
            raise RuntimeError(f"Delayed checks did not pass: {err2}")

        if not force:
            p0 = p.get("ping0Score")
            sh = p.get("ping0Shared")
            ip_score = p.get("ippureScore")
            sc = p.get("scamScore")
            fl = default_scam_flags(
                str(p.get("scamFlags") or ""),
                residential=bool(p.get("scamResidential")),
                proxy=bool(p.get("scamProxy")),
                vpn=bool(p.get("scamVpn")),
                tor=bool(p.get("scamTor")),
                hosting=bool(p.get("scamHosting")),
                blacklist=bool(p.get("scamBlacklist")),
            )
            has_ping0 = p0 is not None and sh is not None
            has_ippure = ip_score is not None
            if (not has_ping0 and not has_ippure) or sc is None or not fl:
                raise RuntimeError("Reputation scores/flags not recorded yet (use 'reputation' or pass --force)")
            if (p0 is not None and int(p0) > 10) or (ip_score is not None and int(ip_score) > 10) or int(sc) > 10:
                raise RuntimeError("Ping0/IPPure/Scamalytics score exceeds <= 10 threshold (use --force to override)")
            if sh is not None and int(sh) > 10:
                raise RuntimeError("Ping0 shared count exceeds <= 10 threshold (use --force to override)")
            if (
                not p.get("scamResidential")
                or p.get("scamProxy")
                or p.get("scamVpn")
                or p.get("scamTor")
                or p.get("scamHosting")
                or p.get("scamBlacklist")
            ):
                raise RuntimeError("Reputation flags require residential=true and no proxy/vpn/tor/hosting/blacklist")

        p["kept"] = True
        st = save_hosted_proxy_in_state(st, p)
        set_hosted_account_state(state, acct_id, st)
        return p

    return acct_id, store.update(_apply)


def _eligible_accounts(
    store: StateStore,
    *,
    account: str = "",
    multi_account: bool = False,
) -> list[tuple[str, str, int, bool]]:
    state = store.load()
    accounts = state.get("accounts") or []
    active_id = str(state.get("activeAccountId") or "")
    if not multi_account:
        acct_id, alias, _, _ = store.get_account_token(account)
        return [(acct_id, alias, 0, True)]

    if not accounts:
        raise RuntimeError("No accounts in pool; please login first")
    now = utc_now()
    cands: list[tuple[str, str, int, bool]] = []
    for acct in accounts:
        if not acct.get("enabled", True):
            continue
        status = str(acct.get("status") or "")
        if status in (ACCT_STATUS_BANNED, ACCT_STATUS_EXPIRED, ACCT_STATUS_ERROR, ACCT_STATUS_RATE_LIMITED):
            continue
        cd = parse_rfc3339(str(acct.get("cooldownUntil") or ""))
        if cd and now < cd:
            continue
        try:
            aid, alias, _, _ = store.get_account_token(str(acct.get("id") or ""))
        except Exception:  # noqa: BLE001
            continue
        cands.append((aid, alias, int(acct.get("priority") or 1), aid == active_id))

    cands.sort(key=lambda item: (item[2], not item[3], item[0]))
    if not cands:
        raise RuntimeError("No enabled healthy accounts available in pool")
    return cands


def _pick_free_account(
    store: StateStore,
    api: UrnetAPIClient,
    *,
    account: str,
    multi_account: bool,
    preferred_id: str,
    blocked: dict[str, str],
    rate_limited_until: dict[str, dt.datetime],
    skipped: list[str],
    rate_limit_window_sec: float,
) -> tuple[str, str, str, dt.datetime | None]:
    cands = _eligible_accounts(store, account=account, multi_account=multi_account)
    if preferred_id:
        for idx, c in enumerate(cands):
            if c[0] == preferred_id and idx > 0:
                cands = [c] + cands[:idx] + cands[idx + 1 :]
                break

    state = store.load()
    now = utc_now()
    earliest_wait: dt.datetime | None = None
    non_blocked = 0

    def _skip(aid: str, alias: str, reason: str) -> None:
        blocked[aid] = reason
        entry = f"{alias} ({aid}): {reason}"
        if entry not in skipped:
            skipped.append(entry)

    for aid, alias, _, _ in cands:
        if aid in blocked:
            continue
        st = get_hosted_account_state(state, aid)
        recent = _recent_create_times(st.get("createTimes") or [], rate_limit_window_sec, now)
        if len(recent) >= 5:
            until = recent[0] + dt.timedelta(seconds=rate_limit_window_sec)
            if aid not in rate_limited_until or until > rate_limited_until[aid]:
                rate_limited_until[aid] = until
        if aid in rate_limited_until and now < rate_limited_until[aid]:
            non_blocked += 1
            if earliest_wait is None or rate_limited_until[aid] < earliest_wait:
                earliest_wait = rate_limited_until[aid]
            continue

        try:
            _, _, tok, _ = store.get_account_token(aid)
        except Exception as exc:  # noqa: BLE001
            if not multi_account:
                raise
            _skip(aid, alias, str(exc))
            continue

        try:
            existing = api.remote_proxies(tok)
        except Exception as exc:  # noqa: BLE001
            kind = classify_error_kind(exc)
            if kind == ERR_RATE_LIMITED:
                until = now + dt.timedelta(seconds=rate_limit_window_sec)
                rate_limited_until[aid] = until
                non_blocked += 1
                if earliest_wait is None or until < earliest_wait:
                    earliest_wait = until
                continue
            if not multi_account:
                raise
            _skip(aid, alias, redact_secrets(str(exc)))
            continue

        local = st.get("proxy")
        if isinstance(local, dict) and local.get("owned") and local.get("clientId"):
            still_remote = any(c.get("client_id") == local["clientId"] for c in existing)
            if not still_remote and not local.get("kept"):
                def _clean_stale(cur: dict[str, Any]) -> None:
                    cur_st = get_hosted_account_state(cur, aid)
                    cur_st, _ = remove_hosted_proxy_from_state(cur_st, str(local["clientId"]))
                    set_hosted_account_state(cur, aid, cur_st)

                store.update(_clean_stale)
                state = store.load()
                st = get_hosted_account_state(state, aid)

        if existing or any(p.get("kept") for p in all_hosted_proxies(st)):
            msg = "Account already has an active hosted proxy"
            if not multi_account:
                raise RuntimeError(f"{msg}; aborting to protect existing proxy")
            _skip(aid, alias, msg)
            continue

        return aid, alias, tok, None

    if earliest_wait is not None and non_blocked > 0:
        return "", "", "", earliest_wait
    raise RuntimeError("No free healthy account available (all candidate accounts already have hosted proxies or failed)")


def hunt_residential(
    store: StateStore,
    api: UrnetAPIClient,
    *,
    country: str,
    account: str = "",
    multi_account: bool = False,
    min_speed_kbps: float = 0.0,
    max_latency_ms: int = 0,
    min_download_bytes: int = DEFAULT_MIN_DOWNLOAD_BYTES,
    max_candidates: int = 20,
    excluded: list[str] | None = None,
    retest_interval_sec: float = 180.0,
    check_pause_sec: float = 1.0,
    rate_limit_window_sec: float = 60.0,
    auto_keep: bool = False,
    show_secret: bool = False,
    my_ip_url: str | None = None,
    https_check_url: str | None = None,
    download_url: str | None = None,
    ca_file: str | None = None,
    insecure_proxy: bool = False,
    insecure_target: bool = False,
    fetch_fn: FetchFn | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    log_fn: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    cc = (country or "").strip().upper()
    if len(cc) != 2 or not cc.isalpha():
        raise ValueError("country must be a 2-letter ISO code (e.g. US, JP)")
    if max_candidates <= 0:
        max_candidates = 20
    max_candidates = min(50, max_candidates)
    if min_download_bytes <= 0:
        min_download_bytes = DEFAULT_MIN_DOWNLOAD_BYTES

    def _log(msg: str) -> None:
        if log_fn:
            log_fn(redact_secrets(msg))

    pool: list[dict[str, Any]] = []
    excluded_list: list[str] = []
    excluded_set: set[str] = set()
    for eid in excluded or []:
        s = (eid or "").strip()
        if s and s not in excluded_set:
            excluded_set.add(s)
            excluded_list.append(s)

    blocked: dict[str, str] = {}
    rate_limited_until: dict[str, dt.datetime] = {}
    skipped_accounts: list[str] = []
    rejections: list[dict[str, Any]] = []
    preferred_acct = account
    tried = 0
    consec_rate_waits = 0
    consec_search_fails = 0

    while tried < max_candidates:
        aid, alias, tok, wait_until = _pick_free_account(
            store,
            api,
            account=account,
            multi_account=multi_account,
            preferred_id=preferred_acct,
            blocked=blocked,
            rate_limited_until=rate_limited_until,
            skipped=skipped_accounts,
            rate_limit_window_sec=rate_limit_window_sec,
        )
        if wait_until is not None:
            consec_rate_waits += 1
            if consec_rate_waits > 6:
                raise RuntimeError("Exceeded maximum consecutive rate-limit waits")
            delay = max(0.05, (wait_until - utc_now()).total_seconds())
            _log(f"Rate limit active; sleeping {delay:.1f}s...")
            sleep_fn(delay)
            continue

        preferred_acct = aid
        if not pool:
            _log(f"Searching {cc} providers (excluded={len(excluded_list)}, min_speed_kbps={min_speed_kbps})...")
            try:
                providers, _, _, _ = api.find_providers(
                    tok,
                    cc,
                    count=10,
                    excluded=excluded_list,
                    min_speed_kbps=min_speed_kbps,
                )
                consec_search_fails = 0
            except Exception as exc:  # noqa: BLE001
                kind = classify_error_kind(exc)
                if kind == ERR_RATE_LIMITED:
                    rate_limited_until[aid] = utc_now() + dt.timedelta(seconds=rate_limit_window_sec)
                    preferred_acct = ""
                    continue
                if multi_account and kind in (ERR_AUTH_INVALID, ERR_BANNED):
                    blocked[aid] = redact_secrets(str(exc))
                    skipped_accounts.append(f"{alias} ({aid}): {blocked[aid]}")
                    preferred_acct = ""
                    continue
                if "No available provider location" in str(exc) or (not multi_account and kind in (ERR_AUTH_INVALID, ERR_BANNED)):
                    raise
                consec_search_fails += 1
                if consec_search_fails >= 3:
                    raise RuntimeError(f"Failed searching providers: {redact_secrets(str(exc))}") from exc
                sleep_fn(1.0)
                continue

            for p in providers:
                cid = str(p.get("client_id") or "")
                if cid and cid not in excluded_set:
                    pool.append(p)
            if not pool:
                raise RuntimeError(f"No matching providers left for {cc} (excluded={len(excluded_list)})")

        prov = pool.pop(0)
        pid = str(prov["client_id"])
        if pid in excluded_set:
            continue

        _log(f"Creating proxy with account {alias} using provider {pid}...")
        try:
            _, _, proxy_rec = create_hosted_proxy(
                store,
                api,
                account=aid,
                provider_id=pid,
                country=cc,
                min_download_bytes=min_download_bytes,
                rate_limit_window_sec=rate_limit_window_sec,
            )
        except RateLimitWaitError as rle:
            pool.insert(0, prov)
            rate_limited_until[aid] = rle.wait_until
            preferred_acct = ""
            continue
        except Exception as exc:  # noqa: BLE001
            kind = classify_error_kind(exc)
            if kind == ERR_RATE_LIMITED:
                pool.insert(0, prov)
                rate_limited_until[aid] = utc_now() + dt.timedelta(seconds=rate_limit_window_sec)
                preferred_acct = ""
                continue
            if kind in (ERR_AUTH_INVALID, ERR_BANNED) or "already has" in str(exc):
                if multi_account:
                    pool.insert(0, prov)
                    blocked[aid] = redact_secrets(str(exc))
                    skipped_accounts.append(f"{alias} ({aid}): {blocked[aid]}")
                    preferred_acct = ""
                    continue
                raise
            tried += 1
            excluded_set.add(pid)
            excluded_list.append(pid)
            rejections.append(
                {
                    "clientId": pid,
                    "accountId": aid,
                    "accountAlias": alias,
                    "phase": "creating_proxy",
                    "reason": redact_secrets(str(exc)),
                    "at": format_rfc3339(),
                }
            )
            continue

        consec_rate_waits = 0
        tried += 1
        created_cid = str(proxy_rec["clientId"])

        def _reject(phase_name: str, reason: str, ip: str = "", got_cc: str = "", avg_lat: int = 0) -> None:
            _log(f"Rejecting {created_cid} ({phase_name}: {reason}); releasing...")
            try:
                remove_hosted_proxy(store, api, account=aid, client_id=created_cid)
            except Exception as rm_exc:  # noqa: BLE001
                if not multi_account:
                    raise RuntimeError(f"Failed cleaning up rejected proxy {created_cid}: {redact_secrets(str(rm_exc))}") from rm_exc
                blocked[aid] = f"cleanup failed: {redact_secrets(str(rm_exc))}"
            excluded_set.add(pid)
            excluded_list.append(pid)
            rejections.append(
                {
                    "clientId": created_cid,
                    "providerId": pid,
                    "accountId": aid,
                    "accountAlias": alias,
                    "phase": phase_name,
                    "reason": redact_secrets(reason),
                    "ip": ip,
                    "countryCode": got_cc,
                    "avgLatencyMs": avg_lat,
                    "at": format_rfc3339(),
                }
            )

        _log(f"Running initial 3 checks for {created_cid}...")
        try:
            _, _, init_checks = test_hosted_proxy(
                store,
                account=aid,
                client_id=created_cid,
                phase="initial",
                min_download_bytes=min_download_bytes,
                retest_interval_sec=retest_interval_sec,
                check_pause_sec=check_pause_sec,
                my_ip_url=my_ip_url,
                https_check_url=https_check_url,
                download_url=download_url,
                ca_file=ca_file,
                insecure_proxy=insecure_proxy,
                insecure_target=insecure_target,
                fetch_fn=fetch_fn,
            )
        except Exception as exc:  # noqa: BLE001
            _reject("initial", str(exc))
            continue

        first_ip, avg_lat, _, _, fail_reason = validate_hunt_checks(
            init_checks,
            expected_country=cc,
            min_download_bytes=min_download_bytes,
            max_latency_ms=max_latency_ms,
        )
        if fail_reason:
            got_cc = str(init_checks[0].get("countryCode") or "") if init_checks else ""
            _reject("initial", fail_reason, ip=first_ip, got_cc=got_cc, avg_lat=avg_lat)
            continue

        if retest_interval_sec > 0:
            _log(f"Initial checks passed (IP {first_ip}, avg {avg_lat} ms); waiting {retest_interval_sec:.0f}s for delayed retest...")
            sleep_fn(retest_interval_sec)

        _log(f"Running delayed 3 checks for {created_cid}...")
        try:
            _, _, delayed_checks = test_hosted_proxy(
                store,
                account=aid,
                client_id=created_cid,
                phase="delayed",
                min_download_bytes=min_download_bytes,
                retest_interval_sec=0.0 if retest_interval_sec <= 0 else retest_interval_sec - 0.5,
                check_pause_sec=check_pause_sec,
                my_ip_url=my_ip_url,
                https_check_url=https_check_url,
                download_url=download_url,
                ca_file=ca_file,
                insecure_proxy=insecure_proxy,
                insecure_target=insecure_target,
                fetch_fn=fetch_fn,
            )
        except Exception as exc:  # noqa: BLE001
            _reject("delayed", str(exc), ip=first_ip, got_cc=cc, avg_lat=avg_lat)
            continue

        _, d_avg_lat, _, _, d_fail_reason = validate_hunt_checks(
            delayed_checks,
            expected_ip=first_ip,
            expected_country=cc,
            min_download_bytes=min_download_bytes,
            max_latency_ms=max_latency_ms,
        )
        if d_fail_reason:
            got_cc = str(delayed_checks[0].get("countryCode") or "") if delayed_checks else ""
            _reject("delayed", d_fail_reason, ip=first_ip, got_cc=got_cc, avg_lat=d_avg_lat)
            continue

        if auto_keep:
            _, final_proxy = keep_hosted_proxy(
                store,
                account=aid,
                client_id=created_cid,
                force=True,
                max_latency_ms=max_latency_ms,
            )
            status_label = "kept"
        else:
            st_cur = get_hosted_account_state(store.load(), aid)
            final_proxy = find_hosted_proxy_in_state(st_cur, created_cid) or proxy_rec
            status_label = "awaiting_review"

        cand_rec = redact_proxy_record(
            final_proxy, acct_id=aid, acct_alias=alias, show_secret=show_secret
        )
        if status_label == "awaiting_review":
            _log(
                f"Awaiting review (IP {first_ip}): Ping0={cand_rec.get('ping0Url', '')} "
                f"IPPure={cand_rec.get('ippureUrl', '')} Scamalytics={cand_rec.get('scamalyticsUrl', '')}"
            )
        return {
            "ok": True,
            "status": status_label,
            "triedCount": tried,
            "rejectedCount": len(rejections),
            "skippedAccounts": skipped_accounts,
            "rejections": rejections,
            "candidate": cand_rec,
        }

    raise RuntimeError(f"Reached max candidates ({max_candidates}) without finding a passing residential proxy")
