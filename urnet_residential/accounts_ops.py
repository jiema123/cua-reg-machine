"""Account pool management and credential refresh operations."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .api import (
    ERR_AUTH_INVALID,
    ERR_BANNED,
    ERR_RATE_LIMITED,
    ERR_TRANSIENT_NETWORK,
    UrnetAPIClient,
    UrnetAPIError,
    classify_error_kind,
)
from .state import (
    ACCT_STATUS_BANNED,
    ACCT_STATUS_ERROR,
    ACCT_STATUS_EXPIRED,
    ACCT_STATUS_RATE_LIMITED,
    StateStore,
    all_hosted_proxies,
    build_account_summary,
    decode_jwt,
    extract_jwt,
    find_account_index,
    format_rfc3339,
    get_hosted_account_state,
    read_by_jwt,
    redact_secrets,
    token_health_status,
    write_by_jwt,
)


def login_account(
    store: StateStore,
    api: UrnetAPIClient,
    *,
    user: str = "",
    password: str = "",
    remember_password: bool = False,
    auth_code: str = "",
    jwt_text: str = "",
    import_file: str = "",
    alias: str = "",
    priority: int = 0,
    activate: bool = True,
    show_secret: bool = False,
) -> dict[str, Any]:
    if import_file:
        raw = Path(import_file).read_text(encoding="utf-8")
        tok = extract_jwt(raw)
        if not tok:
            raise ValueError(f"No valid JWT found in {import_file}")
        source = "import"
    elif jwt_text:
        tok = extract_jwt(jwt_text)
        if not tok:
            raise ValueError("No valid JWT found in provided token")
        source = "import"
    elif auth_code:
        tok = api.login_with_auth_code(auth_code)
        source = "auth_code"
    elif user and password:
        tok, _ = api.login_with_password(user.strip(), password)
        source = "password"
    else:
        raise ValueError("Provide (--user + --password), --code, --jwt, or --import-file")

    resolved_ua = user.strip()
    if source != "password" and not resolved_ua:
        try:
            resolved_ua = api.fetch_network_user_email(tok)
        except Exception:  # noqa: BLE001
            resolved_ua = ""

    acct = store.upsert_account(
        jwt=tok,
        source=source,
        user_auth=resolved_ua,
        password=password if (source == "password" and remember_password) else "",
        remember_password=remember_password,
        alias=alias,
        priority=priority,
        enabled=True,
        activate=activate,
    )
    active_id = str(store.load().get("activeAccountId") or "")
    return build_account_summary(acct, active_id, show_secret=show_secret)


def list_accounts(store: StateStore, *, show_secret: bool = False) -> dict[str, Any]:
    state = store.load()
    active_id = str(state.get("activeAccountId") or "")
    accts = sorted(
        state.get("accounts") or [],
        key=lambda a: (int(a.get("priority") or 1), str(a.get("id") or "")),
    )
    items = []
    for acct in accts:
        item = build_account_summary(acct, active_id, show_secret=show_secret)
        proxies = all_hosted_proxies(get_hosted_account_state(state, str(acct.get("id") or "")))
        item["hostedCount"] = len(proxies)
        item["keptCount"] = sum(1 for p in proxies if p.get("kept"))
        items.append(item)
    return {"activeAccountId": active_id, "total": len(items), "accounts": items}


def set_active_account(store: StateStore, target: str, *, show_secret: bool = False) -> dict[str, Any]:
    def _apply(state: dict[str, Any]) -> dict[str, Any]:
        accts = state.get("accounts") or []
        idx = find_account_index(accts, target)
        if idx < 0:
            raise KeyError(f"Account not found: {target}")
        state["activeAccountId"] = accts[idx]["id"]
        return build_account_summary(accts[idx], str(accts[idx]["id"]), show_secret=show_secret)

    return store.update(_apply)


def set_account_enabled(store: StateStore, target: str, enabled: bool, *, show_secret: bool = False) -> dict[str, Any]:
    def _apply(state: dict[str, Any]) -> dict[str, Any]:
        accts = state.get("accounts") or []
        idx = find_account_index(accts, target)
        if idx < 0:
            raise KeyError(f"Account not found: {target}")
        accts[idx]["enabled"] = bool(enabled)
        accts[idx]["updatedAt"] = format_rfc3339()
        return build_account_summary(accts[idx], str(state.get("activeAccountId") or ""), show_secret=show_secret)

    return store.update(_apply)


def remove_account(store: StateStore, target: str) -> dict[str, Any]:
    def _apply(state: dict[str, Any]) -> dict[str, Any]:
        accts = state.get("accounts") or []
        idx = find_account_index(accts, target)
        if idx < 0:
            raise KeyError(f"Account not found: {target}")
        removed = accts.pop(idx)
        aid = str(removed.get("id") or "")
        auth_path = Path(str(removed.get("authStatePath") or ""))
        if auth_path.exists():
            try:
                auth_path.unlink()
            except OSError:
                pass
        (state.get("hostedByAccount") or {}).pop(aid, None)
        if state.get("activeAccountId") == aid:
            state["activeAccountId"] = str(accts[0]["id"]) if accts else ""
        return {"ok": True, "removedId": aid, "removedAlias": str(removed.get("alias") or "")}

    return store.update(_apply)


def refresh_account(
    store: StateStore,
    api: UrnetAPIClient,
    target: str,
    *,
    force: bool = False,
    verify_live: bool = False,
    show_secret: bool = False,
) -> dict[str, Any]:
    state = store.load()
    accts = state.get("accounts") or []
    idx = find_account_index(accts, target)
    if idx < 0:
        raise KeyError(f"Account not found: {target}")
    acct = dict(accts[idx])
    auth_path = Path(str(acct.get("authStatePath") or store.account_auth_path(acct["id"])))

    refreshed = False
    err: Exception | None = None
    live_tok = ""
    try:
        tok = read_by_jwt(auth_path)
        info = decode_jwt(tok)
        live_tok = tok
        if force or info.expired or info.days_left <= 5:
            try:
                new_jwt = api.refresh_jwt(tok, info)
            except Exception as rexc:  # noqa: BLE001
                if acct.get("userAuth") and acct.get("password"):
                    new_jwt, _ = api.login_with_password(str(acct["userAuth"]), str(acct["password"]))
                else:
                    raise rexc
            write_by_jwt(auth_path, new_jwt)
            live_tok = new_jwt
            refreshed = True
    except Exception as exc:  # noqa: BLE001
        if acct.get("userAuth") and acct.get("password") and not live_tok:
            try:
                new_jwt, _ = api.login_with_password(str(acct["userAuth"]), str(acct["password"]))
                write_by_jwt(auth_path, new_jwt)
                live_tok = new_jwt
                refreshed = True
                err = None
            except Exception as lexc:  # noqa: BLE001
                err = lexc
        else:
            err = exc

    if err is None and verify_live and live_tok:
        try:
            api.verify_account_live(live_tok)
            if not acct.get("userAuth"):
                email = api.fetch_network_user_email(live_tok)
                if email:
                    acct["userAuth"] = email
        except Exception as vexc:  # noqa: BLE001
            err = vexc

    now_str = format_rfc3339()

    def _save(cur: dict[str, Any]) -> dict[str, Any]:
        cur_accts = cur.get("accounts") or []
        i = find_account_index(cur_accts, str(acct["id"]))
        if i < 0:
            raise KeyError(f"Account was removed: {acct['id']}")
        a = dict(cur_accts[i])
        a["lastCheckedAt"] = now_str
        a["updatedAt"] = now_str
        if acct.get("userAuth") and not a.get("userAuth"):
            a["userAuth"] = acct["userAuth"]
        if err is not None:
            kind = classify_error_kind(err)
            a["lastErrorCode"] = kind
            a["lastError"] = redact_secrets(str(err))
            if kind == ERR_AUTH_INVALID:
                a["status"] = ACCT_STATUS_EXPIRED
            elif kind == ERR_BANNED:
                a["status"] = ACCT_STATUS_BANNED
            elif kind == ERR_RATE_LIMITED:
                a["status"] = ACCT_STATUS_RATE_LIMITED
            elif kind != ERR_TRANSIENT_NETWORK:
                a["status"] = ACCT_STATUS_ERROR
        else:
            a["lastErrorCode"] = ""
            a["lastError"] = ""
            a["consecutiveFailures"] = 0
            a["cooldownUntil"] = ""
            try:
                ni = decode_jwt(read_by_jwt(auth_path))
                a["networkId"] = ni.network_id
                a["networkName"] = ni.network_name
                a["userId"] = ni.user_id
                a["clientId"] = ni.client_id
                a["status"] = token_health_status(ni)
            except Exception:  # noqa: BLE001
                pass
        cur_accts[i] = a
        summary = build_account_summary(a, str(cur.get("activeAccountId") or ""), show_secret=show_secret)
        summary["refreshed"] = refreshed
        return summary

    result = store.update(_save)
    if err is not None and isinstance(err, UrnetAPIError):
        result["checkError"] = redact_secrets(str(err))
    elif err is not None:
        result["checkError"] = redact_secrets(str(err))
    return result


def check_or_refresh_all(
    store: StateStore,
    api: UrnetAPIClient,
    *,
    target: str = "",
    all_accounts: bool = False,
    force: bool = False,
    verify_live: bool = True,
    show_secret: bool = False,
) -> list[dict[str, Any]]:
    state = store.load()
    accts = state.get("accounts") or []
    if target and not all_accounts:
        return [
            refresh_account(
                store,
                api,
                target,
                force=force,
                verify_live=verify_live,
                show_secret=show_secret,
            )
        ]
    if not all_accounts:
        aid = str(state.get("activeAccountId") or (accts[0]["id"] if accts else ""))
        if not aid:
            raise RuntimeError("No account configured")
        return [
            refresh_account(
                store,
                api,
                aid,
                force=force,
                verify_live=verify_live,
                show_secret=show_secret,
            )
        ]
    out: list[dict[str, Any]] = []
    for a in accts:
        out.append(
            refresh_account(
                store,
                api,
                str(a["id"]),
                force=force,
                verify_live=verify_live,
                show_secret=show_secret,
            )
        )
    return out
