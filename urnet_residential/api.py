"""URnetwork HTTP API client and structured error classification."""

from __future__ import annotations

import json
import os
import re
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from .state import JwtInfo, decode_jwt, redact_secrets

DEFAULT_API_BASE_URL = "https://api.bringyour.com"

ERR_AUTH_INVALID = "AuthInvalid"
ERR_RATE_LIMITED = "RateLimited"
ERR_BANNED = "Banned"
ERR_TRANSIENT_NETWORK = "TransientNetwork"

_RE_HTTP_429 = re.compile(
    r"(?:^|[^0-9a-z_])(?:http(?:/[0-9.]+)?\s+|(?:http_)?status(?:_?code)?[\"']?\s*[=:\s]\s*[\"']?|code[\"']?\s*[=:\s]\s*[\"']?)429(?:[^0-9]|$)|(?:^|[^0-9.])429\s+too\s+many\s+requests",
    re.IGNORECASE,
)
_RE_HTTP_401 = re.compile(
    r"(?:^|[^0-9a-z_])(?:http(?:/[0-9.]+)?\s+|(?:http_)?status(?:_?code)?[\"']?\s*[=:\s]\s*[\"']?|code[\"']?\s*[=:\s]\s*[\"']?)401(?:[^0-9]|$)|(?:^|[^0-9.])401\s+unauthorized",
    re.IGNORECASE,
)


def resolve_api_base_url(explicit: str | None = None) -> str:
    raw = (explicit or os.environ.get("URNET_API_URL") or DEFAULT_API_BASE_URL).strip()
    return raw.rstrip("/")


def _contains_any(text: str, *patterns: str) -> bool:
    lower = (text or "").lower()
    return any(p in lower for p in patterns)


@dataclass
class UrnetAPIError(Exception):
    kind: str = ""
    status_code: int = 0
    message: str = ""
    client_limit_exceeded: bool = False
    upgrade_required: bool = False

    def __str__(self) -> str:
        if self.message:
            return redact_secrets(self.message)
        if self.status_code > 0:
            return f"URnetwork API HTTP {self.status_code}"
        return "URnetwork API error"


def classify_http_api_error(
    status_code: int,
    msg: str = "",
    client_limit: bool = False,
    upgrade_required: bool = False,
) -> UrnetAPIError:
    clean_msg = redact_secrets((msg or "").strip())
    if not clean_msg and status_code > 0:
        clean_msg = f"URnetwork API HTTP {status_code}"
    kind = ""
    if _contains_any(clean_msg, "banned", "suspended", "disabled", "account locked", "terminated", "blocked"):
        kind = ERR_BANNED
    elif (
        client_limit
        or status_code == 429
        or _contains_any(clean_msg, "rate limit", "too many requests", "limit exceeded", "quota exceeded")
    ):
        kind = ERR_RATE_LIMITED
    elif (
        status_code == 401
        or (status_code == 403 and not upgrade_required)
        or _contains_any(
            clean_msg,
            "unauthorized",
            "invalid jwt",
            "token expired",
            "jwt expired",
            "invalid token",
            "authentication failed",
            "not authenticated",
        )
    ):
        kind = ERR_AUTH_INVALID
    elif status_code >= 500:
        kind = ERR_TRANSIENT_NETWORK
    return UrnetAPIError(
        kind=kind,
        status_code=status_code,
        message=clean_msg,
        client_limit_exceeded=client_limit,
        upgrade_required=upgrade_required,
    )


def classify_error_kind(err: BaseException | str) -> str:
    if isinstance(err, UrnetAPIError) and err.kind:
        return err.kind
    msg = str(err)
    if _contains_any(msg, "banned", "suspended", "disabled", "account locked", "terminated", "blocked"):
        return ERR_BANNED
    if _RE_HTTP_429.search(msg) or _contains_any(msg, "rate limit", "too many requests", "limit exceeded", "quota exceeded"):
        return ERR_RATE_LIMITED
    if _RE_HTTP_401.search(msg) or _contains_any(
        msg, "unauthorized", "invalid jwt", "token expired", "jwt expired", "invalid token", "invalid auth"
    ):
        return ERR_AUTH_INVALID
    if _contains_any(msg, "eof", "timeout", "timed out", "connection refused", "connection reset", "no such host", "tls"):
        return ERR_TRANSIENT_NETWORK
    return ""


def _extract_api_error_details(raw: bytes) -> tuple[str, bool, bool]:
    try:
        obj = json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:  # noqa: BLE001
        obj = None
    if isinstance(obj, dict):
        err_obj = obj.get("error")
        if isinstance(err_obj, dict):
            msg = str(err_obj.get("message") or obj.get("message") or "").strip()
            return (
                msg,
                bool(err_obj.get("client_limit_exceeded")),
                bool(err_obj.get("upgrade_required")),
            )
        msg = str(obj.get("message") or "").strip()
        if msg:
            return msg, False, False
    plain = raw.decode("utf-8", errors="replace").strip()
    if plain and not plain.startswith("<"):
        return plain[:200], False, False
    return "", False, False


def _build_ssl_context(ca_file: str | None = None, insecure: bool = False) -> ssl.SSLContext:
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    effective_ca = ca_file or os.environ.get("URNET_CA_FILE") or os.environ.get("SSL_CERT_FILE")
    if effective_ca:
        return ssl.create_default_context(cafile=effective_ca)
    return ssl.create_default_context()


class UrnetAPIClient:
    def __init__(
        self,
        base_url: str | None = None,
        *,
        timeout: float = 25.0,
        ca_file: str | None = None,
        insecure: bool = False,
    ) -> None:
        self.base_url = resolve_api_base_url(base_url)
        self.timeout = timeout
        self.ssl_context = _build_ssl_context(ca_file=ca_file, insecure=insecure)

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        payload: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        url = self.base_url + path
        data = None
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        req_timeout = timeout if timeout is not None else self.timeout
        try:
            with urllib.request.urlopen(req, timeout=req_timeout, context=self.ssl_context) as resp:
                status = resp.status
                raw = resp.read(4 * 1024 * 1024)
        except urllib.error.HTTPError as http_err:
            raw = http_err.read(2 * 1024 * 1024)
            msg, cl, ur = _extract_api_error_details(raw)
            if http_err.code == 401 and msg and "401" not in msg:
                msg = f"HTTP 401 {msg}"
            raise classify_http_api_error(http_err.code, msg, cl, ur) from http_err
        except urllib.error.URLError as url_err:
            raise UrnetAPIError(
                kind=ERR_TRANSIENT_NETWORK,
                message=f"Network error calling URnetwork API: {redact_secrets(str(url_err.reason))}",
            ) from url_err
        except TimeoutError as exc:
            raise UrnetAPIError(kind=ERR_TRANSIENT_NETWORK, message=f"Timeout calling {path}") from exc
        except OSError as exc:
            raise UrnetAPIError(
                kind=ERR_TRANSIENT_NETWORK,
                message=f"Transport error calling {path}: {redact_secrets(str(exc))}",
            ) from exc

        if status < 200 or status >= 300:
            msg, cl, ur = _extract_api_error_details(raw)
            raise classify_http_api_error(status, msg, cl, ur)
        if not raw.strip():
            return {}
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise UrnetAPIError(message=f"Failed to parse JSON from {path} (HTTP {status})") from exc
        if not isinstance(parsed, dict):
            raise UrnetAPIError(message=f"Unexpected non-object JSON from {path}")

        err_obj = parsed.get("error")
        if isinstance(err_obj, dict) and str(err_obj.get("message") or "").strip():
            raise classify_http_api_error(
                status,
                str(err_obj.get("message")),
                bool(err_obj.get("client_limit_exceeded")),
                bool(err_obj.get("upgrade_required")),
            )
        return parsed

    def login_with_password(self, user_auth: str, password: str) -> tuple[str, str]:
        out = self._request_json(
            "POST",
            "/auth/login-with-password",
            payload={"user_auth": user_auth, "password": password},
        )
        if out.get("verification_required"):
            raise UrnetAPIError(
                kind=ERR_AUTH_INVALID,
                message="Account requires verification code; please use auth-code or token import",
            )
        network = out.get("network")
        if not isinstance(network, dict) or not network.get("by_jwt"):
            raise UrnetAPIError(message="Login response missing network.by_jwt")
        jwt = str(network["by_jwt"]).strip()
        decode_jwt(jwt)
        return jwt, str(network.get("name") or "")

    def login_with_auth_code(self, code: str) -> str:
        clean = (code or "").strip()
        if not clean:
            raise ValueError("Auth code cannot be empty")
        out = self._request_json("POST", "/auth/code-login", payload={"auth_code": clean})
        jwt = str(out.get("by_jwt") or "").strip()
        if not jwt:
            raise UrnetAPIError(message="Auth-code response missing by_jwt")
        decode_jwt(jwt)
        return jwt

    def refresh_jwt(self, tok: str, info: JwtInfo | None = None) -> str:
        clean = (tok or "").strip()
        if not clean:
            raise UrnetAPIError(kind=ERR_AUTH_INVALID, message="Missing JWT to refresh")
        if info is None:
            info = decode_jwt(clean)
        if info.client_id:
            out = self._request_json("GET", "/auth/refresh", token=clean)
        else:
            out = self._request_json("POST", "/auth/network-refresh", token=clean)
        new_jwt = str(out.get("by_jwt") or "").strip()
        if not new_jwt:
            raise UrnetAPIError(message="Refresh response missing by_jwt")
        decode_jwt(new_jwt)
        return new_jwt

    def fetch_network_user_email(self, tok: str) -> str:
        if not (tok or "").strip():
            return ""
        try:
            out = self._request_json("GET", "/network/user", token=tok, timeout=8.0)
        except UrnetAPIError as exc:
            if exc.status_code == 404:
                return ""
            raise
        nu = out.get("network_user")
        if not isinstance(nu, dict):
            return ""
        candidates: list[str] = []
        if nu.get("user_auth"):
            candidates.append(str(nu["user_auth"]))
        for arr_key in ("user_auths", "sso_auths"):
            for item in nu.get(arr_key) or []:
                if isinstance(item, dict) and item.get("user_auth"):
                    candidates.append(str(item["user_auth"]))
        for c in candidates:
            s = c.strip()
            if "@" in s:
                return s
        for c in candidates:
            s = c.strip()
            if s:
                return s
        return ""

    def provider_locations(self, tok: str) -> list[dict[str, Any]]:
        out = self._request_json("GET", "/network/provider-locations", token=tok)
        seen: set[str] = set()
        items: list[dict[str, Any]] = []
        for loc in out.get("locations") or []:
            if not isinstance(loc, dict):
                continue
            if loc.get("location_type") != "country":
                continue
            lid = str(loc.get("location_id") or "").strip()
            cc = str(loc.get("country_code") or "").strip().upper()
            if not lid or not cc or cc.lower() in seen:
                continue
            seen.add(cc.lower())
            items.append(
                {
                    "id": lid,
                    "name": str(loc.get("name") or cc),
                    "country": str(loc.get("country") or loc.get("name") or cc),
                    "countryCode": cc,
                    "count": int(loc.get("provider_count") or 0),
                }
            )
        items.sort(key=lambda x: x["name"])
        return items

    def verify_account_live(self, tok: str) -> None:
        self.provider_locations(tok)
        try:
            self.fetch_network_user_email(tok)
        except UrnetAPIError as exc:
            if exc.kind in (ERR_AUTH_INVALID, ERR_BANNED):
                raise

    def find_providers(
        self,
        tok: str,
        country_code: str,
        *,
        count: int = 10,
        excluded: list[str] | None = None,
        min_speed_kbps: float = 0.0,
    ) -> tuple[list[dict[str, Any]], dict[str, Any], int, list[str]]:
        cc = (country_code or "").strip().upper()
        if len(cc) != 2 or not cc.isalpha():
            raise ValueError("country must be a 2-letter ISO country code (e.g. US, JP)")
        locations = self.provider_locations(tok)
        selected = next((l for l in locations if l["countryCode"].upper() == cc), None)
        if not selected:
            raise ValueError(f"No available provider location for country {cc}")

        def _fetch_batch(batch_count: int, excl_list: list[str]) -> list[dict[str, Any]]:
            clamped = max(1, min(25, batch_count))
            unique_excl: list[str] = []
            seen_excl: set[str] = set()
            for eid in excl_list:
                s = (eid or "").strip()
                if s and s not in seen_excl and len(unique_excl) < 100:
                    seen_excl.add(s)
                    unique_excl.append(s)
            body = {
                "specs": [{"location_id": selected["id"], "count": clamped}],
                "rank_mode": "quality",
                "exclude_client_ids": unique_excl,
            }
            out = self._request_json("POST", "/network/find-providers2", token=tok, payload=body)
            seen_p: set[str] = set()
            providers: list[dict[str, Any]] = []
            for p in out.get("providers") or []:
                if not isinstance(p, dict):
                    continue
                cid = str(p.get("client_id") or "").strip()
                if not cid or cid in seen_p:
                    continue
                seen_p.add(cid)
                loc = p.get("location") if isinstance(p.get("location"), dict) else {}
                providers.append(
                    {
                        "client_id": cid,
                        "tier": int(p.get("tier") or 0),
                        "estimated_bytes_per_second": int(p.get("estimated_bytes_per_second") or 0),
                        "has_estimated_bytes_per_second": bool(p.get("has_estimated_bytes_per_second")),
                        "reputation_failed_names": str(p.get("reputation_failed_names") or ""),
                        "match": str(p.get("match") or ""),
                        "country": str(loc.get("country") or ""),
                        "country_code": str(loc.get("country_code") or "").upper(),
                        "city": str(loc.get("city") or ""),
                        "region": str(loc.get("region") or ""),
                    }
                )
            return providers

        excl_input = list(excluded or [])
        if min_speed_kbps <= 0:
            batch = _fetch_batch(count, excl_input)
            return batch, selected, len(batch), [p["client_id"] for p in batch]

        target_count = max(1, min(25, count))
        working_excl: list[str] = []
        seen_working: set[str] = set()
        for eid in excl_input:
            s = (eid or "").strip()
            if s and s not in seen_working and len(working_excl) < 100:
                seen_working.add(s)
                working_excl.append(s)

        matched: list[dict[str, Any]] = []
        inspected_ids: list[str] = []
        inspected_seen: set[str] = set()
        raw_count = 0
        batch_size = 25
        for round_idx in range(3):
            try:
                batch = _fetch_batch(batch_size, working_excl)
            except Exception:
                if round_idx > 0 and matched:
                    break
                raise
            if not batch:
                break
            new_in_batch = 0
            for p in batch:
                cid = p["client_id"]
                if cid in inspected_seen:
                    continue
                new_in_batch += 1
                inspected_seen.add(cid)
                inspected_ids.append(cid)
                raw_count += 1
                if cid not in seen_working and len(working_excl) < 100:
                    seen_working.add(cid)
                    working_excl.append(cid)
                if p["has_estimated_bytes_per_second"] and float(p["estimated_bytes_per_second"]) > min_speed_kbps * 1024.0:
                    matched.append(p)
            if len(matched) >= target_count or len(batch) < batch_size or new_in_batch == 0 or len(working_excl) >= 100:
                break
        return matched, selected, raw_count, inspected_ids

    def remote_proxies(self, tok: str) -> list[dict[str, Any]]:
        out = self._request_json("GET", "/network/proxies", token=tok)
        clients = out.get("clients")
        return [c for c in (clients or []) if isinstance(c, dict)]

    def create_hosted_proxy(
        self,
        tok: str,
        provider_id: str,
        *,
        description: str = "urnet-residential candidate test",
    ) -> dict[str, Any]:
        body = {
            "description": description,
            "proxy_config": {
                "initial_device_state": {
                    "location": {
                        "connect_location_id": {"client_id": provider_id},
                    }
                }
            },
        }
        out = self._request_json("POST", "/network/auth-client", token=tok, payload=body)
        client_id = str(out.get("client_id") or "").strip()
        res = out.get("proxy_config_result") if isinstance(out.get("proxy_config_result"), dict) else {}
        proxy_id = str(res.get("proxy_id") or "").strip()
        https_url = str(res.get("https_proxy_url") or "").strip()
        if not client_id or not https_url:
            raise UrnetAPIError(message="auth-client response missing client_id or https_proxy_url")
        return {
            "client_id": client_id,
            "proxy_id": proxy_id,
            "https_proxy_url": https_url,
        }

    def remove_client(self, tok: str, client_id: str) -> None:
        self._request_json("POST", "/network/remove-client", token=tok, payload={"client_id": client_id})
