"""State, credential (.auth_state), JWT, and redaction helpers with strict 0600 permissions."""

from __future__ import annotations

import base64
import contextlib
import copy
import datetime as dt
import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator
from urllib.parse import urlsplit

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

DEFAULT_STATE_DIR_ENV = "URNET_RESIDENTIAL_STATE_DIR"
DEFAULT_STATE_DIR = "~/.config/urnet-residential"

ACCT_STATUS_HEALTHY = "healthy"
ACCT_STATUS_EXPIRING = "expiring"
ACCT_STATUS_EXPIRED = "expired"
ACCT_STATUS_RATE_LIMITED = "rate_limited"
ACCT_STATUS_BANNED = "banned"
ACCT_STATUS_ERROR = "error"
ACCT_STATUS_UNKNOWN = "unknown"

_RE_URL_WITH_CREDS = re.compile(r"(https?://)([^/\s@]+)@([^\s]+)", re.IGNORECASE)
_RE_SUBDOMAIN_TOKEN_LABEL = re.compile(r"(?:[A-Za-z0-9_]{24,}|[A-Za-z0-9_-]{40,})")
_RE_URL_SUBDOMAIN_TOKEN = re.compile(
    r"(https?://(?:[^/\s@]+@)?)(?:[A-Za-z0-9_]{24,}|[A-Za-z0-9_-]{40,})\.([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)",
    re.IGNORECASE,
)
_RE_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def format_rfc3339(value: dt.datetime | None = None) -> str:
    if value is None:
        value = utc_now()
    if value.tzinfo is None:
        value = value.replace(tzinfo=dt.timezone.utc)
    return value.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def parse_rfc3339(raw: str | None) -> dt.datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def ensure_secure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def write_secure_file(path: Path, data: str | bytes, *, mode: int = 0o600, backup: bool = False) -> None:
    """Atomically write a file with strict 0600 permissions."""
    ensure_secure_dir(path.parent)
    raw = data.encode("utf-8") if isinstance(data, str) else data
    if backup and path.exists():
        try:
            old = path.read_bytes()
            if old:
                bak_path = path.with_name(path.name + ".bak")
                fd_bak = os.open(bak_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
                try:
                    os.write(fd_bak, old)
                finally:
                    os.close(fd_bak)
                os.chmod(bak_path, mode)
        except OSError:
            pass

    tmp_path = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        view = memoryview(raw)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp_path, mode)
    os.replace(tmp_path, path)
    os.chmod(path, mode)


def resolve_state_dir(explicit: str | Path | None = None) -> Path:
    if explicit:
        return Path(os.path.expanduser(str(explicit))).resolve()
    env_val = os.environ.get(DEFAULT_STATE_DIR_ENV, "").strip()
    if env_val:
        return Path(os.path.expanduser(env_val)).resolve()
    return Path(os.path.expanduser(DEFAULT_STATE_DIR)).resolve()


@dataclass
class JwtInfo:
    expires_at: dt.datetime
    issued_at: dt.datetime | None
    days_left: int
    expired: bool
    network_name: str
    network_id: str
    client_id: str
    user_id: str
    subject: str
    issuer: str


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def decode_jwt(tok: str) -> JwtInfo:
    tok = (tok or "").strip()
    parts = tok.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT (expected 3 dot-separated segments)")
    try:
        raw = _b64url_decode(parts[1])
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"JWT payload is not valid base64url: {exc}") from exc
    try:
        claims = json.loads(raw.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"JWT payload is not valid JSON: {exc}") from exc
    if not isinstance(claims, dict):
        raise ValueError("JWT payload is not a JSON object")

    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or exp <= 0:
        raise ValueError("JWT is missing exp claim")

    now = utc_now()
    expires_at = dt.datetime.fromtimestamp(float(exp), tz=dt.timezone.utc)
    iat = claims.get("iat")
    issued_at = (
        dt.datetime.fromtimestamp(float(iat), tz=dt.timezone.utc)
        if isinstance(iat, (int, float)) and iat > 0
        else None
    )
    days_left = int((expires_at - now).total_seconds() // 86400)
    expired = now > expires_at
    return JwtInfo(
        expires_at=expires_at,
        issued_at=issued_at,
        days_left=days_left,
        expired=expired,
        network_name=str(claims.get("network_name") or ""),
        network_id=str(claims.get("network_id") or ""),
        client_id=str(claims.get("client_id") or ""),
        user_id=str(claims.get("user_id") or ""),
        subject=str(claims.get("sub") or ""),
        issuer=str(claims.get("iss") or ""),
    )


def extract_jwt(raw: str) -> str | None:
    text = (raw or "").strip()
    if not text:
        return None
    if text.startswith("{"):
        try:
            obj = json.loads(text)
        except Exception:  # noqa: BLE001
            return None
        if isinstance(obj, dict):
            for key in ("by_jwt", "by_client_jwt"):
                val = obj.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()
        return None
    if text.startswith("Bearer "):
        text = text[len("Bearer ") :]
    text = text.strip("\"' ")
    if text.count(".") == 2:
        return text
    return None


def read_by_jwt(path: Path) -> str:
    raw = path.read_text(encoding="utf-8")
    tok = extract_jwt(raw)
    if not tok:
        raise ValueError(f"No JWT found in {path}")
    return tok


def write_by_jwt(path: Path, jwt: str) -> None:
    decode_jwt(jwt)
    obj: dict[str, Any] = {}
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                obj = loaded
        except Exception:  # noqa: BLE001
            obj = {}
    obj["by_jwt"] = jwt
    obj["by_client_jwt"] = jwt
    obj.setdefault("version", 1)
    obj.setdefault("generation", 1)
    write_secure_file(path, json.dumps(obj, ensure_ascii=False), mode=0o600, backup=True)


def jwt_fingerprint(tok: str) -> str:
    tok = (tok or "").strip()
    if len(tok) < 24:
        return "(too short)" if tok else ""
    return f"{tok[:12]}...{tok[-8:]}"


def mask_user_auth(user_auth: str | None) -> str:
    u = (user_auth or "").strip()
    if not u:
        return ""
    if "@" in u:
        at = u.index("@")
        if at > 1:
            prefix = u[:2] if at > 2 else u[:1]
            return f"{prefix}***{u[at:]}"
    if len(u) <= 4:
        return f"{u[:1]}***"
    return f"{u[:2]}***{u[-2:]}"


def _mask_subdomain_token_host_port(host_port: str) -> str:
    if not host_port or host_port.startswith("["):
        return host_port
    if ":" in host_port:
        host, port_suffix = host_port.split(":", 1)
        port_part = f":{port_suffix}"
    else:
        host, port_part = host_port, ""
    labels = host.split(".")
    if len(labels) >= 3 and _RE_SUBDOMAIN_TOKEN_LABEL.fullmatch(labels[0]):
        return f"***.{'.'.join(labels[1:])}{port_part}"
    return host_port


def mask_auth_token(raw: str | None) -> str:
    tok = (raw or "").strip()
    if not tok:
        return ""
    if len(tok) >= 16:
        return f"{tok[:4]}..."
    return "***"


def mask_https_proxy_url(raw: str | None) -> str:
    val = (raw or "").strip()
    if not val:
        return ""
    try:
        parsed = urlsplit(val)
    except Exception:  # noqa: BLE001
        return "https://***"
    if not parsed.netloc:
        return "https://***"
    scheme = parsed.scheme or "https"
    host_port = parsed.netloc
    if "@" in host_port:
        host_port = host_port.split("@", 1)[1]
        return f"{scheme}://***@{_mask_subdomain_token_host_port(host_port)}"
    return f"{scheme}://{_mask_subdomain_token_host_port(host_port)}"


def redact_remote_client(client: dict[str, Any], *, show_secret: bool = False) -> dict[str, Any]:
    item = copy.deepcopy(client)
    if show_secret:
        return item

    def _mask_mapping(obj: dict[str, Any]) -> None:
        if isinstance(obj.get("auth_token"), str) and obj["auth_token"].strip():
            obj["auth_token"] = mask_auth_token(obj["auth_token"])
        if isinstance(obj.get("https_proxy_url"), str) and obj["https_proxy_url"].strip():
            obj["https_proxy_url"] = mask_https_proxy_url(obj["https_proxy_url"])
        if isinstance(obj.get("httpsProxyUrl"), str) and obj["httpsProxyUrl"].strip():
            obj["httpsProxyUrl"] = mask_https_proxy_url(obj["httpsProxyUrl"])

    _mask_mapping(item)
    for nested_key in ("proxy_client", "proxy_config_result"):
        nested = item.get(nested_key)
        if isinstance(nested, dict):
            _mask_mapping(nested)
    return item


def redact_remote_clients(clients: list[dict[str, Any]], *, show_secret: bool = False) -> list[dict[str, Any]]:
    return [redact_remote_client(c, show_secret=show_secret) for c in clients if isinstance(c, dict)]


def redact_secrets(text: str) -> str:
    """Mask URL credentials, subdomain proxy tokens, and JWT strings in arbitrary error/log text."""
    if not text:
        return text
    masked = _RE_URL_WITH_CREDS.sub(r"\1***@\3", text)
    masked = _RE_URL_SUBDOMAIN_TOKEN.sub(r"\1***.\2", masked)
    masked = _RE_JWT.sub(lambda m: jwt_fingerprint(m.group(0)), masked)
    return masked


def sanitize_account_id(raw: str) -> str:
    chars = []
    for ch in (raw or "").strip():
        if ch.isalnum() or ch in ("-", "_"):
            chars.append(ch)
        elif ch in (".", "@"):
            chars.append("_")
    cleaned = "".join(chars).strip("_-")
    return cleaned[:40]


def derive_account_id(info: JwtInfo | None, seed: str, existing: list[dict[str, Any]]) -> str:
    base = ""
    if info and info.network_id:
        base = sanitize_account_id(info.network_id)
    if not base and info and info.user_id:
        base = sanitize_account_id(info.user_id)
    if not base and seed:
        digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
        base = f"acc_{digest}"
    if not base:
        base = "default"
    taken = {str(a.get("id", "")) for a in existing}
    if base not in taken:
        return base
    for idx in range(2, 10000):
        cand = f"{base}_{idx}"
        if cand not in taken:
            return cand
    return f"{base}_{int(utc_now().timestamp() * 1e6)}"


def unique_alias(existing: list[dict[str, Any]], preferred: str, exclude_id: str = "") -> str:
    base = (preferred or "").strip() or "default"
    taken = {
        str(a.get("alias", "")).lower()
        for a in existing
        if a.get("id") != exclude_id and a.get("alias")
    }
    if base.lower() not in taken:
        return base
    for idx in range(2, 10000):
        cand = f"{base}-{idx}"
        if cand.lower() not in taken:
            return cand
    return f"{base}-{int(utc_now().timestamp()) % 10000}"


def token_health_status(info: JwtInfo | None, cur_status: str = "") -> str:
    if cur_status in (ACCT_STATUS_BANNED, ACCT_STATUS_RATE_LIMITED):
        return cur_status
    if info is None:
        return ACCT_STATUS_UNKNOWN
    if info.expired:
        return ACCT_STATUS_EXPIRED
    if info.days_left <= 5:
        return ACCT_STATUS_EXPIRING
    return ACCT_STATUS_HEALTHY


def find_account_index(accounts: list[dict[str, Any]], target: str) -> int:
    sel = (target or "").strip()
    if not sel:
        return -1
    for idx, acct in enumerate(accounts):
        if acct.get("id") == sel:
            return idx
    sel_lower = sel.lower()
    for idx, acct in enumerate(accounts):
        if str(acct.get("alias", "")).lower() == sel_lower:
            return idx
    return -1


def resolve_account_from_state(state: dict[str, Any], target: str = "") -> tuple[str, str, str]:
    accounts = state.get("accounts") or []
    sel = (target or "").strip()
    if sel:
        idx = find_account_index(accounts, sel)
        if idx >= 0:
            acct = accounts[idx]
            return (
                str(acct.get("id", "")),
                str(acct.get("alias") or acct.get("id") or ""),
                str(acct.get("authStatePath") or ""),
            )
        if sel == "default":
            return "default", "default", ""
        return sel, sel, ""
    active_id = str(state.get("activeAccountId") or "")
    idx = find_account_index(accounts, active_id)
    if idx >= 0:
        acct = accounts[idx]
        return (
            str(acct.get("id", "")),
            str(acct.get("alias") or acct.get("id") or ""),
            str(acct.get("authStatePath") or ""),
        )
    if accounts:
        acct = accounts[0]
        return (
            str(acct.get("id", "")),
            str(acct.get("alias") or acct.get("id") or ""),
            str(acct.get("authStatePath") or ""),
        )
    if active_id:
        return active_id, active_id, ""
    return "default", "default", ""


def hosted_proxy_non_empty(p: dict[str, Any] | None) -> bool:
    if not isinstance(p, dict):
        return False
    return bool(p.get("clientId") or p.get("httpsProxyUrl") or p.get("proxyId"))


def hosted_proxy_match_key(p: dict[str, Any]) -> str:
    if p.get("clientId"):
        return f"c:{p['clientId']}"
    if p.get("proxyId"):
        return f"p:{p['proxyId']}"
    if p.get("httpsProxyUrl"):
        return f"u:{p['httpsProxyUrl']}"
    return ""


def all_hosted_proxies(acct_state: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not isinstance(acct_state, dict):
        return []
    out: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(item: Any) -> None:
        if not isinstance(item, dict) or not hosted_proxy_non_empty(item):
            return
        k = hosted_proxy_match_key(item)
        if k:
            if k in seen:
                return
            seen.add(k)
        out.append(copy.deepcopy(item))

    add(acct_state.get("proxy"))
    for p in acct_state.get("proxies") or []:
        add(p)
    return out


def normalize_hosted_account_state(acct_state: dict[str, Any]) -> dict[str, Any]:
    all_items = all_hosted_proxies(acct_state)
    result: dict[str, Any] = {}
    if all_items:
        result["proxy"] = all_items[0]
        if len(all_items) > 1:
            result["proxies"] = all_items[1:]
    create_times = [t for t in (acct_state.get("createTimes") or []) if isinstance(t, str) and t.strip()]
    if create_times:
        result["createTimes"] = create_times
    return result


def get_hosted_account_state(state: dict[str, Any], acct_id: str) -> dict[str, Any]:
    hosted_map = state.get("hostedByAccount") or {}
    st = hosted_map.get(acct_id)
    if isinstance(st, dict):
        return normalize_hosted_account_state(st)
    return {}


def set_hosted_account_state(state: dict[str, Any], acct_id: str, acct_state: dict[str, Any]) -> None:
    hosted_map = state.setdefault("hostedByAccount", {})
    norm = normalize_hosted_account_state(acct_state)
    if not norm:
        hosted_map.pop(acct_id, None)
    else:
        hosted_map[acct_id] = norm


def find_hosted_proxy_in_state(acct_state: dict[str, Any], client_id: str = "") -> dict[str, Any] | None:
    sel = (client_id or "").strip()
    items = all_hosted_proxies(acct_state)
    if not items:
        return None
    if not sel:
        return items[0]
    for item in items:
        if item.get("clientId") == sel or (item.get("proxyId") and item.get("proxyId") == sel):
            return item
    return None


def save_hosted_proxy_in_state(acct_state: dict[str, Any], updated: dict[str, Any]) -> dict[str, Any]:
    items = all_hosted_proxies(acct_state)
    replaced = False
    cid = updated.get("clientId", "")
    pid = updated.get("proxyId", "")
    for idx, cur in enumerate(items):
        if (cid and cur.get("clientId") == cid) or (not cid and pid and cur.get("proxyId") == pid):
            items[idx] = copy.deepcopy(updated)
            replaced = True
            break
    if not replaced:
        items.insert(0, copy.deepcopy(updated))
    new_state: dict[str, Any] = {"proxy": items[0]}
    if len(items) > 1:
        new_state["proxies"] = items[1:]
    if acct_state.get("createTimes"):
        new_state["createTimes"] = list(acct_state["createTimes"])
    return new_state


def remove_hosted_proxy_from_state(
    acct_state: dict[str, Any], client_id: str = ""
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    sel = (client_id or "").strip()
    items = all_hosted_proxies(acct_state)
    if not items:
        return normalize_hosted_account_state(acct_state), None
    idx = 0 if not sel else -1
    if sel:
        for i, item in enumerate(items):
            if item.get("clientId") == sel or (item.get("proxyId") and item.get("proxyId") == sel):
                idx = i
                break
    if idx < 0:
        return normalize_hosted_account_state(acct_state), None
    removed = items.pop(idx)
    new_state: dict[str, Any] = {}
    if items:
        new_state["proxy"] = items[0]
        if len(items) > 1:
            new_state["proxies"] = items[1:]
    if acct_state.get("createTimes"):
        new_state["createTimes"] = list(acct_state["createTimes"])
    return new_state, removed


def summarize_hosted_proxy_checks(proxy: dict[str, Any]) -> dict[str, Any]:
    req_bytes = int(proxy.get("minDownloadBytes") or 0)
    if req_bytes <= 0:
        req_bytes = 1 << 20
    passed = 0
    exit_ip = ""
    exit_country = ""
    exit_cc = ""
    city = ""
    asn = 0
    isp = ""
    lat_sum = 0
    lat_cnt = 0
    dl_bytes_list: list[int] = []
    dl_ms_list: list[int] = []

    for chk in proxy.get("checks") or []:
        if not isinstance(chk, dict):
            continue
        if chk.get("ip") and not exit_ip:
            exit_ip = str(chk["ip"])
        if chk.get("country"):
            exit_country = str(chk["country"])
        if chk.get("countryCode"):
            exit_cc = str(chk["countryCode"])
        if chk.get("city"):
            city = str(chk["city"])
        if chk.get("asn"):
            asn = int(chk["asn"])
        if chk.get("isp"):
            isp = str(chk["isp"])
        dl_b = int(chk.get("downloadBytes") or 0)
        dl_ms = int(chk.get("downloadMs") or 0)
        status = int(chk.get("httpsStatus") or 0)
        err = str(chk.get("error") or "")
        if not err and chk.get("ip") and 200 <= status < 400 and dl_b >= req_bytes:
            passed += 1
            lat_sum += int(chk.get("latencyMs") or 0)
            lat_cnt += 1
            dl_bytes_list.append(dl_b)
            dl_ms_list.append(dl_ms)

    avg_lat = (lat_sum // lat_cnt) if lat_cnt > 0 else 0
    avg_kbps = 0.0
    if dl_ms_list and sum(dl_ms_list) > 0:
        avg_kbps = round((sum(dl_bytes_list) / 1024.0) / (sum(dl_ms_list) / 1000.0), 1)

    return {
        "passedChecks": passed,
        "exitIp": exit_ip,
        "exitCountry": exit_country,
        "exitCountryCode": exit_cc,
        "city": city,
        "asn": asn,
        "isp": isp,
        "avgLatencyMs": avg_lat,
        "avgDownloadKbps": avg_kbps,
    }


def build_account_summary(acct: dict[str, Any], active_id: str, *, show_secret: bool = False) -> dict[str, Any]:
    auth_path = str(acct.get("authStatePath") or "")
    status = str(acct.get("status") or ACCT_STATUS_UNKNOWN)
    finger = ""
    expires_at = ""
    days_left = -1
    expired = False

    if auth_path and Path(auth_path).exists():
        try:
            tok = read_by_jwt(Path(auth_path))
            finger = jwt_fingerprint(tok)
            info = decode_jwt(tok)
            expires_at = info.expires_at.strftime("%Y-%m-%d %H:%M")
            days_left = info.days_left
            expired = info.expired
            if status in ("", ACCT_STATUS_UNKNOWN):
                status = token_health_status(info)
        except Exception:  # noqa: BLE001
            pass

    user_auth = str(acct.get("userAuth") or "")
    summary: dict[str, Any] = {
        "id": str(acct.get("id") or ""),
        "alias": str(acct.get("alias") or ""),
        "active": bool(acct.get("id") and acct.get("id") == active_id),
        "enabled": bool(acct.get("enabled", True)),
        "priority": int(acct.get("priority") or 1),
        "networkId": str(acct.get("networkId") or ""),
        "networkName": str(acct.get("networkName") or ""),
        "userId": str(acct.get("userId") or ""),
        "source": str(acct.get("source") or ""),
        "status": status,
        "expiresAt": expires_at,
        "daysLeft": days_left,
        "expired": expired,
        "finger": finger,
        "hasPassword": bool(acct.get("userAuth") and acct.get("password")),
        "userAuth": mask_user_auth(user_auth),
    }
    if show_secret and user_auth:
        summary["userAuthFull"] = user_auth
    if acct.get("lastErrorCode"):
        summary["lastErrorCode"] = str(acct["lastErrorCode"])
    if acct.get("lastError"):
        summary["lastError"] = redact_secrets(str(acct["lastError"]))
    if acct.get("lastCheckedAt"):
        summary["lastCheckedAt"] = str(acct["lastCheckedAt"])
    return summary


class StateStore:
    """Thread/process-safe JSON state store in an isolated 0700/0600 directory."""

    def __init__(self, state_dir: str | Path | None = None) -> None:
        self.state_dir = resolve_state_dir(state_dir)
        self.state_file = self.state_dir / "state.json"
        self.accounts_dir = self.state_dir / "accounts"
        self.lock_file = self.state_dir / ".state.lock"

    def ensure_dirs(self) -> None:
        ensure_secure_dir(self.state_dir)
        ensure_secure_dir(self.accounts_dir)

    def account_auth_path(self, acct_id: str) -> Path:
        return self.accounts_dir / f"{sanitize_account_id(acct_id)}.auth_state"

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        self.ensure_dirs()
        fd = os.open(self.lock_file, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            os.chmod(self.lock_file, 0o600)
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def _read_unlocked(self) -> dict[str, Any]:
        if not self.state_file.exists():
            return {"version": 1, "activeAccountId": "", "accounts": [], "hostedByAccount": {}}
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return {"version": 1, "activeAccountId": "", "accounts": [], "hostedByAccount": {}}
        if not isinstance(data, dict):
            return {"version": 1, "activeAccountId": "", "accounts": [], "hostedByAccount": {}}
        data.setdefault("version", 1)
        data.setdefault("activeAccountId", "")
        if not isinstance(data.get("accounts"), list):
            data["accounts"] = []
        if not isinstance(data.get("hostedByAccount"), dict):
            data["hostedByAccount"] = {}
        return data

    def load(self) -> dict[str, Any]:
        with self._locked():
            return self._read_unlocked()

    def update(self, fn: Callable[[dict[str, Any]], Any]) -> Any:
        with self._locked():
            data = self._read_unlocked()
            result = fn(data)
            write_secure_file(
                self.state_file,
                json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                mode=0o600,
                backup=False,
            )
            return result

    def upsert_account(
        self,
        *,
        jwt: str,
        source: str,
        user_auth: str = "",
        password: str = "",
        remember_password: bool = False,
        alias: str = "",
        priority: int = 0,
        enabled: bool = True,
        activate: bool = True,
    ) -> dict[str, Any]:
        info = decode_jwt(jwt)
        now_str = format_rfc3339()

        def _apply(state: dict[str, Any]) -> dict[str, Any]:
            accounts: list[dict[str, Any]] = state["accounts"]
            idx = -1
            if info.network_id:
                for i, a in enumerate(accounts):
                    if a.get("networkId") and a.get("networkId") == info.network_id:
                        idx = i
                        break
            if idx < 0 and alias.strip():
                by_alias = find_account_index(accounts, alias.strip())
                if by_alias >= 0:
                    raise ValueError(f"Account alias already exists: {alias.strip()}")

            if idx >= 0:
                acct = dict(accounts[idx])
                auth_path = Path(acct.get("authStatePath") or self.account_auth_path(acct["id"]))
                write_by_jwt(auth_path, jwt)
                acct["authStatePath"] = str(auth_path)
                acct["networkId"] = info.network_id
                acct["networkName"] = info.network_name
                acct["userId"] = info.user_id
                acct["clientId"] = info.client_id
                acct["source"] = source
                if alias.strip():
                    acct["alias"] = unique_alias(accounts, alias.strip(), acct["id"])
                if priority > 0:
                    acct["priority"] = priority
                acct["enabled"] = bool(enabled)
                acct["status"] = token_health_status(info)
                acct["cooldownUntil"] = ""
                acct["consecutiveFailures"] = 0
                acct["lastErrorCode"] = ""
                acct["lastError"] = ""
                acct["updatedAt"] = now_str
                if source == "password" and remember_password:
                    acct["userAuth"] = user_auth.strip()
                    acct["password"] = password
                elif user_auth.strip() and not acct.get("userAuth"):
                    acct["userAuth"] = user_auth.strip()
                accounts[idx] = acct
                saved = acct
            else:
                acct_id = derive_account_id(info, jwt, accounts)
                alias_seed = alias.strip() or info.network_name or user_auth.strip() or acct_id
                final_alias = unique_alias(accounts, alias_seed)
                auth_path = self.account_auth_path(acct_id)
                write_by_jwt(auth_path, jwt)
                acct = {
                    "id": acct_id,
                    "alias": final_alias,
                    "networkId": info.network_id,
                    "networkName": info.network_name,
                    "userId": info.user_id,
                    "clientId": info.client_id,
                    "source": source,
                    "authStatePath": str(auth_path),
                    "enabled": bool(enabled),
                    "priority": priority if priority > 0 else len(accounts) + 1,
                    "status": token_health_status(info),
                    "createdAt": now_str,
                    "updatedAt": now_str,
                }
                if source == "password" and remember_password:
                    acct["userAuth"] = user_auth.strip()
                    acct["password"] = password
                elif user_auth.strip():
                    acct["userAuth"] = user_auth.strip()
                accounts.append(acct)
                saved = acct
                if not state.get("activeAccountId"):
                    state["activeAccountId"] = acct_id

            if activate:
                state["activeAccountId"] = saved["id"]
            return copy.deepcopy(saved)

        return self.update(_apply)

    def get_account_token(self, target: str = "") -> tuple[str, str, str, dict[str, Any]]:
        """Return (acct_id, alias, jwt, acct_dict)."""
        state = self.load()
        accounts = state.get("accounts") or []
        acct_id, alias, auth_path = resolve_account_from_state(state, target)
        idx = find_account_index(accounts, acct_id)
        if idx < 0:
            if target:
                raise KeyError(f"Account not found: {target}")
            raise KeyError("No account configured; please run login first")
        acct = dict(accounts[idx])
        path = Path(auth_path or acct.get("authStatePath") or self.account_auth_path(acct_id))
        if not path.exists():
            raise FileNotFoundError(f"Credential file missing for account {alias}: {path}")
        tok = read_by_jwt(path)
        info = decode_jwt(tok)
        if info.expired:
            raise PermissionError(f"Account {alias} JWT is expired")
        return acct_id, alias, tok, acct
