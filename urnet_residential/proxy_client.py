"""HTTPS-over-HTTPS (TLS-in-TLS) proxy client and 3-step residential exit verification using stdlib only."""

from __future__ import annotations

import base64
import json
import os
import socket
import ssl
import time
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlsplit

from .state import format_rfc3339, redact_secrets

DEFAULT_MY_IP_INFO_URL = "https://api.bringyour.com/my-ip-info"
DEFAULT_HTTPS_CHECK_URL = "https://example.com/"
DEFAULT_MIN_DOWNLOAD_BYTES = 1 << 20  # 1 MiB


class ProxyTunnelError(Exception):
    """Error raised when tunneling or fetching through a hosted proxy."""


def _make_ssl_context(ca_file: str | None = None, insecure: bool = False) -> ssl.SSLContext:
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    effective_ca = ca_file or os.environ.get("URNET_CA_FILE") or os.environ.get("SSL_CERT_FILE")
    if effective_ca:
        return ssl.create_default_context(cafile=effective_ca)
    return ssl.create_default_context()


def _format_host_port(host: str, port: int) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def _decode_chunked(data: bytes, max_bytes: int | None = None) -> bytes:
    out = bytearray()
    pos = 0
    total = len(data)
    while pos < total:
        line_end = data.find(b"\r\n", pos)
        if line_end < 0:
            break
        size_line = data[pos:line_end].split(b";", 1)[0].strip()
        if not size_line:
            pos = line_end + 2
            continue
        try:
            chunk_len = int(size_line, 16)
        except ValueError:
            break
        pos = line_end + 2
        if chunk_len == 0:
            break
        chunk = data[pos : pos + chunk_len]
        out.extend(chunk)
        pos += chunk_len + 2
        if max_bytes is not None and len(out) >= max_bytes:
            return bytes(out[:max_bytes])
    return bytes(out)


class _BioTLSTransport:
    """Wrap an outer connected socket/SSLSocket with an inner TLS MemoryBIO session."""

    def __init__(self, outer_sock: socket.socket, ssl_ctx: ssl.SSLContext, server_hostname: str) -> None:
        self.outer = outer_sock
        self.in_bio = ssl.MemoryBIO()
        self.out_bio = ssl.MemoryBIO()
        self.ssl_obj = ssl_ctx.wrap_bio(self.in_bio, self.out_bio, server_hostname=server_hostname)
        self.eof = False

    def _flush_out(self) -> None:
        data = self.out_bio.read()
        if data:
            self.outer.sendall(data)

    def _pump_in(self) -> None:
        chunk = self.outer.recv(16384)
        if not chunk:
            self.in_bio.write_eof()
            self.eof = True
        else:
            self.in_bio.write(chunk)

    def handshake(self, initial_bytes: bytes = b"") -> None:
        if initial_bytes:
            self.in_bio.write(initial_bytes)
        while True:
            try:
                self.ssl_obj.do_handshake()
                self._flush_out()
                return
            except ssl.SSLWantReadError:
                self._flush_out()
                if self.eof:
                    raise ProxyTunnelError("Unexpected EOF during target TLS handshake")
                self._pump_in()
            except ssl.SSLWantWriteError:
                self._flush_out()

    def write_all(self, data: bytes) -> None:
        view = memoryview(data)
        sent = 0
        while sent < len(view):
            try:
                n = self.ssl_obj.write(view[sent:])
                sent += n
                self._flush_out()
            except ssl.SSLWantWriteError:
                self._flush_out()
            except ssl.SSLWantReadError:
                self._flush_out()
                if self.eof:
                    raise ProxyTunnelError("Unexpected EOF while writing to target")
                self._pump_in()

    def read_some(self, size: int = 16384) -> bytes:
        while True:
            try:
                data = self.ssl_obj.read(size)
                self._flush_out()
                return data
            except ssl.SSLZeroReturnError:
                return b""
            except ssl.SSLWantReadError:
                self._flush_out()
                if self.eof:
                    return b""
                self._pump_in()
            except ssl.SSLWantWriteError:
                self._flush_out()
            except ssl.SSLEOFError:
                return b""


def validate_https_proxy_url(proxy_url: str) -> tuple[str, int, str, str, str]:
    """Validate and parse an https:// proxy URL -> (host, port, user, password, sni)."""
    raw = (proxy_url or "").strip()
    if not raw:
        raise ValueError("Missing httpsProxyUrl")
    if any(ch.isspace() for ch in raw):
        raise ValueError("httpsProxyUrl must not contain whitespace")
    parsed = urlsplit(raw)
    if parsed.scheme.lower() != "https":
        raise ValueError("httpsProxyUrl must use https:// scheme")
    host = parsed.hostname
    if not host:
        raise ValueError("httpsProxyUrl missing host")
    port = parsed.port
    if port is None or port < 1 or port > 65535:
        raise ValueError("httpsProxyUrl missing or invalid port")
    user = unquote(parsed.username) if parsed.username is not None else ""
    password = unquote(parsed.password) if parsed.password is not None else ""
    qs = parse_qs(parsed.query)
    sni = (qs.get("sni", [""])[0] or "").strip()
    return host, int(port), user, password, sni


def fetch_via_https_proxy(
    proxy_url: str,
    target_url: str,
    *,
    timeout: float = 20.0,
    max_bytes: int | None = None,
    ca_file: str | None = None,
    insecure_proxy: bool = False,
    insecure_target: bool = False,
) -> tuple[int, bytes]:
    """Perform an HTTP(S) GET request tunneled through an HTTPS proxy using Python stdlib only."""
    p_parsed = urlsplit((proxy_url or "").strip())
    p_scheme = p_parsed.scheme.lower()
    if p_scheme not in ("https", "http"):
        raise ProxyTunnelError("Proxy URL must be https:// or http://")
    p_host = p_parsed.hostname
    p_port = p_parsed.port
    if not p_host or not p_port:
        raise ProxyTunnelError("Proxy URL must include host and port")
    p_user = unquote(p_parsed.username) if p_parsed.username is not None else ""
    p_pass = unquote(p_parsed.password) if p_parsed.password is not None else ""
    p_sni = (parse_qs(p_parsed.query).get("sni", [""])[0] or "").strip()

    t_parsed = urlsplit(target_url)
    t_scheme = t_parsed.scheme.lower()
    if t_scheme not in ("https", "http"):
        raise ProxyTunnelError(f"Unsupported target scheme: {t_scheme}")
    t_host = t_parsed.hostname
    if not t_host:
        raise ProxyTunnelError("Target URL missing hostname")
    t_port = t_parsed.port or (443 if t_scheme == "https" else 80)
    t_path = t_parsed.path or "/"
    if t_parsed.query:
        t_path = f"{t_path}?{t_parsed.query}"

    tcp_sock = socket.create_connection((p_host, p_port), timeout=timeout)
    outer_sock: socket.socket = tcp_sock
    try:
        tcp_sock.settimeout(timeout)
        if p_scheme == "https":
            proxy_ctx = _make_ssl_context(ca_file=ca_file, insecure=insecure_proxy)
            outer_sock = proxy_ctx.wrap_socket(tcp_sock, server_hostname=p_sni or p_host)

        authority = _format_host_port(t_host, t_port)
        connect_lines = [
            f"CONNECT {authority} HTTP/1.1",
            f"Host: {authority}",
            "Proxy-Connection: Keep-Alive",
        ]
        if p_user or p_pass:
            token = base64.b64encode(f"{p_user}:{p_pass}".encode("utf-8")).decode("ascii")
            connect_lines.append(f"Proxy-Authorization: Basic {token}")
        connect_req = ("\r\n".join(connect_lines) + "\r\n\r\n").encode("ascii")
        outer_sock.sendall(connect_req)

        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = outer_sock.recv(4096)
            if not chunk:
                raise ProxyTunnelError("Proxy closed connection during CONNECT")
            buf.extend(chunk)
            if len(buf) > 65536:
                raise ProxyTunnelError("Proxy CONNECT response headers too large")

        hdr_end = buf.index(b"\r\n\r\n")
        raw_hdr = bytes(buf[:hdr_end]).decode("latin-1", errors="replace")
        leftover = bytes(buf[hdr_end + 4 :])
        status_line = raw_hdr.split("\r\n", 1)[0]
        parts = status_line.split(" ", 2)
        if len(parts) < 2 or not parts[1].isdigit():
            raise ProxyTunnelError(f"Malformed CONNECT status line: {status_line}")
        connect_status = int(parts[1])
        if connect_status != 200:
            raise ProxyTunnelError(f"Proxy CONNECT failed: HTTP {connect_status}")

        host_hdr = t_host if (t_scheme == "https" and t_port == 443) or (t_scheme == "http" and t_port == 80) else authority
        http_req = (
            f"GET {t_path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            f"User-Agent: urnet-residential/1.0\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")

        if t_scheme == "https":
            target_ctx = _make_ssl_context(ca_file=ca_file, insecure=insecure_target)
            transport = _BioTLSTransport(outer_sock, target_ctx, server_hostname=t_host)
            transport.handshake(initial_bytes=leftover)
            transport.write_all(http_req)

            resp_buf = bytearray()
            hdr_done = False
            status_code = 0
            headers_map: dict[str, str] = {}
            body_offset = 0
            content_length: int | None = None
            is_chunked = False

            while True:
                if not hdr_done and b"\r\n\r\n" in resp_buf:
                    idx = resp_buf.index(b"\r\n\r\n")
                    hdr_text = bytes(resp_buf[:idx]).decode("latin-1", errors="replace")
                    body_offset = idx + 4
                    lines = hdr_text.split("\r\n")
                    st_parts = lines[0].split(" ", 2)
                    if len(st_parts) < 2 or not st_parts[1].isdigit():
                        raise ProxyTunnelError(f"Malformed target HTTP status: {lines[0]}")
                    status_code = int(st_parts[1])
                    for line in lines[1:]:
                        if ":" in line:
                            k, v = line.split(":", 1)
                            headers_map[k.strip().lower()] = v.strip()
                    if "content-length" in headers_map:
                        try:
                            content_length = int(headers_map["content-length"])
                        except ValueError:
                            content_length = None
                    is_chunked = "chunked" in headers_map.get("transfer-encoding", "").lower()
                    hdr_done = True

                if hdr_done:
                    body_len = len(resp_buf) - body_offset
                    if max_bytes is not None and not is_chunked and body_len >= max_bytes:
                        break
                    if content_length is not None and body_len >= content_length:
                        break
                    if is_chunked and resp_buf[body_offset:].endswith(b"0\r\n\r\n"):
                        break

                chunk = transport.read_some(16384)
                if not chunk:
                    break
                resp_buf.extend(chunk)
                if not hdr_done and len(resp_buf) > 131072:
                    raise ProxyTunnelError("Target HTTP response headers too large")
        else:
            outer_sock.sendall(http_req)
            resp_buf = bytearray(leftover)
            hdr_done = False
            status_code = 0
            headers_map = {}
            body_offset = 0
            content_length = None
            is_chunked = False

            while True:
                if not hdr_done and b"\r\n\r\n" in resp_buf:
                    idx = resp_buf.index(b"\r\n\r\n")
                    hdr_text = bytes(resp_buf[:idx]).decode("latin-1", errors="replace")
                    body_offset = idx + 4
                    lines = hdr_text.split("\r\n")
                    st_parts = lines[0].split(" ", 2)
                    if len(st_parts) < 2 or not st_parts[1].isdigit():
                        raise ProxyTunnelError(f"Malformed target HTTP status: {lines[0]}")
                    status_code = int(st_parts[1])
                    for line in lines[1:]:
                        if ":" in line:
                            k, v = line.split(":", 1)
                            headers_map[k.strip().lower()] = v.strip()
                    if "content-length" in headers_map:
                        try:
                            content_length = int(headers_map["content-length"])
                        except ValueError:
                            content_length = None
                    is_chunked = "chunked" in headers_map.get("transfer-encoding", "").lower()
                    hdr_done = True

                if hdr_done:
                    body_len = len(resp_buf) - body_offset
                    if max_bytes is not None and not is_chunked and body_len >= max_bytes:
                        break
                    if content_length is not None and body_len >= content_length:
                        break
                    if is_chunked and resp_buf[body_offset:].endswith(b"0\r\n\r\n"):
                        break

                chunk = outer_sock.recv(16384)
                if not chunk:
                    break
                resp_buf.extend(chunk)

        if not hdr_done:
            raise ProxyTunnelError("Target closed connection before sending HTTP headers")

        raw_body = bytes(resp_buf[body_offset:])
        if is_chunked:
            body = _decode_chunked(raw_body, max_bytes=max_bytes)
        else:
            if content_length is not None:
                raw_body = raw_body[:content_length]
            body = raw_body[:max_bytes] if max_bytes is not None else raw_body
        return status_code, body
    finally:
        try:
            outer_sock.close()
        except OSError:
            pass
        if outer_sock is not tcp_sock:
            try:
                tcp_sock.close()
            except OSError:
                pass


FetchFn = Callable[[str, str, int | None], tuple[int, bytes]]


def run_proxy_checks(
    proxy_url: str,
    *,
    min_download_bytes: int = DEFAULT_MIN_DOWNLOAD_BYTES,
    check_pause_sec: float = 1.0,
    my_ip_url: str | None = None,
    https_check_url: str | None = None,
    download_url: str | None = None,
    timeout: float = 20.0,
    ca_file: str | None = None,
    insecure_proxy: bool = False,
    insecure_target: bool = False,
    fetch_fn: FetchFn | None = None,
) -> list[dict[str, Any]]:
    """Run 3 consecutive verification checks through the hosted HTTPS proxy."""
    if min_download_bytes <= 0:
        min_download_bytes = DEFAULT_MIN_DOWNLOAD_BYTES

    ip_url = (my_ip_url or os.environ.get("URNET_MY_IP_INFO_URL") or DEFAULT_MY_IP_INFO_URL).strip()
    web_url = (https_check_url or os.environ.get("URNET_HTTPS_CHECK_URL") or DEFAULT_HTTPS_CHECK_URL).strip()
    dl_url = (
        download_url
        or os.environ.get("URNET_DOWNLOAD_URL")
        or f"https://speed.cloudflare.com/__down?bytes={min_download_bytes}"
    ).strip()
    dl_limit = max(min_download_bytes + 1, (1 << 20) + 1)

    def _do_fetch(target: str, limit: int | None) -> tuple[int, bytes]:
        if fetch_fn is not None:
            return fetch_fn(proxy_url, target, limit)
        return fetch_via_https_proxy(
            proxy_url,
            target,
            timeout=timeout,
            max_bytes=limit,
            ca_file=ca_file,
            insecure_proxy=insecure_proxy,
            insecure_target=insecure_target,
        )

    checks: list[dict[str, Any]] = []
    for idx in range(3):
        item: dict[str, Any] = {"at": format_rfc3339()}
        t0 = time.monotonic()
        try:
            st_code, raw_ip = _do_fetch(ip_url, 1 << 20)
            if st_code < 200 or st_code >= 300:
                item["error"] = f"IP check HTTP {st_code}"
            else:
                data = json.loads(raw_ip.decode("utf-8"))
                info = data.get("info") if isinstance(data, dict) else None
                if not isinstance(info, dict):
                    item["error"] = "IP check response missing info object"
                else:
                    loc = info.get("location") if isinstance(info.get("location"), dict) else {}
                    country = loc.get("country") if isinstance(loc.get("country"), dict) else {}
                    asn = info.get("asn") if isinstance(info.get("asn"), dict) else {}
                    item["ip"] = str(info.get("ip") or "")
                    item["country"] = str(country.get("name") or "")
                    item["countryCode"] = str(country.get("code") or "").upper()
                    item["city"] = str(loc.get("city") or "")
                    item["asn"] = int(asn.get("number") or 0)
                    item["isp"] = str(asn.get("organization") or "")
        except Exception as exc:  # noqa: BLE001
            item["error"] = redact_secrets(str(exc))
        item["latencyMs"] = int((time.monotonic() - t0) * 1000)

        if not item.get("error"):
            t1 = time.monotonic()
            try:
                web_status, _ = _do_fetch(web_url, 64 << 10)
                item["httpsStatus"] = int(web_status)
                if web_status < 200 or web_status >= 400:
                    item["error"] = f"HTTPS web check HTTP {web_status}"
            except Exception as exc:  # noqa: BLE001
                item["error"] = f"HTTPS web check failed: {redact_secrets(str(exc))}"
            item["latencyMs"] += int((time.monotonic() - t1) * 1000)

        if not item.get("error"):
            t2 = time.monotonic()
            try:
                dl_status, dl_body = _do_fetch(dl_url, dl_limit)
                item["downloadBytes"] = len(dl_body)
                item["downloadMs"] = max(1, int((time.monotonic() - t2) * 1000))
                if dl_status < 200 or dl_status >= 300 or len(dl_body) < min_download_bytes:
                    item["error"] = f"Download incomplete (HTTP {dl_status}, {len(dl_body)} bytes)"
            except Exception as exc:  # noqa: BLE001
                item["error"] = f"Download check failed: {redact_secrets(str(exc))}"

        checks.append(item)
        if idx < 2 and check_pause_sec > 0:
            time.sleep(check_pause_sec)
    return checks
