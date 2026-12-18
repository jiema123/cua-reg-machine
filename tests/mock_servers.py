"""Local TLS mock URnetwork API server, mock HTTPS CONNECT proxy, and mock target HTTPS server."""

from __future__ import annotations

import base64
import datetime as dt
import http.server
import json
import select
import socket
import socketserver
import ssl
import subprocess
import threading
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit


def make_test_jwt(
    network_id: str,
    network_name: str,
    user_id: str = "u-1",
    client_id: str = "",
    days_valid: int = 30,
) -> str:
    now = int(dt.datetime.now(dt.timezone.utc).timestamp())
    exp = now + days_valid * 86400
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    payload_obj: dict[str, Any] = {
        "iat": now,
        "exp": exp,
        "network_id": network_id,
        "network_name": network_name,
        "user_id": user_id,
        "sub": user_id,
    }
    if client_id:
        payload_obj["client_id"] = client_id
    payload = base64.urlsafe_b64encode(json.dumps(payload_obj).encode()).decode().rstrip("=")
    sig = base64.urlsafe_b64encode(b"mock-signature-bytes").decode().rstrip("=")
    return f"{header}.{payload}.{sig}"


def generate_localhost_cert(work_dir: Path) -> tuple[Path, Path]:
    cert_path = work_dir / "localhost.crt"
    key_path = work_dir / "localhost.key"
    cfg_path = work_dir / "openssl.cnf"
    cfg_path.write_text(
        "[req]\n"
        "distinguished_name = dn\n"
        "x509_extensions = v3_req\n"
        "prompt = no\n"
        "[dn]\n"
        "CN = 127.0.0.1\n"
        "[v3_req]\n"
        "subjectAltName = DNS:localhost,IP:127.0.0.1\n"
        "basicConstraints = CA:TRUE\n"
        "keyUsage = digitalSignature,keyEncipherment,keyCertSign\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "7",
            "-config",
            str(cfg_path),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert_path, key_path


class MockTargetServer:
    """Mock target HTTPS server serving /my-ip-info, /web, and /download."""

    def __init__(self, cert_path: Path, key_path: Path) -> None:
        self.ip = "198.51.100.77"
        self.country_code = "US"
        self.country_name = "United States"
        self.city = "Los Angeles"
        self.asn = 7922
        self.isp = "Comcast Residential"
        self.download_size = 1 << 20
        self.web_status = 200
        self.override_by_user: dict[str, dict[str, Any]] = {}
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlsplit(self.path)
                cfg_key = self.headers.get("X-Mock-Proxy-User", "")
                ovr = parent.override_by_user.get(cfg_key, {})

                if parsed.path == "/my-ip-info":
                    payload = {
                        "info": {
                            "ip": ovr.get("ip", parent.ip),
                            "location": {
                                "city": ovr.get("city", parent.city),
                                "country": {
                                    "code": ovr.get("country_code", parent.country_code),
                                    "name": ovr.get("country_name", parent.country_name),
                                },
                            },
                            "asn": {
                                "number": ovr.get("asn", parent.asn),
                                "organization": ovr.get("isp", parent.isp),
                            },
                        }
                    }
                    body = json.dumps(payload).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if parsed.path == "/web":
                    st = int(ovr.get("web_status", parent.web_status))
                    body = b"<html><body>OK</body></html>"
                    self.send_response(st)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if parsed.path.startswith("/download"):
                    qs = parse_qs(parsed.query)
                    req_bytes = int(qs.get("bytes", [parent.download_size])[0])
                    size = int(ovr.get("download_size", req_bytes))
                    body = b"x" * size
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    return

                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

        class ThreadingHTTP(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        self._srv = ThreadingHTTP(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        self._srv.socket = ctx.wrap_socket(self._srv.socket, server_side=True)
        self.port = self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()

    @property
    def base_url(self) -> str:
        return f"https://127.0.0.1:{self.port}"

    def close(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()


class MockHTTPSProxyServer:
    """Real TLS-enabled HTTP CONNECT proxy forwarding tunnels to target server."""

    def __init__(self, cert_path: Path, key_path: Path) -> None:
        self.valid_credentials: dict[str, str] = {}
        self.fail_users: set[str] = set()
        self.connect_count = 0
        self._lock = threading.Lock()
        parent = self

        class ProxyHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                conn: socket.socket = self.request
                conn.settimeout(10.0)
                buf = bytearray()
                try:
                    while b"\r\n\r\n" not in buf:
                        chunk = conn.recv(4096)
                        if not chunk:
                            return
                        buf.extend(chunk)
                        if len(buf) > 32768:
                            return
                    hdr_end = buf.index(b"\r\n\r\n")
                    hdr_text = bytes(buf[:hdr_end]).decode("latin-1", errors="replace")
                    leftover = bytes(buf[hdr_end + 4 :])
                    lines = hdr_text.split("\r\n")
                    req_parts = lines[0].split()
                    if len(req_parts) < 2 or req_parts[0].upper() != "CONNECT":
                        conn.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                        return
                    auth_user = ""
                    auth_pass = ""
                    for line in lines[1:]:
                        if line.lower().startswith("proxy-authorization:"):
                            val = line.split(":", 1)[1].strip()
                            if val.lower().startswith("basic "):
                                decoded = base64.b64decode(val.split(" ", 1)[1]).decode("utf-8", errors="replace")
                                if ":" in decoded:
                                    auth_user, auth_pass = decoded.split(":", 1)
                    if parent.valid_credentials:
                        if auth_user not in parent.valid_credentials or parent.valid_credentials[auth_user] != auth_pass:
                            conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                            return
                    if auth_user in parent.fail_users:
                        conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                        return

                    target = req_parts[1]
                    if target.startswith("["):
                        h_part, p_part = target[1:].split("]:", 1)
                    else:
                        h_part, p_part = target.rsplit(":", 1)
                    target_port = int(p_part)
                    with parent._lock:
                        parent.connect_count += 1

                    upstream = socket.create_connection((h_part, target_port), timeout=10.0)
                    try:
                        conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        if leftover:
                            upstream.sendall(leftover)
                        conn.setblocking(False)
                        upstream.setblocking(False)
                        sockets = [conn, upstream]
                        while sockets:
                            rlist, _, _ = select.select(sockets, [], [], 5.0)
                            if not rlist:
                                break
                            for s in rlist:
                                other = upstream if s is conn else conn
                                try:
                                    data = s.recv(16384)
                                except (ssl.SSLWantReadError, BlockingIOError):
                                    continue
                                except OSError:
                                    data = b""
                                if not data:
                                    return
                                other.setblocking(True)
                                other.sendall(data)
                                other.setblocking(False)
                    finally:
                        upstream.close()
                except Exception:  # noqa: BLE001
                    return

        class ThreadingTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._srv = ThreadingTCP(("127.0.0.1", 0), ProxyHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        self._srv.socket = ctx.wrap_socket(self._srv.socket, server_side=True)
        self.port = self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()


class MockUrnetAPIServer:
    """Mock URnetwork API server over HTTPS."""

    def __init__(self, cert_path: Path, key_path: Path, proxy_port: int) -> None:
        self.proxy_port = proxy_port
        self.tokens: dict[str, dict[str, str]] = {}
        self.remote_proxies_by_net: dict[str, list[dict[str, Any]]] = {}
        self.providers_by_country: dict[str, list[dict[str, Any]]] = {}
        self.removed_clients: list[str] = []
        self.created_clients: list[dict[str, Any]] = []
        self.create_seq = 0
        self.proxy_creds_by_provider: dict[str, tuple[str, str]] = {}
        self.proxy_url_by_provider: dict[str, str] = {}
        self.rate_limit_next_create = False
        self._lock = threading.Lock()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, obj: dict[str, Any]) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def _read_json(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length > 0 else b"{}"
                return json.loads(raw.decode("utf-8"))

            def _auth_net(self) -> str | None:
                auth = self.headers.get("Authorization") or ""
                if not auth.startswith("Bearer "):
                    return None
                tok = auth[len("Bearer ") :].strip()
                meta = parent.tokens.get(tok)
                if not meta:
                    return None
                return meta["network_id"]

            def do_GET(self) -> None:  # noqa: N802
                path = urlsplit(self.path).path
                if path == "/network/provider-locations":
                    self._send_json(
                        200,
                        {
                            "locations": [
                                {
                                    "location_id": "loc-us",
                                    "location_type": "country",
                                    "name": "United States",
                                    "country": "United States",
                                    "country_code": "US",
                                    "provider_count": 25,
                                },
                                {
                                    "location_id": "loc-jp",
                                    "location_type": "country",
                                    "name": "Japan",
                                    "country": "Japan",
                                    "country_code": "JP",
                                    "provider_count": 10,
                                },
                            ]
                        },
                    )
                    return

                net_id = self._auth_net()
                if not net_id:
                    self._send_json(401, {"error": {"message": "unauthorized"}})
                    return

                if path == "/network/user":
                    email = f"{net_id}@example.com"
                    self._send_json(200, {"network_user": {"user_auth": email}})
                    return

                if path == "/auth/refresh":
                    new_tok = make_test_jwt(net_id, f"Net-{net_id}", client_id="cli-refreshed")
                    parent.tokens[new_tok] = {"network_id": net_id, "name": f"Net-{net_id}"}
                    self._send_json(200, {"by_jwt": new_tok})
                    return

                if path == "/network/proxies":
                    with parent._lock:
                        items = list(parent.remote_proxies_by_net.get(net_id, []))
                    self._send_json(200, {"clients": items})
                    return

                self._send_json(404, {"error": {"message": "not found"}})

            def do_POST(self) -> None:  # noqa: N802
                path = urlsplit(self.path).path
                body = self._read_json()

                if path == "/auth/login-with-password":
                    ua = str(body.get("user_auth") or "")
                    pw = str(body.get("password") or "")
                    if pw != "correct-pw":
                        self._send_json(401, {"error": {"message": "unauthorized"}})
                        return
                    net_id = f"net-{ua.split('@')[0]}"
                    tok = make_test_jwt(net_id, f"Net-{net_id}")
                    parent.tokens[tok] = {"network_id": net_id, "name": f"Net-{net_id}"}
                    self._send_json(200, {"network": {"by_jwt": tok, "name": f"Net-{net_id}"}})
                    return

                if path == "/auth/code-login":
                    code = str(body.get("auth_code") or "")
                    if code != "VALID-CODE":
                        self._send_json(401, {"error": {"message": "invalid auth code"}})
                        return
                    tok = make_test_jwt("net-code", "CodeNet")
                    parent.tokens[tok] = {"network_id": "net-code", "name": "CodeNet"}
                    self._send_json(200, {"by_jwt": tok})
                    return

                net_id = self._auth_net()
                if not net_id:
                    self._send_json(401, {"error": {"message": "unauthorized"}})
                    return

                if path == "/auth/network-refresh":
                    new_tok = make_test_jwt(net_id, f"Net-{net_id}")
                    parent.tokens[new_tok] = {"network_id": net_id, "name": f"Net-{net_id}"}
                    self._send_json(200, {"by_jwt": new_tok})
                    return

                if path == "/network/find-providers2":
                    excl = set(body.get("exclude_client_ids") or [])
                    specs = body.get("specs") or [{}]
                    loc_id = specs[0].get("location_id", "loc-us")
                    cc = "JP" if loc_id == "loc-jp" else "US"
                    provs = [
                        p
                        for p in parent.providers_by_country.get(cc, [])
                        if p.get("client_id") not in excl
                    ]
                    self._send_json(200, {"providers": provs})
                    return

                if path == "/network/auth-client":
                    with parent._lock:
                        if parent.rate_limit_next_create:
                            parent.rate_limit_next_create = False
                            self._send_json(429, {"error": {"message": "rate limit exceeded", "client_limit_exceeded": True}})
                            return
                        existing = parent.remote_proxies_by_net.setdefault(net_id, [])
                        if len(existing) >= 1:
                            self._send_json(429, {"error": {"message": "client limit exceeded", "client_limit_exceeded": True}})
                            return
                        parent.create_seq += 1
                        seq = parent.create_seq
                        prov_id = (
                            body.get("proxy_config", {})
                            .get("initial_device_state", {})
                            .get("location", {})
                            .get("connect_location_id", {})
                            .get("client_id", "")
                        )
                        cid = f"cli-{seq}"
                        pid = f"px-{seq}"
                        if prov_id in parent.proxy_url_by_provider:
                            https_url = parent.proxy_url_by_provider[prov_id]
                        else:
                            u, pw = parent.proxy_creds_by_provider.get(prov_id, (f"u{seq}", f"p{seq}"))
                            https_url = f"https://{u}:{pw}@127.0.0.1:{parent.proxy_port}"
                        entry = {
                            "client_id": cid,
                            "description": body.get("description", ""),
                            "create_time": dt.datetime.now(dt.timezone.utc).isoformat(),
                            "proxy_client": {"proxy_id": pid, "https_proxy_url": https_url},
                        }
                        existing.append(entry)
                        parent.created_clients.append({"account": net_id, "provider": prov_id, "client_id": cid})
                    self._send_json(
                        200,
                        {
                            "client_id": cid,
                            "proxy_config_result": {"proxy_id": pid, "https_proxy_url": https_url},
                        },
                    )
                    return

                if path == "/network/remove-client":
                    cid = str(body.get("client_id") or "")
                    with parent._lock:
                        cur = parent.remote_proxies_by_net.get(net_id, [])
                        kept = [c for c in cur if c.get("client_id") != cid]
                        if len(kept) == len(cur):
                            self._send_json(404, {"error": {"message": "client does not exist"}})
                            return
                        parent.remote_proxies_by_net[net_id] = kept
                        parent.removed_clients.append(cid)
                    self._send_json(200, {})
                    return

                self._send_json(404, {"error": {"message": "not found"}})

        class ThreadingHTTP(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        self._srv = ThreadingHTTP(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        self._srv.socket = ctx.wrap_socket(self._srv.socket, server_side=True)
        self.port = self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()

    @property
    def base_url(self) -> str:
        return f"https://127.0.0.1:{self.port}"

    def close(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()
