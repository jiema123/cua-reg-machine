"""Tests for FlClash YAML, Shadowrocket subscriptions, family JSON import/export, and CLI/Shell E2E."""

from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.mock_servers import (
    MockHTTPSProxyServer,
    MockTargetServer,
    MockUrnetAPIServer,
    generate_localhost_cert,
)
from urnet_residential import cli
from urnet_residential.exporter import (
    build_flclash_yaml,
    build_shadowrocket_bundle,
    export_family_json,
    hosted_shadowrocket_uri,
    import_family_json,
)
from urnet_residential.state import StateStore

REPO_ROOT = Path(__file__).resolve().parent.parent


class ExportAndCLITest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cert_path, self.key_path = generate_localhost_cert(self.root)
        self.target_srv = MockTargetServer(self.cert_path, self.key_path)
        self.proxy_srv = MockHTTPSProxyServer(self.cert_path, self.key_path)
        self.api_srv = MockUrnetAPIServer(self.cert_path, self.key_path, proxy_port=self.proxy_srv.port)
        self.store = StateStore(self.root / "state")

        self.api_srv.providers_by_country["US"] = [
            {
                "client_id": "prov-e2e",
                "tier": 0,
                "estimated_bytes_per_second": 2500 * 1024,
                "has_estimated_bytes_per_second": True,
                "location": {"country": "United States", "country_code": "US", "city": "San Jose"},
            }
        ]
        self.api_srv.proxy_creds_by_provider["prov-e2e"] = ("e2euser", "e2esecret99")
        self.proxy_srv.valid_credentials["e2euser"] = "e2esecret99"

    def tearDown(self) -> None:
        self.api_srv.close()
        self.proxy_srv.close()
        self.target_srv.close()
        self.tmp.cleanup()

    def test_shadowrocket_uri_formatting(self) -> None:
        p = {
            "clientId": "cli-sr-1",
            "providerId": "prov-sr-1",
            "country": "United States",
            "httpsProxyUrl": "https://alice:s3cr3t@198.51.100.7:8443",
        }
        name, sr_uri, deep_link = hosted_shadowrocket_uri(p)
        self.assertTrue(name.startswith("URnetwork-United States-"))
        want_b64 = base64.urlsafe_b64encode(b"alice:s3cr3t@198.51.100.7:8443").decode("ascii")
        self.assertTrue(sr_uri.startswith(f"https://{want_b64}?remarks="))
        self.assertNotIn("+", sr_uri)
        self.assertEqual(deep_link, f"shadowrocket://add/{sr_uri}")

        # IPv6 without credentials
        _, ipv6_uri, _ = hosted_shadowrocket_uri(
            {"clientId": "c2", "providerId": "p2", "country": "DE", "httpsProxyUrl": "https://[2001:db8::9]:443"}
        )
        want_ipv6_b64 = base64.urlsafe_b64encode(b"[2001:db8::9]:443").decode("ascii")
        self.assertTrue(ipv6_uri.startswith(f"https://{want_ipv6_b64}?remarks="))

    def test_family_import_export_and_multi_node_templates(self) -> None:
        payload = {
            "format": "urnetd-hosted-family",
            "version": 1,
            "records": [
                {
                    "accountId": "acct-a",
                    "accountAlias": "Alpha",
                    "networkName": "NetA",
                    "proxy": {
                        "owned": True,
                        "kept": True,
                        "clientId": "cli-a1",
                        "providerId": "prov-a1",
                        "country": "US",
                        "httpsProxyUrl": "https://ua:pw1@203.0.113.10:8443?sni=edge.example",
                        "checks": [
                            {"at": "2026-12-12T00:00:00Z", "ip": "203.0.113.10", "countryCode": "US", "city": "Miami", "httpsStatus": 200, "downloadBytes": 1048576, "latencyMs": 100}
                        ],
                    },
                },
                {
                    "accountId": "acct-b",
                    "accountAlias": "Beta",
                    "networkName": "NetB",
                    "proxy": {
                        "owned": True,
                        "kept": True,
                        "clientId": "cli-b1",
                        "providerId": "prov-b1",
                        "country": "JP",
                        "httpsProxyUrl": "https://ub:pw2@203.0.113.20:8443",
                        "checks": [
                            {"at": "2026-12-12T00:00:00Z", "ip": "203.0.113.20", "countryCode": "JP", "city": "Tokyo", "httpsStatus": 200, "downloadBytes": 1048576, "latencyMs": 80}
                        ],
                    },
                },
            ],
        }
        res_imp = import_family_json(self.store, json.dumps(payload).encode("utf-8"), mode="merge")
        self.assertEqual(res_imp["added"], 2)
        res_skip = import_family_json(self.store, json.dumps(payload).encode("utf-8"), mode="skip_existing")
        self.assertEqual(res_skip["skipped"], 2)

        exported = export_family_json(self.store)
        self.assertEqual(exported["format"], "urnetd-hosted-family")
        self.assertEqual(exported["version"], 1)
        self.assertEqual(len(exported["records"]), 2)

        fl = build_flclash_yaml(self.store, client="flclash", scope="kept")
        self.assertEqual(fl["count"], 2)
        yaml_text = fl["yaml"]
        self.assertTrue(yaml_text.startswith("# Client: FlClash\n"))
        self.assertIn("log-level: warning", yaml_text)
        self.assertIn("unified-delay: true", yaml_text)
        self.assertIn("profile:\n  store-selected: true\n  store-fake-ip: true", yaml_text)
        self.assertIn("type: http", yaml_text)
        self.assertIn('sni: "edge.example"', yaml_text)
        self.assertIn("tls: true", yaml_text)
        self.assertIn("type: select", yaml_text)
        self.assertIn("type: url-test", yaml_text)
        self.assertIn("type: fallback", yaml_text)
        self.assertIn("interval: 1800\n    lazy: true", yaml_text)
        self.assertNotIn("rule-providers:", yaml_text)
        self.assertNotIn("RULE-SET,apple-news", yaml_text)
        self.assertIn("rules:\n  - DOMAIN-SUFFIX,muse.ai,Proxy", yaml_text)
        self.assertIn("  - AND,((DOMAIN-SUFFIX,metaaivm.com),(NETWORK,UDP)),REJECT", yaml_text)
        self.assertIn("  - AND,((DOMAIN-SUFFIX,muse.ai),(NETWORK,UDP)),REJECT", yaml_text)
        self.assertIn("  - AND,((DOMAIN-SUFFIX,meta.ai),(NETWORK,UDP)),REJECT", yaml_text)
        self.assertIn("  - DOMAIN,gspe1-ssl.ls.apple.com,Proxy", yaml_text)
        self.assertIn("  - DOMAIN,news-client-search.apple.com,Proxy", yaml_text)
        self.assertIn("- MATCH,DIRECT", yaml_text)

        sr = build_shadowrocket_bundle(self.store, scope="kept")
        self.assertEqual(sr["count"], 2)
        decoded = base64.b64decode(sr["base64Subscription"].strip()).decode("utf-8")
        lines = [ln for ln in decoded.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 2)
        self.assertTrue(all(ln.startswith("https://") for ln in lines))

    def _run_cli(self, args: list[str], *, stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["URNET_API_URL"] = self.api_srv.base_url
        env["URNET_CA_FILE"] = str(self.cert_path)
        env["URNET_MY_IP_INFO_URL"] = f"{self.target_srv.base_url}/my-ip-info"
        env["URNET_HTTPS_CHECK_URL"] = f"{self.target_srv.base_url}/web"
        env["URNET_DOWNLOAD_URL"] = f"{self.target_srv.base_url}/download?bytes=65536"
        return subprocess.run(
            [str(REPO_ROOT / "bin" / "urnet-residential"), "--state-dir", str(self.root / "cli-state"), *args],
            input=stdin_text,
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )

    def test_cli_and_shell_e2e_redaction_and_permissions(self) -> None:
        help_res = subprocess.run(
            [str(REPO_ROOT / "bin" / "urnet-residential"), "--help"],
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertIn("export-flclash", help_res.stdout)

        login_res = self._run_cli(
            ["login", "--user", "e2e@example.com", "--password-stdin", "--alias", "e2e", "--json"],
            stdin_text="correct-pw\n",
        )
        self.assertEqual(login_res.returncode, 0, login_res.stderr)
        self.assertNotIn("correct-pw", login_res.stdout)
        login_json = json.loads(login_res.stdout)
        self.assertTrue(login_json["ok"])
        self.assertEqual(login_json["account"]["userAuth"], "e2***@example.com")

        out_dir = self.root / "out"
        auto_res = self._run_cli(
            [
                "auto",
                "--country",
                "US",
                "--min-speed",
                "1500",
                "--min-download-bytes",
                "65536",
                "--retest-interval",
                "0",
                "--check-pause",
                "0",
                "--out-dir",
                str(out_dir),
                "--json",
            ]
        )
        self.assertEqual(auto_res.returncode, 0, auto_res.stdout + auto_res.stderr)
        # Ensure raw proxy password never leaks to stdout or stderr
        self.assertNotIn("e2esecret99", auto_res.stdout)
        self.assertNotIn("e2esecret99", auto_res.stderr)
        auto_json = json.loads(auto_res.stdout)
        self.assertTrue(auto_json["ok"])
        self.assertEqual(auto_json["hunt"]["status"], "kept")
        self.assertEqual(auto_json["hunt"]["candidate"]["ippureUrl"], "https://ippure.com/?ip=198.51.100.77")
        self.assertEqual(auto_json["exports"]["nodeCount"], 1)

        rep_res = self._run_cli(
            [
                "reputation",
                "--account",
                "e2e",
                "--client-id",
                auto_json["hunt"]["candidate"]["clientId"],
                "--ippure",
                "3",
                "--scamalytics",
                "0",
                "--residential",
                "--json",
            ]
        )
        self.assertEqual(rep_res.returncode, 0, rep_res.stdout + rep_res.stderr)
        rep_json = json.loads(rep_res.stdout)
        self.assertTrue(rep_json["ok"])
        self.assertEqual(rep_json["proxy"]["ippureScore"], 3)
        self.assertEqual(rep_json["proxy"]["ippureUrl"], "https://ippure.com/?ip=198.51.100.77")

        fl_path = Path(auto_json["exports"]["files"]["flclashYaml"])
        sr_path = Path(auto_json["exports"]["files"]["shadowrocketText"])
        sr_b64_path = Path(auto_json["exports"]["files"]["shadowrocketBase64"])
        fam_path = Path(auto_json["exports"]["files"]["familyJson"])
        for fp in (fl_path, sr_path, sr_b64_path, fam_path):
            self.assertTrue(fp.exists(), f"Missing output file {fp}")
            self.assertEqual(stat.S_IMODE(os.stat(fp).st_mode), 0o600)

        fl_text = fl_path.read_text(encoding="utf-8")
        self.assertIn("e2esecret99", fl_text)
        self.assertIn("log-level: warning", fl_text)
        self.assertIn("DOMAIN-SUFFIX,muse.ai,Proxy", fl_text)
        self.assertNotIn("rule-providers:", fl_text)
        self.assertIn("shadowrocket://add/https://", sr_path.read_text(encoding="utf-8"))

        # Test scripts/auto_residential.sh wrapper end-to-end with a second account
        self._run_cli(
            ["login", "--user", "e2e2@example.com", "--password-stdin", "--alias", "e2e2", "--json"],
            stdin_text="correct-pw\n",
        )
        out_dir2 = self.root / "out-sh"
        env = os.environ.copy()
        env["URNET_API_URL"] = self.api_srv.base_url
        env["URNET_CA_FILE"] = str(self.cert_path)
        env["URNET_MY_IP_INFO_URL"] = f"{self.target_srv.base_url}/my-ip-info"
        env["URNET_HTTPS_CHECK_URL"] = f"{self.target_srv.base_url}/web"
        env["URNET_DOWNLOAD_URL"] = f"{self.target_srv.base_url}/download?bytes=65536"
        env["URNET_RESIDENTIAL_STATE_DIR"] = str(self.root / "cli-state")
        sh_res = subprocess.run(
            [
                str(REPO_ROOT / "scripts" / "auto_residential.sh"),
                "--country",
                "US",
                "--min-speed",
                "1500",
                "--retest-interval",
                "0",
                "--out-dir",
                str(out_dir2),
                "--",
                "--min-download-bytes",
                "65536",
                "--check-pause",
                "0",
                "--multi-account",
            ],
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )
        self.assertEqual(sh_res.returncode, 0, sh_res.stdout + sh_res.stderr)
        sh_json = json.loads(sh_res.stdout)
        self.assertTrue(sh_json["ok"])
        self.assertEqual(sh_json["exports"]["nodeCount"], 2)

    def _run_cli_inproc(self, state_dir: Path, args: list[str]) -> tuple[int, str, str]:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = cli.main(
                [
                    "--state-dir",
                    str(state_dir),
                    "--api-url",
                    self.api_srv.base_url,
                    "--ca-file",
                    str(self.cert_path),
                    *args,
                ]
            )
        return rc, out_buf.getvalue(), err_buf.getvalue()

    def test_subdomain_token_and_userpass_redaction_across_hunt_keep_export_and_list_remote(self) -> None:
        sub_tok = "06H7aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789AbCdEfGhIjKlMnOpQr"
        sub_url = f"https://{sub_tok}.by-us-fmt-5-edge-3.bringyour.com:7161"
        masked_sub_url = "https://***.by-us-fmt-5-edge-3.bringyour.com:7161"

        userpass_url = f"https://upuser:upsecret88@127.0.0.1:{self.proxy_srv.port}"
        masked_userpass_url = f"https://***@127.0.0.1:{self.proxy_srv.port}"

        self.api_srv.providers_by_country["US"] = [
            {
                "client_id": "prov-sub",
                "tier": 0,
                "estimated_bytes_per_second": 3000 * 1024,
                "has_estimated_bytes_per_second": True,
                "location": {"country": "United States", "country_code": "US", "city": "San Jose"},
            },
            {
                "client_id": "prov-up",
                "tier": 0,
                "estimated_bytes_per_second": 2800 * 1024,
                "has_estimated_bytes_per_second": True,
                "location": {"country": "United States", "country_code": "US", "city": "Seattle"},
            },
        ]
        self.api_srv.proxy_url_by_provider["prov-sub"] = sub_url
        self.api_srv.proxy_url_by_provider["prov-up"] = userpass_url

        st_dir = self.root / "sub-cli-state"
        for alias in ("acct-sub", "acct-up"):
            rc, out, err = self._run_cli_inproc(
                st_dir,
                ["login", "--user", f"{alias}@example.com", "--password", "correct-pw", "--alias", alias, "--json"],
            )
            self.assertEqual(rc, 0, err)
            self.assertTrue(json.loads(out)["ok"])

        def _fake_fetch(proxy_url: str, target_url: str, max_bytes: int | None = None, **_: object) -> tuple[int, bytes]:
            if target_url.endswith("/my-ip-info"):
                ip = "198.51.100.88" if sub_tok in proxy_url else "198.51.100.99"
                payload = {
                    "info": {
                        "ip": ip,
                        "location": {"city": "San Jose", "country": {"code": "US", "name": "United States"}},
                        "asn": {"number": 7922, "organization": "Comcast Residential"},
                    }
                }
                return 200, json.dumps(payload).encode("utf-8")
            if target_url.endswith("/web"):
                return 200, b"<html><body>OK</body></html>"
            return 200, b"x" * 65536

        with mock.patch("urnet_residential.proxy_client.fetch_via_https_proxy", side_effect=_fake_fetch):
            # 1) Hunt subdomain-token proxy
            rc, out, err = self._run_cli_inproc(
                st_dir,
                [
                    "hunt",
                    "--account",
                    "acct-sub",
                    "--country",
                    "US",
                    "--min-speed",
                    "1500",
                    "--min-download-bytes",
                    "65536",
                    "--retest-interval",
                    "0",
                    "--check-pause",
                    "0",
                    "--json",
                ],
            )
            self.assertEqual(rc, 0, out + err)
            self.assertNotIn(sub_tok, out)
            self.assertNotIn(sub_tok, err)
            hunt_sub = json.loads(out)
            self.assertEqual(hunt_sub["candidate"]["maskedHttpsUrl"], masked_sub_url)
            self.assertNotIn("httpsProxyUrl", hunt_sub["candidate"])

            # 2) Hunt user:pass@ proxy
            rc, out, err = self._run_cli_inproc(
                st_dir,
                [
                    "hunt",
                    "--account",
                    "acct-up",
                    "--country",
                    "US",
                    "--exclude-client",
                    "prov-sub",
                    "--min-speed",
                    "1500",
                    "--min-download-bytes",
                    "65536",
                    "--retest-interval",
                    "0",
                    "--check-pause",
                    "0",
                    "--json",
                ],
            )
            self.assertEqual(rc, 0, out + err)
            self.assertNotIn("upsecret88", out)
            self.assertNotIn("upuser", out)
            hunt_up = json.loads(out)
            self.assertEqual(hunt_up["candidate"]["maskedHttpsUrl"], masked_userpass_url)
            self.assertNotIn("httpsProxyUrl", hunt_up["candidate"])

        # 3) Record reputation & keep both via real CLI subprocesses -> verify keep --json redaction
        for alias, cid, expected_masked in (
            ("acct-sub", hunt_sub["candidate"]["clientId"], masked_sub_url),
            ("acct-up", hunt_up["candidate"]["clientId"], masked_userpass_url),
        ):
            rc, out, err = self._run_cli_inproc(
                st_dir,
                ["reputation", "--account", alias, "--client-id", cid, "--ippure", "4", "--scamalytics", "0", "--residential", "--json"],
            )
            self.assertEqual(rc, 0, out + err)
            rc, out, err = self._run_cli_inproc(
                st_dir,
                ["keep", "--account", alias, "--client-id", cid, "--json"],
            )
            self.assertEqual(rc, 0, out + err)
            self.assertNotIn(sub_tok, out)
            self.assertNotIn("upsecret88", out)
            keep_json = json.loads(out)
            self.assertTrue(keep_json["proxy"]["kept"])
            self.assertEqual(keep_json["proxy"]["maskedHttpsUrl"], expected_masked)
            self.assertNotIn("httpsProxyUrl", keep_json["proxy"])

        # 4) export-shadowrocket --json redaction + full credential preservation in exported files
        sr_txt = self.root / "sr_tokens.txt"
        sr_b64 = self.root / "sr_tokens.sub.txt"
        fl_yml = self.root / "fl_tokens.yaml"
        rc, out, err = self._run_cli_inproc(
            st_dir,
            [
                "export-shadowrocket",
                "--scope",
                "kept",
                "--output",
                str(sr_txt),
                "--base64-output",
                str(sr_b64),
                "--json",
            ],
        )
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn(sub_tok, out)
        self.assertNotIn("upsecret88", out)
        sr_json = json.loads(out)
        self.assertEqual(sr_json["count"], 2)
        masked_urls = [e["maskedHttpsUrl"] for e in sr_json["entries"]]
        self.assertIn(masked_sub_url, masked_urls)
        self.assertIn(masked_userpass_url, masked_urls)
        for entry in sr_json["entries"]:
            self.assertNotIn("uri", entry)
            self.assertNotIn("deepLink", entry)
            self.assertNotIn("httpsProxyUrl", entry)

        sr_file_text = sr_txt.read_text(encoding="utf-8")
        sr_decoded = base64.b64decode(sr_b64.read_text(encoding="utf-8").strip()).decode("utf-8")
        want_sub_b64 = base64.urlsafe_b64encode(
            f"{sub_tok.lower()}.by-us-fmt-5-edge-3.bringyour.com:7161".encode()
        ).decode("ascii")
        want_up_b64 = base64.urlsafe_b64encode(f"upuser:upsecret88@127.0.0.1:{self.proxy_srv.port}".encode()).decode("ascii")
        self.assertIn(want_sub_b64, sr_file_text)
        self.assertIn(want_up_b64, sr_file_text)
        self.assertIn(want_sub_b64, sr_decoded)
        self.assertIn(want_up_b64, sr_decoded)

        # export-flclash preserves full subdomain token & user:pass in file
        rc, out, err = self._run_cli_inproc(
            st_dir,
            ["export-flclash", "--scope", "kept", "--output", str(fl_yml), "--json"],
        )
        self.assertEqual(rc, 0, out + err)
        fl_text = fl_yml.read_text(encoding="utf-8")
        self.assertIn(f"{sub_tok.lower()}.by-us-fmt-5-edge-3.bringyour.com", fl_text)
        self.assertIn("upsecret88", fl_text)

        # export-shadowrocket --show-secret --json returns raw credentials when explicitly requested
        rc, out, err = self._run_cli_inproc(
            st_dir,
            [
                "export-shadowrocket",
                "--scope",
                "kept",
                "--output",
                str(sr_txt),
                "--show-secret",
                "--json",
            ],
        )
        self.assertEqual(rc, 0, out + err)
        sr_secret_json = json.loads(out)
        raw_urls = [e["httpsProxyUrl"] for e in sr_secret_json["entries"]]
        self.assertIn(sub_url, raw_urls)
        self.assertIn(userpass_url, raw_urls)

        # 5) list --remote --json redacts auth_token and https_proxy_url by default, preserves with --show-secret
        remote_top_tok = "99Z1aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789AbCdEfGhIjKlMnOpQr"
        self.api_srv.remote_proxies_by_net["net-acct-sub"] = [
            {
                "client_id": "rem-sub-1",
                "auth_token": remote_top_tok,
                "proxy_client": {
                    "proxy_id": "px-rem-1",
                    "auth_token": sub_tok,
                    "https_proxy_url": sub_url,
                },
            },
            {
                "client_id": "rem-up-2",
                "proxy_client": {
                    "proxy_id": "px-rem-2",
                    "auth_token": "shorttok",
                    "https_proxy_url": userpass_url,
                },
            },
        ]

        rc, out, err = self._run_cli_inproc(st_dir, ["list", "--account", "acct-sub", "--remote", "--json"])
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn(sub_tok, out)
        self.assertNotIn(remote_top_tok, out)
        self.assertNotIn("upsecret88", out)
        self.assertNotIn("shorttok", out)
        list_json = json.loads(out)
        rem = list_json["remoteClients"]
        self.assertEqual(len(rem), 2)
        self.assertEqual(rem[0]["auth_token"], "99Z1...")
        self.assertEqual(rem[0]["proxy_client"]["auth_token"], "06H7...")
        self.assertEqual(rem[0]["proxy_client"]["https_proxy_url"], masked_sub_url)
        self.assertEqual(rem[1]["proxy_client"]["auth_token"], "***")
        self.assertEqual(rem[1]["proxy_client"]["https_proxy_url"], masked_userpass_url)

        rc, out, err = self._run_cli_inproc(
            st_dir, ["list", "--account", "acct-sub", "--remote", "--show-secret", "--json"]
        )
        self.assertEqual(rc, 0, out + err)
        list_secret = json.loads(out)
        rem_raw = list_secret["remoteClients"]
        self.assertEqual(rem_raw[0]["auth_token"], remote_top_tok)
        self.assertEqual(rem_raw[0]["proxy_client"]["auth_token"], sub_tok)
        self.assertEqual(rem_raw[0]["proxy_client"]["https_proxy_url"], sub_url)
        self.assertEqual(rem_raw[1]["proxy_client"]["auth_token"], "shorttok")
        self.assertEqual(rem_raw[1]["proxy_client"]["https_proxy_url"], userpass_url)


if __name__ == "__main__":
    unittest.main()
