"""Tests for FlClash YAML, Shadowrocket subscriptions, family JSON import/export, and CLI/Shell E2E."""

from __future__ import annotations

import base64
import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.mock_servers import (
    MockHTTPSProxyServer,
    MockTargetServer,
    MockUrnetAPIServer,
    generate_localhost_cert,
)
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
        self.assertIn("type: http", yaml_text)
        self.assertIn('sni: "edge.example"', yaml_text)
        self.assertIn("tls: true", yaml_text)
        self.assertIn("type: select", yaml_text)
        self.assertIn("type: url-test", yaml_text)
        self.assertIn("type: fallback", yaml_text)
        self.assertIn("rule-providers:\n  apple-news:", yaml_text)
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
        self.assertEqual(auto_json["exports"]["nodeCount"], 1)

        fl_path = Path(auto_json["exports"]["files"]["flclashYaml"])
        sr_path = Path(auto_json["exports"]["files"]["shadowrocketText"])
        sr_b64_path = Path(auto_json["exports"]["files"]["shadowrocketBase64"])
        fam_path = Path(auto_json["exports"]["files"]["familyJson"])
        for fp in (fl_path, sr_path, sr_b64_path, fam_path):
            self.assertTrue(fp.exists(), f"Missing output file {fp}")
            self.assertEqual(stat.S_IMODE(os.stat(fp).st_mode), 0o600)

        self.assertIn("e2esecret99", fl_path.read_text(encoding="utf-8"))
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


if __name__ == "__main__":
    unittest.main()
