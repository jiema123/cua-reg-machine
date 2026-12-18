"""Tests for TLS-in-TLS proxy checking, provider speed filtering, hunting, multi-account rotation, and removal."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tests.mock_servers import (
    MockHTTPSProxyServer,
    MockTargetServer,
    MockUrnetAPIServer,
    generate_localhost_cert,
)
from urnet_residential.accounts_ops import login_account
from urnet_residential.api import UrnetAPIClient
from urnet_residential.hunt import (
    create_hosted_proxy,
    hunt_residential,
    keep_hosted_proxy,
    record_reputation,
    remove_hosted_proxy,
)
from urnet_residential.state import StateStore


class HuntAndProxyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cert_path, self.key_path = generate_localhost_cert(self.root)
        self.target_srv = MockTargetServer(self.cert_path, self.key_path)
        self.proxy_srv = MockHTTPSProxyServer(self.cert_path, self.key_path)
        self.api_srv = MockUrnetAPIServer(self.cert_path, self.key_path, proxy_port=self.proxy_srv.port)
        self.store = StateStore(self.root / "state")
        self.api = UrnetAPIClient(self.api_srv.base_url, ca_file=str(self.cert_path))

        login_account(self.store, self.api, user="acct1@example.com", password="correct-pw", alias="acct1")
        login_account(self.store, self.api, user="acct2@example.com", password="correct-pw", alias="acct2", activate=False)

        self.api_srv.providers_by_country["US"] = [
            {
                "client_id": "prov-slow",
                "tier": 0,
                "estimated_bytes_per_second": 500 * 1024,
                "has_estimated_bytes_per_second": True,
                "location": {"country": "United States", "country_code": "US", "city": "Miami"},
            },
            {
                "client_id": "prov-bad-proxy",
                "tier": 0,
                "estimated_bytes_per_second": 2200 * 1024,
                "has_estimated_bytes_per_second": True,
                "location": {"country": "United States", "country_code": "US", "city": "Dallas"},
            },
            {
                "client_id": "prov-good",
                "tier": 0,
                "estimated_bytes_per_second": 3000 * 1024,
                "has_estimated_bytes_per_second": True,
                "location": {"country": "United States", "country_code": "US", "city": "Seattle"},
            },
        ]
        self.api_srv.proxy_creds_by_provider["prov-bad-proxy"] = ("baduser", "badpass")
        self.api_srv.proxy_creds_by_provider["prov-good"] = ("gooduser", "goodpass")
        self.proxy_srv.valid_credentials["baduser"] = "badpass"
        self.proxy_srv.valid_credentials["gooduser"] = "goodpass"
        self.proxy_srv.fail_users.add("baduser")

    def tearDown(self) -> None:
        self.api_srv.close()
        self.proxy_srv.close()
        self.target_srv.close()
        self.tmp.cleanup()

    def test_speed_filter_reject_cleanup_and_pass(self) -> None:
        _, _, tok, _ = self.store.get_account_token("acct1")
        provs, _, raw_cnt, _ = self.api.find_providers(tok, "US", min_speed_kbps=1500)
        self.assertEqual(raw_cnt, 3)
        self.assertEqual([p["client_id"] for p in provs], ["prov-bad-proxy", "prov-good"])

        res = hunt_residential(
            self.store,
            self.api,
            country="US",
            account="acct1",
            min_speed_kbps=1500,
            min_download_bytes=65536,
            retest_interval_sec=0,
            check_pause_sec=0,
            auto_keep=False,
            my_ip_url=f"{self.target_srv.base_url}/my-ip-info",
            https_check_url=f"{self.target_srv.base_url}/web",
            download_url=f"{self.target_srv.base_url}/download?bytes=65536",
            ca_file=str(self.cert_path),
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "awaiting_review")
        self.assertEqual(res["triedCount"], 2)
        self.assertEqual(res["rejectedCount"], 1)
        self.assertEqual(self.api_srv.removed_clients, ["cli-1"])
        cand = res["candidate"]
        self.assertEqual(cand["providerId"], "prov-good")
        self.assertEqual(cand["exitIp"], "198.51.100.77")
        self.assertEqual(cand["passedChecks"], 6)
        self.assertFalse(cand["kept"])
        self.assertNotIn("httpsProxyUrl", cand)
        self.assertIn("https://***@127.0.0.1:", cand["maskedHttpsUrl"])
        self.assertEqual(cand["ping0Url"], "https://ping0.cc/ip/198.51.100.77")
        self.assertEqual(cand["ippureUrl"], "https://ippure.com/?ip=198.51.100.77")
        self.assertEqual(cand["scamalyticsUrl"], "https://scamalytics.com/ip/198.51.100.77")

        # Keep without reputation fails unless --force or reputation recorded
        with self.assertRaises(RuntimeError):
            keep_hosted_proxy(self.store, account="acct1", client_id=cand["clientId"])

        # IPPure > 10 fails keep threshold; IPPure <= 10 + Scamalytics <= 10 succeeds without Ping0
        record_reputation(
            self.store,
            account="acct1",
            client_id=cand["clientId"],
            ippure=15,
            scam=0,
            residential=True,
        )
        with self.assertRaises(RuntimeError):
            keep_hosted_proxy(self.store, account="acct1", client_id=cand["clientId"])

        record_reputation(
            self.store,
            account="acct1",
            client_id=cand["clientId"],
            ippure=4,
            scam=0,
            residential=True,
        )
        _, kept_ippure = keep_hosted_proxy(self.store, account="acct1", client_id=cand["clientId"])
        self.assertTrue(kept_ippure["kept"])
        self.assertEqual(kept_ippure["ippureScore"], 4)

        record_reputation(
            self.store,
            account="acct1",
            client_id=cand["clientId"],
            ping0=5,
            shared=2,
            scam=0,
            residential=True,
        )
        _, kept_rec = keep_hosted_proxy(self.store, account="acct1", client_id=cand["clientId"])
        self.assertTrue(kept_rec["kept"])

    def test_existing_proxy_protection_and_multi_account_rotation(self) -> None:
        # Occupy acct1 remotely
        self.api_srv.remote_proxies_by_net["net-acct1"] = [
            {
                "client_id": "existing-1",
                "proxy_client": {"proxy_id": "px-ex", "https_proxy_url": f"https://gooduser:goodpass@127.0.0.1:{self.proxy_srv.port}"},
            }
        ]
        # Single-account mode must protect existing proxy
        with self.assertRaises(RuntimeError):
            hunt_residential(
                self.store,
                self.api,
                country="US",
                account="acct1",
                retest_interval_sec=0,
                check_pause_sec=0,
            )

        # Multi-account mode skips acct1 and uses acct2
        res = hunt_residential(
            self.store,
            self.api,
            country="US",
            multi_account=True,
            min_speed_kbps=1500,
            min_download_bytes=65536,
            retest_interval_sec=0,
            check_pause_sec=0,
            auto_keep=True,
            my_ip_url=f"{self.target_srv.base_url}/my-ip-info",
            https_check_url=f"{self.target_srv.base_url}/web",
            download_url=f"{self.target_srv.base_url}/download?bytes=65536",
            ca_file=str(self.cert_path),
        )
        self.assertEqual(res["status"], "kept")
        self.assertEqual(res["candidate"]["accountAlias"], "acct2")
        self.assertTrue(any("acct1" in s for s in res["skippedAccounts"]))

        # Force remote remove releases kept proxy
        aid, cid = remove_hosted_proxy(
            self.store,
            self.api,
            account="acct2",
            client_id=res["candidate"]["clientId"],
            force_remote=True,
        )
        self.assertIn(cid, self.api_srv.removed_clients)
        self.assertEqual(self.api_srv.remote_proxies_by_net.get("net-acct2", []), [])

    def test_rate_limit_five_per_minute(self) -> None:
        # 5 creates within window -> 6th raises RateLimitWaitError
        for i in range(5):
            _, _, rec = create_hosted_proxy(
                self.store,
                self.api,
                account="acct1",
                provider_id="prov-good",
                country="US",
                rate_limit_window_sec=60.0,
            )
            remove_hosted_proxy(self.store, self.api, account="acct1", client_id=rec["clientId"])

        from urnet_residential.hunt import RateLimitWaitError

        with self.assertRaises(RateLimitWaitError):
            create_hosted_proxy(
                self.store,
                self.api,
                account="acct1",
                provider_id="prov-good",
                country="US",
                rate_limit_window_sec=60.0,
            )


if __name__ == "__main__":
    unittest.main()
