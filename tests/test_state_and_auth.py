"""Unit tests for state storage, 0600 permissions, redaction, login, and token refresh."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from tests.mock_servers import MockUrnetAPIServer, generate_localhost_cert, make_test_jwt
from urnet_residential.accounts_ops import (
    list_accounts,
    login_account,
    refresh_account,
    remove_account,
    set_account_enabled,
    set_active_account,
)
from urnet_residential.api import UrnetAPIClient
from urnet_residential.state import (
    StateStore,
    decode_jwt,
    mask_auth_token,
    mask_https_proxy_url,
    mask_user_auth,
    redact_remote_clients,
    redact_secrets,
)


class StateAndAuthTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cert_path, self.key_path = generate_localhost_cert(self.root)
        self.api_srv = MockUrnetAPIServer(self.cert_path, self.key_path, proxy_port=8443)
        self.state_dir = self.root / "state"
        self.store = StateStore(self.state_dir)
        self.api = UrnetAPIClient(self.api_srv.base_url, ca_file=str(self.cert_path))

    def tearDown(self) -> None:
        self.api_srv.close()
        self.tmp.cleanup()

    def test_redaction_and_masking(self) -> None:
        self.assertEqual(mask_user_auth("alice@example.com"), "al***@example.com")
        self.assertEqual(mask_https_proxy_url("https://u1:secretpass@1.2.3.4:8443"), "https://***@1.2.3.4:8443")

        sub_tok = "06H7aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789AbCdEfGhIjKlMnOpQr"
        self.assertEqual(len(sub_tok), 58)
        sub_url = f"https://{sub_tok}.by-us-fmt-5-edge-3.bringyour.com:7161"
        self.assertEqual(mask_https_proxy_url(sub_url), "https://***.by-us-fmt-5-edge-3.bringyour.com:7161")
        self.assertEqual(
            mask_https_proxy_url(f"https://{sub_tok}.by-us-fmt-5-edge-3.bringyour.com"),
            "https://***.by-us-fmt-5-edge-3.bringyour.com",
        )
        self.assertEqual(
            mask_https_proxy_url(f"https://u1:secret@{sub_tok}.by-us-fmt-5-edge-3.bringyour.com:7161"),
            "https://***@***.by-us-fmt-5-edge-3.bringyour.com:7161",
        )

        # Normal short / edge domains must not be masked
        self.assertEqual(mask_https_proxy_url("https://proxy.example:443"), "https://proxy.example:443")
        self.assertEqual(
            mask_https_proxy_url("https://by-us-fmt-5-edge-3.bringyour.com:7161"),
            "https://by-us-fmt-5-edge-3.bringyour.com:7161",
        )
        self.assertEqual(mask_https_proxy_url("https://[2001:db8::9]:443"), "https://[2001:db8::9]:443")

        tok = make_test_jwt("n1", "Net1")
        redacted = redact_secrets(
            f"failed with https://u1:secret@1.2.3.4:443 and {sub_url} "
            f"and https://u2:pw2@{sub_tok}.edge.bringyour.com:7161 "
            f"safe https://proxy.example:443 https://by-us-fmt-5-edge-3.bringyour.com:7161 token={tok}"
        )
        self.assertNotIn("secret", redacted)
        self.assertNotIn("pw2", redacted)
        self.assertNotIn(sub_tok, redacted)
        self.assertNotIn(tok, redacted)
        self.assertIn("https://***@1.2.3.4:443", redacted)
        self.assertIn("https://***.by-us-fmt-5-edge-3.bringyour.com:7161", redacted)
        self.assertIn("https://***@***.edge.bringyour.com:7161", redacted)
        self.assertIn("https://proxy.example:443", redacted)
        self.assertIn("https://by-us-fmt-5-edge-3.bringyour.com:7161", redacted)

        # Remote client redaction
        self.assertEqual(mask_auth_token(sub_tok), "06H7...")
        self.assertEqual(mask_auth_token("short"), "***")
        raw_clients = [
            {
                "client_id": "c1",
                "auth_token": sub_tok,
                "proxy_client": {
                    "proxy_id": "p1",
                    "auth_token": sub_tok,
                    "https_proxy_url": sub_url,
                },
            }
        ]
        masked_clients = redact_remote_clients(raw_clients, show_secret=False)
        self.assertEqual(masked_clients[0]["auth_token"], "06H7...")
        self.assertEqual(masked_clients[0]["proxy_client"]["auth_token"], "06H7...")
        self.assertEqual(
            masked_clients[0]["proxy_client"]["https_proxy_url"],
            "https://***.by-us-fmt-5-edge-3.bringyour.com:7161",
        )
        unmasked_clients = redact_remote_clients(raw_clients, show_secret=True)
        self.assertEqual(unmasked_clients[0]["auth_token"], sub_tok)
        self.assertEqual(unmasked_clients[0]["proxy_client"]["https_proxy_url"], sub_url)

    def test_password_code_import_and_permissions(self) -> None:
        res_pw = login_account(
            self.store,
            self.api,
            user="alice@example.com",
            password="correct-pw",
            alias="alice",
        )
        self.assertEqual(res_pw["alias"], "alice")
        self.assertEqual(res_pw["status"], "healthy")
        self.assertEqual(res_pw["userAuth"], "al***@example.com")

        res_code = login_account(
            self.store,
            self.api,
            auth_code="VALID-CODE",
            alias="code-acct",
        )
        self.assertEqual(res_code["alias"], "code-acct")

        tok_imp = make_test_jwt("net-imp", "ImportedNet", days_valid=3)
        self.api_srv.tokens[tok_imp] = {"network_id": "net-imp", "name": "ImportedNet"}
        auth_file = self.root / "ext.auth_state"
        auth_file.write_text(json.dumps({"by_jwt": tok_imp, "version": 1}), encoding="utf-8")
        res_imp = login_account(
            self.store,
            self.api,
            import_file=str(auth_file),
            alias="imp-acct",
        )
        self.assertEqual(res_imp["status"], "expiring")

        # Verify 0700 dirs and 0600 files
        self.assertEqual(stat.S_IMODE(os.stat(self.state_dir).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(self.state_dir / "state.json").st_mode), 0o600)
        for p in (self.state_dir / "accounts").glob("*.auth_state"):
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)

        # Refresh expiring network JWT -> should become healthy (30 days)
        ref = refresh_account(self.store, self.api, "imp-acct", verify_live=True)
        self.assertTrue(ref["refreshed"])
        self.assertEqual(ref["status"], "healthy")
        self.assertGreater(ref["daysLeft"], 10)

        # Test client_id JWT refresh (/auth/refresh GET)
        cli_tok = make_test_jwt("net-cli", "CliNet", client_id="cli-orig", days_valid=2)
        self.api_srv.tokens[cli_tok] = {"network_id": "net-cli", "name": "CliNet"}
        login_account(self.store, self.api, jwt_text=cli_tok, alias="cli-acct")
        ref_cli = refresh_account(self.store, self.api, "cli-acct", verify_live=True)
        self.assertTrue(ref_cli["refreshed"])
        self.assertEqual(ref_cli["status"], "healthy")
        _, _, new_tok, _ = self.store.get_account_token("cli-acct")
        self.assertEqual(decode_jwt(new_tok).client_id, "cli-refreshed")

        # Account pool ops
        listed = list_accounts(self.store)
        self.assertEqual(listed["total"], 4)
        set_active_account(self.store, "alice")
        self.assertEqual(self.store.load()["activeAccountId"], res_pw["id"])
        dis = set_account_enabled(self.store, "code-acct", False)
        self.assertFalse(dis["enabled"])
        rm = remove_account(self.store, "code-acct")
        self.assertTrue(rm["ok"])
        self.assertEqual(list_accounts(self.store)["total"], 3)


if __name__ == "__main__":
    unittest.main()
