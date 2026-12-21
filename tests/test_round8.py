"""Round 8: deeper API testing (GraphQL, cross-user access, forged tokens, sensitive fields, rate limits)."""
from __future__ import annotations

import base64
import json
import os
import tempfile
import unittest
from unittest import mock

from secagent import fixtures
from secagent.agent import ScanOptions, run_scan
from secagent.engines.builtin_apitest import jwt_variants, sensitive_keys
from secagent.models import Level
from secagent.net import SafeHttp


def run(level="safe", logins=True, spec=True, setup=None, graphql=None):
    app = fixtures.VulnerableApp()
    fixtures.VulnerableApp.set_password_env()
    if setup:
        setup(app)
    seen = []
    app.srv.RequestHandlerClass.log_message = lambda h, *a: seen.append((h.command, h.path.split("?")[0]))
    w = tempfile.mkdtemp()
    with open(f"{w}/auth.toml", "w") as fh:
        fh.write((app.auth_toml() + f'''
[[auth]]
name = "alice-api"
host = "127.0.0.1"
type = "json"
login_url = "{app.url}/api/token"
username = "alice@example.com"
password_env = "SECAGENT_FIXTURE_PW_ALICE"
username_field = "email"
check_url = "{app.url}/api/me"
success_text = "alice@example.com"
''') if logins else "")
    with open(f"{w}/scope.toml", "w") as fh:
        fh.write('[[target]]\nhost = "127.0.0.1"\nmax_level = "active"\n')
    try:
        res = run_scan(app.url + "/", ScanOptions(level=Level.parse(level), confirmed=True, scope_file=f"{w}/scope.toml",
                                                 auth_file=f"{w}/auth.toml", api_spec=(app.url + "/openapi.json") if spec else None,
                                                 only={"builtin-apitest"}, engine_options={"graphql_url": graphql} if graphql else {}),
                       log=lambda m: None)
    finally:
        app.stop()
    return res, seen, app


class Units(unittest.TestCase):
    def test_jwt_variants(self):
        tok = fixtures.make_jwt("a@example.com")
        v = jwt_variants(tok)
        head = json.loads(base64.urlsafe_b64decode(v["alg-none"].split(".")[0] + "=="))
        self.assertEqual(head["alg"], "none")
        self.assertTrue(v["alg-none"].endswith("."))
        self.assertNotEqual(v["bad-signature"], tok)
        self.assertEqual(v["bad-signature"].rsplit(".", 1)[0], tok.rsplit(".", 1)[0])
        self.assertEqual(jwt_variants("not-a-jwt"), {})
        self.assertEqual(fixtures.read_jwt(v["bad-signature"]), None)       # the demo checks real signatures...
        self.assertEqual(fixtures.read_jwt(v["alg-none"]), "a@example.com")  # ...but trusts alg=none (planted bug)

    def test_sensitive_keys(self):
        self.assertEqual(sensitive_keys({"user": {"email": "x", "password_hash": "h", "orders": [{"cvv": "1"}]}}),
                         ["user.password_hash", "user.orders[].cvv"])
        self.assertEqual(sensitive_keys({"password": "", "token_type": "bearer"}), [])

    def test_client_never_sends_mutations(self):
        h = SafeHttp({"127.0.0.1"})
        for q in ("mutation { deleteUser(id: 1) }", "  # c\n mutation X { a }", "query A { a } mutation B { b }", "subscription { s }"):
            with self.assertRaises(ValueError):
                h.graphql("http://127.0.0.1:9/graphql", {"query": q})
        with self.assertRaises(ValueError):
            h.graphql("http://127.0.0.1:9/graphql", [{"query": "{ a }"}, {"query": "mutation { b }"}])


class AgainstDemoShop(unittest.TestCase):
    def test_safe_level(self):
        res, seen, _ = run("safe")
        rules = sorted(f.rule_id for f in res.findings)
        self.assertEqual(rules, sorted(["api.jwt-alg-none", "api.graphql-sensitive-field", "api.bola", "api.bola", "api.bola",
                                        "api.graphql-introspection", "api.graphql-suggestions", "api.graphql-batching", "api.graphql-get"]))
        bola = {f.title for f in res.findings if f.rule_id == "api.bola"}
        self.assertIn("alice can read bob's data through GraphQL order(id)", bola)
        self.assertIn("alice can read bob's data through GET /api/orders/{id}", bola)
        posts = {p for m, p in seen if m == "POST"}
        self.assertEqual(posts, {"/login", "/api/token", "/graphql"})          # only logins and GraphQL queries
        self.assertNotIn("api.no-login-rate-limit", rules)                      # burst tests are active-only
        self.assertFalse([f for f in res.findings if "Hunter" in f.evidence or "alice-pass" in f.evidence])

    def test_active_rate_limits(self):
        res, seen, _ = run("active")
        rules = {f.rule_id for f in res.findings}
        self.assertIn("api.no-login-rate-limit", rules)
        self.assertIn("api.no-api-rate-limit", rules)
        self.assertLessEqual(sum(1 for m, p in seen if (m, p) == ("POST", "/login")), 15 + 4)

    def test_rate_limited_login_is_not_flagged(self):
        res, _, app = run("active", setup=lambda a: a.state.update(ratelimit=True))
        self.assertNotIn("api.no-login-rate-limit", {f.rule_id for f in res.findings})

    def test_without_logins(self):
        res, _, _ = run("safe", logins=False, spec=False)
        rules = {f.rule_id for f in res.findings}
        self.assertIn("api.graphql-sensitive-field", rules)
        self.assertNotIn("api.bola", rules)

    def test_passive_skips_engine(self):
        res, seen, _ = run("passive", logins=False, spec=False)
        self.assertFalse([f for f in res.findings if f.rule_id.startswith("api.")])

    def test_out_of_scope_graphql_is_not_touched(self):
        res, _, _ = run("safe", logins=False, spec=False, graphql="https://evil.example/graphql")
        self.assertTrue(any("outside the scan's scope" in n for n in res.notes))
        self.assertFalse([f for f in res.findings if f.rule_id.startswith("api.graphql")])


if __name__ == "__main__":
    unittest.main()
