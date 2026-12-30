"""Round 18: team members with roles (admin, analyst, viewer) and the activity log."""
from __future__ import annotations

import os
import tempfile
import unittest
from unittest import mock

try:
    from fastapi.testclient import TestClient
except ImportError:  # pragma: no cover
    TestClient = None

H = {"X-Requested-With": "secagent"}
OWNER_PW = "correct horse battery"


@unittest.skipIf(TestClient is None, "web extras not installed")
class TeamTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from secagent.web.app import create_app
        cls.env = mock.patch.dict(os.environ, {"SECAGENT_WEB_PASSWORD": OWNER_PW, "SECAGENT_NO_DOCKER": "1"})
        cls.env.start()
        cls.app = create_app(tempfile.mkdtemp(), 1, run_scheduler=False)

    @classmethod
    def tearDownClass(cls):
        cls.env.stop()

    def client(self, username="", password=OWNER_PW, ok=True):
        c = TestClient(self.app)
        r = c.post("/api/login", json={"username": username, "password": password}, headers=H)
        if ok:
            self.assertEqual(r.status_code, 200, r.text)
        return c, r

    def member(self, owner, username, role):
        r = owner.post("/api/users", json={"username": username, "name": username.title(), "role": role}, headers=H)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["id"], r.json()["temporary_password"]

    def first_login(self, username, temp, new):
        c, _ = self.client(username, temp)
        me = c.get("/api/me").json()
        self.assertTrue(me["must_change"])
        self.assertEqual(c.post("/api/scope", json={"host": "x.test", "confirmed": True}, headers=H).status_code, 403)
        self.assertEqual(c.post("/api/password", json={"current": temp, "new": new}, headers=H).status_code, 200)
        c, _ = self.client(username, new)
        self.assertFalse(c.get("/api/me").json()["must_change"])
        return c

    def test_roles_and_log(self):
        owner, _ = self.client()
        me = owner.get("/api/me").json()["user"]
        self.assertEqual((me["username"], me["role"]), ("owner", "admin"))
        aid, atemp = self.member(owner, "sara@shop.test", "analyst")
        vid, vtemp = self.member(owner, "vik", "viewer")
        self.assertEqual(owner.post("/api/users", json={"username": "VIK", "role": "viewer"}, headers=H).status_code, 400)   # taken
        self.assertEqual(owner.post("/api/users", json={"username": "owner", "role": "viewer"}, headers=H).status_code, 400)
        self.assertEqual(owner.post("/api/users", json={"username": "x y", "role": "viewer"}, headers=H).status_code, 400)
        self.assertNotIn("pw", str(owner.get("/api/users").json()))

        analyst = self.first_login("sara@shop.test", atemp, "sara-own-password-1")
        viewer = self.first_login("vik", vtemp, "vik-own-password-12")

        # analysts scan but don't change the scope, test logins, GitHub or the team
        self.assertEqual(analyst.post("/api/scope", json={"host": "x.test", "confirmed": True}, headers=H).status_code, 403)
        self.assertEqual(analyst.get("/api/users").status_code, 403)
        self.assertEqual(analyst.get("/api/activity").status_code, 403)
        r = analyst.post("/api/scans", data={"target_type": "url", "target": "https://example.invalid/", "level": "passive",
                                             "offline": "true"}, headers=H)
        self.assertEqual(r.status_code, 200, r.text)
        # viewers only look
        self.assertEqual(viewer.get("/api/scans").status_code, 200)
        r = viewer.post("/api/scans", data={"target_type": "url", "target": "https://example.invalid/"}, headers=H)
        self.assertEqual(r.status_code, 403)
        self.assertIn("viewer", r.json()["error"] if "error" in r.json() else r.json()["detail"])
        self.assertEqual(viewer.post("/api/schedules", json={}, headers=H).status_code, 403)
        self.assertEqual(viewer.post("/api/logout", headers=H).status_code, 200)

        # wrong passwords, turned-off accounts and role changes
        self.client("sara@shop.test", "nope-nope-nope", ok=False)
        self.assertEqual(owner.put(f"/api/users/{aid}", json={"role": "viewer"}, headers=H).status_code, 200)
        self.assertEqual(analyst.get("/api/scans").status_code, 401)                 # signed out by the role change
        analyst, _ = self.client("sara@shop.test", "sara-own-password-1")
        self.assertEqual(analyst.get("/api/me").json()["user"]["role"], "viewer")
        self.assertEqual(owner.put(f"/api/users/{aid}", json={"disabled": True}, headers=H).status_code, 200)
        _, r = self.client("sara@shop.test", "sara-own-password-1", ok=False)
        self.assertEqual(r.status_code, 401)
        self.assertEqual(owner.put("/api/users/0", json={"role": "viewer"}, headers=H).status_code, 400)   # the owner stays admin
        r = owner.post(f"/api/users/{vid}/reset", headers=H).json()
        self.client("vik", "vik-own-password-12", ok=False)
        self.first_login("vik", r["temporary_password"], "vik-second-password")
        self.assertEqual(owner.delete(f"/api/users/{vid}", headers=H).status_code, 200)
        self.client("vik", "vik-second-password", ok=False)

        log = owner.get("/api/activity?limit=500").json()
        acts = [(x["user"], x["action"]) for x in log]
        for want in [("owner", "Signed in"), ("owner", "Added sara@shop.test as analyst"), ("sara@shop.test", "Changed their password"),
                     ("sara@shop.test", "Started a passive scan"), ("sara@shop.test", "Failed sign-in"), ("owner", "Changed sara@shop.test: role viewer"),
                     ("owner", "Changed sara@shop.test: turned off"), ("owner", "Reset the password of vik"), ("owner", "Removed vik"),
                     ("vik", "Signed out"), ("sara@shop.test", "Changed the scope (refused)"), ("vik", "Started a scan (refused)")]:
            self.assertIn(want, acts)
        scan = next(x for x in log if x["action"] == "Started a passive scan")
        self.assertEqual(scan["target"], "https://example.invalid/")
        self.assertEqual(log, sorted(log, key=lambda x: x["time"], reverse=True))
        only = owner.get("/api/activity?user_name=vik").json()
        self.assertTrue(only and all(x["user"] == "vik" for x in only))
        self.assertTrue(all("Removed" in x["action"] for x in owner.get("/api/activity?q=removed").json()))
        self.assertNotIn("password", str([x for x in log if "temporary" in str(x)]))

    def test_owner_password_change_keeps_members_signed_in(self):
        owner, _ = self.client()
        _, temp = self.member(owner, "ali", "analyst")
        ali = self.first_login("ali", temp, "ali-own-password-12")
        self.assertEqual(owner.post("/api/password", json={"current": OWNER_PW, "new": "a brand new owner pw"}, headers=H).status_code, 200)
        self.assertEqual(ali.get("/api/scans").status_code, 200)
        self.assertEqual(owner.get("/api/scans").status_code, 401)
        owner, _ = self.client(password="a brand new owner pw")
        owner.post("/api/password", json={"current": "a brand new owner pw", "new": OWNER_PW}, headers=H)


if __name__ == "__main__":
    unittest.main()
