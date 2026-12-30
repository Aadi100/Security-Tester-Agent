"""Round 13: server self-check (this machine, or another one over SSH)."""
from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from secagent.engines import EngineSkipped, ScanContext, by_name
from secagent.engines.builtin_host import BuiltinHost, is_public, parse_listeners, parse_proc_net, parse_sshd, parse_target, parse_ufw
from secagent.models import Level
from secagent.target import detect

FIX = Path(__file__).resolve().parent / "fixtures" / "host"


def fake_server(files: dict[str, str], cmds: dict[str, str], modes: dict[str, int] | None = None):
    """A fake filesystem (SECAGENT_HOST_ROOT) and fake programs on PATH that print canned output."""
    root = Path(tempfile.mkdtemp())
    for p, text in files.items():
        f = root / p.lstrip("/")
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    for p, m in (modes or {}).items():
        os.chmod(root / p.lstrip("/"), m)
    bin_ = Path(tempfile.mkdtemp())
    for name, out in cmds.items():
        (bin_ / f"{name}.out").write_text(out)
        (bin_ / name).write_text(f"#!/bin/sh\ncat '{bin_ / (name + '.out')}'\n")
        (bin_ / name).chmod(0o755)
    return mock.patch.dict(os.environ, {"SECAGENT_HOST_ROOT": str(root), "PATH": f"{bin_}{os.pathsep}/usr/bin:/bin"})


def run(raw="host://local"):
    ctx = ScanContext(target=detect(raw), level=Level.PASSIVE, workdir=tempfile.mkdtemp(), log=lambda m: None, options={})
    return BuiltinHost().run(ctx), ctx


RISKY = {
    "/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n",
    "/etc/ssh/sshd_config.d/50-cloud.conf": "PasswordAuthentication yes\nMaxAuthTries 10\n",
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nbackup2:x:0:0::/root:/bin/bash\nshop:x:1000:1000::/home/shop:/bin/bash\n",
    "/etc/shadow": "root:$y$j9T$abc:19000::::::\nshop::19000::::::\n",
    "/etc/sudoers": "root ALL=(ALL:ALL) ALL\n",
    "/etc/sudoers.d/90-shop": "shop ALL=(ALL) NOPASSWD: ALL\n",
    "/etc/ssh/ssh_host_ed25519_key": "not a real key\n",
    "/var/run/reboot-required": "*** System restart required ***\n",
    "/var/run/reboot-required.pkgs": "linux-image-6.8.0-50-generic\n",
}


class ParseTest(unittest.TestCase):
    def test_listeners(self):
        rows = parse_listeners((FIX / "ss.txt").read_text())
        ports = {(r["addr"], r["port"], r["process"]) for r in rows}
        self.assertIn(("0.0.0.0", 27017, "docker-proxy"), ports)
        self.assertIn(("::", 3000, "node"), ports)
        self.assertIn(("127.0.0.53", 53, "systemd-resolve"), ports)
        self.assertFalse(is_public("127.0.0.1"))
        self.assertTrue(is_public("::"))
        self.assertTrue(is_public("203.0.113.5"))
        self.assertFalse(is_public("10.0.0.4"))

    def test_proc_net(self):
        text = ("  sl  local_address rem_address   st\n"
                "   0: 00000000:6989 00000000:0000 0A 0\n"          # 0.0.0.0:27017
                "   1: 0100007F:1F90 00000000:0000 0A 0\n"          # 127.0.0.1:8080
                "   2: 0100007F:9C40 0100007F:1F90 01 0\n")         # an established connection, not listening
        rows = parse_proc_net(text)
        self.assertEqual([(r["addr"], r["port"]) for r in rows], [("0.0.0.0", 27017), ("127.0.0.1", 8080)])

    def test_sshd_first_value_wins_and_match_blocks_ignored(self):
        cfg = parse_sshd("# comment\nPermitRootLogin no\nPermitRootLogin yes\nMatch User git\n  PasswordAuthentication yes\n")
        self.assertEqual(cfg["permitrootlogin"], "no")
        self.assertNotIn("passwordauthentication", cfg)

    def test_ufw(self):
        active, allowed = parse_ufw((FIX / "ufw.txt").read_text())
        self.assertTrue(active)
        self.assertEqual(allowed, {22, 80, 443})
        self.assertEqual(parse_ufw("Status: inactive\n"), (False, set()))

    def test_targets(self):
        self.assertEqual(parse_target("host://local"), {"label": "this server"})
        self.assertEqual(parse_target("ssh://deploy@vps.example.com:2200")["ssh"], {"user": "deploy", "host": "vps.example.com", "port": 2200})
        for bad in ("ssh://-oProxyCommand=x", "ssh://a b@c", "ssh://root@host;id", "host://other"):
            with self.assertRaises(ValueError, msg=bad):
                parse_target(bad)
        t = detect("ssh://root@203.0.113.9")
        self.assertEqual((t.kind, t.host), ("host", "203.0.113.9"))


class RiskyServerTest(unittest.TestCase):
    def test_finds_every_planted_problem(self):
        with fake_server(RISKY, {"uname": "Linux 6.8.0", "id": "0", "ss": (FIX / "ss.txt").read_text(),
                                 "ufw": (FIX / "ufw.txt").read_text(), "apt": (FIX / "apt-upgradable.txt").read_text()},
                         {"/etc/shadow": 0o644, "/etc/ssh/ssh_host_ed25519_key": 0o644}):
            found, ctx = run()
        rules = {f.rule_id.split(".")[-1] for f in found}
        self.assertEqual(rules, {"open-service", "public-ports", "ssh-root-password", "ssh-passwords", "ssh-max-tries",
                                 "no-brute-force-protection", "security-updates", "no-auto-updates", "reboot-required", "extra-root",
                                 "shadow-readable", "empty-password", "sudo-nopasswd", "host-key-readable"})
        svc = {f.title: f for f in found if f.rule_id == "host.open-service"}
        mongo = next(f for t, f in svc.items() if "MongoDB" in t)
        self.assertEqual(mongo.severity.name, "HIGH")
        self.assertIn("go around ufw", mongo.description)                 # Docker bypasses ufw
        redis = next(f for t, f in svc.items() if "Redis" in t)
        self.assertEqual(redis.severity.name, "LOW")                       # ufw blocks it from outside
        self.assertFalse(any("PostgreSQL" in t for t in svc))              # bound to 127.0.0.1
        self.assertIn("3000", next(f for f in found if f.rule_id == "host.public-ports").evidence)
        self.assertIn("nothing on the server was changed", " ".join(ctx.options["engine_notes"]))

    def test_locked_down_server_is_quiet(self):
        files = {"/etc/ssh/sshd_config": "PermitRootLogin no\nPasswordAuthentication no\n", "/etc/passwd": "root:x:0:0::/root:/bin/sh\n",
                 "/etc/shadow": "root:!:19000::::::\n", "/etc/sudoers": "root ALL=(ALL) ALL\n",
                 "/etc/apt/apt.conf.d/20auto-upgrades": 'APT::Periodic::Unattended-Upgrade "1";\n'}
        with fake_server(files, {"uname": "Linux 6.8.0", "id": "0", "ufw": (FIX / "ufw.txt").read_text(), "apt": "Listing...\n",
                                 "ss": "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n"},
                         {"/etc/shadow": 0o640}):
            found, _ = run()
        self.assertEqual(found, [])

    def test_normal_user_gets_a_note_not_a_guess(self):
        files = {"/etc/ssh/sshd_config": "PasswordAuthentication no\n", "/etc/passwd": "root:x:0:0::/root:/bin/sh\n",
                 "/etc/shadow": "root:!:1::::::\n"}
        with fake_server(files, {"uname": "Linux", "id": "1000", "iptables": "", "apt": "Listing...\n"}, {"/etc/shadow": 0o000}):
            found, ctx = run()
        self.assertNotIn("host.no-firewall", {f.rule_id for f in found})   # iptables is there but a normal user can't ask it
        notes = " ".join(ctx.options["engine_notes"])
        self.assertIn("normal user", notes)


class GateTest(unittest.TestCase):
    def test_needs_confirmation(self):
        from secagent.agent import ScanOptions, run_scan
        from secagent.scope import AuthorizationError
        with self.assertRaises(AuthorizationError):
            run_scan("host://local", ScanOptions(), log=lambda m: None)

    def test_registered(self):
        self.assertIn("builtin-host", by_name())

    def test_unreachable_ssh(self):
        with mock.patch.dict(os.environ, {"PATH": tempfile.mkdtemp()}):   # no ssh program at all
            with self.assertRaises(EngineSkipped):
                run("ssh://root@203.0.113.9")


@unittest.skipUnless(os.environ.get("SECAGENT_LIVE_SSHLAB"), "set SECAGENT_LIVE_SSHLAB=user@host:port,/path/to/key for a practice server")
class LiveSshTest(unittest.TestCase):
    def test_practice_server(self):
        target, key = os.environ["SECAGENT_LIVE_SSHLAB"].split(",")
        ctx = ScanContext(target=detect("ssh://" + target), level=Level.PASSIVE, workdir=tempfile.mkdtemp(), log=lambda m: None,
                          options={"ssh_key": key})
        rules = {f.rule_id for f in BuiltinHost().run(ctx)}
        for r in ("host.extra-root", "host.open-service", "host.ssh-root-password", "host.env-readable", "host.world-writable"):
            self.assertIn(r, rules)


if __name__ == "__main__":
    unittest.main()


class MongoMoveTest(unittest.TestCase):
    """Data saved by an older secagent (SQLite) is copied into MongoDB once."""

    def test_sqlite_import(self):
        import sqlite3
        try:
            from secagent.web.store import Store
            st0 = Store(tempfile.mkdtemp())
            st0.drop()
        except Exception as e:  # noqa: BLE001
            self.skipTest(f"needs MongoDB: {e}")
        d = tempfile.mkdtemp()
        db = sqlite3.connect(os.path.join(d, "secagent.db"))
        db.executescript("""
            CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE scope (id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT UNIQUE, max_level TEXT, expires TEXT, note TEXT);
            CREATE TABLE scans (id TEXT PRIMARY KEY, created TEXT, status TEXT, target TEXT, target_type TEXT, level TEXT, options TEXT);
            INSERT INTO config VALUES ('pw', 'aa:bb');
            INSERT INTO scope (id, host, max_level) VALUES (7, 'shop.example.com', 'safe');
            INSERT INTO scans VALUES ('abc123abc123', '2026-12-01T00:00:00', 'done', 'https://shop.example.com', 'url', 'passive', '{}');
        """)
        db.commit()
        db.close()
        st = Store(d)
        try:
            self.assertEqual(st.imported, 3)
            self.assertTrue(st.password_set())
            self.assertEqual(st.get_scan("abc123abc123")["status"], "done")
            st.upsert("scope", {"host": "new.example.com"}, {"max_level": "safe"}, auto_id=True)
            self.assertEqual(st.find_one("scope", {"host": "new.example.com"})["id"], 8)      # ids carry on after the old ones
            self.assertTrue(os.path.exists(os.path.join(d, "secagent.db.imported")))
            self.assertEqual(Store(d).imported, 0)                                            # only once
        finally:
            st.drop()
