#!/usr/bin/env python3
"""Pretend Xcode tools for the iOS dynamic tests: run as `xcrun` (simctl), `pgrep` or `lsof`.
FAKE_SIM_STATE is a folder holding state.json and the simulator's files. FAKE_SIM_CRASH=1 makes the app crash on long URLs."""
import json, os, plistlib, sqlite3, sys, time
from pathlib import Path

ROOT = Path(os.environ["FAKE_SIM_STATE"])
UDID = "11111111-2222-3333-4444-555555555555"
BUNDLE = "com.example.shop"
tool = os.path.basename(sys.argv[0])
args = sys.argv[1:]
sf = ROOT / "state.json"
try:                                   # several copies run at once (log stream, pgrep, lsof); tolerate a half-written file
    st = json.loads(sf.read_text())
except (OSError, ValueError):
    time.sleep(0.2)
    try:
        st = json.loads(sf.read_text())
    except (OSError, ValueError):
        st = {"installed": False, "running": False, "urls": [], "calls": []}
st["calls"].append([tool, *args])
out = ""
data = ROOT / "container"


def seed():
    (data / "Library/Preferences").mkdir(parents=True, exist_ok=True)
    (data / "Library/Preferences" / f"{BUNDLE}.plist").write_bytes(
        plistlib.dumps({"user_password": "Hunter2Secret!", "theme": "dark", "onboarded": True}, fmt=plistlib.FMT_BINARY))
    (data / "Documents").mkdir(parents=True, exist_ok=True)
    (data / "Documents/export.txt").write_text("aws_key=AKIAIOSFODNN7EXAMPLQ\n")
    cache = data / "Library/Caches" / BUNDLE
    cache.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(cache / "Cache.db")
    con.execute("CREATE TABLE cfurl_cache_response (request_key TEXT, response BLOB)")
    con.execute("INSERT INTO cfurl_cache_response VALUES (?, ?)", ("https://api.example.test/me", b'{"access_token": "tok_live_9f8e7d6c5b4a3"}'))
    con.commit(); con.close()
    kc = ROOT / "devices" / UDID / "data/Library/Keychains"
    kc.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(kc / "keychain-2-debug.db")
    con.execute("CREATE TABLE genp (agrp TEXT, pdmn TEXT)"); con.execute("CREATE TABLE inet (agrp TEXT, pdmn TEXT)")
    con.executemany("INSERT INTO genp VALUES (?, ?)", [("ABCDE12345.com.example.shop", "dk"), ("ABCDE12345.com.example.shop", "aku"),
                                                      ("ZZZ.com.other.app", "dk")])
    con.commit(); con.close()


if tool == "pgrep":
    out = "4242\n" if st["running"] else ""
    code = 0 if st["running"] else 1
elif tool == "lsof":
    out = ("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
           "Shop 4242 me 10u IPv4 0x1 0t0 TCP 192.168.1.5:51000->93.184.216.34:80 (ESTABLISHED)\n"
           "Shop 4242 me 11u IPv4 0x2 0t0 TCP 192.168.1.5:51001->93.184.216.34:443 (ESTABLISHED)\n") if st["running"] else ""
    code = 0
else:
    code = 0
    a = args[1:] if args[:1] == ["simctl"] else args
    cmd = a[0] if a else ""
    if cmd == "list":
        out = json.dumps({"devices": {"com.apple.CoreSimulator.SimRuntime.iOS-18-2": [{"udid": UDID, "state": "Booted", "name": "iPhone 16"}],
                                      "com.apple.CoreSimulator.SimRuntime.watchOS-11-2": [{"udid": "W", "state": "Booted", "name": "Watch"}]}})
    elif cmd == "listapps":
        out = f'{{ "{BUNDLE}" = {{ CFBundleIdentifier = "{BUNDLE}"; }}; }}' if st["installed"] else "{ }"
    elif cmd == "install":
        st["installed"] = True
        seed()
    elif cmd == "uninstall":
        st["installed"] = False
    elif cmd == "launch":
        st["running"] = True
        out = f"{BUNDLE}: 4242\n"
    elif cmd == "terminate":
        st["running"] = False
    elif cmd == "openurl":
        st["urls"].append(a[2])
        if os.environ.get("FAKE_SIM_CRASH") and len(a[2]) > 500:
            st["running"] = False
    elif cmd == "get_app_container":
        out = str(data) + "\n"
    elif cmd == "spawn":
        print("2026-12-20 20:00:01.000 Df Shop[4242:1] [Auth] login ok token=eyJhbGciOiJIUzI1NiJ9.abcdef", flush=True)
        print("2026-12-20 20:00:02.000 Df Shop[4242:1] [UI] loaded home", flush=True)
        time.sleep(120)
        sys.exit(0)
sf.write_text(json.dumps(st))
sys.stdout.write(out)
sys.exit(code)
