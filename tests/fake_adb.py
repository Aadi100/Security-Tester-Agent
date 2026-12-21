#!/usr/bin/env python3
"""A pretend `adb` with one pretend emulator running the demo shop app, for testing the Android dynamic engine.

State (what was installed, which screens were opened) is kept in the JSON file named by FAKE_ADB_STATE so tests can
check what the engine did. FAKE_ADB_REAL=1 makes the device look like a real phone; FAKE_ADB_NOROOT=1 hides storage."""
import json, os, sys

STATE = os.environ["FAKE_ADB_STATE"]
PKG, UID = "com.example.shop", "10123"
FILES = {
    f"/data/data/{PKG}/shared_prefs/session.xml":
        '<?xml version="1.0"?><map><string name="user_password">Hunter2Secret!</string><boolean name="seen" value="true"/></map>',
    f"/data/data/{PKG}/files/cache.json": '{"theme": "dark"}',
    f"/sdcard/Android/data/{PKG}/files/export.txt": "aws_key=AKIAIOSFODNN7EXAMPLQ\n",
}
TCP = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
       f"   0: 0F02000A:A1B2 22D8B85D:0050 01 00000000:00000000 00:00000000 00000000 {UID}        0 1 1\n"
       f"   1: 0F02000A:A1B3 22D8B85D:01BB 01 00000000:00000000 00:00000000 00000000 {UID}        0 1 1\n"
       "   2: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1\n")


def load():
    try:
        return json.load(open(STATE))
    except (OSError, ValueError):
        return {"installed": False, "calls": [], "opened": []}


st = load()
args = sys.argv[1:]
st["calls"].append(args)
out = ""
if args[:1] == ["devices"]:
    out = "List of devices attached\nemulator-5554\tdevice\n"
else:
    args = args[2:] if args[:1] == ["-s"] else args
    cmd = args[0] if args else ""
    if cmd == "install":
        st["installed"] = True
        out = "Performing Streamed Install\nSuccess\n"
    elif cmd == "uninstall":
        st["installed"] = False
        out = "Success\n"
    elif cmd == "logcat":
        out = "" if "-c" in args else (
            "I/ActivityManager( 900): Start proc com.example.shop\n"
            "D/LoginRepo( 4242): login ok for alice@example.com password=Hunter2Secret!\n"
            "D/Http( 4242): --> GET http://api.example.test/orders\n")
    elif cmd == "exec-out":
        rest = args[1:]
        path = rest[-1]
        if rest[0] == "run-as" or rest[0] == "cat":
            out = FILES.get(path, "")
    elif cmd == "shell":
        sh = " ".join(args[1:])
        real, noroot = os.environ.get("FAKE_ADB_REAL"), os.environ.get("FAKE_ADB_NOROOT")
        if sh.startswith("getprop"):
            out = "\n\nqcom\n" if real else "1\n\nranchu\n"
        elif sh.startswith("pm list packages -U"):
            out = f"package:{PKG} uid:{UID}\n" if st["installed"] else ""
        elif sh.startswith("pm list packages"):
            out = f"package:{PKG}\n" if st["installed"] else ""
        elif sh.startswith("monkey"):
            out = "Events injected: 1\n"
        elif sh.startswith("am start"):
            comp = sh.split("-n", 1)[1].strip()
            st["opened"].append(comp)
            out = f"Starting: Intent {{ cmp={comp} }}\nStatus: ok\nLaunchState: COLD\nComplete\n"
        elif sh.startswith("content query"):
            out = "Row: 0 id=1, email=alice@example.com, token=tok_9f8e7d6c5b4a\n" if "com.example.shop.data" in sh else "No result found.\n"
        elif sh.startswith("cat /proc/net"):
            out = TCP if st["installed"] else ""
        elif sh.endswith(" id"):
            out = "" if noroot else f"uid={UID}(u0_a123) gid={UID}(u0_a123)\n" if sh.startswith("run-as") else ""
        elif "find /data/data" in sh and not noroot:
            files = [f for f in FILES if f.startswith("/data/data")]
            out = "\n".join(files[:1] if "-perm" in sh else files) + "\n"
        elif "find /sdcard" in sh:
            out = "\n".join(f for f in FILES if f.startswith("/sdcard")) + "\n"
        elif sh.startswith("pidof"):
            out = "4242\n"
json.dump(st, open(STATE, "w"))
sys.stdout.write(out)
