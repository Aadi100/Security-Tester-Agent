#!/usr/bin/env python3
"""Pretend WindowsSandbox.exe: reads the .wsb it is given, checks the shared folders, logs the config to FAKE_WSB_LOG
and writes the collector's results (FAKE_WSB_RESULTS, a JSON file) into the writable results folder, like the real
collector would from inside the sandbox. FAKE_WSB_HANG=1 writes nothing (a sandbox that never finishes)."""
import json, os, shutil, sys
import xml.etree.ElementTree as ET

cfg = ET.parse(sys.argv[1]).getroot()
folders = [(m.findtext("HostFolder"), m.findtext("SandboxFolder"), m.findtext("ReadOnly")) for m in cfg.iter("MappedFolder")]
if os.environ.get("FAKE_WSB_LOG"):
    with open(os.environ["FAKE_WSB_LOG"], "w") as fh:
        json.dump({"folders": folders, "networking": cfg.findtext("Networking"), "command": cfg.findtext("LogonCommand/Command"),
                   "in_files": sorted(os.listdir(folders[0][0]))}, fh)
if os.environ.get("FAKE_WSB_HANG"):
    sys.exit(0)
out = next(h for h, s, ro in folders if ro == "false")
res = json.load(open(os.environ["FAKE_WSB_RESULTS"]))
os.makedirs(os.path.join(out, "files"), exist_ok=True)
with open(os.path.join(out, "files", "001.ini"), "w") as fh:
    fh.write("[account]\nuser=demo\npassword=Hunter2Secret!\n")
with open(os.path.join(out, "results.json"), "w", encoding="utf-8-sig") as fh:
    json.dump(res, fh)
open(os.path.join(out, "done.txt"), "w").write("done")
