"""Pinned scanner images and known-compromised releases.

Images are pinned by digest, not just tag: in March 2026 attackers pushed malicious Trivy
releases (binary v0.69.4, Docker images 0.69.5 and 0.69.6) and rewrote trivy-action tags.
A digest cannot be moved after the fact. Digests below were read from Docker Hub on 2026-12-20.
Update them deliberately with `secagent engines --check-updates` and review before changing.
"""
from __future__ import annotations

import re

DOCKER_IMAGES: dict[str, dict] = {
    "zap": {"image": "zaproxy/zap-stable", "tag": "2.17.1",
            "digest": "sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"},
    "nuclei": {"image": "projectdiscovery/nuclei", "tag": "v3.11.1",
               "digest": "sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb"},
    "trivy": {"image": "aquasec/trivy", "tag": "0.77.0",
              "digest": "sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"},
    "grype": {"image": "anchore/grype", "tag": "v0.124.0",
              "digest": "sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77"},
    "syft": {"image": "anchore/syft", "tag": "v1.58.0",
             "digest": "sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03"},
    "gitleaks": {"image": "zricethezav/gitleaks", "tag": "v8.30.1",
                 "digest": "sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"},
    "checkov": {"image": "bridgecrew/checkov", "tag": "3.4.15",
                "digest": "sha256:acd111fb24e3d81856817aa2fbd113f39f0d40fcc895fb7670e5421731a053bc"},
    "mobsf": {"image": "opensecurity/mobile-security-framework-mobsf", "tag": "v4.7.1",
              "digest": "sha256:1b45341273da0e3e520a979903b5c75a5814d165e31e3093fe20540ae70dec96"},
    "trufflehog": {"image": "trufflesecurity/trufflehog", "tag": "3.100.1",
                   "digest": "sha256:9c7a8325d43a4af2960d3f21d61a08981d8a1bf0542e007efa2e47097e386452"},
    "prowler": {"image": "prowlercloud/prowler", "tag": "5.55.0",
                "digest": "sha256:04538c3d4e52f7ec31317ed4f6e3869ab497a0ab8145ec76c480b25a0ab4f86f"},
    "semgrep": {"image": "semgrep/semgrep", "tag": "1.189.0",
                "digest": "sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40"},
}

# engine name -> list of (version regex, reason)
KNOWN_BAD: dict[str, list[tuple[str, str]]] = {
    "trivy": [
        (r"\b0\.69\.[456]\b", "Trivy 0.69.4-0.69.6 were published by attackers in March 2026 (CVE-2026-33634). "
                               "Remove it, rotate any secrets it could reach, and install a current release."),
    ],
}


def check_known_bad(engine: str, version: str | None) -> str | None:
    if not version:
        return None
    for pattern, reason in KNOWN_BAD.get(engine, []):
        if re.search(pattern, version):
            return reason
    return None
