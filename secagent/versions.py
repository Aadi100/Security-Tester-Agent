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
    "clamav": {"image": "clamav/clamav", "tag": "1.5.5",
               "digest": "sha256:46eb6eaa5c37f92e472b9347090a5bb09f6d2ed57a0fce36af0843ddea98eddd"},
    "subfinder": {"image": "projectdiscovery/subfinder", "tag": "v2.17.0",
                  "digest": "sha256:2f5ddea311db2a8b848e40f1b669fc655d0eb78b74a74ead93d3850e372b12bf"},
    "amass": {"image": "owaspamass/amass", "tag": "v5.1.3",
              "digest": "sha256:c0af91280a38c047d6d69fd5d98c81ce66385e503632fa3ed52e39a4fb4b5a6f"},
    "dnsx": {"image": "projectdiscovery/dnsx", "tag": "v1.2.2",
             "digest": "sha256:8fced0bedf3655e06c9f1805f6277d60d4988a4b13209e24b3d7cde7baa656ec"},
    "httpx": {"image": "projectdiscovery/httpx", "tag": "v1.13.1",
              "digest": "sha256:2dece1996bc88c191c0ec179c9fb4c8d04e3df5abb69584ee13a907ff0200360"},
    "naabu": {"image": "projectdiscovery/naabu", "tag": "v2.8.0",
              "digest": "sha256:03f64a9708841df1faa84d91644836212df54f17fa684c6362dbb87a6fb4128a"},
    "nikto": {"image": "hysnsec/nikto", "tag": "latest",
              "digest": "sha256:2961d3b0001673e6d104b8048b3e35f89df185a52d005efb11af8a832e8ed3c2"},
    "gosec": {"image": "securego/gosec", "tag": "latest",
              "digest": "sha256:2cf71ea78210c496c65e3a987576a9c8317b68e20f2960520b3f6f8f9f539be5"},
    "kube-bench": {"image": "aquasec/kube-bench", "tag": "latest",
              "digest": "sha256:6ec44f70a156bc2b622a421c6848b280bfd514fd28ae198d8e78ea1c943984ea"},
    "docker-bench": {"image": "docker/docker-bench-security", "tag": "latest",
              "digest": "sha256:ddbdf4f86af4405da4a8a7b7cc62bb63bfeb75e85bf22d2ece70c204d7cfabb8"},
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
