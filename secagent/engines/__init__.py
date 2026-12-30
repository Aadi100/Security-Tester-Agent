"""Engine registry."""
from .android_dynamic import AndroidDynamic
from .base import Engine, EngineSkipped, ScanContext
from .builtin_api import BuiltinApi
from .builtin_apitest import BuiltinApiTest
from .builtin_auth import BuiltinAuth
from .builtin_binary import BuiltinBinary
from .builtin_cloud import BuiltinCloud
from .builtin_code import BuiltinCode
from .builtin_deps import BuiltinDeps
from .builtin_host import BuiltinHost
from .builtin_logs import BuiltinLogs
from .builtin_malware import BuiltinMalware, ClamAV
from .builtin_surface import BuiltinSurface
from .webtools import Nikto, Wafw00f, Wapiti
from .codetools import Bandit, DetectSecrets, PipAudit, Gosec
from .hosttools import Lynis, DockerBench, KubeBench
from .bintools import CheckSec, YaraScan, ApkLeaks
from .builtin_mobile import BuiltinMobile
from .builtin_owasp import BuiltinOwasp
from .builtin_web import BuiltinWeb
from .ios_dynamic import IosDynamic
from .windows_dynamic import WindowsDynamic
from .external import (Checkov, Prowler, TrivyK8s, Gitleaks, Grype, MobSF, Nmap, Nuclei, OsvScanner, Semgrep, Syft, TestSSL, Trivy,
                       TruffleHog, Zap, ZapApi)


def all_engines() -> list[Engine]:
    return [BuiltinWeb(), BuiltinAuth(), BuiltinApi(), BuiltinApiTest(), BuiltinOwasp(), BuiltinCode(), BuiltinDeps(), BuiltinBinary(), BuiltinMobile(), BuiltinCloud(), BuiltinHost(),
        BuiltinLogs(),
        BuiltinMalware(),
        ClamAV(),
        BuiltinSurface(),
            Semgrep(), Gitleaks(), TruffleHog(), Trivy(), Grype(), Syft(), OsvScanner(), Checkov(),
            Nuclei(), Zap(), ZapApi(), TestSSL(), Nmap(), MobSF(), AndroidDynamic(), IosDynamic(), WindowsDynamic(), Prowler(), TrivyK8s(),
            Wafw00f(), Nikto(), Wapiti(),
            Bandit(), DetectSecrets(), PipAudit(), Gosec(),
            Lynis(), DockerBench(), KubeBench(),
            CheckSec(), YaraScan(), ApkLeaks()]


def by_name() -> dict[str, Engine]:
    return {e.name: e for e in all_engines()}


__all__ = ["Engine", "EngineSkipped", "ScanContext", "all_engines", "by_name"]
