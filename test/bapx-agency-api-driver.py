"""Bridge the disposable native Hestia fixture into the pinned Agency probe."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

BASE = Path("/hestiacp-git")
FIXTURE = BASE / ".bapx-api-fixtures/test/bapx-hestia-api-local.py"
RUNNER = BASE / ".bapx-agency/core/target/debug/examples/hosting-read-staging"
EXPECTED_KEYS = {
    "providerSourceRevision", "hostname", "suspended", "sslConfigured",
    "httpsVerified", "providerExitCode",
}


def consume(proof_path):
    proof = json.loads(proof_path.read_text())
    ca = os.environ["BAPX_FIXTURE_CA_PEM"]
    result = subprocess.run(
        [str(RUNNER), "127.0.0.1:8083", "hestia.local.test", ca, str(proof_path)],
        env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
        capture_output=True, text=True, timeout=60,
    )
    if result.returncode != 0:
        raise RuntimeError("Agency staging executable failed; output suppressed")
    receipt = json.loads(result.stdout)
    if (
        set(receipt) != EXPECTED_KEYS
        or receipt["providerSourceRevision"] != proof["sourceRevision"]
        or receipt["hostname"] != proof["hostname"]
        or receipt["suspended"] is not False
        or receipt["sslConfigured"] is not False
        or receipt["httpsVerified"] is not False
        or type(receipt["providerExitCode"]) is not int
        or receipt["providerExitCode"] != 0
    ):
        raise RuntimeError("Agency returned an unexpected or overclaimed staging receipt")
    print("PASS: exact Agency executable issued native Hestia read and returned only bounded receipt")


if __name__ == "__main__":
    spec = importlib.util.spec_from_file_location("native_fixture", FIXTURE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.main(proof_consumer=consume)
