"""Adapt only the reviewed local99 package guard to verified official stock binary provenance."""
import hashlib
from pathlib import Path
import sys

ROOT = Path(sys.argv[1]).resolve()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def adapt(path, expected, old, new):
    data = path.read_bytes()
    require(digest(data) == expected and data.count(old) == 1, f"Reviewed fixture changed: {path.name}")
    result = data.replace(old, new)
    require(result.replace(new, old) == data, "Fixture rewrite contains unrelated changes")
    compile(result, path.name, "exec")
    path.write_bytes(result)
    print(f"Provenance-only fixture delta: {path.name} {expected} -> {digest(result)}")
    return digest(result).encode()


api_hash = "0cc7138bcb69852f5c0cefa3c9172992a431efa1f31f0bbef61b6f8e51ab2cde"
old = (b'    package = run("dpkg-query", "-s", "hestia").stdout\n'
       b'    require("Status: install ok installed" in package and "-99+" in package,\n'
       b'            "Hestia must be installed from the local CI package")')
new = (b'    run("python3", "-B", str(SOURCE / ".bapx-apt-fixture/test/bapx-official-apt.py"),\n'
       b'        "runtime", "/tmp/bapx-official-stock", str(SOURCE))')
paths = [(ROOT / folder / "test/bapx-hestia-api-local.py") for folder in
         (".bapx-api-fixtures", ".bapx-quota-fixtures", ".bapx-native-fixture-helper")]
outputs = {adapt(p, api_hash, old, new) for p in paths}
require(len(outputs) == 1, "Official package guard variant mismatch")
new_api = outputs.pop()
static_old = "d3bf89bd3510953b546fb6016d01e8e4c8a18feaceeee9f9efa26d0381839f78"
static_new = adapt(ROOT / ".bapx-php-fixture/test/bapx-hosting-static-local.py", static_old,
                   api_hash.encode(), new_api)
adapt(ROOT / ".bapx-php-fixture/test/bapx-hosting-php-local.py",
      "539084ec70aba2015d398f80c140c9fb5997fba08dbaa6b72e2322745b25c19f",
      static_old.encode(), static_new)
for path, expected in ((ROOT / ".bapx-api-fixtures/test/bapx-agency-api-driver.py",
                        "83238285e1abd2223aa8375556999c33cf1e2f1bef6788da7a431a2bc9f4a1fa"),
                       (ROOT / ".bapx-quota-fixtures/test/bapx-maildir-alignment-local.py",
                        "e8962ea7fd6579a054aac7fdd3e4f073b5ffa5198a7b67ed533559e56099a329")):
    require(digest(path.read_bytes()) == expected, "Unmodified behavior fixture bytes differ")
    compile(path.read_bytes(), path.name, "exec")
