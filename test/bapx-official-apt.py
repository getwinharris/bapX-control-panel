"""Official signed Hestia packages and exact disposable Dovecot overlay, never a live installer."""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile

LOCK = json.loads(Path(__file__).with_name("bapx-official-apt-lock.json").read_text())
QUOTA_REL = "install/common/dovecot/2.4/conf.d/90-quota.conf"
ACTIVE = Path("/etc/dovecot/conf.d/90-quota.conf")
PANEL = Path("/usr/local/hestia")
PREFIX = "./usr/local/hestia/"
BACKEND = {
    "hestia-nginx": ("nginx/sbin/hestia-nginx",),
    "hestia-php": ("php/sbin/php-fpm", "php/bin/php"),
}

def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(*argv):
    result = subprocess.run(argv, capture_output=True, timeout=300)
    require(result.returncode == 0, f"{Path(argv[0]).name} failed: {result.returncode}")
    return result.stdout


def sha(data, kind="sha256"):
    return hashlib.new(kind, data).hexdigest()


def file_sha(path, kind="sha256"):
    with path.open("rb") as f:
        return hashlib.file_digest(f, kind).hexdigest()


def git(source, *args):
    return run("git", "-c", f"safe.directory={source}", "-C", str(source), *args)


def source_guard(source):
    require(git(source, "rev-parse", "HEAD").decode().strip() == LOCK["overlaySource"],
            "Expected exact d84 fixture reference source")
    require(git(source, "show", "-s", "--format=%P", "HEAD").decode().strip() == LOCK["source"],
            "Unexpected upstream source parent")
    require(git(source, "diff", "--name-only", "HEAD^", "HEAD").decode().strip() == QUOTA_REL,
            "Fixture reference source is not the one-file overlay")
    git(source, "diff", "--quiet", "HEAD", "--")
    original = git(source, "show", "HEAD^:" + QUOTA_REL)
    patched = (source / QUOTA_REL).read_bytes()
    require(sha(original) == LOCK["stockQuotaSha256"] and sha(patched) == LOCK["overlayQuotaSha256"],
            "Unknown quota source bytes")
    require(original.count(b'quota "User quota" {\n}\n') == 1
            and original.replace(b'quota "User quota" {\n}\n', b'quota "User quota" {\n  driver = maildir\n}\n') == patched,
            "Expected exactly one named Maildir driver line")
    return original, patched


def curl(url, path):
    require(url.startswith(LOCK["origin"] + "/"), "Nonofficial package origin")
    run("curl", "--fail", "--silent", "--show-error", "--proto", "=https",
        "--connect-timeout", "20", "--max-time", "240", "--output", str(path), url)


def parse_sections(text):
    return [dict(line.split(": ", 1) for line in block.splitlines()
                 if line and not line[0].isspace()) for block in text.strip().split("\n\n")]


def package_path(work, row):
    return work / Path(row["Filename"]).name


def verify_metadata(work):
    require(file_sha(work / "pubkey.gpg") == LOCK["keySha256"], "Hestia publisher key drift")
    require(file_sha(work / "InRelease") == LOCK["inReleaseSha256"], "Unreviewed APT metadata revision")
    require(file_sha(work / "Packages") == LOCK["packagesSha256"], "Signed package index hash mismatch")
    with tempfile.TemporaryDirectory(prefix="bapx-hestia-gpg-") as keydir:
        # No system trust store modification, no secret key, no weak digest bypass.
        args = ("gpg", "--batch", "--homedir", keydir, "--weak-digest", "SHA1")
        listing = run(*args, "--show-keys", "--with-colons", str(work / "pubkey.gpg")).decode()
        fprs = [line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:")]
        require(fprs and fprs[0] == LOCK["fingerprint"], "Unexpected official primary fingerprint")
        keyring = Path(keydir) / "hestia.gpg"
        run(*args, "--output", str(keyring), "--dearmor", str(work / "pubkey.gpg"))
        release = Path(keydir) / "Release"
        status = run(*args, "--no-default-keyring", "--keyring", str(keyring), "--status-fd", "1",
                     "--output", str(release), "--decrypt", str(work / "InRelease")).decode()
        valid = [x.split() for x in status.splitlines() if x.startswith("[GNUPG:] VALIDSIG ")]
        require(len(valid) == 1 and valid[0][2] == LOCK["fingerprint"] and valid[0][9] in {"8", "9", "10"},
                "Expected exact approved modern digest/key signature")
        data = release.read_text()
        require(f"Date: {LOCK['signedDate']}\n" in data and "Origin: apt.hestiacp.com\n" in data
                and "Suite: resolute\n" in data and "Codename: resolute\n" in data,
                "Unexpected signed repository identity")
        section = data.split("\nSHA256:\n", 1)[1].split("\nSHA512:\n", 1)[0]
        match = re.search(r"(?m)^\s*([a-f0-9]{64})\s+(\d+)\s+main/binary-amd64/Packages$", section)
        require(match and match[1] == LOCK["packagesSha256"] and int(match[2]) == (work / "Packages").stat().st_size,
                "Index is not bound by signed metadata")
    actual = {row["Package"]: row for row in parse_sections((work / "Packages").read_text())}
    require(set(actual) == {row["Package"] for row in LOCK["packages"]}, "Unexpected package set")
    for row in LOCK["packages"]:
        require(all(actual[row["Package"]][k] == v for k, v in row.items()), "Signed package metadata drift")


def verify_packages(work):
    require({f.name for f in work.glob("*.deb")} == {Path(row["Filename"]).name for row in LOCK["packages"]},
            "Expected exactly four local locked packages; no fallback")
    for row in LOCK["packages"]:
        f = package_path(work, row)
        require(f.is_file() and not f.is_symlink() and f.stat().st_size == int(row["Size"])
                and file_sha(f) == row["SHA256"] and file_sha(f, "sha512") == row["SHA512"],
                f"Official package integrity mismatch: {row['Package']}")
        for field in ("Package", "Version", "Architecture"):
            require(run("dpkg-deb", "-f", str(f), field).decode().strip() == row[field],
                    f"Official Deb control metadata mismatch: {field}")


def member_bytes(bundle, predicate):
    proc = subprocess.Popen(["dpkg-deb", "--fsys-tarfile", str(bundle)], stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL)
    values = {}
    try:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
            for member in archive:
                if not member.name.startswith(PREFIX):
                    continue
                name = member.name[len(PREFIX):]
                if not predicate(name) or not (member.isfile() or member.issym()):
                    continue
                require(name not in values, "Duplicate package member")
                values[name] = member.linkname.encode() if member.issym() else archive.extractfile(member).read()
    finally:
        proc.stdout.close()
        rc = proc.wait(timeout=30)
    require(rc == 0, "Deb archive read failed")
    return values


def source_bytes(path):
    return os.readlink(path).encode() if path.is_symlink() else path.read_bytes()


def native_provenance(work, source, runtime=False):
    original, patched = source_guard(source)
    rows = {row["Package"]: row for row in LOCK["packages"]}
    path_selected = lambda n: n.startswith(("bin/", "func/", "install/"))
    natives = member_bytes(package_path(work, rows["hestia"]), path_selected)
    source_entries = git(source, "ls-files", "--stage", "-z", "--", "bin", "func", "install").decode().split("\0")
    names = {e.split("\t", 1)[1] for e in source_entries if e and e.split(" ", 1)[0] in {"100644", "100755", "120000"}}
    require(set(natives) == names and len(natives) == 962, "Stock package/native source coverage drift")
    for name, data in natives.items():
        expected = original if name == QUOTA_REL else source_bytes(source / name)
        require(data == expected, f"Stock publisher package source differs: {name}")
        if runtime and name.startswith(("bin/", "func/")):
            require(source_bytes(PANEL / name) == data, f"Installed native script differs: {name}")
    api = ("web/api/index.php", "web/inc/helpers.php", "web/inc/main.php")
    web = member_bytes(package_path(work, rows["hestia"]), lambda n: n in api)
    require(set(web) == set(api), "Missing stock API code")
    for name, data in web.items():
        require(source_bytes(source / name) == data, f"Stock API code differs: {name}")
        if runtime:
            require(source_bytes(PANEL / name) == data, f"Installed API code differs: {name}")
    report = {"stockNativeSourceEntries":len(natives), "stockApiSourceEntries":len(web),
              "stockSource":LOCK["source"], "overlayReference":LOCK["overlaySource"],
              "officialPublisherTrust":True, "customSourceBuild":False}
    if runtime:
        require(source_bytes(PANEL / QUOTA_REL) == original, "Packaged stock template was modified")
        for key in ("hestia", *BACKEND):
            value = run("dpkg-query", "-W", "-f=${db:Status-Abbrev}|${Version}|${Architecture}", key).decode()
            require(value == f"ii |{rows[key]['Version']}|amd64", f"Installed package identity differs: {key}")
        terminal = subprocess.run(["dpkg-query", "-W", "-f=${db:Status-Abbrev}", "hestia-web-terminal"], capture_output=True)
        require(terminal.returncode != 0 or not terminal.stdout.startswith(b"ii"), "Unexpected terminal installation")
        binary_receipts = {}
        for key, paths in BACKEND.items():
            payload = member_bytes(package_path(work, rows[key]), lambda n: n in paths)
            require(set(payload) == set(paths), "Missing expected stock binary payload")
            for name, data in payload.items():
                require(file_sha(PANEL / name) == sha(data), f"Installed official binary bytes differ: {name}")
                binary_receipts[name] = sha(data)
        report.update({"installedVersions":{k:rows[k]["Version"] for k in ("hestia", *BACKEND)},
                       "installedBinarySha256":binary_receipts,"terminalArchiveVerifiedOnly":True})
    return report


def disposable():
    require(Path("/.dockerenv").is_file() and os.geteuid() == 0
            and socket.gethostname() in {"hestia-dev.local", "hestia.local.test"}
            and os.environ.get("BAPX_DISPOSABLE_API_TEST") == "1",
            "Refusing state change outside opt-in disposable Hestia fixture")


def checked_quota_file(path):
    s = path.lstat()
    require(path.resolve() == path and stat.S_ISREG(s.st_mode) and s.st_nlink == 1
            and s.st_uid == s.st_gid == 0 and s.st_mode & 0o022 == 0,
            "Unexpected active quota config owner, mode or path")
    return s


def choose_overlay(existing, original, patched):
    require(existing in (original, patched), "Unknown quota config drift; refusing overwrite")
    return patched


def replace_quota(path, data, mode):
    fd, tmp = tempfile.mkstemp(prefix=".bapx-quota-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data); f.flush(); os.fsync(f.fileno()); os.fchmod(f.fileno(), mode)
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def effective_quota(source):
    _, patched = source_guard(source)
    checked_quota_file(ACTIVE)
    require(ACTIVE.read_bytes() == patched, "Active quota config differs from exact overlay")
    require(re.search(r"\b2\.4(?:\.\d+)?\b", run("dovecot", "--version").decode()), "Expected Dovecot 2.4")
    config = run("doveconf", "-n").decode()
    root = re.search(r'^\s*quota\s+(?:"User quota"|User quota)\s*\{([\s\S]*?)^\s*\}', config, re.M)
    require(root and re.search(r"^\s*(?:quota_driver|driver)\s*=\s*maildir\s*$", root[1], re.M),
            "Dovecot does not use the exact Maildir driver")


def apply_overlay(source):
    disposable()
    original, patched = source_guard(source)
    mode = stat.S_IMODE(checked_quota_file(ACTIVE).st_mode)
    before = ACTIVE.read_bytes()
    choose_overlay(before, original, patched)
    changed = before != patched
    if changed:
        replace_quota(ACTIVE, patched, mode)
    try:
        effective_quota(source)
        if changed:
            run("systemctl", "restart", "dovecot")
        run("systemctl", "is-active", "dovecot")
    except BaseException:
        if changed:
            replace_quota(ACTIVE, before, mode)
            run("systemctl", "restart", "dovecot")
        raise
    print(json.dumps({"activeQuotaBefore":sha(before),"activeQuotaAfter":sha(ACTIVE.read_bytes()),
                      "changed":changed,"effectiveQuotaDriver":"maildir"},sort_keys=True))


def main():
    mode, work_arg, source_arg = sys.argv[1:]
    work, source = Path(work_arg).resolve(), Path(source_arg).resolve()
    if mode == "fetch":
        work.mkdir(mode=0o700, exist_ok=False)
        for filename, suffix in (("pubkey.gpg", "pubkey.gpg"), ("InRelease", "dists/resolute/InRelease"),
                                 ("Packages", "dists/resolute/main/binary-amd64/Packages")):
            curl(LOCK["origin"] + "/" + suffix, work / filename)
        verify_metadata(work)
        for row in LOCK["packages"]:
            curl(LOCK["origin"] + "/" + row["Filename"], package_path(work,row))
    require(mode in {"fetch", "verify", "overlay", "runtime"}, "Unknown mode")
    verify_metadata(work)
    verify_packages(work)
    if mode in {"overlay", "runtime"}:
        disposable()
    print(json.dumps(native_provenance(work, source, runtime=mode in {"overlay","runtime"}),sort_keys=True))
    original, patched = source_guard(source)
    require(choose_overlay(original, original, patched) == choose_overlay(patched, original, patched), "Overlay not idempotent")
    try:
        choose_overlay(b"unreviewed synthetic drift", original, patched)
    except RuntimeError:
        print("PASS: synthetic unknown drift rejected")
    else:
        raise RuntimeError("Drift was not rejected")
    if mode == "overlay":
        apply_overlay(source)
    elif mode == "runtime":
        effective_quota(source)
    print(json.dumps({"officialArchiveHashes":{r["Package"]:r["SHA256"] for r in LOCK["packages"]},
                      "publisherFingerprint":LOCK["fingerprint"], "inReleaseSha256":LOCK["inReleaseSha256"]},sort_keys=True))


if __name__ == "__main__":
    main()
