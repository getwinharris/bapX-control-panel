"""Disposable native Hestia + Agency static Git acceptance, never production."""
import hashlib
import http.client
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

HESTIA_PIN = "6e1d84cb7a64f9840e8f702e0f31fc17c8127bc0"
AGENCY_PIN = "2ea64882e0579c388c248396c3e33ee9f5310cbc"
OSS_PIN = "9e17b3746e253e04eef809c9b5c8a303cb98ca13"
HELPER_HASH = "0cc7138bcb69852f5c0cefa3c9172992a431efa1f31f0bbef61b6f8e51ab2cde"
HESTIA = Path("/usr/local/hestia")
SOURCE = Path("/hestiacp-git")
# Exact four prebuilt MIT template files, plus unmodified upstream LICENSE.
# HTTP probes do not execute the upstream page's external CDN script.
FILES = {
    "dist/index.html": "0417dd0f16e8db738a8dd20ce57ad7a6867ae163971684ee446c846c075607be",
    "dist/css/styles.css": "058eafd647eb2e24597d598659f4a963d928d92bfd33da5ce730c39b80f945ff",
    "dist/assets/favicon.ico": "8b1060f193768c55bc48dede8ba8da9be6c93f8e6dcae946e36f1a8956b7269b",
    "dist/js/scripts.js": "8971cc202dc06b18e7bde4174ecdcbde1454a316fb018af253c8f5bc05059d00",
    "LICENSE": "e8b857747301fcd4c885b3216544b18bbf60328aec2c34da614787346cf40282",
}
# Actual planned site counts; deliberately smaller *native fixture* storage
# limits (MiB), NOT a mapping of the commercial shared workspace allocation.
PLANS = (("smart", 1, 64, "5 GB"), ("pro", 10, 128, "25 GB"), ("max", 25, 256, "62.5 GB"))
MARK_B = b"<!-- bapX disposable synthetic Git revision B -->\n"
BUSINESS, PROJECT = "fixture-business", "fixture-project"
E_NOTEXIST, E_LIMIT = 3, 8


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def execute(*argv, data=None, env=None, cwd=None, success=True, timeout=60):
    try:
        result = subprocess.run(argv, input=data, capture_output=True, env=env,
                                cwd=cwd, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise RuntimeError(f"{Path(argv[0]).name}: {type(exc).__name__}") from None
    # Never display argv, stderr, request bodies or credential-bearing CLI output.
    require(not success or result.returncode == 0,
            f"{Path(argv[0]).name} failed ({result.returncode})")
    return result


def git(repo, *args, data=None):
    return execute("git", "-c", f"safe.directory={repo}", "-c", "core.hooksPath=/dev/null",
                   "-c", "commit.gpgSign=false", "-C", str(repo), *args, data=data,
                   env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1",
                        "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
                        "GIT_AUTHOR_NAME": "Disposable bapX fixture",
                        "GIT_AUTHOR_EMAIL": "ci@example.invalid",
                        "GIT_COMMITTER_NAME": "Disposable bapX fixture",
                        "GIT_COMMITTER_EMAIL": "ci@example.invalid",
                        "GIT_AUTHOR_DATE": "2026-01-01T00:00:00+00:00",
                        "GIT_COMMITTER_DATE": "2026-01-01T00:00:00+00:00"}).stdout


def verify_oss(repo):
    require(git(repo, "rev-parse", "HEAD").decode().strip() == OSS_PIN,
            "Static project checkout must match exact source pin")
    git(repo, "diff", "--quiet", "HEAD", "--")
    tracked = set(git(repo, "ls-files", "-z", "dist", "LICENSE").decode().split("\0"))
    require(tracked - {""} == set(FILES), "Unexpected prebuilt project file set")
    for name, expected in FILES.items():
        value = git(repo, "show", f"{OSS_PIN}:{name}")
        require(digest(value) == expected, "Pinned upstream file hash mismatch")
    license_data = git(repo, "show", f"{OSS_PIN}:LICENSE")
    require(b"The MIT License (MIT)" in license_data and
            b"Copyright (c) 2013-2023 Start Bootstrap LLC" in license_data,
            "Pinned project license mismatch")


def make_revision_b(source, dest):
    # A local clone and Git plumbing only; no checkout hooks, builds or npm.
    execute("git", "-c", "protocol.file.allow=always", "-c", f"safe.directory={source}",
            "clone", "--no-checkout",
            "--no-hardlinks", str(source), str(dest),
            env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"})
    git(dest, "read-tree", OSS_PIN)
    old = git(dest, "show", f"{OSS_PIN}:dist/index.html")
    modified = old + MARK_B
    blob = git(dest, "hash-object", "-w", "--stdin", data=modified).decode().strip()
    git(dest, "update-index", "--cacheinfo", f"100644,{blob},dist/index.html")
    tree = git(dest, "write-tree").decode().strip()
    commit = git(dest, "commit-tree", tree, "-p", OSS_PIN,
                 "-m", "Disposable fixture release B").decode().strip()
    require(re.fullmatch("[0-9a-f]{40}", commit), "Invalid synthetic commit")
    require(git(dest, "diff", "--name-only", OSS_PIN, commit).decode().splitlines()
            == ["dist/index.html"], "Synthetic B must change only index.html")
    return commit


def deployment_files(repo, commit):
    return {name.removeprefix("dist/"): git(repo, "show", f"{commit}:{name}")
            for name in FILES}


def materialize(repo, commit, target):
    target.mkdir(parents=True, exist_ok=False)
    expected = deployment_files(repo, commit)
    for name, content in expected.items():
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    return expected


def fixture_source_only(source):
    verify_oss(source)
    test_local_ip_mapping()
    test_native_config_guard()
    with tempfile.TemporaryDirectory(prefix="bapx-oss-check-") as scratch:
        root = Path(scratch)
        local = root / "git"
        b = make_revision_b(source, local)
        expected_a = materialize(local, OSS_PIN, root / "a")
        expected_b = materialize(local, b, root / "b")
        restored = materialize(local, OSS_PIN, root / "rollback")
        require(expected_a == restored and expected_a["index.html"] + MARK_B ==
                expected_b["index.html"], "Git A/B/A fixture failed")
        require(expected_a["LICENSE"] == expected_b["LICENSE"], "License must survive B")
        print(json.dumps({"sourceRevision": OSS_PIN, "syntheticRevisionB": b,
                          "license": "MIT", "sourceOnly": True, "nativeHosting": False}))


def guarded_native(helper):
    require(os.environ.get("BAPX_DISPOSABLE_HOSTING_TEST") == "1"
            and os.environ.get("BAPX_DISPOSABLE_API_TEST") == "1"
            and os.environ.get("BAPX_FIXTURE_SOURCE_SHA") == HESTIA_PIN
            and Path("/.dockerenv").is_file() and os.geteuid() == 0
            and socket.gethostname() in {"hestia-dev.local", "hestia.local.test"},
            "Refusing outside the explicitly opted-in disposable Hestia CI container")
    require(helper.is_file() and digest(helper.read_bytes()) == HELPER_HASH,
            "Native fixture helper must be pinned exactly")
    spec = importlib.util.spec_from_file_location("native_fixture", helper)
    native = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(native)
    native.verify_fixture_runtime()
    for name in ("bin/v-add-user-package", "bin/v-list-user-package", "bin/v-add-user",
                 "bin/v-list-user", "bin/v-add-web-domain", "bin/v-change-web-domain-docroot",
                 "bin/v-list-web-domain", "bin/v-list-web-domains", "bin/v-add-web-domain-ssl",
                 "bin/v-update-user-disk", "bin/v-change-user-package", "bin/v-delete-user",
                 "bin/v-delete-user-package", "bin/v-delete-web-domain", "bin/v-list-sys-ips",
                 "func/ip.sh"):
        require((SOURCE / name).read_bytes() == (HESTIA / name).read_bytes(),
                f"Installed native command differs from exact reviewed source: {name}")
    return native


def native_row(native, command, key, *args):
    data = json.loads(native.cli(command, *args, "json").stdout)
    require(set(data) == {key}, "Unexpected native scope in JSON result")
    return data[key]


def create_package(native, work, name, sites, storage):
    path = HESTIA / "data/packages" / (name + ".pkg")
    require(not os.path.lexists(path), "Fixture package collision")
    template = (SOURCE / "install/common/packages/default.pkg").read_text()
    changes = {"WEB_DOMAINS": str(sites), "WEB_ALIASES": "0", "DNS_DOMAINS": "0",
               "MAIL_DOMAINS": "0", "MAIL_ACCOUNTS": "0", "DATABASES": "0",
               "CRON_JOBS": "0", "DISK_QUOTA": str(storage), "BACKUPS": "0"}
    for key, value in changes.items():
        template, count = re.subn(rf"(?m)^{key}='[^']*'$", f"{key}='{value}'", template)
        require(count == 1, "Pinned default package schema changed")
    tmp = work / (name + ".pkg")
    tmp.write_text(template)
    native.cli("v-add-user-package", str(tmp), name)
    row = native_row(native, "v-list-user-package", name, name)
    require(row["WEB_DOMAINS"] == str(sites) and row["DISK_QUOTA"] == str(storage),
            "Native package did not persist exact fixture limits")


def resolve_local_address(advertised, registered, interfaces):
    # Hestia's get_user_ip() deliberately exposes NAT in web-domain status.
    # Resolve only the unique native mapping onto this container's real
    # registered interface; never connect the advertised public IP.
    declared = ipaddress.ip_address(advertised)
    assigned = {(item["ifname"], ipaddress.ip_address(address["local"]))
                for item in interfaces for address in item.get("addr_info", [])}
    matches = []
    for key, metadata in registered.items():
        key_ip = ipaddress.ip_address(key)
        nat_value = metadata.get("NAT", "")
        try:
            nat_ip = ipaddress.ip_address(nat_value) if nat_value else None
        except ValueError:
            nat_ip = None
        if declared == key_ip or declared == nat_ip:
            matches.append((metadata["INTERFACE"], key_ip))
    require(len(matches) == 1 and matches[0] in assigned,
            "Native advertised address has no unique registered local interface")
    address = matches[0][1]
    require(address.is_loopback or address.is_private, "Refusing non-private web address")
    return str(address)


def local_ip(native, advertised):
    return resolve_local_address(
        advertised, json.loads(native.cli("v-list-sys-ips", "json").stdout),
        json.loads(execute("ip", "-j", "address", "show").stdout))


def test_local_ip_mapping():
    interfaces = [{"ifname": "eth0", "addr_info": [{"local": "172.18.0.2"}]}]
    native = {"172.18.0.2": {"NAT": "198.51.100.20", "INTERFACE": "eth0"}}
    require(resolve_local_address("198.51.100.20", native, interfaces) == "172.18.0.2",
            "Unique registered local NAT mapping failed")
    require(resolve_local_address("172.18.0.2", native, interfaces) == "172.18.0.2",
            "Direct registered address mapping failed")
    for records, actual in (
        ({**native, "172.18.0.3": {"NAT": "198.51.100.20", "INTERFACE": "eth0"}}, interfaces),
        (native, [{"ifname": "eth1", "addr_info": [{"local": "172.18.0.2"}]}]),
        ({}, interfaces),
    ):
        try:
            resolve_local_address("198.51.100.20", records, actual)
        except RuntimeError:
            pass
        else:
            raise RuntimeError("Ambiguous, nonlocal or missing NAT mapping was not denied")


def openssl(*args, cwd):
    execute("openssl", *args, cwd=cwd)


def ca_cert(work):
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "1",
            "-subj", "/CN=bapX disposable static CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", "ca.key", "-out", "ca.crt", cwd=work)
    return work / "ca.crt"


def install_site_tls(native, work, user, domain, ca, serial):
    directory = work / f"tls-{user}"
    directory.mkdir(mode=0o700)
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-sha256", "-subj", f"/CN={domain}",
            "-keyout", f"{domain}.key", "-out", "leaf.csr", cwd=directory)
    (directory / "leaf.ext").write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
        f"extendedKeyUsage=serverAuth\nsubjectAltName=DNS:{domain}\n")
    openssl("x509", "-req", "-sha256", "-days", "1", "-in", "leaf.csr",
            "-CA", str(ca), "-CAkey", str(work / "ca.key"), "-set_serial", str(serial),
            "-extfile", "leaf.ext", "-out", f"{domain}.crt", cwd=directory)
    shutil.copyfile(ca, directory / f"{domain}.ca")
    openssl("verify", "-CAfile", str(ca), "-verify_hostname", domain,
            f"{domain}.crt", cwd=directory)
    native.cli("v-add-web-domain-ssl", user, domain, str(directory), "same", "no")
    expected = ssl.PEM_cert_to_DER_cert((directory / f"{domain}.crt").read_text())
    return expected


def fetch_site(site, ca, path, expected, allowed_status=(200,)):
    context = ssl.create_default_context(cafile=str(ca))
    # No DNS, proxy, redirect, public ingress or TLS bypass.
    require(local_ip(site["native"], site["advertised_ip"]) == site["local_ip"],
            "Native interface mapping changed before HTTPS probe")
    conn = http.client.HTTPSConnection(site["domain"], 443, context=context, timeout=8)
    try:
        sock = socket.create_connection((site["local_ip"], 443), timeout=8)
        try:
            conn.sock = context.wrap_socket(sock, server_hostname=site["domain"])
        except BaseException:
            sock.close()
            raise
        require(conn.sock.getpeercert(binary_form=True) == site["cert"],
                "Synthetic HTTPS peer is not the issued site leaf")
        conn.request("GET", path, headers={"Accept-Encoding": "identity"})
        response = conn.getresponse()
        require(response.status in allowed_status, f"Unexpected synthetic HTTPS status {response.status}")
        body = response.read(1024 * 1024 + 1)
        require(len(body) <= 1024 * 1024, "Unexpected synthetic response size")
        if expected is not None:
            require(body == expected, "HTTPS body differs from selected Git artifact")
        return body
    finally:
        conn.close()


def site_health(site, ca, expected):
    for attempt in range(20):
        try:
            fetch_site(site, ca, "/index.html", expected["index.html"])
            break
        except (RuntimeError, OSError, http.client.HTTPException):
            if attempt == 19:
                raise RuntimeError("Selected synthetic release never served exact HTTPS body") from None
            time.sleep(1)
    for path in ("css/styles.css", "assets/favicon.ico", "js/scripts.js"):
        fetch_site(site, ca, "/" + path, expected[path])


def core_command(binary, *args, success=True):
    return execute(str(binary), "publish-site", *map(str, args), success=success)


def publish(native, binary, root, repo, site, revision):
    user, slug, domain = site["user"], site["slug"], site["domain"]
    users = root / "users"
    project = users / user / BUSINESS / "projects" / PROJECT
    project.mkdir(parents=True, exist_ok=True)
    source = project / "dist"
    if source.exists():
        shutil.rmtree(source)  # synthetic source only, not served data or home
    expected = materialize(repo, revision, source)
    snapshot = root / f"stage-{uuid4().hex}"
    release_store = root / "published"
    core_command(binary, "stage", users, snapshot, slug, user, BUSINESS, PROJECT)
    core_command(binary, "release", snapshot, release_store, slug, user, BUSINESS, PROJECT)
    selected = (release_store / slug / "current").read_text().strip()
    require(re.fullmatch("[0-9a-f]{32}", selected), "Invalid Agency selected revision")
    require(selected in core_command(binary, "status", release_store, slug, user,
                                    BUSINESS, PROJECT).stdout.decode(),
            "Agency selected release status mismatch")
    # The protected publication store still owns authority. This test-only
    # bridge copies the selected static allowlist; it is not a production deploy adapter.
    published = release_store / slug / "revisions" / selected
    require((published / ".bapx-owner").read_text() == f"{user}/{BUSINESS}/{PROJECT}\n",
            "Publication owner binding mismatch")
    dest_root = Path("/home") / user / "web" / domain / "public_html"
    require(dest_root.resolve() == dest_root and dest_root.is_dir(),
            "Native web root is not an ordinary fixture directory")
    target_name = f"bapx-release-{selected}"
    target = dest_root / target_name
    uid, gid = pwd.getpwnam(user).pw_uid, pwd.getpwnam(user).pw_gid
    target.mkdir(mode=0o755, exist_ok=False)
    os.chown(target, uid, gid)
    for name, content in expected.items():
        source_file = published / name
        require(source_file.is_file() and not source_file.is_symlink() and
                source_file.read_bytes() == content, "Agency release bytes differ from Git")
        file = target / name
        file.parent.mkdir(parents=True, exist_ok=True)
        if file.parent != target:
            file.parent.chmod(0o755)
            os.chown(file.parent, uid, gid)
        with file.open("xb") as out:
            out.write(content)
        file.chmod(0o644)
        os.chown(file, uid, gid)
    # Native supported docroot switch, within the same mapped domain.
    native.cli("v-change-web-domain-docroot", user, domain, domain, target_name, "", "reload")
    row = native_row(native, "v-list-web-domain", domain, user, domain)
    require(Path(row["CUSTOM_DOCROOT"]).resolve() == target.resolve()
            and row["SSL"] == "yes" and row["SUSPENDED"] == "no",
            "Native docroot/SSL/suspension status not selecting the Agency release receipt")
    site["selected"], site["git"], site["expected"] = selected, revision, expected
    return selected


def actual_site_state(native, binary, root, site, ca):
    """Re-read both authorities, not just fixture-cached expected values."""
    selected = (root / "published" / site["slug"] / "current").read_text().strip()
    require(selected == site["selected"] and selected in core_command(
        binary, "status", root / "published", site["slug"], site["user"],
        BUSINESS, PROJECT).stdout.decode(), "Actual Agency sibling receipt changed")
    row = native_row(native, "v-list-web-domain", site["domain"], site["user"], site["domain"])
    expected_root = Path("/home") / site["user"] / "web" / site["domain"] / "public_html" / f"bapx-release-{selected}"
    require(Path(row["CUSTOM_DOCROOT"]).resolve() == expected_root.resolve(),
            "Actual native sibling docroot changed")
    site_health(site, ca, site["expected"])
    return selected, site["git"], digest(site["data"].read_bytes())


def data_marker(site, content):
    directory = Path("/home") / site["user"] / "bapx-fixture-private-data"
    uid = pwd.getpwnam(site["user"]).pw_uid
    gid = pwd.getpwnam(site["user"]).pw_gid
    if not directory.exists():
        directory.mkdir(mode=0o700)
        os.chown(directory, uid, gid)
    require(directory.resolve() == directory and directory.stat().st_uid == uid,
            "Synthetic private data path no longer belongs to fixture tenant")
    file = directory / "business.bin"
    file.write_bytes(content)
    file.chmod(0o600)
    os.chown(file, uid, gid)
    return file


def deny_cross_tenant(native, binary, root, sites):
    for site in sites:
        other = sites[(sites.index(site) + 1) % len(sites)]
        require(core_command(binary, "status", root / "published", site["slug"], other["user"],
                             BUSINESS, PROJECT, success=False).returncode != 0,
                "Agency selected publication allowed a forged owner")
        require(native.cli("v-list-web-domain", other["user"], site["domain"], "json",
                           success=False).returncode == E_NOTEXIST,
                "Native domain lookup allowed another panel owner")
        require(native.cli("v-change-web-domain-docroot", site["user"], site["domain"],
                           other["domain"], "", "", "no",
                           success=False).returncode != 0,
                "Native docroot command accepted another tenant's domain")
        require(execute("runuser", "-u", other["user"], "--", "cat", str(site["data"]),
                        success=False).returncode != 0,
                "Another tenant read the protected private marker")


def fill_and_deny(native, site, tag):
    user, label, limit = site["user"], site["label"], site["limit"]
    expected = {site["domain"]}
    for number in range(1, limit):
        filler = f"bapx-filler-{tag}-{label}-{number}.test"
        native.cli("v-add-web-domain", user, filler, "", "no", "none")
        expected.add(filler)
    listed = json.loads(native.cli("v-list-web-domains", user, "json").stdout)
    require(set(listed) == expected, "Native web-domain count or tenant list mismatch")
    denied = f"bapx-overflow-{tag}-{label}.test"
    require(native.cli("v-add-web-domain", user, denied, "", "no", "none",
                       success=False).returncode == E_LIMIT,
            "Native plan site-count overflow was not denied")
    require(set(json.loads(native.cli("v-list-web-domains", user, "json").stdout)) == expected
            and not os.path.lexists(f"/home/{user}/web/{denied}"),
            "Denied native site creation left a domain")
    row = native_row(native, "v-list-user", user, user)
    require(row["U_WEB_DOMAINS"] == str(limit) and row["WEB_DOMAINS"] == str(limit),
            "Native plan site count not reconciled")


def quota_downgrade(native, work, site, owned_packages):
    # Native package policy denial below measured actual synthetic data; no
    # claim of a kernel/filesystem quota in a container or commercial plan entitlement.
    user = site["user"]
    native.cli("v-update-user-disk", user)
    row = native_row(native, "v-list-user", user, user)
    used = int(row["U_DISK"])
    require(used > 1 and row["DISK_QUOTA"] == str(site["disk"]),
            "Native measured usage or fixture quota mismatch")
    tiny = site["package"] + "tiny"
    require(not os.path.lexists(HESTIA / "data/packages" / (tiny + ".pkg")),
            "Fixture downgrade package collision")
    owned_packages.append(tiny)
    create_package(native, work, tiny, site["limit"], 1)
    require(native.cli("v-change-user-package", user, tiny, "no",
                       success=False).returncode == E_LIMIT,
            "Native package downgrade below measured disk usage was not denied")
    row = native_row(native, "v-list-user", user, user)
    require(row["PACKAGE"] == site["package"] and row["DISK_QUOTA"] == str(site["disk"]),
            "Denied native disk package change altered the account")
    return used


def validate_native_config(config):
    # Exact stable install/hst-install-ubuntu.sh nginx-only settings
    # (lines 1446-1449). WEB_SSL names the SSL backend, not a boolean.
    require(config.get("WEB_SYSTEM") == "nginx"
            and config.get("WEB_SSL") == "openssl"
            and config.get("WEB_SSL_PORT") == "443",
            "Expected the scoped nginx/OpenSSL HTTPS disposable Hestia setup")


def test_native_config_guard():
    good = {"WEB_SYSTEM": "nginx", "WEB_SSL": "openssl", "WEB_SSL_PORT": "443"}
    validate_native_config(good)
    for bad in ({**good, "WEB_SSL": "yes"}, {**good, "WEB_SSL": "no"},
                {**good, "WEB_SSL_PORT": "8443"}, {**good, "WEB_SYSTEM": "apache2"}):
        try:
            validate_native_config(bad)
        except RuntimeError:
            pass
        else:
            raise RuntimeError("Unexpected native SSL configuration was not rejected")


def native_main(source, binary, helper):
    native = guarded_native(helper)
    verify_oss(source)
    require(f"({AGENCY_PIN[:12]})" in execute(str(binary), "--version").stdout.decode(),
            "Agency Core binary does not report the exact pinned source prefix")
    tag = uuid4().hex[:8]
    original = native.config()
    validate_native_config(original)
    sites, owned_users, owned_packages = [], [], []
    with tempfile.TemporaryDirectory(prefix="bapx-native-hosting-") as directory:
        root = Path(directory)
        (root / "published").mkdir(mode=0o700)
        (root / "users").mkdir(mode=0o700)
        local = root / "git"
        b = make_revision_b(source, local)
        ca = ca_cert(root)
        try:
            for number, (label, limit, disk, advertised) in enumerate(PLANS, 1):
                user = f"bpxht{tag}{label}"
                package = f"bpxht{tag}{label}"
                domain = f"bapx-host-{tag}-{label}.test"
                require(user != original["ROOT_USER"] and
                        not (HESTIA / "data/users" / user).exists() and
                        execute("getent", "passwd", user, success=False).returncode == 2 and
                        not os.path.lexists(f"/home/{user}"),
                        "Fixture tenant collision")
                require(not os.path.lexists(HESTIA / "data/packages" / (package + ".pkg")),
                        "Fixture package collision")
                owned_packages.append(package)
                create_package(native, root, package, limit, disk)
                owned_users.append(user)
                native.cli("v-add-user", user, "BapxDummy-" + secrets.token_hex(16),
                           "ci@example.invalid", package, "bapX disposable static test")
                native.cli("v-add-web-domain", user, domain, "", "no", "none")
                require(native.cli("v-list-dns-domain", user, domain, "json",
                                   success=False).returncode == E_NOTEXIST,
                        "Unexpected DNS zone for synthetic hosted site")
                row = native_row(native, "v-list-web-domain", domain, user, domain)
                site = {"label": label, "limit": limit, "disk": disk, "advertised": advertised,
                        "user": user, "package": package, "domain": domain,
                        "slug": f"fixture-{tag}-{label}", "native": native,
                        "advertised_ip": row["IP"], "local_ip": local_ip(native, row["IP"])}
                site["cert"] = install_site_tls(native, root, user, domain, ca, number)
                sites.append(site)
                site["a"] = publish(native, binary, root, local, site, OSS_PIN)
                site_health(site, ca, site["expected"])
                site["data"] = data_marker(site, b"Initial synthetic business data\n")
            deny_cross_tenant(native, binary, root, sites)
            for site in sites:
                # Upgrade and roll back each individually, inspect both siblings
                # after every selected revision switch and assert their receipts.
                siblings = [other for other in sites if other is not site]
                sibling_before = [actual_site_state(native, binary, root, s, ca)
                                  for s in siblings]
                baseline = site["expected"]
                staged_b = publish(native, binary, root, local, site, b)
                require(staged_b != site["a"] and site["expected"]["index.html"] ==
                        baseline["index.html"] + MARK_B, "Synthetic Git B was not selected")
                site_health(site, ca, site["expected"])
                payload = b"Synthetic business write after revision B\n" + b"x" * (2 * 1024 * 1024)
                site["data"] = data_marker(site, payload)
                for s, before in zip(siblings, sibling_before):
                    require(actual_site_state(native, binary, root, s, ca) == before,
                            "Unrelated tenant changed after B")
                fetch_site(site, ca, f"/bapx-release-{site['a']}/index.html", None,
                           allowed_status=(403, 404))
                restored = publish(native, binary, root, local, site, OSS_PIN)
                require(restored not in {site["a"], staged_b} and site["expected"] == baseline,
                        "Code rollback did not republish the exact old Git contents")
                site_health(site, ca, baseline)
                require(site["data"].read_bytes() == payload, "Code rollback lost new business data")
                unexpected = fetch_site(site, ca, "/bapx-fixture-private-data/business.bin",
                                        None, allowed_status=(403, 404))
                require(payload[:64] not in unexpected, "Private business marker leaked over HTTPS")
                for s, before in zip(siblings, sibling_before):
                    require(actual_site_state(native, binary, root, s, ca) == before,
                            "Unrelated tenant changed after rollback")
                fetch_site(site, ca, f"/bapx-release-{staged_b}/index.html", None,
                           allowed_status=(403, 404))
                fill_and_deny(native, site, tag)
                measured = quota_downgrade(native, root, site, owned_packages)
                print(json.dumps({"plan": site["label"], "configuredSiteLimit": site["limit"],
                                  "plannedSharedWorkspace": site["advertised"],
                                  "nativeFixtureQuotaMiB": site["disk"],
                                  "nativeMeasuredDiskMiB": measured,
                                  "siteOverflowDenied": True, "diskDowngradeDenied": True,
                                  "kernelQuotaVerified": False, "nativePackagePolicyOnly": True,
                                  "commercialEntitlementVerified": False,
                                  "gitA": OSS_PIN, "gitB": b,
                                  "releaseA": site["a"], "releaseB": staged_b,
                                  "releaseRollback": restored,
                                  "strictLocalHttps": True, "newBusinessDataPreserved": True,
                                  "otherTenantsUnchanged": True}))
            deny_cross_tenant(native, binary, root, sites)
        finally:
            cleanup_failed = False
            for user in reversed(owned_users):
                if (HESTIA / "data/users" / user).exists():
                    listing = native.cli("v-list-web-domains", user, "json", success=False)
                    if listing.returncode == 0:
                        domains = json.loads(listing.stdout)
                        for domain in domains:
                            if not re.fullmatch(rf"bapx-(?:host|filler)-{tag}-(?:smart|pro|max)(?:-[0-9]+)?\.test", domain):
                                cleanup_failed = True
                                continue
                            if native.cli("v-delete-web-domain", user, domain, "no",
                                          success=False).returncode != 0:
                                cleanup_failed = True
                    else:
                        cleanup_failed = True
                    if native.cli("v-delete-user", user, "yes", "yes", success=False).returncode != 0:
                        cleanup_failed = True
                if execute("getent", "passwd", user, success=False).returncode != 2:
                    cleanup_failed = True
            for package in reversed(owned_packages):
                references = list((HESTIA / "data/users").glob("*/user.conf"))
                if any(f"PACKAGE='{package}'" in path.read_text() for path in references):
                    cleanup_failed = True
                    continue
                if (HESTIA / "data/packages" / (package + ".pkg")).exists():
                    if native.cli("v-delete-user-package", package,
                                  success=False).returncode != 0:
                        cleanup_failed = True
            require(not cleanup_failed, "Disposable fixture cleanup failed")
    print("PASS: synthetic tenants cleaned; no DNS, production grants, live sites or real accounts")


if __name__ == "__main__":
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "--source-only":
        fixture_source_only(Path(args[1]).resolve())
    elif len(args) == 3:
        native_main(*(Path(value).resolve() for value in args))
    else:
        raise SystemExit("Usage: fixture OSS_CHECKOUT BAPX_CORE NATIVE_HELPER | --source-only OSS_CHECKOUT")
