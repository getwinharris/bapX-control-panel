"""Native PHP-FPM Git release acceptance in an explicitly disposable Hestia CI container."""
import importlib.util
import http.client
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import sys
import tempfile
import time
from uuid import uuid4

STATIC_HASH = "713a9268d93a52b0fd82e62ff035bc342e6befc792afcd96936052c1463f1e28"
STATIC = Path(__file__).with_name("bapx-hosting-static-local.py")
import hashlib

if hashlib.sha256(STATIC.read_bytes()).hexdigest() != STATIC_HASH:
    raise RuntimeError("Reviewed static shared fixture mismatch")
spec = importlib.util.spec_from_file_location("static_fixture", STATIC)
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)

PHP_PIN = "df425ea6ef61f981c71537ec89d1d821a2de975c"
PHP_FILES = {
    "index.php": "6f987dd1d64bc92b5bc093cd2b016490d4ef2a7fa7866f9f2b662ae501599078",
    "LICENSE": "dea9265341829002e2c23a7372393eb2ed6e26085fb623f38a4ba0af833f30a6",
}
PHP_A = b"Hello World!"
PHP_B = b"Hello World! B: native private write and confinement"
MARKER = b"synthetic business record after Git B\n"
EXTRA = b'''
// Disposable test-only addition; no request-controlled path or external service.
$private = dirname(__DIR__, 2) . "/private";
$state = $private . "/bapx-business-marker.txt";
$roots = explode(PATH_SEPARATOR, ini_get("open_basedir"));
if (!in_array(__DIR__, $roots, true) || !in_array($private, $roots, true) ||
    @file_get_contents("/etc/passwd") !== false) {
    http_response_code(500); exit;
}
umask(0077);
if (file_put_contents($state, "synthetic business record after Git B\\n", LOCK_EX) === false) {
    http_response_code(500); exit;
}
echo " B: native private write and confinement";
'''


def verify_php(repo):
    s.require(s.git(repo, "rev-parse", "HEAD").decode().strip() == PHP_PIN,
              "PHP checkout is not pinned")
    s.git(repo, "diff", "--quiet", "HEAD", "--")
    for file, expected in PHP_FILES.items():
        s.require(s.digest(s.git(repo, "show", f"{PHP_PIN}:{file}")) == expected,
                  "Unexpected PHP sample hash")
    license_text = s.git(repo, "show", f"{PHP_PIN}:LICENSE")
    s.require(b"MIT License" in license_text and b"Microsoft Corporation" in license_text,
              "Unexpected PHP sample license")


def make_php_b(repo, dest):
    s.execute("git", "-c", "protocol.file.allow=always", "-c", f"safe.directory={repo}",
              "clone", "--no-checkout", "--no-hardlinks", str(repo), str(dest),
              env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"})
    s.git(dest, "read-tree", PHP_PIN)
    original = s.git(dest, "show", f"{PHP_PIN}:index.php")
    blob = s.git(dest, "hash-object", "-w", "--stdin", data=original + EXTRA).decode().strip()
    s.git(dest, "update-index", "--cacheinfo", f"100644,{blob},index.php")
    tree = s.git(dest, "write-tree").decode().strip()
    b = s.git(dest, "commit-tree", tree, "-p", PHP_PIN, "-m",
              "Disposable PHP B state and confinement probe").decode().strip()
    s.require(s.git(dest, "diff", "--name-only", PHP_PIN, b).decode().splitlines() == ["index.php"],
              "PHP B unexpectedly changes other tracked files")
    return b


def source_only(repo):
    verify_php(repo)
    with tempfile.TemporaryDirectory(prefix="bapx-php-source-") as scratch:
        clone = Path(scratch) / "git"
        b = make_php_b(repo, clone)
        s.require(s.git(clone, "show", f"{b}:index.php") ==
                  s.git(clone, "show", f"{PHP_PIN}:index.php") + EXTRA,
                  "PHP B bytes differ")
        s.require(s.git(clone, "show", f"{b}:LICENSE") == s.git(clone, "show", f"{PHP_PIN}:LICENSE"),
                  "PHP license changed")
        print(json.dumps({"phpGitA": PHP_PIN, "phpGitB": b, "license": "MIT",
                          "sourceOnly": True, "nativePhp": False}))


def create_site(native, root, tag, label, limit, serial, ca, users, packages):
    user, domain = f"bpxphp{tag}{label}", f"bapx-php-{tag}-{label}.test"
    s.require(not (s.HESTIA / "data/users" / user).exists()
              and s.execute("getent", "passwd", user, success=False).returncode == 2
              and not os.path.lexists(f"/home/{user}")
              and not (s.HESTIA / "data/packages" / (user + ".pkg")).exists(),
              "Synthetic tenant collision")
    packages.append(user)
    s.create_package(native, root, user, limit, 64)
    users.append(user)
    native.cli("v-add-user", user, "BapxDummy-" + secrets.token_hex(16),
               "ci@example.invalid", user, "bapX disposable PHP test")
    native.cli("v-add-web-domain", user, domain, "", "no", "none")
    s.require(native.cli("v-list-dns-domain", user, domain, "json",
                         success=False).returncode == s.E_NOTEXIST,
              "Unexpected synthetic domain DNS zone")
    row = s.native_row(native, "v-list-web-domain", domain, user, domain)
    site = {"user": user, "domain": domain, "label": label, "native": native,
            "slug": f"php-test-{tag}-{label}", "advertised_ip": row["IP"],
            "local_ip": s.local_ip(native, row["IP"])}
    site["cert"] = s.install_site_tls(native, root, user, domain, ca, serial)
    return site


def verify_php_pool(native, site, selected):
    user, domain = site["user"], site["domain"]
    row = s.native_row(native, "v-list-web-domain", domain, user, domain)
    s.require(row["SSL"] == "yes" and row["SUSPENDED"] == "no"
              and Path(row["CUSTOM_DOCROOT"]) == selected,
              "Native PHP/web roots are not the selected release")
    # The native JSON status omits CUSTOM_PHPROOT; inspect the exact disposable
    # user's reviewed native config row and actual generated pool instead.
    web_config = s.HESTIA / "data/users" / user / "web.conf"
    domain_rows = [line for line in web_config.read_text().splitlines()
                   if f"DOMAIN='{domain}'" in line]
    s.require(len(domain_rows) == 1 and f"CUSTOM_PHPROOT='{selected}'" in domain_rows[0],
              "Native private config does not pin the selected PHP root")
    pools = list(Path("/etc/php").glob(f"*/fpm/pool.d/{domain}.conf"))
    s.require(len(pools) == 1 and pools[0].is_file() and not pools[0].is_symlink(),
              "Expected one native per-domain PHP-FPM pool")
    lines = pools[0].read_text().splitlines()
    expected = Path(f"/home/{user}/web/{domain}/private")
    s.require(f"user = {user}" in lines and f"group = {user}" in lines,
              "PHP-FPM does not execute as the site tenant")
    values = [line.split(" = ", 1)[1] for line in lines
              if line.startswith("php_admin_value[open_basedir] = ")]
    s.require(len(values) == 1 and str(selected) in values[0].split(":")
              and str(expected) in values[0].split(":")
              and (str(selected.parent) not in values[0].split(":")),
              "Native PHP pool open_basedir does not confine selected code and private data")
    version = pools[0].parts[3]
    s.require(re.fullmatch(r"[0-9]+\.[0-9]+", version) is not None,
              "Unexpected PHP version")
    s.execute("systemctl", "is-active", f"php{version}-fpm")
    return version


def native_publish(native, site, repo, revision):
    user, domain = site["user"], site["domain"]
    released = f"bapx-php-release-{uuid4().hex}"
    public = Path(f"/home/{user}/web/{domain}/public_html")
    s.require(public.resolve() == public and public.is_dir(), "Invalid fixture content root")
    target = public / released
    account = pwd.getpwnam(user)
    target.mkdir(mode=0o755, exist_ok=False)
    os.chown(target, account.pw_uid, account.pw_gid)
    for name in PHP_FILES:
        expected = s.git(repo, "show", f"{revision}:{name}")
        path = target / name
        with path.open("xb") as handle:
            handle.write(expected)
        path.chmod(0o644)
        os.chown(path, account.pw_uid, account.pw_gid)
        s.require(path.read_bytes() == expected and not path.is_symlink(),
                  "PHP deployment differs from selected Git receipt")
    # The Agency publisher serves static assets, and is intentionally not used
    # for PHP source. This disposable bridge uses native Hestia only.
    native.cli("v-change-web-domain-docroot", user, domain, domain, released, "", "reload")
    version = verify_php_pool(native, site, target)
    return released, version


def php_health(site, ca, body):
    for attempt in range(30):
        try:
            s.fetch_site(site, ca, "/index.php", body)
            s.fetch_site(site, ca, "/", body)
            return
        except (RuntimeError, OSError, http.client.HTTPException):
            if attempt == 29:
                raise RuntimeError("Native PHP release did not execute exact dynamic response") from None
            time.sleep(1)


def verify_templates():
    for source_name in ("web/nginx/php-fpm/default.tpl", "web/nginx/php-fpm/default.stpl",
                        "web/php-fpm/default.tpl"):
        relative = Path(source_name)
        source = s.SOURCE / "install/deb/templates" / relative
        installed = s.HESTIA / "data/templates" / relative
        s.require(source.is_file() and installed.is_file() and
                  source.read_bytes() == installed.read_bytes(),
                  "Native installed PHP template differs from reviewed stable source")
    for name in ("bin/v-add-web-domain-backend", "bin/v-rebuild-web-domain", "func/domain.sh"):
        s.require((s.SOURCE / name).read_bytes() == (s.HESTIA / name).read_bytes(),
                  "Native installed PHP command differs from stable source")


def native_main(php, static, binary, helper):
    native = s.guarded_native(helper)
    config = native.config()
    s.validate_native_config(config)
    s.require(config.get("WEB_BACKEND") == "php-fpm", "Expected stock native PHP-FPM")
    verify_templates()
    verify_php(php)
    s.verify_oss(static)
    s.require(f"({s.AGENCY_PIN[:12]})" in s.execute(str(binary), "--version").stdout.decode(),
              "Agency static sibling binary exact pin mismatch")
    tag = uuid4().hex[:8]
    users, packages = [], []
    with tempfile.TemporaryDirectory(prefix="bapx-native-php-") as tmp:
        root = Path(tmp)
        (root / "users").mkdir(mode=0o700)
        (root / "published").mkdir(mode=0o700)
        clone = root / "php-git"
        b = make_php_b(php, clone)
        ca = s.ca_cert(root)
        try:
            sibling = create_site(native, root, tag, "static", 1, 1, ca, users, packages)
            s.publish(native, binary, root, static, sibling, s.OSS_PIN)
            s.site_health(sibling, ca, sibling["expected"])
            sibling["data"] = s.data_marker(sibling, b"Unrelated synthetic static business marker\n")
            sibling_receipt = s.actual_site_state(native, binary, root, sibling, ca)

            site = create_site(native, root, tag, "php", 1, 2, ca, users, packages)
            private = Path(f"/home/{site['user']}/web/{site['domain']}/private")
            account = pwd.getpwnam(site["user"])
            s.require(private.resolve() == private and private.stat().st_uid == account.pw_uid,
                      "Unexpected PHP private storage owner")
            private.chmod(0o700)
            state = private / "bapx-business-marker.txt"
            s.require(not state.exists(), "Unexpected pre-existing synthetic PHP state")

            initial, version = native_publish(native, site, clone, PHP_PIN)
            php_health(site, ca, PHP_A)
            s.require(not state.exists(), "Unmodified upstream PHP A should not write fixture data")
            s.require(s.actual_site_state(native, binary, root, sibling, ca) == sibling_receipt,
                      "Static sibling changed after PHP A")

            upgraded, upgraded_version = native_publish(native, site, clone, b)
            s.require(upgraded != initial and upgraded_version == version,
                      "PHP B release identity/runtime mismatch")
            php_health(site, ca, PHP_B)
            s.require(state.is_file() and not state.is_symlink() and state.read_bytes() == MARKER
                      and state.stat().st_uid == account.pw_uid
                      and stat.S_IMODE(state.stat().st_mode) == 0o600,
                      "PHP did not create exact tenant-owned private state")
            s.require(s.execute("runuser", "-u", sibling["user"], "--", "cat", str(state),
                                success=False).returncode != 0,
                      "Unrelated tenant could read PHP private synthetic record")
            s.fetch_site(site, ca, f"/{initial}/index.php", None, allowed_status=(403, 404))
            hidden = s.fetch_site(site, ca, "/private/bapx-business-marker.txt", None,
                                  allowed_status=(403, 404))
            s.require(MARKER not in hidden, "PHP private state leaked over HTTPS")
            s.require(s.actual_site_state(native, binary, root, sibling, ca) == sibling_receipt,
                      "Static sibling changed after PHP B")
            s.require(native.cli("v-list-web-domain", sibling["user"], site["domain"], "json",
                                 success=False).returncode == s.E_NOTEXIST,
                      "Native domain read crossed tenant")
            s.require(native.cli("v-change-web-domain-docroot", site["user"], site["domain"],
                                 sibling["domain"], "", "", "no", success=False).returncode != 0,
                      "Native PHP docroot crossed tenant")

            rollback, rollback_version = native_publish(native, site, clone, PHP_PIN)
            s.require(rollback not in {initial, upgraded} and rollback_version == version,
                      "PHP code rollback release identity/runtime mismatch")
            php_health(site, ca, PHP_A)
            s.require(state.read_bytes() == MARKER and state.stat().st_uid == account.pw_uid,
                      "PHP A rollback lost new private business record")
            s.fetch_site(site, ca, f"/{upgraded}/index.php", None, allowed_status=(403, 404))
            s.require(s.actual_site_state(native, binary, root, sibling, ca) == sibling_receipt,
                      "Static sibling changed after PHP rollback")
            print(json.dumps({"phpSource": PHP_PIN, "phpGitB": b, "phpVersion": version,
                              "releaseA": initial, "releaseB": upgraded, "rollback": rollback,
                              "nativePhpFpm": True, "strictLocalHttps": True,
                              "privateWriteAfterBPreserved": True, "openBasedirDenied": True,
                              "crossTenantDenied": True, "staticAgencySiblingUnchanged": True,
                              "productionAgencyDynamicPublisher": False, "externalDb": False}))
        finally:
            clean = True
            for user in reversed(users):
                if (s.HESTIA / "data/users" / user).exists():
                    listing = native.cli("v-list-web-domains", user, "json", success=False)
                    if listing.returncode == 0:
                        for domain in json.loads(listing.stdout):
                            if not re.fullmatch(rf"bapx-php-{tag}-(?:static|php)\.test", domain):
                                clean = False
                                continue
                            if native.cli("v-delete-web-domain", user, domain, "no",
                                          success=False).returncode != 0:
                                clean = False
                    else:
                        clean = False
                    if native.cli("v-delete-user", user, "yes", "yes",
                                  success=False).returncode != 0:
                        clean = False
                if s.execute("getent", "passwd", user, success=False).returncode != 2:
                    clean = False
            for package in reversed(packages):
                if any(f"PACKAGE='{package}'" in path.read_text()
                       for path in (s.HESTIA / "data/users").glob("*/user.conf")):
                    clean = False
                    continue
                if (s.HESTIA / "data/packages" / (package + ".pkg")).exists():
                    if native.cli("v-delete-user-package", package,
                                  success=False).returncode != 0:
                        clean = False
            s.require(clean, "Disposable PHP fixture cleanup failed")
    print("PASS: synthetic PHP and static sibling cleaned; no external DNS or customer data")


if __name__ == "__main__":
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "--source-only":
        source_only(Path(args[1]).resolve())
    elif len(args) == 4:
        native_main(*(Path(value).resolve() for value in args))
    else:
        raise SystemExit("Usage: fixture PHP_OSS STATIC_OSS BAPX_CORE NATIVE_HELPER")
