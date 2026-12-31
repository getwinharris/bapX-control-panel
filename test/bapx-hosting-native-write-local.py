"""Branch-only owner-bound native API write fixture. Never run on production."""
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import ssl
import stat
import http.client
import sys
import tempfile
import time
from uuid import uuid4

HESTIA_PIN = "d84cc0afba6e5ee785009aa04569d8a017e86a4a"
AGENCY_WRITE_PIN = "fc1694c779f9bf72f3773a8442be3a78f321f748"
READ = "v-list-web-domain"
ADD = "v-add-web-domain"
SWITCH = "v-change-web-domain-docroot"
BUSINESS = "fixture-business"
PROJECT = "fixture-project"
MAX_BYTES = 64 * 1024 * 1024


def module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def protected(path, value):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_suffix(".next")
    fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as output:
        json.dump(value, output)
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, path)


def key(native, owner, profile):
    result = json.loads(native.cli("v-add-access-key", owner, profile, "Disposable typed hosting proof", "json").stdout)
    assert result["USER"] == owner and result["PERMISSIONS"] == [profile]
    assert re.fullmatch(r"[A-Za-z0-9]{20}", result["ACCESS_KEY_ID"])
    assert len(result["SECRET_ACCESS_KEY"]) == 40
    return result["ACCESS_KEY_ID"], result["SECRET_ACCESS_KEY"]


def request(native, tls, keys, command, *args):
    return native.request(tls, *keys, command, *args)


def publish_source(static, core, root, repo, user, slug, project_id, commit):
    users = root / "users"
    project = users / user / BUSINESS / "projects" / project_id
    project.mkdir(parents=True, exist_ok=True)
    source = project / "dist"
    if source.exists():
        shutil.rmtree(source)  # only disposable source checkout, never served data
    expected = static.materialize(repo, commit, source)
    assert sum(len(data) for data in expected.values()) < MAX_BYTES
    snapshot = root / ("stage-" + uuid4().hex)
    release_store = root / "published"
    static.core_command(core, "stage", users, snapshot, slug, user, BUSINESS, project_id)
    static.core_command(core, "release", snapshot, release_store, slug, user, BUSINESS, project_id)
    selected = (release_store / slug / "current").read_text().strip()
    assert re.fullmatch(r"[0-9a-f]{32}", selected)
    assert selected in static.core_command(core, "status", release_store, slug, user, BUSINESS, project_id).stdout.decode()
    staged = release_store / slug / "revisions" / selected
    assert (staged / ".bapx-owner").read_text() == f"{user}/{BUSINESS}/{project_id}\n"
    return selected, staged, expected


def materialize_owner(static, site, revision, staged, expected):
    root = Path("/home") / site["user"] / "web" / site["domain"] / "public_html"
    assert root.resolve() == root and root.is_dir()
    target = root / ("bapx-release-" + revision)
    assert not os.path.lexists(target)
    uid = pwd.getpwnam(site["user"]).pw_uid
    # Real copy into Hestia occurs under the native owner's UID, not root.
    # This fixture has no untrusted native-user processes or shared credentials.
    static.execute("runuser", "-u", site["user"], "--", "mkdir", "-m", "755", str(target))
    assert target.stat().st_uid == uid and target.resolve() == target
    helper = """import os, sys
from pathlib import Path
p=Path(sys.argv[1])
assert p.parent.resolve()==p.parent
fd=os.open(p, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o644)
with os.fdopen(fd,'wb') as f:
    data=sys.stdin.buffer.read(1024*1024+1)
    assert len(data)<=1024*1024
    f.write(data); f.flush(); os.fsync(f.fileno())
"""
    modes_before = set()
    worker_before = []
    for name, content in expected.items():
        file = staged / name
        assert file.is_file() and not file.is_symlink() and file.read_bytes() == content
        destination = target / name
        static.execute("runuser", "-u", site["user"], "--", "mkdir", "-p", "-m", "755", str(destination.parent))
        static.execute("runuser", "-u", site["user"], "--", "python3", "-c", helper, str(destination), data=content)
        assert destination.resolve() == destination and destination.stat().st_uid == uid
        assert destination.read_bytes() == content
        # os.open(0644) is filtered by inherited umask 077. Check the
        # actual initial mode and worker access before correcting only this
        # exact owner-owned, already-validated public static file.
        modes_before.add(f"{stat.S_IMODE(destination.stat().st_mode):04o}")
        worker_before.append(static.execute("runuser", "-u", "www-data", "--", "test", "-r",
                                            str(destination), success=False).returncode == 0)
        static.execute("runuser", "-u", site["user"], "--", "python3", "-c",
                       "import os,stat,sys; f=os.open(sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK); m=os.fstat(f); assert stat.S_ISREG(m.st_mode) and m.st_uid==os.geteuid() and m.st_nlink==1; os.fchmod(f,0o644); assert stat.S_IMODE(os.fstat(f).st_mode)==0o644; os.close(f)",
                       str(destination))
        assert stat.S_IMODE(destination.stat().st_mode) == 0o644
        assert destination.stat().st_uid == uid and destination.read_bytes() == content
        assert static.execute("runuser", "-u", "www-data", "--", "test", "-r",
                              str(destination), success=False).returncode == 0
    print(json.dumps({"publicAssetInitialModes": sorted(modes_before),
                      "publicAssetsWorkerReadableBeforeCorrection": sum(worker_before),
                      "publicAssetsWorkerReadableAfterCorrection": len(worker_before)}))
    return target


def certificate(static, native, root, site, ca, serial):
    # Operator-only disposable SSL setup, deliberately outside the write key.
    directory = root / f"tls-{serial}"
    directory.mkdir(mode=0o700)
    domain = site["domain"]
    static.openssl("req", "-newkey", "rsa:2048", "-nodes", "-sha256", "-subj", f"/CN={domain}",
                   "-keyout", f"{domain}.key", "-out", "leaf.csr", cwd=directory)
    (directory / "leaf.ext").write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
        f"extendedKeyUsage=serverAuth\nsubjectAltName=DNS:{domain}\n")
    static.openssl("x509", "-req", "-sha256", "-days", "1", "-in", "leaf.csr",
                   "-CA", str(ca), "-CAkey", str(root / "ca.key"), "-set_serial", str(serial),
                   "-extfile", "leaf.ext", "-out", f"{domain}.crt", cwd=directory)
    shutil.copyfile(ca, directory / f"{domain}.ca")
    static.openssl("verify", "-CAfile", str(ca), "-verify_hostname", domain, f"{domain}.crt", cwd=directory)
    native.cli("v-add-web-domain-ssl", site["user"], domain, str(directory), "same", "no")
    row = static.native_row(native, READ, domain, site["user"], domain)
    site.update(native=native, advertised_ip=row["IP"], local_ip=static.local_ip(native, row["IP"]),
                cert=ssl.PEM_cert_to_DER_cert((directory / f"{domain}.crt").read_text()))


def call(static, binary, root, proof, op, site, revision, host=None, wanted=0):
    result = static.execute(str(binary), "127.0.0.1:8083", os.environ["BAPX_FIXTURE_TLS_NAME"],
                            os.environ["BAPX_FIXTURE_CA_PEM"], str(proof),
                            str(root / "policy.json"), str(root / "selection.json"), str(root / "published"),
                            op, site["slug"], host or site["domain"], revision, success=False)
    assert result.returncode == wanted, "Unexpected typed adapter exit status"
    data = json.loads(result.stdout)
    # Native receipt cannot claim paid or complete external HTTPS verification.
    assert data["httpsVerified"] is False and "credential" not in data
    assert not re.search(r"bapx_mcp_|SECRET_ACCESS_KEY|accessKey|secretKey|/home/", result.stdout.decode())
    return data



def strict_health(static, native, site, ca, expected, revision):
    # Keep the original strict certificate, body and all-assets assertions.
    # On failure, add safe read-only diagnostics: no credentials, bodies,
    # response headers, config content, private paths, or raw command output.
    try:
        static.site_health(site, ca, expected)
    except (RuntimeError, OSError, http.client.HTTPException):
        target = Path("/home") / site["user"] / "web" / site["domain"] / "public_html" / ("bapx-release-" + revision)
        config = Path("/home") / site["user"] / "conf/web" / site["domain"] / "nginx.ssl.conf"
        result = {"strictHttpsFailure": True}
        result["publicAssetsWorkerReadable"] = all(
            static.execute("runuser", "-u", "www-data", "--", "test", "-r",
                           str(target / name), success=False).returncode == 0
            for name in expected)
        result["sslConfigHasExactRoot"] = config.is_file() and any(
            line.strip().split()[:1] == ["root"] and line.strip().rstrip(";").split()[-1] == str(target)
            for line in config.read_text().splitlines())
        result["nginxConfigTestPassed"] = static.execute("nginx", "-t", success=False).returncode == 0
        row = static.native_row(native, READ, site["domain"], site["user"], site["domain"])
        result["nativeReadbackExactRoot"] = row["CUSTOM_DOCROOT"].rstrip("/") == str(target)
        try:
            static.fetch_site(site, ca, "/index.html", expected["index.html"])
            result["strictRetryDiagnosis"] = "index_now_passed"
        except ssl.SSLCertVerificationError:
            result["strictRetryDiagnosis"] = "certificate_verification_error"
        except ssl.SSLError:
            result["strictRetryDiagnosis"] = "tls_error"
        except TimeoutError:
            result["strictRetryDiagnosis"] = "timeout"
        except OSError:
            result["strictRetryDiagnosis"] = "socket_error"
        except http.client.HTTPException:
            result["strictRetryDiagnosis"] = "http_protocol_error"
        except RuntimeError as exc:
            message = str(exc)
            status = re.fullmatch(r"Unexpected synthetic HTTPS status ([0-9]{3})", message)
            if status:
                result["strictRetryDiagnosis"] = "unexpected_http_status"
                result["observedStatus"] = int(status.group(1))
            elif message == "Synthetic HTTPS peer is not the issued site leaf":
                result["strictRetryDiagnosis"] = "leaf_pin_mismatch"
            elif message == "HTTPS body differs from selected Git artifact":
                result["strictRetryDiagnosis"] = "content_mismatch"
            elif message == "Native interface mapping changed before HTTPS probe":
                result["strictRetryDiagnosis"] = "local_mapping_changed"
            else:
                result["strictRetryDiagnosis"] = "other_strict_probe_failure"
        print(json.dumps(result))
        raise


def snapshot_sibling(static, native, site, ca):
    row = static.native_row(native, READ, site["domain"], site["user"], site["domain"])
    body = static.fetch_site(site, ca, "/index.html", None)
    return (row["DOCUMENT_ROOT"], row["CUSTOM_DOCROOT"], row["SSL"], static.digest(body))


def main(static_path, helper, core, runner, source):
    static = module(static_path, "static_native")
    native = static.guarded_native(helper)
    static.require(os.environ.get("BAPX_DISPOSABLE_HOSTING_WRITE_TEST") == "1",
                   "Missing isolated write fixture flag")
    static.require(os.environ.get("BAPX_AGENCY_WRITE_SHA") == AGENCY_WRITE_PIN,
                   "Wrong exact Agency proof pin")
    static.require(os.environ.get("BAPX_FIXTURE_CA_PEM") and os.environ.get("BAPX_FIXTURE_TLS_NAME"),
                   "Strict disposable API CA and hostname required")
    original = native.config()
    static.validate_native_config(original)
    static.require(original["API_SYSTEM"] == "1" and original["API_ALLOWED_IP"] == "",
                   "Refusing nonfresh API settings")
    # This experiment selects only validated static SiteStore artifacts; the
    # provider's default backend is not proof of PHP/runtime confinement.
    static.require(sys.flags.optimize == 0, "Fixture assertions must be enabled")
    static.require(f"({AGENCY_WRITE_PIN[:12]})" in static.execute(str(core), "--version").stdout.decode(),
                   "Agency Core executable source mismatch")
    tls = native.tls_settings()
    tag = uuid4().hex[:8]
    a = {"user": "bpxwa" + tag, "domain": "bapx-write-" + tag + "-a.test", "slug": "write-" + tag + "-a"}
    b = {"user": "bpxwb" + tag, "domain": "bapx-write-" + tag + "-b.test", "slug": "write-" + tag + "-b"}
    sibling = {"user": a["user"], "domain": "bapx-write-" + tag + "-sibling.test"}
    read_name, write_name = "bapx-r-" + tag, "bapx-w-" + tag
    profiles = []
    keys = []
    users = []
    packages = []
    config_changed = False
    with tempfile.TemporaryDirectory(prefix="bapx-native-write-proof-") as directory:
        root = Path(directory)
        (root / "published").mkdir(mode=0o700)
        (root / "users").mkdir(mode=0o700)
        ca = static.ca_cert(root)
        static.verify_oss(source)
        repo = root / "git"
        commit_b = static.make_revision_b(source, repo)
        try:
            for site in (a, b):
                user = site["user"]
                assert user != original["ROOT_USER"]
                assert not (static.HESTIA / "data/users" / user).exists()
                assert static.execute("getent", "passwd", user, success=False).returncode == 2
                assert not os.path.lexists(f"/home/{user}")
                packages.append(user)
                static.create_package(native, root, user, 2, 64)
                users.append(user)
                native.cli("v-add-user", user, "Disposable-" + secrets.token_hex(16),
                           "ci@example.invalid", user, "bapX isolated native write")
            native.cli(ADD, b["user"], b["domain"], "", "no", "none")
            native.cli(ADD, sibling["user"], sibling["domain"], "", "no", "none")
            for name, commands in [(read_name, READ), (write_name, ADD + "," + SWITCH)]:
                path = static.HESTIA / "data/api" / name
                payload = "ROLE='user'\nCOMMANDS='" + commands + "'\n"
                with path.open("x", encoding="utf-8") as output:
                    output.write(payload)
                profiles.append(path)
                assert path.read_text() == payload
            for site in (a, b):
                site["read"] = key(native, site["user"], read_name)
                keys.append(site["read"][0])
                site["write"] = key(native, site["user"], write_name)
                keys.append(site["write"][0])
            config_changed = True
            native.cli("v-change-sys-config-value", "API_ALLOWED_IP", "127.0.0.1")
            native.cli("v-change-sys-config-value", "API_SYSTEM", "2")
            assert native.config()["API_ALLOWED_IP"] == "127.0.0.1"
            # Read-only proof first: a native user key sees its same-owner sibling,
            # not a different owner's domain or command outside read profile.
            assert request(native, tls, a["read"], READ, a["user"], sibling["domain"], "json")[:2] == (200, 0)
            assert request(native, tls, b["read"], READ, b["user"], b["domain"], "json")[:2] == (200, 0)
            native.deny(request(native, tls, a["read"], READ, a["user"], b["domain"], "json"), 400, 3, "foreign site")
            native.deny(request(native, tls, a["read"], READ, b["user"], b["domain"], "json"), 401, 10, "foreign owner")
            native.deny(request(native, tls, a["read"], ADD, a["user"], a["domain"], "", "no", "none"), 401, 10, "read key cannot provision")
            native.deny(request(native, tls, a["write"], READ, a["user"], sibling["domain"], "json"), 401, 10, "write key cannot read")
            native.deny(request(native, tls, a["write"], ADD, b["user"], a["domain"], "", "no", "none"), 401, 10, "write key foreign owner")
            print("PASS exact nonadmin native read and write profiles, foreign owner and commands denied")
            # Protected existing membership/site selection, with fictional operator
            # supplied UUIDs; no paid plan, real session or public authorization.
            members = {site["slug"]: str(uuid4()) for site in (a, b)}
            def project(site):
                suffix = site["slug"][-1]
                return {"business_id": BUSINESS, "project_id": PROJECT + "-" + suffix,
                        "core_id": "core-" + suffix, "core_origin": "https://core-" + suffix + ".example.test",
                        "workspace_id": "ws_" + suffix, "members": [members[site["slug"]]]}
            def selection(site, expired=False):
                suffix = site["slug"][-1]
                return {"business_id": BUSINESS, "project_id": PROJECT + "-" + suffix,
                        "core_id": "core-" + suffix, "workspace_id": "ws_" + suffix,
                        "account_namespace": site["user"], "site_slug": site["slug"],
                        "generation": uuid4().hex, "expires_at_unix": int(time.time()) + (-1 if expired else 3600)}
            # Each owner has its own distinct protected project selection. The
            # scratch publication helper receives exactly the same project ID.
            protected(root / "policy.json", {"version": 1, "projects": [project(a), project(b)]})
            protected(root / "selection.json", {"version": 1, "selections": [selection(a), selection(b)]})
            def selected_source(site, commit):
                return publish_source(static, core, root, repo, site["user"], site["slug"],
                                      PROJECT + "-" + site["slug"][-1], commit)
            rev_a, staged_a, expected_a = selected_source(a, static.OSS_PIN)
            selected_source(b, static.OSS_PIN)
            proof = root / "write-proof.json"
            protected(proof, {"sourceRevision": HESTIA_PIN, "nativeUid": pwd.getpwnam(a["user"]).pw_uid,
                "memberId": members[a["slug"]], "accountNamespace": a["user"], "business": BUSINESS,
                "project": PROJECT + "-a", "site": a["slug"],
                "read": {"sourceRevision": HESTIA_PIN, "nativeOwner": a["user"],
                         "nativeRootUser": original["ROOT_USER"], "nativeCommands": [READ],
                         "accessKey": a["read"][0], "secretKey": a["read"][1], "hostname": a["domain"]},
                "write": {"accessKey": a["write"][0], "secretKey": a["write"][1], "nativeCommands": [ADD, SWITCH]}})
            denied = call(static, runner, root, proof, "provision", a, rev_a, sibling["domain"], wanted=2)
            assert denied["status"] == "blocked" and denied["nativeWrites"] == 0
            denied = call(static, runner, root, proof, "provision", b, rev_a, wanted=2)
            assert denied["status"] == "blocked" and denied["nativeWrites"] == 0
            created = call(static, runner, root, proof, "provision", a, rev_a)
            assert created["status"] == "native_verified" and created["nativeWrites"] == 1
            assert call(static, runner, root, proof, "provision", a, rev_a)["nativeWrites"] == 0
            for site in (a, b, sibling):
                assert native.cli("v-list-dns-domain", site["user"], site["domain"], "json", success=False).returncode == 3
            overflow = "bapx-write-" + tag + "-overflow.test"
            native.deny(request(native, tls, a["write"], ADD, a["user"], overflow, "", "no", "none"), 400, 8, "native site limit")
            assert native.cli(READ, a["user"], overflow, "json", success=False).returncode == 3
            for index, site in enumerate((a, b, sibling), 1):
                certificate(static, native, root, site, ca, index)
            materialize_owner(static, a, rev_a, staged_a, expected_a)
            first = call(static, runner, root, proof, "deploy", a, rev_a)
            assert first["nativeWrites"] == 1
            assert call(static, runner, root, proof, "deploy", a, rev_a)["nativeWrites"] == 0
            strict_health(static, native, a, ca, expected_a, rev_a)
            sibling_before = [snapshot_sibling(static, native, site, ca) for site in (b, sibling)]
            # A/B/A with an actual write whose successful response is deliberately
            # discarded, then read back before retry. No second native mutation.
            rev_b, staged_b, expected_b = selected_source(a, commit_b)
            materialize_owner(static, a, rev_b, staged_b, expected_b)
            changed = call(static, runner, root, proof, "deploy-lost-receipt", a, rev_b)
            assert changed["nativeWrites"] == 1 and changed["reconciled"]
            assert call(static, runner, root, proof, "deploy", a, rev_b)["nativeWrites"] == 0
            strict_health(static, native, a, ca, expected_b, rev_b)
            # Native Hestia homes are deliberately ACL read/execute only.
            # Reuse the domain's precreated owner-writable private directory,
            # outside every selected public release; never relax home/parent
            # permissions or bypass ownership with an operator-written marker.
            private = Path("/home") / a["user"] / "web" / a["domain"] / "private"
            uid = pwd.getpwnam(a["user"]).pw_uid
            assert private.resolve() == private and private.is_dir() and private.stat().st_uid == uid
            assert static.execute("runuser", "-u", a["user"], "--", "test", "-w", str(private)).returncode == 0
            assert static.execute("runuser", "-u", a["user"], "--", "test", "-x", str(private)).returncode == 0
            marker_dir = private / "bapx-fixture-private-data"
            assert not os.path.lexists(marker_dir)
            static.execute("runuser", "-u", a["user"], "--", "mkdir", "-m", "700", str(marker_dir))
            assert marker_dir.resolve() == marker_dir and marker_dir.stat().st_uid == uid
            assert stat.S_IMODE(marker_dir.stat().st_mode) == 0o700
            marker = marker_dir / "business.bin"
            static.execute("runuser", "-u", a["user"], "--", "python3", "-c",
                           "import os,sys; f=os.open(sys.argv[1],os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600); os.write(f,sys.stdin.buffer.read()); os.fsync(f); os.close(f)",
                           str(marker), data=b"New synthetic private business data after B\n")
            assert marker.resolve() == marker and marker.is_file() and marker.stat().st_uid == uid
            assert stat.S_IMODE(marker.stat().st_mode) == 0o600 and marker.stat().st_nlink == 1
            assert static.execute("runuser", "-u", b["user"], "--", "cat", str(marker), success=False).returncode != 0
            private_path = "/private/bapx-fixture-private-data/business.bin"
            hidden = static.fetch_site(a, ca, private_path, None, allowed_status=(403, 404))
            assert b"New synthetic private business data after B" not in hidden
            rev_restore, staged_restore, expected_restore = selected_source(a, static.OSS_PIN)
            assert rev_restore not in (rev_a, rev_b) and expected_restore == expected_a
            materialize_owner(static, a, rev_restore, staged_restore, expected_restore)
            partial = call(static, runner, root, proof, "deploy-partial", a, rev_restore, wanted=2)
            assert partial["status"] == "blocked" and partial["nativeWrites"] == 1
            assert partial["reason"] == "verification_interrupted" and not partial["httpsVerified"]
            assert call(static, runner, root, proof, "deploy", a, rev_restore)["nativeWrites"] == 0
            strict_health(static, native, a, ca, expected_a, rev_restore)
            assert marker.read_bytes() == b"New synthetic private business data after B\n"
            assert marker.stat().st_uid == uid and stat.S_IMODE(marker.stat().st_mode) == 0o600
            assert static.execute("runuser", "-u", b["user"], "--", "cat", str(marker), success=False).returncode != 0
            hidden = static.fetch_site(a, ca, private_path, None, allowed_status=(403, 404))
            assert b"New synthetic private business data after B" not in hidden
            assert [snapshot_sibling(static, native, site, ca) for site in (b, sibling)] == sibling_before
            # Revoked protected project/selection cannot trigger another write.
            protected(root / "selection.json", {"version": 1, "selections": [selection(a, expired=True), selection(b)]})
            revoked = call(static, runner, root, proof, "deploy", a, rev_restore, wanted=2)
            assert revoked["status"] == "blocked" and revoked["nativeWrites"] == 0
            # Restore a new protected selection, then revoke the real native read key.
            # The next invocation cannot reconcile or mutate the selected site.
            protected(root / "selection.json", {"version": 1, "selections": [selection(a), selection(b)]})
            native.cli("v-delete-access-key", a["read"][0])
            keys.remove(a["read"][0])
            assert not os.path.lexists(static.HESTIA / "data/access-keys" / a["read"][0])
            revoked_key = call(static, runner, root, proof, "deploy", a, rev_restore, wanted=2)
            assert revoked_key["status"] == "blocked" and revoked_key["nativeWrites"] == 0
            strict_health(static, native, a, ca, expected_a, rev_restore)
            row = static.native_row(native, "v-list-user", a["user"], a["user"])
            assert row["WEB_DOMAINS"] == "2" and row["DISK_QUOTA"] == "64"
            print(json.dumps({"typedNativeOwnerApiWrite": True, "siteScopeDenied": True, "revokedNativeReadKeyDenied": True,
                              "nativeSiteCap": 2, "nativePackageQuotaMiB": 64,
                              "kernelQuotaVerified": False, "commercialEntitlementVerified": False,
                              "lostReceiptRetryNativeWrites": 0, "partialFailureBlocked": True,
                              "newPrivateDataPreserved": True, "strictLocalHttps": True,
                              "sameOwnerSiblingAndOtherTenantUnchanged": True,
                              "productionSiteStoreAtomicityVerified": False}))
        finally:
            # Exact fixture resources only. No customer data or live settings.
            errors = []
            def clean(fn):
                try:
                    fn()
                except Exception as exc:
                    errors.append(type(exc).__name__)
            for access in reversed(keys):
                clean(lambda access=access: native.cli("v-delete-access-key", access))
            if config_changed:
                clean(lambda: native.cli("v-change-sys-config-value", "API_SYSTEM", original["API_SYSTEM"]))
                clean(lambda: native.cli("v-change-sys-config-value", "API_ALLOWED_IP", original["API_ALLOWED_IP"]))
            for path in reversed(profiles):
                clean(path.unlink)
            for user in reversed(users):
                if (static.HESTIA / "data/users" / user).exists():
                    clean(lambda user=user: native.cli("v-delete-user", user, "no"))
            for package in reversed(packages):
                if (static.HESTIA / "data/packages" / (package + ".pkg")).exists():
                    clean(lambda package=package: native.cli("v-delete-user-package", package))
            assert not errors, "Isolated cleanup failed"
            assert all(not os.path.lexists(static.HESTIA / "data/access-keys" / access) for access in keys)
            assert all(not (static.HESTIA / "data/users" / user).exists() for user in users)
            assert all(not path.exists() for path in profiles)
            restored = native.config()
            assert all(restored[name] == original[name] for name in ("API_SYSTEM", "API_ALLOWED_IP"))


if __name__ == "__main__":
    assert len(sys.argv) == 6, "Usage: fixture STATIC_HELPER API_HELPER CORE WRITE_RUNNER MIT_SOURCE"
    main(*map(Path, sys.argv[1:]))
