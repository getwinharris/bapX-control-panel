"""Real owner-bound Hestia HTTP API acceptance. Disposable CI only; no live access."""
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import tempfile
from urllib.parse import urlencode
from uuid import uuid4

HESTIA = Path("/usr/local/hestia")
SOURCE = Path("/hestiacp-git")
LOOPBACK = "127.0.0.1"
COMMAND = "v-list-web-domain"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*argv, success=True):
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=60)
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise RuntimeError(f"{Path(argv[0]).name}: {type(exc).__name__}") from None
    # Never expose argv or subprocess output: CLI args/results can hold secrets.
    require(not success or result.returncode == 0,
            f"{Path(argv[0]).name} failed ({result.returncode})")
    return result


def cli(command, *args, **kwargs):
    return run(str(HESTIA / "bin" / command), *args, **kwargs)


def config():
    return json.loads(cli("v-list-sys-config", "json").stdout)["config"]


def verify_fixture_runtime():
    require(
        os.environ.get("BAPX_DISPOSABLE_API_TEST") == "1"
        and Path("/.dockerenv").is_file() and os.geteuid() == 0
        and socket.gethostname() in {"hestia-dev.local", "hestia.local.test"},
        "Refusing outside the explicitly opted-in disposable Hestia CI container",
    )
    pin = os.environ.get("BAPX_FIXTURE_SOURCE_SHA", "")
    require(re.fullmatch(r"[0-9a-f]{40}", pin), "An exact Hestia source SHA is required")
    require(run("git", "-c", f"safe.directory={SOURCE}", "-C", str(SOURCE), "rev-parse", "HEAD").stdout.strip() == pin,
            "Source checkout does not match the requested pin")
    run("git", "-c", f"safe.directory={SOURCE}", "-C", str(SOURCE), "diff", "--quiet", "HEAD", "--")
    package = run("dpkg-query", "-s", "hestia").stdout
    require("Status: install ok installed" in package and "-99+" in package,
            "Hestia must be installed from the local CI package")
    for relative in ("web/api/index.php", "web/inc/helpers.php", "func/main.sh",
                     "bin/v-check-access-key", "bin/v-add-access-key", "bin/v-list-web-domain"):
        require((SOURCE / relative).read_bytes() == (HESTIA / relative).read_bytes(),
                f"Locally installed API source mismatch: {relative}")
    print(f"Verified disposable Hestia source {pin}")


class LocalHTTPS(http.client.HTTPSConnection):
    """No DNS/proxy/redirects; connect only to the loopback panel and pin its leaf."""

    def __init__(self, host, context, certificate):
        super().__init__(host, 8083, context=context, timeout=15)
        self.expected_certificate = certificate

    def connect(self):
        sock = socket.create_connection((LOOPBACK, self.port), timeout=self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
            require(self.sock.getpeercert(binary_form=True) == self.expected_certificate,
                    "Peer is not the locally installed Hestia certificate")
        except BaseException:
            sock.close()
            if self.sock:
                self.sock.close()
            raise


def tls_settings():
    pem = (HESTIA / "ssl" / "certificate.crt").read_text()
    leaf = re.search(r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----", pem)
    require(leaf is not None, "Missing local Hestia certificate")
    cert = ssl.PEM_cert_to_DER_cert(leaf.group())
    ca = os.environ.get("BAPX_FIXTURE_CA_PEM")
    name = os.environ.get("BAPX_FIXTURE_TLS_NAME")
    require(bool(ca) == bool(name), "Provide both fixture CA PEM path and TLS name, or neither")
    if ca:
        # The caller may independently prepare a private CA/SAN cert in a
        # disposable container. This fixture never installs/replaces a cert.
        require(name in {"127.0.0.1", "localhost", "hestia.local.test"},
                "Unexpected fixture TLS name")
        context = ssl.create_default_context(cafile=ca)
        require(context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED,
                "Strict TLS required for private-CA mode")
        print("TLS: private CA + hostname verification and exact installed certificate pin")
    else:
        # Stock local CI cert: leaf pin before credentials; NOT public PKI proof.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        name = "hestia.local.test"
        print("TLS: self-signed local certificate pin only")
    return name, context, cert


def request(tls, access, secret, command, *args):
    host, context, cert = tls
    fields = {"access_key": access, "secret_key": secret, "cmd": command, "returncode": "no"}
    fields.update({f"arg{index}": value for index, value in enumerate(args, 1)})
    conn = LocalHTTPS(host, context, cert)
    try:
        conn.request("POST", "/api/index.php", body=urlencode(fields).encode(),
                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        response = conn.getresponse()
        codes = response.headers.get_all("Hestia-Exit-Code")
        require(codes is not None and len(codes) == 1 and codes[0].isdigit(),
                "Missing or invalid native Hestia-Exit-Code")
        body = response.read(131073)
        require(len(body) <= 131072, "Unexpectedly large provider response")
        # No response body, key, or request body is printed.
        return response.status, int(codes[0]), response.getheader("Content-Type", ""), body
    finally:
        conn.close()


def deny(result, expected_status, expected_native, label):
    status, code, content_type, _ = result
    require(status == expected_status and code == expected_native,
            f"{label}: unexpected native HTTP/exit-code pair ({status}, {code})")
    require(not content_type.startswith("application/json"), f"{label}: unexpectedly returned JSON")


def main(proof_consumer=None):
    verify_fixture_runtime()
    original = config()
    require(original["API_SYSTEM"] == "1" and original["API_ALLOWED_IP"] == "",
            "Expected fresh root-only API and empty allowlist, refusing to alter another setup")
    require(original["BACKEND_PORT"] == "8083", "Unexpected Hestia API listener")
    tls = tls_settings()
    if proof_consumer is not None:
        require(bool(os.environ.get("BAPX_FIXTURE_CA_PEM")), "Proof consumer requires strict CA/TLS mode")
    tag = uuid4().hex[:8]
    a, b = f"bmxapi{tag}a", f"bmxapi{tag}b"
    domain_a, domain_b = f"bapx-api-{tag}-a.test", f"bapx-api-{tag}-b.test"
    profile_name = f"bapx-fixture-read-{tag}"
    profile = HESTIA / "data/api" / profile_name
    profile_source = "ROLE='user'\nCOMMANDS='v-list-web-domain'\n"
    tenants = [(a, domain_a), (b, domain_b)]
    owned = []
    access = secret = None
    profile_created = False
    config_changed = False
    for user, domain in tenants:
        require(user != original["ROOT_USER"], "Fixture must use non-root API owner")
        require(not (HESTIA / "data/users" / user).exists()
                and run("getent", "passwd", user, success=False).returncode == 2,
                "Fixture user collision")
        require(not os.path.lexists(f"/home/{user}/web/{domain}"), "Fixture domain collision")
    try:
        for user, domain in tenants:
            cli("v-add-user", user, "BapxFixture-" + secrets.token_hex(16),
                "ci@example.invalid", "default", "bapX disposable API fixture")
            owned.append(user)
            cli("v-add-web-domain", user, domain, "", "no", "none")
            require(cli("v-list-dns-domain", user, domain, "json", success=False).returncode == 3,
                    "Unexpected fixture DNS zone")
            own = json.loads(cli(COMMAND, user, domain, "json").stdout)
            require(set(own) == {domain}, "Unexpected fixture web-domain result")
        # Hestia permissions are named API profiles, not raw command strings.
        # Do not use purge-nginx-cache: it grants a mutation in addition to reads.
        with profile.open("x", encoding="utf-8") as output:
            profile_created = True
            output.write(profile_source)
        require(profile.read_text() == profile_source, "Profile is not exact read-only user scope")
        key = json.loads(cli("v-add-access-key", a, profile_name, "bapX disposable read", "json").stdout)
        access, secret = key["ACCESS_KEY_ID"], key["SECRET_ACCESS_KEY"]
        require(re.fullmatch(r"[A-Za-z0-9]{20}", access) and len(secret) == 40,
                "Unexpected synthetic access key shape")
        require(key["USER"] == a and key["PERMISSIONS"] == [profile_name],
                "Key owner or permission scope mismatch")

        # Narrow local access BEFORE enabling non-root API; not production config.
        config_changed = True
        cli("v-change-sys-config-value", "API_ALLOWED_IP", LOOPBACK)
        cli("v-change-sys-config-value", "API_SYSTEM", "2")
        current = config()
        require(current["API_ALLOWED_IP"] == LOOPBACK and current["API_SYSTEM"] == "2",
                "Loopback-only non-root API settings not applied")
        status, code, content_type, body = request(tls, access, secret, COMMAND, a, domain_a, "json")
        require(status == 200 and code == 0 and content_type.startswith("application/json"),
                "Own-domain authenticated API read did not return HTTP 200/native 0 JSON")
        result = json.loads(body)
        require(set(result) == {domain_a} and isinstance(result[domain_a], dict),
                "Own-domain API response shape mismatch")
        # Same owner with another tenant's domain: actual command-level denial.
        deny(request(tls, access, secret, COMMAND, a, domain_b, "json"), 400, 3, "Sibling domain")
        # Different owner and sibling domain: non-admin key's API guard denial.
        deny(request(tls, access, secret, COMMAND, b, domain_b, "json"), 401, 10, "Sibling owner")
        # Harmless read, intentionally outside the single-command allowlist.
        deny(request(tls, access, secret, "v-list-web-domains", a, "json"), 401, 10, "Out of scope")
        print("PASS: own HTTP 200/native 0; sibling domain 400/3; sibling owner 401/10; out-of-scope 401/10")
        if proof_consumer is not None:
            # Only an independently supplied in-container test callback may read
            # this mode-0600 proof while the synthetic key still exists. Never
            # print, commit or upload the proof. The key is revoked in finally.
            proof = {
                "sourceRevision": os.environ["BAPX_FIXTURE_SOURCE_SHA"],
                "nativeOwner": a, "nativeRootUser": original["ROOT_USER"],
                "nativeCommands": [COMMAND], "accessKey": access,
                "secretKey": secret, "hostname": domain_a,
            }
            with tempfile.TemporaryDirectory(prefix="bapx-api-proof-") as directory:
                proof_path = Path(directory) / "proof.json"
                fd = os.open(proof_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as output:
                    json.dump(proof, output)
                try:
                    proof_consumer(proof_path)
                except Exception:
                    raise RuntimeError("Disposable proof consumer failed") from None
    finally:
        errors = []
        def cleanup(action):
            try:
                action()
            except Exception as exc:
                errors.append(type(exc).__name__)
        if access is not None and re.fullmatch(r"[A-Za-z0-9]{20}", access):
            def revoke():
                cli("v-delete-access-key", access)
                require(not os.path.lexists(HESTIA / "data/access-keys" / access), "Key was not revoked")
            cleanup(revoke)
        if config_changed:
            # Restore the restrictive API level before restoring original IP rules.
            cleanup(lambda: cli("v-change-sys-config-value", "API_SYSTEM", original["API_SYSTEM"]))
            cleanup(lambda: cli("v-change-sys-config-value", "API_ALLOWED_IP", original["API_ALLOWED_IP"]))
            def verify_restore():
                restored = config()
                require(all(restored[name] == original[name] for name in ("API_SYSTEM", "API_ALLOWED_IP")),
                        "Fixture API config not restored")
            cleanup(verify_restore)
        if profile_created:
            cleanup(profile.unlink)
        for user in reversed(owned):
            cleanup(lambda user=user: cli("v-delete-user", user, "no"))
            cleanup(lambda user=user: require(not (HESTIA / "data/users" / user).exists(),
                                             "Fixture user still present"))
        require(not errors, "Disposable API cleanup failed: " + ", ".join(errors))
        require(not profile_created or not os.path.lexists(profile), "Fixture profile still present")
        print("PASS: cleanup completed; owned synthetic state removed and changed API settings restored")


if __name__ == "__main__":
    main()
