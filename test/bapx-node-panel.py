"""Operator-only Hestia edge fixture; never install on an existing server."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import pwd
import re
import runpy
import secrets
import shutil
import socket
import ssl
import stat
import sys

ROOT = Path("/hestiacp-git")
STATE = Path("/tmp/bapx-node-edge-panel")
SOCKETS = Path("/opt/bapx-node-fixture")
TEMPLATE = "bapx-node-fixture"
PIN = "d84cc0afba6e5ee785009aa04569d8a017e86a4a"
A = "d639e085433a8660aecf191c3662ad9280fb70f7"
B = "b2a2c856ffd3f0cec07caaadf3bb286da8a45f27"
PLANS = (("smart", 1, 64), ("pro", 10, 128), ("max", 25, 256))
SPECS = (("smart", "smart", "node"), ("pro", "pro", "node"),
         ("max", "max", "node"), ("pro", "pro-side", "node"),
         ("pro", "pro-static", "static"), ("max", "max-php", "php"))
HELPER = ROOT / ".bapx-native-fixture-helper/test/bapx-hestia-api-local.py"
STATIC = ROOT / ".bapx-write-fixture/test/bapx-hosting-static-local.py"
HESTIA = Path("/usr/local/hestia")
EXPECTED = {"A": b"Hello World!", "B": b"Hello World", "static": b"bapX immutable static fixture\n",
            "php": b"bapX native PHP fixture\n"}

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def guard():
    require(os.environ.get("BAPX_DISPOSABLE_HOSTING_TEST") == "1"
            and os.environ.get("BAPX_DISPOSABLE_API_TEST") == "1"
            and os.environ.get("BAPX_FIXTURE_SOURCE_SHA") == PIN
            and Path("/.dockerenv").is_file() and os.geteuid() == 0
            and socket.gethostname() in {"hestia-dev.local", "hestia.local.test"}
            and SOCKETS.is_dir() and not SOCKETS.is_symlink(),
            "Refusing outside the opted-in disposable panel")
    require(hashlib.sha256(STATIC.read_bytes()).hexdigest() ==
            "7003d5962e05fb4fba9f9409868ecf4f3fb76b7f96c6a97baa191c133a358a84",
            "Reviewed static helper changed")
    ns = runpy.run_path(str(STATIC))
    return ns

def read_state():
    require(STATE.is_dir() and not STATE.is_symlink() and STATE.stat().st_uid == 0
            and stat.S_IMODE(STATE.stat().st_mode) == 0o700, "Unsafe panel state")
    data = json.loads((STATE / "state.json").read_text())
    require(data["pin"] == PIN and set(data["sites"]) == {x[1] for x in SPECS}, "Unexpected fixture state")
    return data

def root_template(name, tls):
    # Fixed operator config, no caller-supplied port/host/template, no source served.
    listen = "%ip%:%web_ssl_port% ssl" if tls else "%ip%:%web_port%"
    ssl_lines = ("    ssl_certificate %ssl_pem%;\n    ssl_certificate_key %ssl_key%;\n"
                 "    if ($anti_replay = 307) { return 307 https://$host$request_uri; }\n"
                 "    if ($anti_replay = 425) { return 425; }\n"
                 '    if ($ssl_server_name != "%domain_idn%") { return 421; }\n'
                 "    include %home%/%user%/conf/web/%domain%/nginx.hsts.conf*;\n") if tls else (
                 "    include %home%/%user%/conf/web/%domain%/nginx.forcessl.conf*;\n")
    return ("# Disposable bapX Node edge fixture; operator owned, not a product template.\n"
            f"server {{\n    listen {listen};\n    server_name %domain_idn% %alias_idn%;\n"
            "    access_log /var/log/nginx/domains/%domain%.log combined;\n"
            "    access_log /var/log/nginx/domains/%domain%.bytes bytes;\n"
            "    error_log /var/log/nginx/domains/%domain%.error.log error;\n"
            + ssl_lines
            + '    if ($host != "%domain_idn%") { return 421; }\n'
            "    location = / {\n"
            "        proxy_pass http://unix:/opt/bapx-node-fixture/%user%/%domain%/active.sock:;\n"
            "        proxy_set_header Host $host;\n"
            "        proxy_set_header Connection close;\n"
            "        proxy_connect_timeout 2s;\n        proxy_read_timeout 3s;\n"
            "        proxy_send_timeout 3s;\n"
            "    }\n    location / { return 404; }\n}\n")

def site_tls(ns, native, ca, owner, domain, no):
    directory = STATE / f"cert-{domain}"
    directory.mkdir(mode=0o700)
    shutil.copyfile(ca, directory / "ca.crt")
    shutil.copyfile(STATE / "ca.key", directory / "ca.key")
    certificate = ns["install_site_tls"](native, directory, owner, domain, directory / "ca.crt", no)
    return hashlib.sha256(certificate).hexdigest()

def setup(ns):
    native = ns["guarded_native"](HELPER)
    ns["validate_native_config"](native.config())
    require(not STATE.exists(), "Panel fixture collision")
    STATE.mkdir(mode=0o700)
    ca = ns["ca_cert"](STATE)
    web_uid, web_gid = pwd.getpwnam("www-data").pw_uid, pwd.getpwnam("www-data").pw_gid
    require(web_gid == 33 and web_uid == 33, "Unexpected stock web worker identity")
    require((SOCKETS.stat().st_uid, SOCKETS.stat().st_gid, stat.S_IMODE(SOCKETS.stat().st_mode)) ==
            (0, web_gid, 0o750), "Socket root not controlled by operator")
    path = HESTIA / "data/templates/web/nginx/php-fpm"
    for ext, tls in (("tpl", False), ("stpl", True)):
        template = path / f"{TEMPLATE}.{ext}"
        require(not os.path.lexists(template), "Template collision")
        template.write_text(root_template(TEMPLATE, tls))
        os.chown(template, 0, 0)
        template.chmod(0o644)
    for command in ("v-change-web-domain-tpl", "v-rebuild-web-domain", "v-list-web-domain"):
        item = f"bin/{command}"
        require((ROOT / item).read_bytes() == (HESTIA / item).read_bytes(), "Native command mismatch")
    users = {}
    sites = {}
    for plan, limit, storage in PLANS:
        owner = f"bpxnd{plan}"
        require(not os.path.lexists(f"/home/{owner}") and not (HESTIA / "data/users" / owner).exists(),
                "Native user collision")
        ns["create_package"](native, STATE, owner, limit, storage)
        native.cli("v-add-user", owner, "BapxDummy-" + secrets.token_hex(16),
                   "ci@example.invalid", owner, "bapX disposable Node edge")
        entry = pwd.getpwnam(owner)
        require(entry.pw_uid > 999 and entry.pw_gid > 999 and entry.pw_gid != web_gid,
                "Native tenant unexpectedly privileged")
        groups = os.getgrouplist(owner, entry.pw_gid)
        require(web_gid not in groups and 0 not in groups, "Native tenant can access operator socket group")
        users[plan] = {"owner":owner, "uid":entry.pw_uid, "gid":entry.pw_gid, "limit":limit}
    for serial, (plan, name, kind) in enumerate(SPECS, 1):
        user = users[plan]
        owner = user["owner"]
        domain = f"bapx-node-{name}.test"
        native.cli("v-add-web-domain", owner, domain, "", "no", "none")
        require(native.cli("v-list-dns-domain", owner, domain, "json", success=False).returncode == 3,
                "Unexpected DNS zone")
        php_selected = None
        if kind == "node":
            native.cli("v-change-web-domain-tpl", owner, domain, TEMPLATE, "no")
        else:
            docroot = Path("/home") / owner / "web" / domain / "public_html"
            require(not docroot.is_symlink(), "Unexpected docroot link")
            filename = "index.html" if kind == "static" else "index.php"
            if kind == "php":
                # Match #12 native PHP publish: put code in an immutable child
                # and select it with the native docroot/rebuild/reload path.
                php_selected = docroot / "bapx-php-anchor-a"
                php_selected.mkdir(mode=0o755)
                os.chown(php_selected, user["uid"], user["gid"])
                php_selected.chmod(0o755)
            content = EXPECTED["static"] if kind == "static" else b'<?php header("Content-Type: text/plain"); echo "bapX native PHP fixture\n";'
            target = (php_selected if php_selected is not None else docroot) / filename
            target.write_bytes(content)
            os.chown(target, user["uid"], user["gid"])
            target.chmod(0o644)
        fingerprint = site_tls(ns, native, ca, owner, domain, serial)
        if php_selected is not None:
            native.cli("v-change-web-domain-docroot", owner, domain, domain, php_selected.name, "", "reload")
        row = ns["native_row"](native, "v-list-web-domain", domain, owner, domain)
        require(row["SSL"] == "yes" and row["SUSPENDED"] == "no", "Native domain not ready")
        if kind == "node":
            require(row["TPL"] == TEMPLATE, "Fixed edge template not selected")
        sites[name] = {**user, "domain":domain, "kind":kind, "ip":row["IP"],
                       "local_ip":ns["local_ip"](native, row["IP"]), "cert":fingerprint}
        if php_selected is not None:
            sites[name]["php_selected"]=str(php_selected)
    for plan, user in users.items():
        row = ns["native_row"](native, "v-list-user-package", user["owner"], user["owner"])
        require(row["WEB_DOMAINS"] == str(user["limit"]), "Plan site cap changed")
        expected = {s["domain"] for s in sites.values() if s["owner"] == user["owner"]}
        require(set(json.loads(native.cli("v-list-web-domains",user["owner"],"json").stdout)) == expected,
                "Unexpected native owner/domain set")
    # Explicit hostile native owner read; no credential or provider mutation.
    require(native.cli("v-list-web-domain", users["smart"]["owner"], sites["pro"]["domain"], "json",
                       success=False).returncode == 3, "Native foreign domain unexpectedly visible")
    native.cli("v-restart-web", "reload")
    ns["execute"]("nginx", "-t")
    (STATE / "state.json").write_text(json.dumps({"pin":PIN, "sites":sites}, sort_keys=True))
    # The PHP baseline must be genuinely healthy before any Node container
    # is started. Preserve the original strict post-transition anchor checks.
    verify_php_anchor(ns, native, sites["max-php"])
    print("BAPX_PANEL_STATE " + json.dumps(sites, sort_keys=True))

def verify_php_anchor(ns, native, site):
    owner=site["owner"]; domain=site["domain"]
    selected=Path(site["php_selected"])
    require(selected == Path(f"/home/{owner}/web/{domain}/public_html/bapx-php-anchor-a")
            and selected.is_dir() and not selected.is_symlink()
            and selected.stat().st_uid == site["uid"], "Unexpected PHP selected release")
    for name in ("web/nginx/php-fpm/default.tpl", "web/nginx/php-fpm/default.stpl",
                 "web/php-fpm/default.tpl"):
        require((ROOT / "install/deb/templates" / name).read_bytes() ==
                (HESTIA / "data/templates" / name).read_bytes(),
                "Stock PHP template differs from reviewed source")
    for name in ("bin/v-add-web-domain-backend", "bin/v-rebuild-web-domain",
                 "bin/v-restart-web-backend", "func/domain.sh"):
        require((ROOT / name).read_bytes() == (HESTIA / name).read_bytes(),
                "Stock PHP command differs from reviewed source")
    row=ns["native_row"](native,"v-list-web-domain",domain,owner,domain)
    require(row["SSL"] == "yes" and row["SUSPENDED"] == "no"
            and Path(row["CUSTOM_DOCROOT"]) == selected, "Native PHP root not selected")
    web_conf=(HESTIA / "data/users" / owner / "web.conf").read_text().splitlines()
    found=[line for line in web_conf if f"DOMAIN='{domain}'" in line]
    require(len(found)==1 and f"CUSTOM_PHPROOT='{selected}'" in found[0],
            "Native PHP root not bound to selected release")
    pools=list(Path("/etc/php").glob(f"*/fpm/pool.d/{domain}.conf"))
    require(len(pools)==1 and pools[0].is_file() and not pools[0].is_symlink()
            and pools[0].stat().st_uid==0 and pools[0].parts[3]=="8.5",
            "Expected exact reviewed PHP 8.5 tenant pool")
    socket_path=Path(f"/run/php/php8.5-fpm-{domain}.sock")
    lines=pools[0].read_text().splitlines()
    required={f"user = {owner}",f"group = {owner}",f"listen = {socket_path}",
              "listen.owner = www-data","listen.group = www-data","listen.mode = 0660"}
    require(required.issubset(lines), "PHP-FPM listen or tenant identity differs from stock template")
    roots=[line.split(" = ",1)[1].split(":") for line in lines
           if line.startswith("php_admin_value[open_basedir] = ")]
    private=Path(f"/home/{owner}/web/{domain}/private")
    require(len(roots)==1 and str(selected) in roots[0] and str(private) in roots[0]
            and str(selected.parent) not in roots[0],"Native PHP pool code/private root isolation differs")
    ns["execute"]("systemctl","is-active","php8.5-fpm")
    # Same bounded readiness loop as previously proven native PHP fixture.
    import time
    for attempt in range(30):
        try:
            st=socket_path.lstat()
            require(stat.S_ISSOCK(st.st_mode) and (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(33,33,0o660),
                    "Reviewed PHP-FPM socket identity/permissions differ")
            probe(ns,"max-php","php",200,"/index.php")
            probe(ns,"max-php","php",200,"/")
            print("PASS PHP anchor native docroot/reload, PHP 8.5 pool, tenant UID/group, www-data socket 0660, active service, strict index and root before Node startup")
            return
        except (FileNotFoundError,RuntimeError,OSError,http.client.HTTPException) as error:
            if attempt==29:
                raise RuntimeError(f"Native PHP 8.5 anchor did not pass exact socket/HTTPS readiness: {type(error).__name__}: {str(error)[:120]}") from None
            time.sleep(1)

def probe(ns, name, revision, expected_status, request_path):
    state = read_state()
    site = state["sites"][name]
    if site["kind"] == "node":
        require(revision in {"A","B"}, "Invalid node revision")
    else:
        require(revision == site["kind"], "Invalid anchor revision")
    require(expected_status in {200, 404, 502}, "Invalid expected status")
    allowed_paths = {"/", "/index.js", "/.git/config", "/private/business"}
    if site["kind"] == "php":
        allowed_paths.add("/index.php")
    require(request_path in allowed_paths, "Invalid request path")
    # Every initial/setup/rebuild and final runtime uses signed guard; probes use
    # only exact cached local IP and independently generated strict CA/leaf.
    context = ssl.create_default_context(cafile=str(STATE / "ca.crt"))
    sock = socket.create_connection((site["local_ip"],443), timeout=5)
    connection = http.client.HTTPSConnection(site["domain"],443,context=context,timeout=8)
    try:
        connection.sock = context.wrap_socket(sock,server_hostname=site["domain"])
        require(hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest() == site["cert"],
                "TLS leaf differs from fixture's issued native leaf")
        connection.request("GET",request_path,headers={"Accept-Encoding":"identity"})
        response = connection.getresponse()
        body = response.read(4097)
        require(len(body) <= 4096, "Oversized native edge response")
        require(response.status == expected_status, f"Unexpected native HTTPS status {response.status}")
        if expected_status == 200:
            require(body == EXPECTED[revision], "Native HTTPS body differs from exact source")
            binding = response.getheader("X-Bapx-Fixture-Binding")
            require(binding == (f"{name}:{revision}" if site["kind"] == "node" else None),
                    "Owner/revision binding or anchor mismatch")
        elif expected_status == 502:
            require(not any(x in body for x in EXPECTED.values()), "Failure returned another site's body")
        print(f"BAPX_TLS_PASS {name} {revision} {expected_status} {request_path}")
    finally:
        connection.close()

def deny_cross_host():
    sites = read_state()["sites"]
    a = sites["smart"]; other = sites["pro"]
    context = ssl.create_default_context(cafile=str(STATE / "ca.crt"))
    # A valid TLS session for smart must not be routed to the different node
    # vhost by forging HTTP Host. The certificate is still pinned to smart.
    conn = http.client.HTTPSConnection(a["domain"],443,context=context,timeout=8)
    sock = socket.create_connection((a["local_ip"],443),timeout=5)
    try:
        conn.sock=context.wrap_socket(sock,server_hostname=a["domain"])
        require(hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()==a["cert"],
                "Wrong TLS certificate for forged Host negative")
        conn.request("GET","/",headers={"Host":other["domain"],"Accept-Encoding":"identity"})
        response=conn.getresponse()
        body=response.read(4097)
        require(response.status==421 and not any(x in body for x in EXPECTED.values()),
                "Forged Host/SNI reached another Node binding")
    finally:
        conn.close()
    try:
        raw=socket.create_connection((a["local_ip"],443),timeout=5)
        with raw:
            with context.wrap_socket(raw,server_hostname="unexpected.bapx-node.test"):
                raise RuntimeError("Wrong hostname was accepted by strict TLS")
    except ssl.SSLCertVerificationError:
        pass
    print("PASS forged Node Host/SNI and unknown certificate hostname denied")

def verify_edge(ns):
    native = ns["guarded_native"](HELPER)
    sites = read_state()["sites"]
    for name, site in sites.items():
        if site["kind"] != "node":
            continue
        # Rebuild exact native domain and compare operator-fixed socket path.
        native.cli("v-rebuild-web-domain",site["owner"],site["domain"],"no")
        directory = Path("/home") / site["owner"] / "conf/web" / site["domain"]
        expected = f"/opt/bapx-node-fixture/{site['owner']}/{site['domain']}/active.sock"
        for filename in ("nginx.conf", "nginx.ssl.conf"):
            body = (directory / filename).read_text()
            require(body.count(expected) == 1 and "127.0.0.1:3000" not in body,
                    "Native rebuild lost fixed owner-scoped socket")
        socket_path = SOCKETS / site["owner"] / site["domain"] / "active.sock"
        require(socket_path.is_symlink(), "No operator-selected socket")
        for other in sites.values():
            if other["owner"] != site["owner"]:
                denied = ns["execute"]("runuser","-u",other["owner"],"--","test","-e",str(socket_path),success=False)
                require(denied.returncode != 0, "Other native user traversed private socket")
        denied = ns["execute"]("runuser","-u",site["owner"],"--","test","-w",str(socket_path.parent),success=False)
        require(denied.returncode != 0, "Tenant can modify native socket selector")
    ns["execute"]("nginx","-t")
    native.cli("v-restart-web","reload")
    print("PASS native rebuild retained exact operator-owned per-site socket and tenant traversal denial")

def cleanup(ns):
    if not STATE.exists():
        return
    native = ns["guarded_native"](HELPER)
    for plan, _, _ in reversed(PLANS):
        owner = f"bpxnd{plan}"
        if (HESTIA / "data/users" / owner).exists():
            current = json.loads(native.cli("v-list-web-domains",owner,"json").stdout)
            allowed = {f"bapx-node-{name}.test" for p,name,_ in SPECS if p == plan}
            require(set(current).issubset(allowed), "Unexpected domain; refuse cleanup")
            for domain in current:
                native.cli("v-delete-web-domain",owner,domain,"no")
            native.cli("v-delete-user",owner,"no")
        if (HESTIA / "data/packages" / f"{owner}.pkg").exists():
            native.cli("v-delete-user-package",owner)
    for ext in ("tpl","stpl"):
        (HESTIA / "data/templates/web/nginx/php-fpm" / f"{TEMPLATE}.{ext}").unlink(missing_ok=True)
    native.cli("v-restart-web","reload")
    shutil.rmtree(STATE)
    print("PASS disposable native fixture owners/domains/templates removed")

if __name__ == "__main__":
    ns = guard()
    mode = sys.argv[1]
    if mode == "setup":
        setup(ns)
    elif mode == "probe":
        probe(ns,sys.argv[2],sys.argv[3],int(sys.argv[4]),sys.argv[5])
    elif mode == "deny-cross-host":
        deny_cross_host()
    elif mode == "verify-edge":
        verify_edge(ns)
    elif mode == "cleanup":
        cleanup(ns)
    else:
        raise RuntimeError("Unknown panel fixture mode")
