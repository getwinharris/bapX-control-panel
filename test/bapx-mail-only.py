"""Branch-only disposable Hestia-derived mail seam. No panel or external traffic."""
import email.policy
import imaplib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import signal
import smtplib
import socket
import ssl
import stat
import subprocess
import sys
import time
from email.message import EmailMessage

ROOT = Path("/var/lib/bapx-mail")
SOURCE = Path("/fixture/source")
EXIM = "/usr/sbin/exim4"
EXCONF = "/etc/exim4/exim4.conf"
DOVECONF = "/etc/dovecot/bapx-fixture.conf"
HOST = "mail.bapx.test"
SMTP_PORT, IMAP_PORT = 2525, 2993
A, B = "a.bapx.test", "b.bapx.test"
SENDER, SUPPORT, OTHER = f"noreply@{A}", f"support@{A}", f"support@{B}"
OWNER = {A: "bapxmaila", B: "bapxmailb"}

def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)

def run(*args, input=None, check=True):
    result = subprocess.run(args, input=input, capture_output=True, text=True, timeout=30)
    if check and result.returncode:
        raise RuntimeError(f"{Path(args[0]).name} exited {result.returncode}")
    return result

def guard():
    require(os.getuid() == 0 and Path("/.dockerenv").is_file(), "disposable root container only")
    require(socket.gethostname() == "bapx-mail-only", "synthetic hostname only")
    require(ROOT.is_mount() and not ROOT.is_symlink(), "persistent disposable volume required")
    interfaces = [p.name for p in Path("/sys/class/net").iterdir()]
    require(interfaces == ["lo"] or sorted(interfaces) == ["lo"], "network=none is mandatory")
    require(not Path("/usr/local/hestia").exists(), "full panel must not exist")

def put(path, text, mode=0o600, user="root", group="root"):
    path = Path(path)
    path.write_text(text, encoding="utf-8")
    import grp
    os.chown(path, pwd.getpwnam(user).pw_uid, grp.getgrnam(group).gr_gid)
    path.chmod(mode)

def mkdir(path, mode=0o700, user="root", group="root"):
    path = Path(path)
    path.mkdir(exist_ok=True, parents=True)
    import grp
    os.chown(path, pwd.getpwnam(user).pw_uid, grp.getgrnam(group).gr_gid)
    path.chmod(mode)

def certs():
    p = ROOT / "tls"
    mkdir(p, 0o750, group="mail")
    put(p/"ca.cnf", "[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ca\n[dn]\nCN=bapX disposable mail CA\n[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n")
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "7",
        "-config", str(p/"ca.cnf"), "-keyout", str(p/"ca.key"), "-out", str(p/"ca.crt"))
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN="+HOST,
        "-keyout", str(p/"leaf.key"), "-out", str(p/"leaf.csr"))
    put(p/"leaf.ext", "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nsubjectAltName=DNS:"+HOST+"\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n")
    run("openssl", "x509", "-req", "-in", str(p/"leaf.csr"), "-CA", str(p/"ca.crt"),
        "-CAkey", str(p/"ca.key"), "-CAcreateserial", "-days", "5",
        "-out", str(p/"leaf.crt"), "-extfile", str(p/"leaf.ext"))
    run("openssl","verify","-x509_strict","-purpose","sslserver","-verify_hostname",HOST,"-CAfile",str(p/"ca.crt"),str(p/"leaf.crt"))
    import grp
    os.chown(p/"leaf.key", 0, grp.getgrnam("mail").gr_gid)
    (p/"leaf.key").chmod(0o640)
    (p/"leaf.crt").chmod(0o644)
    (p/"ca.crt").chmod(0o644)
    (p/"ca.key").unlink()  # no CA key needed after initial synthetic issuance

def maildir(address):
    local, domain = address.split("@")
    return ROOT/"tenants"/OWNER[domain]/"mail"/domain/local

def initialize():
    require(not any(ROOT.iterdir()), "refusing nonempty initialization target")
    mkdir(ROOT, 0o751, group="mail")
    for name in ["domains","tenants"]:
        mkdir(ROOT/name, 0o751, group="mail")
    mkdir(ROOT/"spool", 0o750, "Debian-exim", "Debian-exim")
    mkdir(ROOT/"logs", 0o750, "Debian-exim", "Debian-exim")
    mkdir(ROOT/"dovecot-state", 0o755)
    certs()
    passwords = {}
    for domain, owner in OWNER.items():
        # Root-owned parent and existing private per-mailbox directories avoid
        # giving sibling Unix owners access to another tenant through group mail.
        tenant = ROOT/"tenants"/owner
        for p in [tenant, tenant/"mail", tenant/"mail"/domain]:
            mkdir(p, 0o750, group="mail")
        domain_dir = ROOT/"domains"/domain
        mkdir(domain_dir, 0o751, group="mail")
        records = []
        for address in [x for x in (SENDER,SUPPORT,OTHER) if x.endswith("@"+domain)]:
            local, _ = address.split("@")
            secret = secrets.token_hex(24)
            # Test-only randomly generated disposable secret; never exported in logs.
            hashed = run("doveadm", "pw", "-s", "BLF-CRYPT", "-p", secret).stdout.strip()
            require(hashed.startswith("{BLF-CRYPT}"), "native password algorithm required")
            passwords[address] = secret
            home = maildir(address)
            mkdir(home, 0o700, owner, "mail")
            for d in ["cur","new","tmp"]: mkdir(home/d, 0o700, owner, "mail")
            # Exact Hestia v-add-mail-account Dovecot 2.4 passwd schema.
            records.append(f"{local}:{hashed}:{owner}:mail::{home}:1:userdb_quota_storage_size=1M\n")
        put(domain_dir/"passwd", "".join(records), 0o640, user="dovecot", group="mail")
    put(ROOT/"synthetic-passwords.json", json.dumps(passwords))
    put(ROOT/"initialized", "synthetic-only\n")

def stanza(template, name):
    match = re.search(r"(?m)^" + re.escape(name) + r":\n(?:[^\n]*\n)*?(?=\n\S|\n\n|\Z)", template)
    require(match is not None, "missing exact Hestia stanza "+name)
    return match.group(0).strip("\n")

def configure():
    require((ROOT/"initialized").read_text() == "synthetic-only\n", "fixture state marker")
    exim = (SOURCE/"exim4.conf.4.95.template").read_text()
    localuser = stanza(exim, "localuser")
    transport = stanza(exim, "local_delivery")
    # Stable Ubuntu installer chooses the detainted 4.95 template for Exim
    # 4.99. Apply its exact Dovecot 2.4 home-path substitution, not a raw
    # domain expansion. The other router/transport bytes remain unmodified.
    old = "  directory = \"${extract{5}{:}{${lookup{$local_part}lsearch{/etc/exim4/domains/${lookup{$domain}dsearch{/etc/exim4/domains/}}/passwd}}}}/mail/${lookup{$domain}dsearch{/etc/exim4/domains/}}/${lookup{$local_part}dsearch{${extract{5}{:}{${lookup{$local_part}lsearch{/etc/exim4/domains/${lookup{$domain}dsearch{/etc/exim4/domains/}}/passwd}}}}/mail/${lookup{$domain}dsearch{/etc/exim4/domains/}}}}\""
    replacement = "  directory = \"${extract{5}{:}{${lookup{$local_part}lsearch{/etc/exim4/domains/${lookup{$domain}dsearch{/etc/exim4/domains/}}/passwd}}}}\""
    require(transport.count(old) == 1 and "maildir_use_size_file" in transport
            and "dsearch{/etc/exim4/domains/}" in localuser, "stock Exim transport drift")
    transport = transport.replace(old, replacement)
    auth = "\n\n".join(stanza(exim,n) for n in ("dovecot_plain","dovecot_login"))
    require("driver = dovecot" in auth and "/run/dovecot/auth-client" in auth, "native auth seam drift")
    domain_link = Path("/etc/exim4/domains")
    require(not domain_link.is_symlink(), "unexpected domain root link")
    require(not domain_link.exists() or (domain_link.is_dir() and not any(domain_link.iterdir())),
            "refusing nonempty distro domain directory")
    mkdir(domain_link, 0o751, group="mail")
    for domain in OWNER:
        (domain_link/domain).symlink_to(ROOT/"domains"/domain, target_is_directory=True)
    # An explicit isolated local-only ACL. Deliberately omit Hestia's
    # trusted-loopback shortcut, remote routers, forwarding and system filter.
    config = """
primary_hostname = mail.bapx.test
exim_user = Debian-exim
exim_group = mail
add_environment = <; PATH=/bin:/usr/bin
keep_environment =
local_interfaces = 127.0.0.1
daemon_smtp_ports = 2525
disable_ipv6 = true
spool_directory = /var/lib/bapx-mail/spool
log_file_path = /var/lib/bapx-mail/logs/%slog
domainlist local_domains = dsearch;/etc/exim4/domains/
tls_advertise_hosts = *
tls_certificate = /var/lib/bapx-mail/tls/leaf.crt
tls_privatekey = /var/lib/bapx-mail/tls/leaf.key
auth_advertise_hosts = ${if eq{$tls_in_cipher}{}{}{*}}
never_users = root
host_lookup =
rfc1413_query_timeout = 0s
acl_smtp_mail = check_mail
acl_smtp_rcpt = check_rcpt
acl_smtp_data = check_data

begin acl
check_mail:
  deny authenticated = *
       condition = ${if eqi{$sender_address}{$authenticated_id}{no}{yes}}
       message = Authenticated sender mismatch
  deny !authenticated = *
       sender_domains = +local_domains
       message = Local sender requires authentication
  accept
check_rcpt:
  deny domains = !+local_domains
       message = Isolated fixture forbids relay
  require verify = recipient
  accept
check_data:
  deny authenticated = *
       condition = ${if eqi{${address:$h_from:}}{$authenticated_id}{no}{yes}}
       message = Authenticated From mismatch
  accept

begin authenticators
""" + auth + "\n\nbegin routers\n" + localuser + "\n\nbegin transports\n" + transport + """
 
begin retry
* * F,2h,15m; G,16h,1h,1.5; F,4d,6h
"""
    put(EXCONF, config, 0o644)
    # Preserve exact stable passdb/userdb and the reviewed Maildir overlay.
    dov = """
dovecot_config_version = 2.4.0
dovecot_storage_version = 2.4.0
protocols = imap
listen = 127.0.0.1
base_dir = /run/dovecot/
state_dir = /var/lib/bapx-mail/dovecot-state
log_path = /dev/stderr
info_log_path = /dev/stderr
default_login_user = dovecot
auth_allow_cleartext = no
auth_username_format = %{user | lower}
auth_mechanisms = plain login
mail_privileged_group = mail
mail_access_groups = mail
mail_driver = maildir
mail_home = ~
mail_path = ~
mail_plugins = quota
protocol imap {
  mail_plugins = quota imap_quota
}
ssl = required
ssl_min_protocol = TLSv1.2
ssl_server_cert_file = /var/lib/bapx-mail/tls/leaf.crt
ssl_server_key_file = /var/lib/bapx-mail/tls/leaf.key
service imap-login {
  inet_listener imap {
    port = 0
  }
  inet_listener imaps {
    port = 2993
    ssl = yes
  }
}
service auth {
  user = dovecot
  extra_groups = mail
  unix_listener auth-client {
    group = mail
    mode = 0660
    user = dovecot
  }
}
!include /fixture/source/auth-passwdfile.conf.ext
!include /fixture/source/90-quota.conf
""".strip()+"\n"
    put(DOVECONF, dov, 0o644)
    result = run(EXIM, "-bV", check=False)
    if result.returncode:
        print("Exim configuration diagnostics:", result.stderr[-2000:], flush=True)
        raise RuntimeError("Invalid Exim configuration")
    require(EXCONF in result.stdout, "Exim did not select the exact ordinary fixture configuration")
    result = run("doveconf","-c",DOVECONF,"-n",check=False)
    if result.returncode:
        print("Dovecot configuration diagnostics:", result.stderr[-2000:], flush=True)
        raise RuntimeError("Invalid Dovecot configuration")
    require(re.search(r"(?m)^\s*(?:quota_driver|driver)\s*=\s*maildir\s*$", result.stdout),
            "native Dovecot does not show effective Maildir quota driver")

def serve():
    if not (ROOT/"initialized").exists(): initialize()
    configure()
    children = [
        subprocess.Popen(["dovecot","-F","-c",DOVECONF]),
        subprocess.Popen([EXIM,"-bdf","-q1h"]),
    ]
    def stop(*_):
        for c in children:
            if c.poll() is None: c.terminate()
        for c in children:
            try: c.wait(timeout=8)
            except subprocess.TimeoutExpired: c.kill(); c.wait()
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    while True:
        require(all(c.poll() is None for c in children), "mail daemon exited")
        time.sleep(0.5)

def ctx():
    return ssl.create_default_context(cafile=str(ROOT/"tls"/"ca.crt"))

def passwords():
    return json.loads((ROOT/"synthetic-passwords.json").read_text())

def smtp(auth=None, tls=True):
    client = smtplib.SMTP(HOST, SMTP_PORT, local_hostname="fixture.bapx.test", timeout=10)
    client.ehlo()
    if tls:
        client.starttls(context=ctx())
        client.ehlo()
    if auth:
        require(client.login(auth, passwords()[auth])[0] == 235, "native SMTP auth failed")
    return client

def imap(address):
    client = imaplib.IMAP4_SSL(HOST, IMAP_PORT, ssl_context=ctx(), timeout=10)
    require(client.login(address,passwords()[address])[0] == "OK", "native IMAP auth failed")
    require(client.select("INBOX")[0] == "OK", "native inbox select failed")
    return client

def wait_ready():
    end = time.monotonic()+25
    last = "not attempted"
    while time.monotonic()<end:
        try:
            with smtp() as client: require(client.has_extn("auth"),"TLS auth not advertised")
            with imap(SUPPORT): pass
            return
        except (OSError, smtplib.SMTPException, imaplib.IMAP4.error) as exc:
            last = type(exc).__name__ + " code=" + str(getattr(exc, "verify_code", getattr(exc, "smtp_code", getattr(exc, "errno", ""))))
            if isinstance(exc, ssl.SSLCertVerificationError): last += " " + exc.verify_message
            time.sleep(.4)
    raise RuntimeError("restricted mail service not ready: " + last)

def message(sender, recipient, text):
    item=EmailMessage()
    mid=f"<{secrets.token_hex(16)}@bapx.test>"
    item["From"],item["To"],item["Message-ID"],item["Subject"]=sender,recipient,mid,"Disposable fixture"
    item.set_content(text)
    return mid,item.as_bytes(policy=email.policy.SMTP)

def send(sender, recipient, text, auth=None):
    mid, body = message(sender,recipient,text)
    with smtp(auth) as client:
        require(client.mail(sender)[0] == 250, "local envelope sender denied")
        require(client.rcpt(recipient)[0] in (250,251), "local envelope recipient denied")
        code,reply=client.data(body)
        require(code==250, "local SMTP DATA rejected")
    match=re.search(rb"\bid=([A-Za-z0-9]{6}-[A-Za-z0-9]{6,16}-[A-Za-z0-9]{2,8})\b",reply)
    require(match is not None, "accepted queue receipt missing")
    return mid,match.group(1).decode()

def search(client,mid):
    state,rows=client.search(None,"HEADER","Message-ID",'"'+mid+'"')
    require(state=="OK","IMAP search failed")
    return rows[0].split()

def delivered(client,mid):
    end=time.monotonic()+25
    while time.monotonic()<end:
        client.noop()
        rows=search(client,mid)
        if rows:
            require(len(rows)==1,"duplicate delivery")
            return
        time.sleep(.3)
    raise RuntimeError("local delivery missing")

def queued(qid):
    return qid in run(EXIM,"-bp").stdout.split()

def qlogs(qid):
    path=ROOT/"logs"/"mainlog"
    return [x for x in path.read_text(errors="replace").splitlines() if qid in x.split()]

def wait_defer(qid):
    end=time.monotonic()+25
    while time.monotonic()<end:
        if queued(qid) and any(" == " in x and re.search("quota|mailbox full|would exceed",x,re.I) for x in qlogs(qid)):
            return
        time.sleep(.3)
    raise RuntimeError("native deferred quota receipt missing")

def quota(client):
    state,rows=client.getquotaroot("INBOX")
    def flatten(v):
        if isinstance(v,bytes): return v
        if isinstance(v,(list,tuple)): return b" ".join(flatten(x) for x in v)
        return b""
    m=re.search(rb"\bSTORAGE\s+(\d+)\s+(\d+)",flatten(rows),re.I)
    require(state=="OK" and m and int(m.group(2))==1024,"expected native 1 MiB mailbox quota")
    used=int(m.group(1))
    require(used<=1024,"quota overflow")
    return used

def usage(address):
    home=maildir(address)
    cache=home/"maildirsize"
    rows=cache.read_text().splitlines()
    require(rows and re.fullmatch(r"\d+S(?:,\d+C)?",rows[0]), "Maildir++ cache header missing")
    parsed=[re.fullmatch(r"\s*(-?\d+)\s+(-?\d+)\s*",x) for x in rows[1:]]
    require(parsed and all(parsed),"invalid Maildir++ cache")
    cached=sum(int(x.group(1)) for x in parsed)
    actual=sum(p.stat().st_size for folder in ("cur","new") for p in (home/folder).iterdir()
               if p.is_file() and not p.is_symlink())
    return cached,actual

def negative():
    with smtp(tls=False) as client:
        require(not client.has_extn("auth"),"plaintext SMTP auth advertised")
        require(client.mail("outsider@external.test")[0]==250,"synthetic inbound sender")
        require(client.rcpt("outside@external.test")[0]>=500,"unauthenticated relay allowed")
        client.rset()
        require(client.mail(SENDER)[0]>=500,"unauthenticated local sender accepted")
    with smtp(SENDER) as client:
        require(client.mail(OTHER)[0]>=500,"cross-tenant sender spoof accepted")
        client.rset()
        require(client.mail(SENDER)[0]==250,"valid envelope denied")
        require(client.rcpt("outside@external.test")[0]>=500,"isolated outbound relay allowed")
        client.rset()
        require(client.mail(SENDER)[0]==250,"valid envelope denied")
        require(client.rcpt("missing@"+A)[0]>=500,"unknown recipient accepted")
        client.rset()
        require(client.mail(SENDER)[0]==250 and client.rcpt(SUPPORT)[0]==250,"valid envelope denied")
        _,raw=message(OTHER,SUPPORT,"forged From")
        try:
            result=client.data(raw)[0]
        except smtplib.SMTPDataError as exc: result=exc.smtp_code
        require(result>=500,"forged From accepted")
    with smtp() as client:
        try: client.login(OTHER,passwords()[SENDER])
        except smtplib.SMTPAuthenticationError: pass
        else: raise RuntimeError("foreign SMTP identity accepted")
    conn=imaplib.IMAP4_SSL(HOST,IMAP_PORT,ssl_context=ctx(),timeout=10)
    try:
        try: conn.login(OTHER,passwords()[SUPPORT])
        except imaplib.IMAP4.error: pass
        else: raise RuntimeError("foreign IMAP identity accepted")
    finally:
        conn.logout()
    result=run("runuser","-u",OWNER[B],"--","test","-r",str(maildir(SUPPORT)/"new"),check=False)
    require(result.returncode!=0,"sibling Unix user could read private mailbox")
    print("PASS: strict TLS, no cleartext authentication, relay/unknown recipient denial, envelope/header spoof denial, foreign SMTP/IMAP/filesystem denial")

def phase1():
    wait_ready()
    settings=run(EXIM,"-bP","exim_user","exim_group",check=False)
    print("EXIM RUNTIME IDENTITY", settings.stdout.strip(), flush=True)
    for address in (SENDER,SUPPORT,OTHER):
        local,domain=address.split("@")
        file=f"/etc/exim4/domains/{domain}/passwd"
        read_access=run("runuser","-u","Debian-exim","--","test","-r",file,check=False)
        readable=read_access.returncode==0
        lookup=run(EXIM,"-be","${lookup{"+local+"}lsearch{"+file+"}{FOUND}{MISSING}}",check=False)
        print("DIRECT LOOKUP",address,"daemon-read",readable,"result",lookup.stdout.strip(),flush=True)
        if not readable: print("DAEMON READ CHECK",read_access.returncode,read_access.stderr.strip()[-250:],flush=True)
        result=run(EXIM,"-bt",address,check=False)
        if result.returncode or "router = localuser" not in result.stdout:
            debug=run(EXIM,"-d+route+lookup","-bt",address,check=False)
            for line in debug.stderr.splitlines():
                if re.search("condition|lookup failed|failed to open|permission denied|taint|router declined|localuser router|no more routers",line,re.I):
                    print("ROUTER DIAGNOSTIC",re.sub(r"\{BLF-CRYPT\}\S+","[synthetic hash]",line)[-500:],flush=True)
        require(result.returncode==0 and "router = localuser" in result.stdout and "transport = local_delivery" in result.stdout,
                "native synthetic route failed: "+result.stdout.strip()[-400:])
    print("PASS: native synthetic addresses resolve to exact Hestia localuser/local_delivery only", flush=True)
    negative()
    inbound,_=send("outsider@external.test",SUPPORT,"synthetic incoming support")
    original,_=send(SENDER,SUPPORT,"synthetic noreply transaction",SENDER)
    other,_=send("outsider@external.test",OTHER,"different tenant",None)
    with imap(OTHER) as separate:
        delivered(separate,other)
        require(not search(separate,original),"sibling inbox exposes original")
    with imap(SUPPORT) as box:
        delivered(box,inbound); delivered(box,original)
        require(not search(box,other),"support inbox exposes sibling")
        filler,_=send(SENDER,SUPPORT,("f"*70+"\n")*10000,SENDER)
        delivered(box,filler)
        require(600<=quota(box)<=900,"fixture did not fill mailbox")
        deferred,qid=send(SENDER,SUPPORT,("r"*70+"\n")*6000,SENDER)
        wait_defer(qid)
        require(not search(box,deferred),"deferred mail arrived despite quota")
        require(queued(qid),"native queue absent prior to container restart")
    put(ROOT/"receipt.json",json.dumps(dict(inbound=inbound,original=original,other=other,filler=filler,deferred=deferred,qid=qid)))
    print("PASS: synthetic support and sender mail, tenant-separated inboxes, actual quota-deferred queue ready for replacement", flush=True)

def phase2():
    wait_ready()
    receipt=json.loads((ROOT/"receipt.json").read_text())
    qid=receipt["qid"]
    wait_defer(qid)
    require(queued(qid),"queue did not persist across container replacement")
    with imap(SUPPORT) as box:
        for k in ("inbound","original","filler"): delivered(box,receipt[k])
        require(not search(box,receipt["deferred"]),"defer lost across restart")
        before=quota(box)
        state,rows=box.search(None,"DELETED")
        require(state=="OK" and not rows[0].split(),"unexpected preexisting deletion")
        fill=search(box,receipt["filler"])
        require(len(fill)==1 and box.store(fill[0],"+FLAGS.SILENT",r"\Deleted")[0]=="OK","synthetic filler mark")
        require(box.expunge()[0]=="OK","synthetic filler expunge")
        require(quota(box)<before and not search(box,receipt["filler"]),"filler remained present")
        cached,physical=usage(SUPPORT)
        require(cached==physical,"Maildir++ cache diverges from physical message bytes")
        run(EXIM,"-M",qid)
        delivered(box,receipt["deferred"])
        require(not queued(qid),"exact queue did not complete")
        logs=qlogs(qid)
        require(sum(" => " in x and SUPPORT in x and "T=local_delivery" in x for x in logs)==1,
                "native queue did not reach exactly one local delivery")
        require(any(" Completed" in x for x in logs),"native queue completion absent")
        for k in ("inbound","original","deferred"): require(len(search(box,receipt[k]))==1,"persistent mail missing")
        quota(box)
    with imap(OTHER) as separate:
        delivered(separate,receipt["other"])
        require(not search(separate,receipt["deferred"]),"sibling mailbox changed")
    print("PASS: replaced container retained private Maildir and native queue; exact forced retry completed once after freeing quota; sibling unchanged")
    print(json.dumps({"source":"d84cc0afba6e5ee785009aa04569d8a017e86a4a","mailOnly":True,
        "strictLocalTls":True,"localSupportAndSender":True,"persistentContainerReplacement":True,
        "quotaMiB":1,"quotaRecovery":True,"relayAndTenantDenial":True,"externalMail":False,
        "publicDns":False,"finalBounceSla":False,"productionInstall":False,"commercialEntitlement":False}),flush=True)

if __name__=="__main__":
    guard()
    require(len(sys.argv)==2 and sys.argv[1] in ("serve","phase1","phase2"),"unsupported fixture mode")
    {"serve":serve,"phase1":phase1,"phase2":phase2}[sys.argv[1]]()
