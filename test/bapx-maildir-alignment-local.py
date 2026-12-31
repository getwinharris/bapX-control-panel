"""Disposable stock SMTP quota recovery, oversized pending observation and HTTPS continuity."""
import http.client
import imaplib
import importlib.util
import ipaddress
import json
import os
import pwd
import stat
from pathlib import Path
import re
import secrets
import smtplib
import socket
import ssl
import tempfile
import threading
import time
from email.message import EmailMessage
from email import policy
from uuid import uuid4

# The exact owner-scope fixture owns package provenance and log-safe CLI helpers.
SPEC = importlib.util.spec_from_file_location(
    "native_fixture", Path(__file__).with_name("bapx-hestia-api-local.py"))
native = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(native)
run, cli, require = native.run, native.cli, native.require
HESTIA = native.HESTIA
LOOPBACK = native.LOOPBACK


def pin_context(path, ca=None):
    pem = path.read_text()
    match = re.search(r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----", pem)
    require(match is not None, "Missing disposable TLS certificate")
    if ca is not None:
        context = ssl.create_default_context(cafile=str(ca))
        require(context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED,
                "Synthetic HTTPS requires strict private CA/hostname verification")
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context, ssl.PEM_cert_to_DER_cert(match.group())


def pin(sock, expected):
    require(sock.getpeercert(binary_form=True) == expected, "Local TLS certificate mismatch")


def interface_addresses(interfaces):
    return {(str(ipaddress.ip_address(item["local"])), interface["ifname"])
            for interface in interfaces for item in interface.get("addr_info", [])
            if "local" in item}


def local_site_address(advertised, records, interfaces):
    # Hestia's web-domain IP is its advertised NAT address, not necessarily
    # the bind address. The indexed system-IP record's key is the local IP.
    public = ipaddress.ip_address(advertised)
    current = interface_addresses(interfaces)
    matches = []
    for registered, value in records.items():
        address = ipaddress.ip_address(registered)
        nat = value.get("NAT")
        if address == public or (nat not in (None, "", "no") and ipaddress.ip_address(nat) == public):
            candidate = (str(address), value["INTERFACE"])
            if candidate in current:
                matches.append(candidate)
    require(len(matches) == 1,
            "No unique registered Hestia NAT/bind address on its current local interface")
    return matches[0]


class HealthProbeError(RuntimeError):
    def __init__(self, reason, status=None):
        super().__init__(reason)
        self.reason = reason
        self.status = status


def site_health(domain, address, interface, cert, path, marker):
    require((address, interface) in interface_addresses(
        json.loads(run("ip", "-j", "address", "show").stdout)),
        "Synthetic HTTPS bind address is no longer local")
    context, expected = cert
    conn = http.client.HTTPSConnection(domain, 443, context=context, timeout=5)
    try:
        # Do not resolve the .test DNS name: connect only to verified local IP.
        sock = socket.create_connection((address, 443), timeout=5)
        conn.sock = context.wrap_socket(sock, server_hostname=domain)
        pin(conn.sock, expected)
        conn.request("GET", path)
        response = conn.getresponse()
        if response.status != 200:
            raise HealthProbeError("http-status", response.status)
        if response.read(2048) != marker:
            raise HealthProbeError("body-mismatch", response.status)
    finally:
        conn.close()


class HealthMonitor:
    def __init__(self, probe):
        self.probe = probe
        self.stop = threading.Event()
        self.failures = []
        self.stage = "baseline"
        self.per_stage = {}
        self.samples = 0
        self.thread = threading.Thread(target=self.loop, daemon=True)
        self.started = False

    def loop(self):
        while not self.stop.is_set():
            stage = self.stage
            try:
                self.probe()
            except Exception as exc:
                evidence = {"stage": stage, "class": type(exc).__name__}
                if isinstance(exc, HealthProbeError):
                    evidence.update(reason=exc.reason, status=exc.status)
                if isinstance(exc, ssl.SSLCertVerificationError):
                    evidence["verify_code"] = exc.verify_code
                if isinstance(exc, OSError) and exc.errno is not None:
                    evidence["errno"] = exc.errno
                self.failures.append(evidence)
                print("HTTPS PROBE FAILURE " + json.dumps(evidence), flush=True)
            self.per_stage[stage] = self.per_stage.get(stage, 0) + 1
            self.samples += 1
            self.stop.wait(0.5)

    def start(self):
        self.probe()
        self.thread.start()
        self.started = True

    def set_stage(self, stage):
        self.stage = stage

    def check(self):
        require(not self.failures, "Unrelated synthetic HTTPS disruption detected; stop mail fixture")

    def finish(self):
        self.stop.set()
        require(self.started, "Independent HTTPS baseline failed before monitoring")
        self.thread.join(15)
        require(not self.thread.is_alive(), "HTTPS monitor did not stop")
        print("HTTPS sample stages " + json.dumps(self.per_stage), flush=True)
        require(self.samples >= 3 and not self.failures,
                f"Unrelated HTTPS continuity failed: {len(self.failures)} failed samples")
        self.probe()
        print(f"PASS: unrelated strict-CA HTTPS continuously sampled ({self.samples} successful probes)")


def route(address):
    result = run("exim", "-bt", address).stdout
    require("router = localuser" in result and "transport = local_delivery" in result
            and "remote_smtp" not in result, "Refusing non-local SMTP route")


def message(sender, recipient, body):
    item = EmailMessage()
    message_id = f"<{uuid4().hex}@{sender.split('@')[1]}>"
    item["From"], item["To"] = sender, recipient
    item["Message-ID"], item["Subject"] = message_id, "Disposable quota fixture"
    item.set_content(body)
    return message_id, item


def smtp_send(sender, password, recipient, item, tls):
    context, expected = tls
    with smtplib.SMTP_SSL(LOOPBACK, 465, local_hostname="localhost",
                          context=context, timeout=10) as smtp:
        pin(smtp.sock, expected)
        require(smtp.login(sender, password)[0] == 235, "Local SMTP auth failed")
        for response in (smtp.mail(sender), smtp.rcpt(recipient)):
            require(response[0] in (250, 251), "Local SMTP envelope rejected")
        try:
            return smtp.data(item.as_bytes(policy=policy.SMTP))
        except smtplib.SMTPDataError as exc:
            return exc.smtp_code, exc.smtp_error


def search(imap, mid):
    status, data = imap.search(None, "HEADER", "Message-ID", f'"{mid}"')
    require(status == "OK", "IMAP search failed")
    return data[0].split()


class DeliveryMissing(RuntimeError):
    pass


def delivered(imap, mid, monitor=None):
    stop = time.monotonic() + 30
    while True:
        if monitor is not None:
            monitor.check()
        imap.noop()
        found = search(imap, mid)
        if found:
            require(len(found) == 1, "Duplicate local delivery")
            return
        if time.monotonic() >= stop:
            raise DeliveryMissing("Expected local SMTP message not delivered")
        time.sleep(0.5)


def flatten(data):
    if isinstance(data, bytes):
        return data
    if isinstance(data, (list, tuple)):
        return b" ".join(flatten(part) for part in data)
    return b""


def quota_usage(imap):
    status, data = imap.getquotaroot("INBOX")
    match = re.search(rb"\bSTORAGE\s+(\d+)\s+(\d+)", flatten(data), re.I)
    require(status == "OK" and match is not None and int(match.group(2)) == 1024,
            "Effective mailbox quota is not exactly 1 MiB")
    used = int(match.group(1))
    require(used <= 1024, "Effective mailbox storage exceeded quota")
    return used


def queue_owned(queue_id, sender, recipient):
    listing = run("exim", "-bp", queue_id).stdout
    require(queue_id in listing.split() and f"<{sender}>" in listing and recipient in listing,
            "Synthetic queue ID does not match its exact local envelope")


def verify_completed(queue_id, recipient):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        lines = [line for line in Path("/var/log/exim4/mainlog").read_bytes().splitlines()
                 if queue_id.encode() in line.split()]
        local_delivery = any(b" => " in line and recipient.encode() in line
                             and b"T=local_delivery" in line for line in lines)
        completed = any(b" Completed" in line for line in lines)
        if local_delivery and completed and queue_id not in run("exim", "-bp").stdout.split():
            return
        time.sleep(0.5)
    raise RuntimeError("Exact deferred queue ID did not reach native local delivery and Completed")


def owned_maildir(mail_user, domain, account="support"):
    require(account in {"support", "migration"}, "Unknown synthetic mailbox")
    home = Path("/home") / mail_user
    path = home / "mail" / domain / account
    require(path.resolve(strict=True) == path and path.is_dir(),
            "Synthetic Maildir must not resolve through a symlink")
    uid = pwd.getpwnam(mail_user).pw_uid
    require(path.stat().st_uid == uid and (HESTIA / "data/users" / mail_user).is_dir(),
            "Synthetic Maildir owner does not match fixture tenant")
    return path, uid


def quota_metrics(imap, maildir, stage):
    used = quota_usage(imap)
    cache = maildir / "maildirsize"
    cached_bytes = None
    if cache.is_file() and not cache.is_symlink() and cache.stat().st_size <= 65536:
        records = cache.read_text(encoding="ascii", errors="strict").splitlines()
        rows = [re.fullmatch(r"\s*(-?\d+)\s+(-?\d+)\s*", line) for line in records[1:]]
        if records and rows and all(rows):
            cached_bytes = sum(int(row.group(1)) for row in rows)
    physical = 0
    count = 0
    folders = [maildir] + [p for p in maildir.iterdir()
                           if p.name.startswith(".") and p.is_dir() and not p.is_symlink()]
    for folder in folders:
        for name in ("cur", "new"):
            directory = folder / name
            if not directory.is_dir() or directory.is_symlink():
                continue
            for item in directory.iterdir():
                info = item.lstat()
                if stat.S_ISREG(info.st_mode):
                    physical += info.st_size
                    count += 1
    result = {"stage": stage, "imap_used_kib": used, "imap_limit_kib": 1024,
              "maildir_cache_bytes": cached_bytes, "actual_message_bytes": physical,
              "actual_message_count": count}
    print("QUOTA METRICS " + json.dumps(result), flush=True)
    return result


def native_queue_evidence(queue_id, recipient, stage):
    marker = queue_id.encode()
    lines = [line for line in Path("/var/log/exim4/mainlog").read_bytes().splitlines()
             if marker in line.split()]
    quota = re.compile(rb"quota|mailbox (?:is )?full|would exceed", re.I)
    result = {
        "stage": stage, "queue_id": queue_id,
        "queued": queue_id in run("exim", "-bp").stdout.split(),
        "arrival": sum(b" <= " in line for line in lines),
        "defer_quota": sum(b" == " in line and quota.search(line) is not None for line in lines),
        "defer_other": sum(b" == " in line and quota.search(line) is None for line in lines),
        "permanent": sum(b" ** " in line for line in lines),
        "local_delivery": sum(b" => " in line and recipient.encode() in line
                              and b"T=local_delivery" in line for line in lines),
        "completed": sum(b" Completed" in line for line in lines),
    }
    print("NATIVE QUEUE " + json.dumps(result), flush=True)
    return result


def stale_cache(metrics):
    cache = metrics["maildir_cache_bytes"]
    return cache is not None and cache - metrics["actual_message_bytes"] > 256 * 1024


def version_and_driver():
    version = run("dovecot", "--version").stdout
    ver = re.search(r"\b2\.4(?:\.\d+)?\b", version)
    require(ver is not None, "Expected Dovecot 2.4 for this exact source candidate")
    installed = Path("/etc/dovecot/conf.d/90-quota.conf")
    expected = native.SOURCE / "install/common/dovecot/2.4/conf.d/90-quota.conf"
    require(installed.read_bytes() == expected.read_bytes(),
            "Installed Dovecot quota template differs from exact source candidate")
    config = run("doveconf", "-n").stdout
    root = re.search(r'^\s*quota\s+(?:"User quota"|User quota)\s*\{([\s\S]*?)^\s*\}', config, re.M)
    require(root is not None and re.search(r"^\s*(?:quota_driver|driver)\s*=\s*maildir\s*$",
                                          root.group(1), re.M),
            "Native doveconf -n does not show the explicit named Maildir quota driver")
    print("PASS: installed exact Dovecot " + ver.group() + " quota template and effective driver=maildir", flush=True)

def diagnostic_refresh(imap, sender, sender_pw, recipient, recipient_pw, tls,
                       first_id, deferred_id, qid, maildir, uid, monitor):
    monitor.set_stage("native-quota-recalc")
    monitor.check()
    queue_owned(qid, sender, recipient)
    run("doveadm", "quota", "recalc", "-u", recipient)
    recalc = quota_metrics(imap, maildir, "after-targeted-doveadm-recalc")
    route(sender)
    route(recipient)
    run("exim", "-M", qid)
    evidence = native_queue_evidence(qid, recipient, "after-targeted-recalc-retry")
    if evidence["local_delivery"] and not evidence["queued"]:
        delivered(imap, deferred_id, monitor)
        verify_completed(qid, recipient)
        require(len(search(imap, first_id)) == 1, "Original lost during diagnostic recovery")
        quota_usage(imap)
        print("DIAGNOSTIC ONLY: exact ID delivered after targeted Dovecot recalc; stock first retry had failed", flush=True)
        return
    # Exim documents recreation of a missing generated Maildir++ cache.
    # This is a synthetic-only intervention, not a product configuration fix.
    if not (evidence["queued"] and stale_cache(recalc)):
        print("DIAGNOSTIC: targeted recalc did not establish deferred recovery; no cache intervention", flush=True)
        return
    monitor.set_stage("synthetic-generated-cache-diagnostic")
    monitor.check()
    cache = maildir / "maildirsize"
    info = cache.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == uid
            and cache.resolve(strict=True) == cache, "Refusing cache change outside verified synthetic ownership")
    imap.logout()
    backup = maildir.parents[2] / f".bapx-synthetic-cache-{uuid4().hex}"
    require(not os.path.lexists(backup), "Synthetic cache backup collision")
    queue_owned(qid, sender, recipient)
    cache.rename(backup)
    require(not os.path.lexists(cache) and backup.lstat().st_ino == info.st_ino,
            "Synthetic generated cache preservation failed")
    route(sender)
    route(recipient)
    run("exim", "-M", qid)
    evidence = native_queue_evidence(qid, recipient, "after-synthetic-cache-preservation-retry")
    context, expected = tls
    with imaplib.IMAP4_SSL(LOOPBACK, 993, ssl_context=context, timeout=10) as fresh:
        pin(fresh.sock, expected)
        require(fresh.login(recipient, recipient_pw)[0] == "OK", "Diagnostic IMAP auth failed")
        require(fresh.select("INBOX")[0] == "OK", "Diagnostic IMAP select failed")
        quota_metrics(fresh, maildir, "after-synthetic-cache-recreation")
        if evidence["local_delivery"] and not evidence["queued"]:
            delivered(fresh, deferred_id, monitor)
            verify_completed(qid, recipient)
            require(cache.is_file() and not cache.is_symlink() and len(search(fresh, first_id)) == 1,
                    "Synthetic cache was not recreated or original lost")
            require(len(search(fresh, deferred_id)) == 1, "Diagnostic duplicate recovery")
            quota_usage(fresh)
            print("DIAGNOSTIC ONLY: preserving stale synthetic cache caused native recreation and exact queued delivery; not stock pass", flush=True)
        else:
            print("DIAGNOSTIC: synthetic cache intervention did not establish native completed delivery", flush=True)


def recover_deferred(imap, sender, sender_pw, recipient, recipient_pw, tls, first_id, owned_queue,
                     maildir, uid, monitor):
    # This message fits within the total mailbox allowance, but not its
    # remaining capacity. Unlike a message larger than the total limit,
    # this is a recoverable temporary quota condition under stock Exim.
    monitor.set_stage("quota-filler")
    monitor.check()
    filler_id, filler = message(sender, recipient, ("f" * 70 + "\n") * 10000)
    require(smtp_send(sender, sender_pw, recipient, filler, tls)[0] == 250,
            "Synthetic capacity filler not accepted")
    delivered(imap, filler_id, monitor)
    used_before = quota_metrics(imap, maildir, "before-filler-expunge")["imap_used_kib"]
    require(600 <= used_before <= 900, "Synthetic capacity fixture not sufficiently filled")
    deferred_id, queued_message = message(sender, recipient, ("r" * 70 + "\n") * 6000)
    monitor.set_stage("quota-defer")
    monitor.check()
    code, response = smtp_send(sender, sender_pw, recipient, queued_message, tls)
    previous = len(owned_queue)
    outcome = quota_outcome(code, response, recipient, owned_queue)
    require(outcome == "quota-deferred-not-final" and len(owned_queue) == previous + 1,
            "Expected an actual recoverable quota defer with an exact accepted queue ID")
    qid = owned_queue[-1]
    queue_owned(qid, sender, recipient)
    before = native_queue_evidence(qid, recipient, "initial-defer")
    imap.noop()
    require(not search(imap, deferred_id) and len(search(imap, first_id)) == 1,
            "Deferred message appeared before capacity was available, or original was lost")
    quota_usage(imap)
    print("PASS: actual recoverable quota defer retained exact synthetic sender/recipient queue ID; mailbox stayed below limit")

    # Simulate this synthetic customer freeing capacity. Refuse to expunge
    # unrelated messages; this is a fresh, test-only mailbox.
    monitor.set_stage("expunge-only-synthetic-filler")
    monitor.check()
    status, flagged = imap.search(None, "DELETED")
    require(status == "OK" and not flagged[0].split(), "Unexpected preexisting deleted messages")
    filler_rows = search(imap, filler_id)
    require(len(filler_rows) == 1, "Synthetic filler did not resolve uniquely")
    require(imap.store(filler_rows[0], "+FLAGS.SILENT", r"\Deleted")[0] == "OK",
            "Synthetic filler flag failed")
    require(imap.expunge()[0] == "OK", "Synthetic filler removal failed")
    require(not search(imap, filler_id) and len(search(imap, first_id)) == 1,
            "Only synthetic filler may be removed; original must survive")
    after = quota_metrics(imap, maildir, "after-filler-expunge")
    require(after["imap_used_kib"] < used_before, "Deleting synthetic filler did not free quota")
    require(after["maildir_cache_bytes"] is not None and not stale_cache(after),
            "Fresh candidate did not maintain shared Maildir++ cache after expunge")

    # Force a native delivery attempt for only the known synthetic queue ID.
    # This tests actual eventual delivery after space frees; it does not
    # simulate elapsed time or claim automatic scheduled retry latency.
    monitor.set_stage("stock-forced-retry")
    monitor.check()
    route(sender)
    route(recipient)
    queue_owned(qid, sender, recipient)
    run("exim", "-M", qid)
    evidence = native_queue_evidence(qid, recipient, "after-stock-forced-retry")
    metrics = quota_metrics(imap, maildir, "after-stock-forced-retry")
    if evidence["queued"] and evidence["defer_quota"] > before["defer_quota"]:
        print("STOCK RECOVERY FAILED: force triggered another native quota defer despite freeing filler", flush=True)
        if stale_cache(metrics):
            diagnostic_refresh(imap, sender, sender_pw, recipient, recipient_pw, tls,
                               first_id, deferred_id, qid, maildir, uid, monitor)
        else:
            print("DIAGNOSTIC: no demonstrated stale size-cache discrepancy; refusing intervention", flush=True)
        raise RuntimeError("Stock quota recovery failed; diagnostic interventions do not count as stock pass")
    try:
        delivered(imap, deferred_id, monitor)
        verify_completed(qid, recipient)
    except DeliveryMissing:
        late = native_queue_evidence(qid, recipient, "stock-delivery-timeout")
        late_metrics = quota_metrics(imap, maildir, "stock-delivery-timeout")
        if late["queued"] and late["defer_quota"] > before["defer_quota"] and stale_cache(late_metrics):
            print("STOCK RECOVERY FAILED: delayed evidence confirms quota defer and stale cache", flush=True)
            diagnostic_refresh(imap, sender, sender_pw, recipient, recipient_pw, tls,
                               first_id, deferred_id, qid, maildir, uid, monitor)
        raise
    require(len(search(imap, first_id)) == 1 and len(search(imap, deferred_id)) == 1,
            "Original or exactly-once recovered message missing")
    quota_usage(imap)
    print("PASS: native forced retry of exact owned queue ID reached local delivery + Completed; recovered message exactly once, original preserved, quota respected")


def quota_outcome(code, response, recipient, owned_queue):
    # Never equate SMTP acceptance, absence from inbox or deferred queue with
    # a final failure. Inspect the exact locally accepted synthetic queue ID.
    quota = re.compile(rb"quota|mailbox (?:is )?full|would exceed", re.I)
    if 500 <= code < 600:
        return "permanent-quota-reject" if quota.search(response) else "unrelated-reject"
    if code != 250:
        return "non-final-smtp-response"
    match = re.search(rb"\bid=([A-Za-z0-9]{6}-[A-Za-z0-9]{6,16}-[A-Za-z0-9]{2,8})\b", response)
    require(match is not None, "Accepted SMTP message did not identify exact synthetic queue ID")
    queue_id = match.group(1).decode()
    owned_queue.append(queue_id)
    log = Path("/var/log/exim4/mainlog")
    deadline = time.monotonic() + 30
    seen_defer = False
    while time.monotonic() < deadline:
        lines = [line for line in log.read_bytes().splitlines()
                 if queue_id.encode() in line.split() and recipient.encode() in line]
        permanent = any(b" ** " in line and quota.search(line) for line in lines)
        seen_defer = seen_defer or any(b" == " in line and quota.search(line) for line in lines)
        queued = queue_id in run("exim", "-bp").stdout.split()
        if permanent and not queued:
            return "permanent-quota-failure"
        if seen_defer and queued:
            return "quota-deferred-not-final"
        time.sleep(0.5)
    return "quota-outcome-unproven"


def read_generated_cache(path, uid):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == uid
            and path.resolve(strict=True) == path and info.st_size <= 65536,
            "Refusing non-generated or non-owned synthetic quota cache")
    raw = path.read_bytes()
    lines = raw.decode("ascii").splitlines()
    require(lines and re.fullmatch(r"\d+S(?:,\d+C)?", lines[0]) is not None,
            "Synthetic cache missing Maildir++ limit header")
    rows = [re.fullmatch(r"\s*(-?\d+)\s+(-?\d+)\s*", line) for line in lines[1:]]
    require(rows and all(rows), "Synthetic cache has unexpected nonnumeric accounting rows")
    return raw, info, sum(int(row.group(1)) for row in rows)


def inject_synthetic_legacy_cache(path, uid, raw, info):
    # Simulate a pre-upgrade generated accounting file, not actual messages.
    # This is confined to the newly created synthetic migration mailbox.
    read_generated_cache(path, uid)
    temp = path.with_name(".bapx-migration-" + uuid4().hex)
    fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "wb") as output:
            os.fchown(output.fileno(), uid, info.st_gid)
            os.fchmod(output.fileno(), stat.S_IMODE(info.st_mode))
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def migration_recovery(mail_user, domain, sender, sender_pw, tls, owned_queue, monitor):
    monitor.set_stage("migration-mailbox-create")
    monitor.check()
    address = f"migration@{domain}"
    password = "BapxFixture-" + secrets.token_hex(16)
    cli("v-add-mail-account", mail_user, domain, "migration", password, "1")
    route(sender)
    route(address)
    maildir, uid = owned_maildir(mail_user, domain, "migration")
    cache = maildir / "maildirsize"
    context, expected = tls
    def connect():
        connection = imaplib.IMAP4_SSL(LOOPBACK, 993, ssl_context=context, timeout=10)
        pin(connection.sock, expected)
        require(connection.login(address, password)[0] == "OK", "Migration IMAP auth failed")
        require(connection.select("INBOX")[0] == "OK", "Migration IMAP select failed")
        return connection

    initial_id, initial = message(sender, address, "synthetic migration original")
    filler_id, filler = message(sender, address, ("f" * 70 + "\n") * 10000)
    require(smtp_send(sender, sender_pw, address, initial, tls)[0] == 250, "Migration original rejected")
    require(smtp_send(sender, sender_pw, address, filler, tls)[0] == 250, "Migration filler rejected")
    with connect() as imap:
        monitor.set_stage("migration-fill-and-defer")
        delivered(imap, initial_id, monitor)
        delivered(imap, filler_id, monitor)
        metrics = quota_metrics(imap, maildir, "migration-filled")
        require(600 <= metrics["imap_used_kib"] <= 900, "Migration mailbox filler insufficient")
        legacy, info, legacy_used = read_generated_cache(cache, uid)
        deferred_id, deferred = message(sender, address, ("r" * 70 + "\n") * 6000)
        code, response = smtp_send(sender, sender_pw, address, deferred, tls)
        outcome = quota_outcome(code, response, address, owned_queue)
        require(outcome == "quota-deferred-not-final", "Migration fixture expected quota defer")
        qid = owned_queue[-1]
        queue_owned(qid, sender, address)
        native_queue_evidence(qid, address, "migration-initial-defer")
        require(not search(imap, deferred_id) and len(search(imap, initial_id)) == 1,
                "Migration queue overflow or original lost")
        status, flags = imap.search(None, "DELETED")
        require(status == "OK" and not flags[0].split(), "Unexpected deleted rows in migration fixture")
        filler_rows = search(imap, filler_id)
        require(len(filler_rows) == 1, "Migration filler lookup not unique")
        require(imap.store(filler_rows[0], "+FLAGS.SILENT", r"\Deleted")[0] == "OK",
                "Migration filler flag failed")
        require(imap.expunge()[0] == "OK", "Migration filler expunge failed")
        require(not search(imap, filler_id) and len(search(imap, initial_id)) == 1,
                "Migration expunge corrupted original")
        after = quota_metrics(imap, maildir, "migration-after-expunge")
        require(legacy_used - after["actual_message_bytes"] > 256 * 1024,
                "Migration fixture cannot reproduce stale previous accounting")

    # Close the selected mailbox first, then write the old numeric cache into
    # this synthetic account only. No clock change or real mailbox migration.
    monitor.set_stage("migration-stale-cache-recalc")
    monitor.check()
    inject_synthetic_legacy_cache(cache, uid, legacy, info)
    _, _, injected = read_generated_cache(cache, uid)
    require(injected == legacy_used, "Synthetic stale cache was not reproduced")
    print("MIGRATION FIXTURE: stale generated Maildir++ bytes restored to synthetic mailbox only", flush=True)
    run("doveadm", "quota", "recalc", "-u", address)
    _, _, rebuilt = read_generated_cache(cache, uid)
    require(abs(rebuilt - after["actual_message_bytes"]) < 32768,
            "Targeted native maildir quota recalc did not repair synthetic stale cache")
    queue_owned(qid, sender, address)
    route(sender)
    route(address)
    monitor.set_stage("migration-forced-retry")
    monitor.check()
    run("exim", "-M", qid)
    native_queue_evidence(qid, address, "migration-after-recalc-retry")
    with connect() as imap:
        delivered(imap, deferred_id, monitor)
        verify_completed(qid, address)
        require(len(search(imap, deferred_id)) == 1 and len(search(imap, initial_id)) == 1,
                "Migration exact-ID recovery or original preservation failed")
        quota_usage(imap)
        final = quota_metrics(imap, maildir, "migration-after-recovery")
        require(final["maildir_cache_bytes"] is not None and not stale_cache(final),
                "Migration cache diverged again")
    print("PASS: synthetic pre-upgrade stale cache recalculated natively; same deferred queue ID delivered/Completed exactly once and original retained", flush=True)


def cleanup_queue(ids):
    for queue_id in ids:
        if queue_id in run("exim", "-bp").stdout.split():
            # Only the ID returned by the single authenticated, local synthetic
            # message is removed, never a queue sweep. Defer remains a failure.
            run("exim", "-Mrm", queue_id)
            require(queue_id not in run("exim", "-bp").stdout.split(),
                    "Synthetic queued message cleanup failed")


def main():
    native.verify_fixture_runtime()
    for relative in ("bin/v-add-mail-account", "bin/v-add-mail-domain",
                     "bin/v-add-web-domain", "bin/v-add-web-domain-ssl"):
        require((native.SOURCE / relative).read_bytes() == (HESTIA / relative).read_bytes(),
                f"Installed fixture source mismatch: {relative}")
    tag = uuid4().hex[:8]
    web_user, mail_user = f"bmxweb{tag}", f"bmxmail{tag}"
    site, mail_domain = f"bapx-web-{tag}.test", f"bapx-mail-{tag}.test"
    sender, recipient = f"sender@{mail_domain}", f"support@{mail_domain}"
    sender_pw, recipient_pw = ("BapxFixture-" + secrets.token_hex(16) for _ in range(2))
    for user in (web_user, mail_user):
        require(not (HESTIA / "data/users" / user).exists()
                and run("getent", "passwd", user, success=False).returncode == 2,
                "Synthetic user collision")
    owned, owned_queue = [], []
    monitor = None
    with tempfile.TemporaryDirectory(prefix="bapx-site-health-") as directory:
        directory = Path(directory)
        try:
            cli("v-add-user", web_user, "BapxFixture-" + secrets.token_hex(16),
                "ci@example.invalid", "default", "bapX synthetic HTTPS health")
            owned.append(web_user)
            cli("v-add-web-domain", web_user, site, "", "yes", "none")
            require(cli("v-list-dns-domain", web_user, site, "json", success=False).returncode == 3,
                    "Synthetic site unexpectedly has a DNS zone")
            row = json.loads(cli("v-list-web-domain", web_user, site, "json").stdout)[site]
            registered = json.loads(cli("v-list-sys-ips", "json").stdout)
            local = json.loads(run("ip", "-j", "address", "show").stdout)
            address, interface = local_site_address(row["IP"], registered, local)
            print("Verified unique Hestia registered bind/NAT mapping to current local interface")
            crt, key = directory / f"{site}.crt", directory / f"{site}.key"
            ca, ca_key = directory / f"{site}.ca", directory / "fixture-ca.key"
            csr, extensions = directory / "leaf.csr", directory / "leaf.ext"
            run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-sha256", "-days", "1", "-subj", "/CN=bapX synthetic site CA",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-addext", "subjectKeyIdentifier=hash",
                "-out", str(ca), "-keyout", str(ca_key))
            run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-sha256",
                "-subj", f"/CN={site}", "-keyout", str(key), "-out", str(csr))
            extensions.write_text(
                "basicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=serverAuth\n"
                "subjectKeyIdentifier=hash\n"
                "authorityKeyIdentifier=keyid,issuer\n"
                f"subjectAltName=DNS:{site}\n")
            run("openssl", "x509", "-req", "-sha256", "-days", "1",
                "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca_key),
                "-CAcreateserial", "-extfile", str(extensions), "-out", str(crt))
            run("openssl", "verify", "-CAfile", str(ca), "-verify_hostname", site, str(crt))
            cli("v-add-web-domain-ssl", web_user, site, str(directory), "same", "yes")
            path = f"/bapx-health-{tag}.txt"
            marker = f"bapX disposable independent HTTPS {tag}\n".encode()
            root = Path("/home") / web_user / "web" / site / "public_html"
            require(root.is_dir() and not (root / path[1:]).exists(), "Fixture file collision")
            (root / path[1:]).write_bytes(marker)
            (root / path[1:]).chmod(0o644)
            cert = pin_context(crt, ca)
            monitor = HealthMonitor(lambda: site_health(site, address, interface, cert, path, marker))
            monitor.start()

            monitor.set_stage("mail-user-create")
            monitor.check()
            cli("v-add-user", mail_user, "BapxFixture-" + secrets.token_hex(16),
                "ci@example.invalid", "default", "bapX synthetic quota fixture")
            owned.append(mail_user)
            monitor.set_stage("mail-domain-create")
            monitor.check()
            cli("v-add-mail-domain", mail_user, mail_domain, "no", "no", "no", "2048", "no")
            monitor.set_stage("mail-account-create")
            monitor.check()
            cli("v-add-mail-account", mail_user, mail_domain, "sender", sender_pw, "8")
            cli("v-add-mail-account", mail_user, mail_domain, "support", recipient_pw, "1")
            require(cli("v-list-dns-domain", mail_user, mail_domain, "json", success=False).returncode == 3,
                    "Synthetic mail unexpectedly created a DNS zone")
            quota = json.loads(cli("v-list-mail-account", mail_user, mail_domain, "support", "json").stdout)
            require(quota["support"]["QUOTA"] == "1", "Mailbox quota is not positive")
            for addr in (sender, recipient):
                route(addr)
            configured_retry = run("exim", "-brt", recipient, "quota").stdout
            require(all(value in configured_retry.replace(" ", "") for value in
                        ("F,2h,15m", "G,16h,1h,1.5", "F,4d,6h")),
                    "Native quota retry policy differs from pinned stock four-day cutoff")
            print("Verified native stock quota retry rule has four-day cutoff (no elapsed-time bounce claim)")
            version_and_driver()
            maildir, uid = owned_maildir(mail_user, mail_domain)
            monitor.set_stage("baseline-smtp")
            monitor.check()
            mail_tls = pin_context(HESTIA / "ssl/certificate.crt")
            first_id, first = message(sender, recipient, "below quota initial")
            require(smtp_send(sender, sender_pw, recipient, first, mail_tls)[0] == 250,
                    "Initial SMTP not accepted")
            context, expected = mail_tls
            with imaplib.IMAP4_SSL(LOOPBACK, 993, ssl_context=context, timeout=10) as imap:
                pin(imap.sock, expected)
                require(imap.login(recipient, recipient_pw)[0] == "OK", "IMAP auth failed")
                require(imap.select("INBOX")[0] == "OK", "IMAP select failed")
                delivered(imap, first_id, monitor)
                quota_usage(imap)
                recover_deferred(imap, sender, sender_pw, recipient, recipient_pw, mail_tls,
                                 first_id, owned_queue, maildir, uid, monitor)
                monitor.set_stage("oversized-smtp-observation")
                monitor.check()
                oversized_id, oversized = message(sender, recipient, ("x" * 70 + "\n") * 30000)
                code, response = smtp_send(sender, sender_pw, recipient, oversized, mail_tls)
                outcome = quota_outcome(code, response, recipient, owned_queue)
                print(f"Observed SMTP over-quota native disposition: {outcome}")
                imap.noop()
                require(not search(imap, oversized_id), "Oversize SMTP message was delivered")
                require(len(search(imap, first_id)) == 1, "Initial mailbox message lost")
                quota_usage(imap)
                require(outcome in ("permanent-quota-reject", "permanent-quota-failure", "quota-deferred-not-final"),
                        f"Unexpected oversized native disposition: {outcome}")
                if outcome == "quota-deferred-not-final":
                    queue_owned(owned_queue[-1], sender, recipient)
                    print("PENDING FINAL-BOUNCE/SLA: oversized >total quota accepted into native deferred queue; not delivered, final bounce not observed")
                    print("Synthetic queue cleanup is test disposal, not final native disposition")
                else:
                    print(f"Observed final native oversized quota outcome: {outcome}")
                cleanup_queue(owned_queue)
                recovery_id, recovery = message(sender, recipient, "below quota recovery")
                require(smtp_send(sender, sender_pw, recipient, recovery, mail_tls)[0] == 250,
                        "Recovery SMTP not accepted")
                delivered(imap, recovery_id, monitor)
                require(len(search(imap, first_id)) == 1 and not search(imap, oversized_id),
                        "Initial or oversize mailbox state changed")
                print("PASS: original message preserved and subsequent small SMTP message delivered")
                quota_usage(imap)
                print("PASS: stock quota storage enforcement and recoverable deferred queue behavior; immediate rejection/final bounce is a separate policy test")
                migration_recovery(mail_user, mail_domain, sender, sender_pw, mail_tls, owned_queue, monitor)
                imap.noop()
                require(len(search(imap, first_id)) == 1 and len(search(imap, recovery_id)) == 1,
                        "Migration fixture affected unrelated support mailbox")
                print("PASS: fresh and simulated stale-cache migration mailbox isolation", flush=True)

        finally:
            try:
                if monitor is not None:
                    monitor.set_stage("cleanup-synthetic-queue")
                cleanup_queue(owned_queue)
                if mail_user in owned:
                    if monitor is not None:
                        monitor.set_stage("cleanup-mail-user")
                    cli("v-delete-user", mail_user, "no")
                    owned.remove(mail_user)
                if monitor is not None and monitor.started:
                    monitor.set_stage("post-mail-cleanup")
                    monitor.finish()
            finally:
                if monitor is not None:
                    monitor.stop.set()
                for user in reversed(owned):
                    cli("v-delete-user", user, "no")


if __name__ == "__main__":
    main()
