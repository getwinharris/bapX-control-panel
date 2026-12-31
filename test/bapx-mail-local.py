"""Disposable Hestia CI: actual local SMTP -> IMAP delivery and quota isolation."""
import imaplib
import json
import os
from pathlib import Path
import re
import secrets
import smtplib
import socket
import ssl
import subprocess
import time
from email.message import EmailMessage
from uuid import uuid4

HESTIA = Path("/usr/local/hestia")
LOOPBACK = "127.0.0.1"


def run(*argv, successful=True):
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=60)
    except (subprocess.TimeoutExpired, OSError) as error:
        # TimeoutExpired includes the entire argv (including passwords).
        raise RuntimeError(f"{Path(argv[0]).name} failed ({type(error).__name__})") from None
    # Never print command arguments or output: mailbox passwords are arguments
    # of the panel CLI, and error messages can include input.
    if successful and result.returncode:
        raise RuntimeError(f"{Path(argv[0]).name} failed ({result.returncode})")
    return result


def cli(command, *args, **kwargs):
    return run(str(HESTIA / "bin" / command), *args, **kwargs)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def dummy_password():
    return "BapxFixture-" + secrets.token_hex(16)


def service_id(name):
    run("systemctl", "is-active", "--quiet", name)
    value = run("systemctl", "show", "-p", "InvocationID", "--value", name).stdout.strip()
    require(bool(value), f"{name}: no active service invocation")
    return value


def preflight_local_route(address):
    response = run("exim", "-bt", address)
    require(
        re.search(r"\brouter\s*=\s*localuser\b", response.stdout)
        and re.search(r"\btransport\s*=\s*local_delivery\b", response.stdout)
        and "remote_smtp" not in response.stdout,
        "Refusing SMTP: synthetic mailbox does not route strictly to local delivery",
    )


def pin_tls(sock, expected):
    # The installed Hestia CI certificate is self-signed. Pin the exact
    # certificate before sending any credentials; this is not public PKI QA.
    require(
        sock.getpeercert(binary_form=True) == expected,
        "Loopback TLS certificate does not match the disposable installation",
    )


def select_inbox(connection):
    status, _ = connection.select("INBOX")
    require(status == "OK", "IMAP mailbox select failed")


def search(connection, message_id):
    status, data = connection.search(None, "HEADER", "Message-ID", f'"{message_id}"')
    require(status == "OK", "IMAP search failed")
    return data[0].split()


def flatten(response):
    if isinstance(response, bytes):
        return response
    if isinstance(response, (list, tuple)):
        return b" ".join(flatten(value) for value in response)
    return b""


def verify_mailbox(identity, password, context, expected_cert, message_id, body):
    with imaplib.IMAP4_SSL(LOOPBACK, 993, ssl_context=context, timeout=10) as imap:
        pin_tls(imap.sock, expected_cert)
        require(imap.login(identity, password)[0] == "OK", "IMAP auth failed")
        select_inbox(imap)
        deadline = time.monotonic() + 20
        while True:
            imap.noop()
            messages = search(imap, message_id)
            if messages:
                break
            require(time.monotonic() < deadline, "Local SMTP delivery not received")
            time.sleep(0.5)
        require(len(messages) == 1, "Expected exactly one delivered message")
        status, content = imap.fetch(messages[0], "(RFC822)")
        require(status == "OK" and body.encode() in flatten(content), "Mail content mismatch")

        status, quotas = imap.getquotaroot("INBOX")
        limit = re.search(rb"\bSTORAGE\s+\d+\s+(\d+)", flatten(quotas), re.I)
        require(status == "OK" and limit and int(limit.group(1)) == 1024,
                "Effective IMAP quota must be 1 MiB, not unlimited")
        oversize_id = f"<{uuid4().hex}@bapx-mail.test>"
        payload = (f"Message-ID: {oversize_id}\r\nSubject: local quota test\r\n\r\n".encode()
                   + (b"x" * 70 + b"\r\n") * 30000)
        status, data = imap.append("INBOX", None, None, payload)
        require(status == "NO" and b"quota" in flatten(data).lower(),
                "Oversize IMAP APPEND was not rejected for quota")
        require(not search(imap, oversize_id), "Over-quota message was retained")
        require(len(search(imap, message_id)) == 1, "Under-quota message was lost")
    print("PASS: authenticated local SMTP delivery, exact IMAP message, 1 MiB quota and over-quota rejection")


def main():
    require(
        os.environ.get("BAPX_DISPOSABLE_MAIL_TEST") == "1"
        and Path("/.dockerenv").is_file()
        and os.geteuid() == 0
        and socket.gethostname() in {"hestia-dev.local", "hestia.local.test"},
        "Refusing to run outside the opt-in disposable Hestia CI container",
    )
    # Unique throwaway users and domains ensure no existing data is touched.
    suffix = uuid4().hex[:8]
    user_a, user_b = f"bmx{suffix}a", f"bmx{suffix}b"
    domain_a, domain_b = f"bapx-mail-{suffix}-a.test", f"bapx-mail-{suffix}-b.test"
    sender = f"sender@{domain_a}"
    recipient = f"support@{domain_a}"
    other = f"support@{domain_b}"
    sender_pw, recipient_pw, other_pw = (dummy_password() for _ in range(3))
    tenants = [(user_a, domain_a), (user_b, domain_b)]
    owned = []

    run("systemctl", "is-active", "--quiet", "exim4")
    run("systemctl", "is-active", "--quiet", "dovecot")
    for user, domain in tenants:
        require(not (HESTIA / "data" / "users" / user).exists(), "Fixture user collision")
        require(run("getent", "passwd", user, successful=False).returncode == 2,
                "Fixture system user collision")
        require(not os.path.lexists(f"/etc/exim4/domains/{domain}"), "Fixture domain collision")

    pem = (HESTIA / "ssl" / "certificate.crt").read_text()
    match = re.search(r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----", pem)
    require(match is not None, "No local fixture TLS certificate")
    expected_cert = ssl.PEM_cert_to_DER_cert(match.group())
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    try:
        for user, _ in tenants:
            cli("v-add-user", user, dummy_password(), "ci@example.invalid", "default", "bapX disposable fixture")
            owned.append(user)
        services = ["nginx"]
        if run("systemctl", "is-active", "--quiet", "apache2", successful=False).returncode == 0:
            services.append("apache2")
        initial = {service: service_id(service) for service in services}
        for user, domain in tenants:
            require(cli("v-list-dns-domain", user, domain, "json", successful=False).returncode == 3,
                    "Synthetic DNS zone unexpectedly present")
            cli("v-add-mail-domain", user, domain, "no", "no", "no", "2048", "no")
        cli("v-add-mail-account", user_a, domain_a, "sender", sender_pw, "8")
        cli("v-add-mail-account", user_a, domain_a, "support", recipient_pw, "1")
        cli("v-add-mail-account", user_b, domain_b, "support", other_pw, "1")
        for user, domain in tenants:
            account = json.loads(cli("v-list-mail-account", user, domain, "support", "json").stdout)
            require(account["support"]["QUOTA"] == "1", "Panel support quota not positive")
        require(cli("v-list-mail-account", user_b, domain_a, "support", "json",
                    successful=False).returncode == 3,
                "Cross-tenant panel access was not rejected")
        # Fail before sending if any fixture address could leave this machine.
        for address in (sender, recipient, other):
            preflight_local_route(address)

        message = EmailMessage()
        message_id = f"<{uuid4().hex}@{domain_a}>"
        body = f"bapX disposable local delivery {uuid4().hex}"
        message["From"], message["To"] = sender, recipient
        message["Message-ID"], message["Subject"] = message_id, "Local fixture only"
        message.set_content(body)
        with smtplib.SMTP_SSL(LOOPBACK, 465, local_hostname="localhost",
                              context=context, timeout=10) as smtp:
            pin_tls(smtp.sock, expected_cert)
            require(smtp.login(sender, sender_pw)[0] == 235, "SMTP authentication failed")
            require(not smtp.send_message(message, from_addr=sender, to_addrs=[recipient]),
                    "SMTP did not accept the single synthetic local recipient")
        verify_mailbox(recipient, recipient_pw, context, expected_cert, message_id, body)
        with imaplib.IMAP4_SSL(LOOPBACK, 993, ssl_context=context, timeout=10) as imap:
            pin_tls(imap.sock, expected_cert)
            require(imap.login(other, other_pw)[0] == "OK", "Other tenant's IMAP auth failed")
            select_inbox(imap)
            require(not search(imap, message_id), "Cross-tenant mail leaked")
        for user, domain in tenants:
            require(cli("v-list-dns-domain", user, domain, "json", successful=False).returncode == 3,
                    "Mail provisioning created a DNS zone")
        require(initial == {service: service_id(service) for service in services},
                "Mail provisioning restarted an unrelated web service")
        print("PASS: tenant-isolated mailboxes, cross-tenant panel denial, no DNS zone and no web service restart")
    finally:
        # Hestia deletion may restart services. Only the disposable CI container
        # is affected; assert provisioning isolation before this cleanup.
        for user in reversed(owned):
            cli("v-delete-user", user, "no")


if __name__ == "__main__":
    main()
