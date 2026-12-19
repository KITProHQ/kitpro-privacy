"""Hardened mailbox provider catalog, SSRF/DNS-rebinding-resistant SMTP/IMAP transport, and diagnostics."""

from __future__ import annotations

import imaplib
import os
import smtplib
import socket
import ssl
from contextlib import contextmanager
from email.message import EmailMessage

from . import crypto, discovery

PROVIDER_CATALOG: list[dict] = [
    {
        "id": "gmail",
        "name": "Gmail (Personal)",
        "support": "supported",
        "auth_method": "app_password",
        "smtp_host": "smtp.gmail.com",
        "smtp_port": 587,
        "smtp_security": "starttls",
        "imap_host": "imap.gmail.com",
        "imap_port": 993,
        "imap_security": "ssl",
        "username_hint": "Full Gmail address (e.g., name@gmail.com)",
        "notes": (
            "Requires 2-Step Verification and a 16-character Google App Password "
            "(named KITPro Privacy). Never use your main Google account password."
        ),
        "steps": [
            "Turn on 2-Step Verification in your Google Account Security settings (App Passwords are unavailable without it).",
            "Open Google App Passwords, enter 'KITPro Privacy' as the app name, and click Create.",
            "Copy the 16-character App Password (spaces are ignored) and paste it here instead of your regular Google password.",
            "Verify the server settings: SMTP smtp.gmail.com (port 587, STARTTLS) and IMAP imap.gmail.com (port 993, SSL/TLS).",
            "Click Save mailbox to encrypt and store the credentials locally, then run Test SMTP connection and Test IMAP connection (neither sends email).",
            "Optionally check the self-test box to send one clearly labeled test email to your own address, then acknowledge email safety limits in Mail Delivery Safety before enabling.",
        ],
        "links": [
            {
                "label": "Google 2-Step Verification",
                "url": "https://myaccount.google.com/signinoptions/two-step-verification",
            },
            {
                "label": "Google App Passwords",
                "url": "https://myaccount.google.com/apppasswords",
            },
            {
                "label": "Google App Passwords Guide",
                "url": "https://support.google.com/mail/answer/185833",
            },
            {
                "label": "Gmail Sending Limits",
                "url": "https://support.google.com/mail/answer/22839",
            },
        ],
        "safety_note": (
            "Consider using a dedicated privacy Gmail address. Google enforces rolling 24-hour sending limits; "
            "if Gmail rejects or throttles a message, delivery suspends automatically and .eml export remains available."
        ),
        "docs_url": "https://support.google.com/mail/answer/185833",
    },
    {
        "id": "google_workspace",
        "name": "Google Workspace",
        "support": "supported",
        "auth_method": "app_password",
        "smtp_host": "smtp.gmail.com",
        "smtp_port": 587,
        "smtp_security": "starttls",
        "imap_host": "imap.gmail.com",
        "imap_port": 993,
        "imap_security": "ssl",
        "username_hint": "Full Workspace email address",
        "notes": (
            "Requires 2-Step Verification and a Google App Password if permitted by "
            "your Workspace administrator."
        ),
        "steps": [
            "Confirm with your Workspace administrator that 2-Step Verification and App Passwords are allowed.",
            "Enable 2-Step Verification on your Workspace account, then create an App Password named 'KITPro Privacy'.",
            "Enter your full Workspace email as username and the 16-character App Password here.",
            "Save mailbox credentials first, then run Test SMTP connection and Test IMAP connection before enabling delivery.",
        ],
        "links": [
            {
                "label": "Google Workspace SMTP Guide",
                "url": "https://support.google.com/a/answer/176600",
            },
            {
                "label": "Google App Passwords Guide",
                "url": "https://support.google.com/mail/answer/185833",
            },
        ],
        "safety_note": (
            "Workspace accounts are subject to organizational policies and Google Workspace sending limits."
        ),
        "docs_url": "https://support.google.com/a/answer/176600",
    },
    {
        "id": "outlook",
        "name": "Outlook.com (Personal)",
        "support": "oauth_required",
        "auth_method": "oauth2",
        "smtp_host": "smtp-mail.outlook.com",
        "smtp_port": 587,
        "smtp_security": "starttls",
        "imap_host": "outlook.office365.com",
        "imap_port": 993,
        "imap_security": "ssl",
        "username_hint": "OAuth 2.0 required",
        "notes": (
            "Microsoft retired Basic Authentication (passwords and app passwords) for "
            "Outlook.com IMAP/SMTP in favor of OAuth 2.0 (SASL XOAUTH2). Direct password "
            "login is not supported; use .eml export or another supported provider."
        ),
        "steps": [
            "Outlook.com no longer permits password or App Password authentication for SMTP/IMAP.",
            "Use KITPro Privacy's .eml draft export on Removal Requests to open and send drafts in your Outlook client manually, or configure a dedicated Gmail/Yahoo/iCloud/Proton Bridge mailbox.",
        ],
        "links": [
            {
                "label": "Microsoft Modern Auth / XOAUTH2",
                "url": "https://learn.microsoft.com/en-us/exchange/client-developer/legacy-protocols/how-to-authenticate-an-imap-pop-smtp-application-by-using-oauth",
            },
        ],
        "safety_note": "Manual .eml export works without storing any Outlook credentials.",
        "docs_url": "https://learn.microsoft.com/en-us/exchange/client-developer/legacy-protocols/how-to-authenticate-an-imap-pop-smtp-application-by-using-oauth",
    },
    {
        "id": "microsoft_365",
        "name": "Microsoft 365 / Exchange Online",
        "support": "oauth_required",
        "auth_method": "oauth2",
        "smtp_host": "smtp.office365.com",
        "smtp_port": 587,
        "smtp_security": "starttls",
        "imap_host": "outlook.office365.com",
        "imap_port": 993,
        "imap_security": "ssl",
        "username_hint": "OAuth 2.0 / Entra ID registration required",
        "notes": (
            "Microsoft 365 retired Basic Authentication for IMAP and SMTP AUTH. OAuth 2.0 "
            "Entra ID app registration is required; password authentication is unsupported. "
            "Use .eml export or a supported privacy mailbox."
        ),
        "steps": [
            "Exchange Online blocks Basic Authentication for IMAP/SMTP.",
            "Export .eml drafts from Removal Requests to send through your Microsoft 365 mail client, or use a supported privacy mailbox.",
        ],
        "links": [
            {
                "label": "Exchange Online Basic Auth Deprecation",
                "url": "https://learn.microsoft.com/en-us/office365/enterprise/deprecation-of-basic-authentication-in-exchange-online",
            },
        ],
        "safety_note": "Manual .eml export requires no Exchange credentials.",
        "docs_url": "https://learn.microsoft.com/en-us/office365/enterprise/deprecation-of-basic-authentication-in-exchange-online",
    },
    {
        "id": "yahoo",
        "name": "Yahoo Mail",
        "support": "supported",
        "auth_method": "app_password",
        "smtp_host": "smtp.mail.yahoo.com",
        "smtp_port": 465,
        "smtp_security": "ssl",
        "imap_host": "imap.mail.yahoo.com",
        "imap_port": 993,
        "imap_security": "ssl",
        "username_hint": "Full Yahoo email address",
        "notes": (
            "Requires a Yahoo App Password generated in Yahoo Account Security. "
            "Standard account passwords are rejected."
        ),
        "steps": [
            "Open Yahoo Account Security and generate a third-party App Password labeled 'KITPro Privacy'.",
            "Enter your full Yahoo email address and the generated App Password (not your Yahoo login password).",
            "Verify SMTP smtp.mail.yahoo.com (port 465, SSL/TLS) and IMAP imap.mail.yahoo.com (port 993, SSL/TLS).",
            "Save credentials, then run Test SMTP connection and Test IMAP connection before enabling delivery.",
        ],
        "links": [
            {
                "label": "Yahoo App Passwords Help",
                "url": "https://help.yahoo.com/kb/SLN15241.html",
            },
        ],
        "safety_note": "Yahoo enforces anti-spam rate limits; review each request individually.",
        "docs_url": "https://help.yahoo.com/kb/SLN15241.html",
    },
    {
        "id": "icloud",
        "name": "iCloud Mail",
        "support": "supported",
        "auth_method": "app_password",
        "smtp_host": "smtp.mail.me.com",
        "smtp_port": 587,
        "smtp_security": "starttls",
        "imap_host": "imap.mail.me.com",
        "imap_port": 993,
        "imap_security": "ssl",
        "username_hint": "Full @icloud.com address for SMTP (prefix or full email for IMAP)",
        "notes": (
            "Requires Two-Factor Authentication and an Apple App-Specific Password "
            "generated at account.apple.com."
        ),
        "steps": [
            "Ensure Two-Factor Authentication is enabled on your Apple Account.",
            "Sign in to account.apple.com -> App-Specific Passwords, generate a password labeled 'KITPro Privacy', and paste it here.",
            "Verify SMTP smtp.mail.me.com (port 587, STARTTLS) and IMAP imap.mail.me.com (port 993, SSL/TLS).",
            "Save credentials, then run Test SMTP connection and Test IMAP connection before enabling delivery.",
        ],
        "links": [
            {
                "label": "Apple App-Specific Passwords",
                "url": "https://support.apple.com/en-us/102525",
            },
            {
                "label": "Apple Account Portal",
                "url": "https://account.apple.com",
            },
        ],
        "safety_note": "iCloud Mail enforces daily message and recipient caps.",
        "docs_url": "https://support.apple.com/en-us/102525",
    },
    {
        "id": "proton_bridge",
        "name": "Proton Mail Bridge (Local)",
        "support": "local_bridge",
        "auth_method": "bridge_password",
        "smtp_host": "127.0.0.1",
        "smtp_port": 1025,
        "smtp_security": "starttls",
        "imap_host": "127.0.0.1",
        "imap_port": 1143,
        "imap_security": "starttls",
        "username_hint": "Bridge-generated username and password",
        "notes": (
            "Requires a paid Proton plan running Proton Mail Bridge locally on the host "
            "and explicit server-side KITPRO_ALLOW_LOCAL_MAIL_HOSTS=127.0.0.1 opt-in."
        ),
        "steps": [
            "Install and sign in to Proton Mail Bridge on the same host (or allowlisted local bridge host).",
            "Set KITPRO_ALLOW_LOCAL_MAIL_HOSTS=127.0.0.1 (and KITPRO_MAIL_CA_FILE if using Bridge's self-signed cert) in your server environment.",
            "Copy the Bridge-generated SMTP/IMAP username and Bridge password (not your Proton web password).",
            "Save credentials, then run Test SMTP connection and Test IMAP connection.",
        ],
        "links": [
            {
                "label": "Proton Mail Bridge Setup",
                "url": "https://proton.me/support/protonmail-bridge-clients-other",
            },
        ],
        "safety_note": "Proton enforces strict anti-abuse limits even through Bridge.",
        "docs_url": "https://proton.me/support/protonmail-bridge-clients-other",
    },
    {
        "id": "custom",
        "name": "Custom SMTP / IMAP Server",
        "support": "supported",
        "auth_method": "password",
        "smtp_host": "",
        "smtp_port": 587,
        "smtp_security": "starttls",
        "imap_host": "",
        "imap_port": 993,
        "imap_security": "ssl",
        "username_hint": "Server username or email address",
        "notes": (
            "Connect to any TLS-enabled SMTP/IMAP server. Private or loopback hosts "
            "require explicit server-side KITPRO_ALLOW_LOCAL_MAIL_HOSTS opt-in."
        ),
        "steps": [
            "Obtain your provider's TLS SMTP host/port (587 STARTTLS or 465 SSL) and IMAP host/port (993 SSL or 143 STARTTLS).",
            "If connecting to a self-hosted LAN/loopback server, add its hostname/IP to KITPRO_ALLOW_LOCAL_MAIL_HOSTS on the server.",
            "Save credentials, then run Test SMTP connection and Test IMAP connection before enabling delivery.",
        ],
        "links": [],
        "safety_note": "Plaintext SMTP/IMAP without TLS is refused by KITPro Privacy.",
        "docs_url": "",
    },
]

PROVIDERS_BY_ID = {p["id"]: p for p in PROVIDER_CATALOG}


def allowed_local_mail_hosts() -> set[str]:
    raw = os.getenv("KITPRO_ALLOW_LOCAL_MAIL_HOSTS", "")
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


def validate_mail_host(host: str, port: int) -> tuple[str, str, int]:
    """Validate mail hostname, resolve DNS, and enforce SSRF protection."""
    clean = host.strip().lower().rstrip(".")
    if not clean:
        raise ValueError("Mail server hostname is required")
    if (
        any(ord(ch) <= 32 for ch in clean)
        or "://" in clean
        or "/" in clean
        or "@" in clean
    ):
        raise ValueError("Mail server hostname must be a plain host or IP")
    if not (1 <= port <= 65535):
        raise ValueError("Port must be between 1 and 65535")

    allow_local = allowed_local_mail_hosts()
    try:
        infos = socket.getaddrinfo(clean, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError("Mail server hostname could not be resolved") from exc
    if not infos:
        raise ValueError("Mail server hostname resolved to no addresses")

    if clean in allow_local:
        ipv4 = [info[4][0].split("%")[0] for info in infos if info[0] == socket.AF_INET]
        return clean, (ipv4[0] if ipv4 else infos[0][4][0].split("%")[0]), port

    pinned_ip = ""
    for info in infos:
        ip_str = info[4][0].split("%")[0]
        if discovery._is_restricted_ip(ip_str):
            raise ValueError(
                "Mail server resolves to a restricted/private IP; set KITPRO_ALLOW_LOCAL_MAIL_HOSTS on the server to allow self-hosted mail servers"
            )
        if info[0] == socket.AF_INET or not pinned_ip:
            pinned_ip = (
                pinned_ip if (pinned_ip and info[0] != socket.AF_INET) else ip_str
            )
    return clean, pinned_ip, port


class _PinnedSMTP(smtplib.SMTP):
    def __init__(self, orig_host: str, pinned_ip: str, port: int, timeout: float = 15):
        self._orig_host = orig_host
        self._pinned_ip = pinned_ip
        super().__init__(host=orig_host, port=port, timeout=timeout)

    def _get_socket(self, host, port, timeout):
        return socket.create_connection((self._pinned_ip, port), timeout)


class _PinnedSMTPSSL(smtplib.SMTP_SSL):
    def __init__(
        self,
        orig_host: str,
        pinned_ip: str,
        port: int,
        context: ssl.SSLContext,
        timeout: float = 15,
    ):
        self._orig_host = orig_host
        self._pinned_ip = pinned_ip
        super().__init__(host=orig_host, port=port, timeout=timeout, context=context)

    def _get_socket(self, host, port, timeout):
        raw = socket.create_connection((self._pinned_ip, port), timeout)
        return self.context.wrap_socket(raw, server_hostname=self._orig_host)


class _PinnedIMAP(imaplib.IMAP4):
    def __init__(self, orig_host: str, pinned_ip: str, port: int, timeout: float = 15):
        self._orig_host = orig_host
        self._pinned_ip = pinned_ip
        super().__init__(host=orig_host, port=port, timeout=timeout)

    def _create_socket(self, timeout):
        return socket.create_connection((self._pinned_ip, self.port), timeout)


class _PinnedIMAPSSL(imaplib.IMAP4_SSL):
    def __init__(
        self,
        orig_host: str,
        pinned_ip: str,
        port: int,
        ssl_context: ssl.SSLContext,
        timeout: float = 15,
    ):
        self._orig_host = orig_host
        self._pinned_ip = pinned_ip
        super().__init__(
            host=orig_host, port=port, ssl_context=ssl_context, timeout=timeout
        )

    def _create_socket(self, timeout):
        raw = socket.create_connection((self._pinned_ip, self.port), timeout)
        return self.ssl_context.wrap_socket(raw, server_hostname=self._orig_host)


@contextmanager
def open_smtp(cfg: dict, ssl_ctx: ssl.SSLContext):
    clean_host, pinned_ip, port = validate_mail_host(
        cfg["smtp_host"], int(cfg["smtp_port"])
    )
    security = cfg.get("smtp_security", "starttls")
    if security == "ssl":
        with _PinnedSMTPSSL(clean_host, pinned_ip, port, ssl_ctx, timeout=15) as smtp:
            smtp.ehlo()
            smtp.login(cfg["smtp_user"], cfg["smtp_password"])
            yield smtp
    elif security == "starttls":
        with _PinnedSMTP(clean_host, pinned_ip, port, timeout=15) as smtp:
            smtp.ehlo()
            smtp.starttls(context=ssl_ctx)
            smtp.ehlo()
            smtp.login(cfg["smtp_user"], cfg["smtp_password"])
            yield smtp
    else:
        raise ValueError("Unsupported SMTP security mode; TLS is required")


@contextmanager
def open_imap(cfg: dict, ssl_ctx: ssl.SSLContext):
    clean_host, pinned_ip, port = validate_mail_host(
        cfg["imap_host"], int(cfg["imap_port"])
    )
    security = cfg.get("imap_security", "ssl")
    if security == "ssl":
        with _PinnedIMAPSSL(clean_host, pinned_ip, port, ssl_ctx, timeout=15) as box:
            box.login(cfg["imap_user"], cfg["imap_password"])
            yield box
    elif security == "starttls":
        with _PinnedIMAP(clean_host, pinned_ip, port, timeout=15) as box:
            box.starttls(ssl_context=ssl_ctx)
            box.login(cfg["imap_user"], cfg["imap_password"])
            yield box
    else:
        raise ValueError("Unsupported IMAP security mode; TLS is required")


def _troubleshooting_for(stage: str, provider: str, detail: str = "") -> list[str]:
    tips: list[str] = []
    if stage == "dns":
        if "restricted/private" in detail:
            tips.append(
                "Loopback or private LAN mail hosts are blocked by default SSRF protection. Set KITPRO_ALLOW_LOCAL_MAIL_HOSTS on the server if using a local bridge or LAN server."
            )
        else:
            tips.extend(
                [
                    "Check the mail server hostname spelling (for example, smtp.gmail.com or imap.gmail.com).",
                    "Verify DNS resolution and outbound network access from the KITPro Privacy host.",
                ]
            )
    elif stage == "connect":
        tips.extend(
            [
                "Verify the server port and firewall rules (SMTP typically 587 STARTTLS or 465 SSL; IMAP typically 993 SSL).",
                "Confirm the mail server is reachable from this host and not timing out or refusing connections.",
            ]
        )
    elif stage == "cert":
        tips.extend(
            [
                "Confirm the hostname matches the server's TLS certificate.",
                "If using a private or local bridge certificate, set KITPRO_MAIL_CA_FILE on the server.",
            ]
        )
    elif stage == "tls":
        tips.extend(
            [
                "Verify the TLS mode matches the port (587 uses STARTTLS, 465 and 993 use SSL/TLS).",
                "Plaintext SMTP/IMAP without TLS is refused by KITPro Privacy.",
            ]
        )
    elif stage == "auth":
        if provider in ("gmail", "google_workspace"):
            tips.extend(
                [
                    "Verify 2-Step Verification is enabled on your Google Account.",
                    "Generate a 16-character Google App Password named 'KITPro Privacy' and enter it instead of your regular Google password.",
                    "Confirm the username is your full Gmail or Google Workspace email address.",
                ]
            )
        elif provider == "yahoo":
            tips.append(
                "Use a Yahoo App Password generated in Yahoo Account Security rather than your regular Yahoo password."
            )
        elif provider == "icloud":
            tips.append(
                "Use an Apple App-Specific Password generated at account.apple.com with Two-Factor Authentication enabled."
            )
        elif provider == "proton_bridge":
            tips.append(
                "Use the Bridge-generated username and password shown inside Proton Mail Bridge, not your Proton web password."
            )
        else:
            tips.append(
                "Verify the username and password/App Password, and confirm SMTP AUTH / IMAP access is enabled by your provider."
            )
    elif stage == "rejection":
        tips.extend(
            [
                "Your mail provider rejected the test message (policy, quota, or sender restriction).",
                "Inspect your provider's account security alerts or sending limits before retrying, or use .eml manual export.",
            ]
        )
    elif stage == "mailbox":
        tips.append(
            "IMAP authenticated, but opening INBOX read-only failed. Verify the mailbox is active and IMAP folder access is permitted."
        )
    return tips


def _build_stages(
    order: list[tuple[str, str]], status_map: dict[str, tuple[str, str]]
) -> list[dict]:
    stages: list[dict] = []
    for key, label in order:
        st, msg = status_map.get(key, ("skipped", "Not attempted"))
        stages.append({"key": key, "label": label, "status": st, "detail": msg})
    return stages


def test_smtp_connection(
    cfg: dict, ssl_ctx: ssl.SSLContext, send_self_test: bool = False
) -> dict:
    provider = cfg.get("provider", "custom")
    dns_ok = connect_ok = tls_ok = cert_ok = auth_ok = self_test_sent = False
    capabilities: list[str] = []
    stage = "dns"
    status_map: dict[str, tuple[str, str]] = {}
    order = [
        ("dns", "DNS & SSRF validation"),
        ("connect", "TCP server connection"),
        ("tls", "TLS negotiation"),
        ("cert", "Certificate & hostname verification"),
        ("auth", "Authentication"),
    ]
    if send_self_test:
        order.append(("delivery", "Authorized self-test delivery"))

    def _fail(failure_stage: str, detail: str) -> dict:
        status_map[failure_stage] = ("failed", detail)
        return {
            "ok": False,
            "dns_ok": dns_ok,
            "connect_ok": connect_ok,
            "tls_ok": tls_ok,
            "cert_ok": cert_ok,
            "auth_ok": auth_ok,
            "self_test_sent": False,
            "capabilities": capabilities,
            "failure_stage": failure_stage,
            "stages": _build_stages(order, status_map),
            "troubleshooting": _troubleshooting_for(failure_stage, provider, detail),
            "detail": detail,
        }

    try:
        clean_host, pinned_ip, port = validate_mail_host(
            cfg["smtp_host"], int(cfg["smtp_port"])
        )
        dns_ok = True
        status_map["dns"] = ("passed", f"Resolved {clean_host} ({pinned_ip}:{port})")
        security = cfg.get("smtp_security", "starttls")
        if security not in ("ssl", "starttls"):
            raise ValueError("Unsupported SMTP security mode; TLS is required")

        stage = "connect"
        if security == "ssl":
            with _PinnedSMTPSSL(
                clean_host, pinned_ip, port, ssl_ctx, timeout=15
            ) as smtp:
                connect_ok = True
                status_map["connect"] = ("passed", f"Connected on port {port}")
                tls_ok = True
                cert_ok = True
                status_map["tls"] = ("passed", "Implicit TLS session established")
                status_map["cert"] = (
                    "passed",
                    f"Certificate verified for {clean_host}",
                )
                smtp.ehlo()
                capabilities = sorted(smtp.esmtp_features.keys())
                stage = "auth"
                smtp.login(cfg["smtp_user"], cfg["smtp_password"])
                auth_ok = True
                status_map["auth"] = ("passed", "SMTP credentials accepted")
                if send_self_test:
                    stage = "delivery"
                    msg = EmailMessage()
                    msg["From"] = cfg["mailbox_email"]
                    msg["To"] = cfg["mailbox_email"]
                    msg["Subject"] = "KITPro Privacy SMTP Self-Test"
                    msg.set_content(
                        "Synthetic/operator-authorized SMTP connection test from KITPro Privacy."
                    )
                    smtp.send_message(msg)
                    self_test_sent = True
                    status_map["delivery"] = (
                        "passed",
                        f"Self-test accepted for {cfg['mailbox_email']}",
                    )
        else:
            with _PinnedSMTP(clean_host, pinned_ip, port, timeout=15) as smtp:
                connect_ok = True
                status_map["connect"] = ("passed", f"Connected on port {port}")
                stage = "tls"
                smtp.ehlo()
                smtp.starttls(context=ssl_ctx)
                tls_ok = True
                cert_ok = True
                status_map["tls"] = ("passed", "STARTTLS session established")
                status_map["cert"] = (
                    "passed",
                    f"Certificate verified for {clean_host}",
                )
                smtp.ehlo()
                capabilities = sorted(smtp.esmtp_features.keys())
                stage = "auth"
                smtp.login(cfg["smtp_user"], cfg["smtp_password"])
                auth_ok = True
                status_map["auth"] = ("passed", "SMTP credentials accepted")
                if send_self_test:
                    stage = "delivery"
                    msg = EmailMessage()
                    msg["From"] = cfg["mailbox_email"]
                    msg["To"] = cfg["mailbox_email"]
                    msg["Subject"] = "KITPro Privacy SMTP Self-Test"
                    msg.set_content(
                        "Synthetic/operator-authorized SMTP connection test from KITPro Privacy."
                    )
                    smtp.send_message(msg)
                    self_test_sent = True
                    status_map["delivery"] = (
                        "passed",
                        f"Self-test accepted for {cfg['mailbox_email']}",
                    )
        return {
            "ok": True,
            "dns_ok": dns_ok,
            "connect_ok": connect_ok,
            "tls_ok": tls_ok,
            "cert_ok": cert_ok,
            "auth_ok": auth_ok,
            "self_test_sent": self_test_sent,
            "capabilities": capabilities,
            "failure_stage": None,
            "stages": _build_stages(order, status_map),
            "troubleshooting": [],
            "detail": (
                "SMTP DNS, connection, TLS, certificate, authentication, and self-test succeeded"
                if self_test_sent
                else "SMTP DNS, connection, TLS, certificate, and authentication succeeded (no email sent)"
            ),
        }
    except smtplib.SMTPAuthenticationError:
        return _fail(
            "auth", "SMTP authentication failed; verify username and app password"
        )
    except (
        smtplib.SMTPRecipientsRefused,
        smtplib.SMTPSenderRefused,
        smtplib.SMTPDataError,
    ):
        return _fail(
            "rejection",
            "SMTP provider rejected the self-test message; inspect account limits or policy",
        )
    except ssl.SSLCertVerificationError:
        return _fail("cert", "TLS certificate or hostname verification failed")
    except ssl.SSLError:
        if stage == "connect":
            return _fail("cert", "TLS certificate or TLS handshake failed")
        return _fail("tls", "SMTP TLS negotiation failed")
    except ValueError as exc:
        err_stage = (
            "tls" if "TLS" in str(exc) or "security" in str(exc).lower() else "dns"
        )
        return _fail(err_stage, str(exc))
    except (socket.timeout, TimeoutError, ConnectionRefusedError, OSError):
        return _fail(
            "connect" if stage in ("connect", "tls") else stage,
            "Could not connect to SMTP server; check host, port, and firewall",
        )
    except Exception:
        return _fail(
            stage,
            "SMTP connection or negotiation failed; check host, port, and firewall",
        )


def test_imap_connection(cfg: dict, ssl_ctx: ssl.SSLContext) -> dict:
    provider = cfg.get("provider", "custom")
    dns_ok = connect_ok = tls_ok = cert_ok = auth_ok = False
    capabilities: list[str] = []
    stage = "dns"
    status_map: dict[str, tuple[str, str]] = {}
    order = [
        ("dns", "DNS & SSRF validation"),
        ("connect", "TCP server connection"),
        ("tls", "TLS negotiation"),
        ("cert", "Certificate & hostname verification"),
        ("auth", "Authentication"),
        ("mailbox", "Read-only INBOX check"),
    ]

    def _fail(failure_stage: str, detail: str) -> dict:
        status_map[failure_stage] = ("failed", detail)
        return {
            "ok": False,
            "dns_ok": dns_ok,
            "connect_ok": connect_ok,
            "tls_ok": tls_ok,
            "cert_ok": cert_ok,
            "auth_ok": auth_ok,
            "capabilities": capabilities,
            "failure_stage": failure_stage,
            "stages": _build_stages(order, status_map),
            "troubleshooting": _troubleshooting_for(failure_stage, provider, detail),
            "detail": detail,
        }

    try:
        clean_host, pinned_ip, port = validate_mail_host(
            cfg["imap_host"], int(cfg["imap_port"])
        )
        dns_ok = True
        status_map["dns"] = ("passed", f"Resolved {clean_host} ({pinned_ip}:{port})")
        security = cfg.get("imap_security", "ssl")
        if security not in ("ssl", "starttls"):
            raise ValueError("Unsupported IMAP security mode; TLS is required")

        stage = "connect"
        with open_imap(
            {**cfg, "imap_host": clean_host, "imap_port": port}, ssl_ctx
        ) as box:
            connect_ok = True
            tls_ok = True
            cert_ok = True
            auth_ok = True
            status_map["connect"] = ("passed", f"Connected on port {port}")
            status_map["tls"] = ("passed", f"{security.upper()} session established")
            status_map["cert"] = ("passed", f"Certificate verified for {clean_host}")
            status_map["auth"] = ("passed", "IMAP credentials accepted")
            capabilities = [
                c.decode("utf-8", errors="replace") if isinstance(c, bytes) else str(c)
                for c in (box.capabilities or ())
            ]
            stage = "mailbox"
            status, _ = box.select("INBOX", readonly=True)
            if status != "OK":
                return _fail(
                    "mailbox",
                    "IMAP authenticated, but INBOX could not be opened read-only",
                )
            status_map["mailbox"] = ("passed", "INBOX opened read-only")
        return {
            "ok": True,
            "dns_ok": dns_ok,
            "connect_ok": connect_ok,
            "tls_ok": tls_ok,
            "cert_ok": cert_ok,
            "auth_ok": auth_ok,
            "capabilities": capabilities,
            "failure_stage": None,
            "stages": _build_stages(order, status_map),
            "troubleshooting": [],
            "detail": "IMAP DNS, connection, TLS, certificate, authentication, and read-only INBOX check succeeded",
        }
    except imaplib.IMAP4.error:
        return _fail("auth", "IMAP authentication or protocol negotiation failed")
    except ssl.SSLCertVerificationError:
        return _fail("cert", "IMAP TLS certificate or hostname verification failed")
    except ssl.SSLError:
        return _fail("tls", "IMAP TLS negotiation failed")
    except ValueError as exc:
        err_stage = (
            "tls" if "TLS" in str(exc) or "security" in str(exc).lower() else "dns"
        )
        return _fail(err_stage, str(exc))
    except (socket.timeout, TimeoutError, ConnectionRefusedError, OSError):
        return _fail(
            "connect",
            "Could not connect to IMAP server; check host, port, and firewall",
        )
    except Exception:
        return _fail(stage, "IMAP connection failed; check host, port, and firewall")


def resolve_runtime_mail_config(conn) -> dict:
    """Resolve active mailbox config from DB first, then environment variables."""
    row = conn.execute("SELECT * FROM mailboxes WHERE id=1").fetchone()
    if row and row["active"]:
        data = dict(row)
        smtp_ready = all(
            (
                data["mailbox_email"],
                data["smtp_host"],
                data["smtp_port"],
                data["smtp_user"],
                data["smtp_password"],
            )
        )
        imap_ready = all(
            (
                data["imap_host"],
                data["imap_port"],
                data["imap_user"],
                data["imap_password"],
            )
        )
        return {
            **data,
            "source": "database",
            "smtp_configured": smtp_ready,
            "imap_configured": imap_ready,
        }

    try:
        smtp_password = crypto.secret_value("KITPRO_SMTP_PASSWORD")
        imap_password = crypto.secret_value("KITPRO_IMAP_PASSWORD")
    except OSError:
        smtp_password = imap_password = ""
    smtp_host = os.getenv("KITPRO_SMTP_HOST", "")
    smtp_user = os.getenv("KITPRO_SMTP_USER", "")
    smtp_from = os.getenv("KITPRO_SMTP_FROM", "")
    imap_host = os.getenv("KITPRO_IMAP_HOST", "")
    imap_user = os.getenv("KITPRO_IMAP_USER", "")
    smtp_ready = all((smtp_host, smtp_user, smtp_password, smtp_from))
    imap_ready = all((imap_host, imap_user, imap_password))
    if smtp_ready or imap_ready:
        return {
            "source": "environment",
            "provider": "environment",
            "mailbox_email": smtp_from,
            "smtp_host": smtp_host,
            "smtp_port": int(os.getenv("KITPRO_SMTP_PORT", "587")),
            "smtp_security": "starttls",
            "smtp_user": smtp_user,
            "smtp_password": smtp_password,
            "imap_host": imap_host,
            "imap_port": int(os.getenv("KITPRO_IMAP_PORT", "993")),
            "imap_security": "ssl",
            "imap_user": imap_user,
            "imap_password": imap_password,
            "auth_method": "environment",
            "active": 1,
            "smtp_configured": smtp_ready,
            "imap_configured": imap_ready,
        }
    return {
        "source": "none",
        "provider": "",
        "mailbox_email": "",
        "smtp_configured": False,
        "imap_configured": False,
    }
