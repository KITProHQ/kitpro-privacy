"""Isolated, separate SMTP (STARTTLS) and IMAP4rev1 (TLS) test protocol servers."""

from __future__ import annotations

import argparse
import base64
import json
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path


def generate_tls_bundle(target_dir: Path) -> dict[str, Path]:
    """Generate a synthetic CA, a CA-signed localhost cert, and an untrusted cert."""
    target_dir.mkdir(parents=True, exist_ok=True)
    ca_key = target_dir / "ca.key"
    ca_cert = target_dir / "ca.pem"
    srv_key = target_dir / "server.key"
    srv_csr = target_dir / "server.csr"
    srv_cert = target_dir / "server.pem"
    bad_key = target_dir / "untrusted.key"
    bad_cert = target_dir / "untrusted.pem"
    ca_ext = target_dir / "ca_ext.cnf"
    ca_ext.write_text(
        "[v3_ca]\n"
        "basicConstraints=critical,CA:TRUE\n"
        "keyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n",
        encoding="utf-8",
    )
    ext_file = target_dir / "ext.cnf"
    ext_file.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_cert),
            "-days",
            "2",
            "-subj",
            "/CN=KITPro Synthetic Test CA",
            "-extensions",
            "v3_ca",
            "-config",
            str(ca_ext),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(srv_key),
            "-out",
            str(srv_csr),
            "-subj",
            "/CN=localhost",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(srv_csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(srv_cert),
            "-days",
            "2",
            "-extfile",
            str(ext_file),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(bad_key),
            "-out",
            str(bad_cert),
            "-days",
            "2",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    return {
        "ca_cert": ca_cert,
        "server_cert": srv_cert,
        "server_key": srv_key,
        "untrusted_cert": bad_cert,
        "untrusted_key": bad_key,
    }


def _readline(sock: socket.socket) -> bytes:
    buf = bytearray()
    while True:
        chunk = sock.recv(1)
        if not chunk:
            break
        buf.extend(chunk)
        if buf.endswith(b"\n"):
            break
    return bytes(buf)


def _handle_smtp(
    conn: socket.socket,
    ssl_ctx: ssl.SSLContext,
    expected_user: str,
    expected_pass: str,
    out_dir: Path,
    fail_mode: str,
) -> None:
    try:
        conn.settimeout(10)
        conn.sendall(b"220 localhost ESMTP KITPro-Test-SMTP\r\n")
        authed = False
        mail_from = ""
        rcpt_to: list[str] = []
        while True:
            raw_line = _readline(conn)
            if not raw_line:
                break
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            upper = line.upper()
            if upper.startswith("EHLO") or upper.startswith("HELO"):
                conn.sendall(
                    b"250-localhost\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n"
                )
            elif upper == "STARTTLS":
                conn.sendall(b"220 Ready to start TLS\r\n")
                conn = ssl_ctx.wrap_socket(conn, server_side=True)
            elif upper.startswith("AUTH PLAIN"):
                payload = line[10:].strip()
                if not payload:
                    conn.sendall(b"334 \r\n")
                    payload = _readline(conn).decode("utf-8", errors="replace").strip()
                decoded = base64.b64decode(payload).split(b"\x00")
                user = decoded[1].decode("utf-8") if len(decoded) >= 3 else ""
                pwd = decoded[2].decode("utf-8") if len(decoded) >= 3 else ""
                if user == expected_user and pwd == expected_pass:
                    authed = True
                    conn.sendall(b"235 2.7.0 Authentication successful\r\n")
                else:
                    conn.sendall(b"535 5.7.8 Authentication credentials invalid\r\n")
            elif upper.startswith("AUTH LOGIN"):
                conn.sendall(b"334 VXNlcm5hbWU6\r\n")
                u_b64 = _readline(conn).decode("utf-8", errors="replace").strip()
                conn.sendall(b"334 UGFzc3dvcmQ6\r\n")
                p_b64 = _readline(conn).decode("utf-8", errors="replace").strip()
                user = base64.b64decode(u_b64).decode("utf-8")
                pwd = base64.b64decode(p_b64).decode("utf-8")
                if user == expected_user and pwd == expected_pass:
                    authed = True
                    conn.sendall(b"235 2.7.0 Authentication successful\r\n")
                else:
                    conn.sendall(b"535 5.7.8 Authentication credentials invalid\r\n")
            elif upper.startswith("MAIL FROM:"):
                if not authed:
                    conn.sendall(b"530 5.7.0 Authentication required\r\n")
                    continue
                mail_from = line[10:].strip()
                conn.sendall(b"250 2.1.0 Ok\r\n")
            elif upper.startswith("RCPT TO:"):
                rcpt_to.append(line[8:].strip())
                conn.sendall(b"250 2.1.5 Ok\r\n")
            elif upper == "DATA":
                conn.sendall(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                data_lines: list[bytes] = []
                while True:
                    dline = _readline(conn)
                    if not dline or dline == b".\r\n" or dline == b".\n":
                        break
                    if dline.startswith(b".."):
                        dline = dline[1:]
                    data_lines.append(dline)
                if fail_mode == "mid_data":
                    conn.close()
                    return
                if fail_mode == "quota_reject":
                    conn.sendall(b"550 5.4.5 Daily user sending limit exceeded\r\n")
                    continue
                idx = int(time.time() * 1_000_000)
                (out_dir / f"msg-{idx}.json").write_text(
                    json.dumps(
                        {
                            "mail_from": mail_from,
                            "rcpt_to": rcpt_to,
                            "raw": b"".join(data_lines).decode(
                                "utf-8", errors="replace"
                            ),
                        }
                    ),
                    encoding="utf-8",
                )
                conn.sendall(b"250 2.0.0 Ok: queued\r\n")
            elif upper == "QUIT":
                conn.sendall(b"221 2.0.0 Bye\r\n")
                break
            else:
                conn.sendall(b"500 Command unrecognized\r\n")
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _load_mailbox(mailbox_dir: Path) -> list[tuple[Path, dict]]:
    items: list[tuple[Path, dict]] = []
    for path in sorted(mailbox_dir.glob("*.json")):
        items.append((path, json.loads(path.read_text(encoding="utf-8"))))
    items.sort(key=lambda pair: pair[1]["uid"])
    return items


def _handle_imap(
    conn: socket.socket,
    ssl_ctx: ssl.SSLContext,
    expected_user: str,
    expected_pass: str,
    mailbox_dir: Path,
    log_file: Path,
) -> None:
    try:
        conn.settimeout(10)
        tls_conn = ssl_ctx.wrap_socket(conn, server_side=True)
    except Exception:
        try:
            conn.close()
        except Exception:
            pass
        return
    try:
        tls_conn.sendall(b"* OK KITPro-Test-IMAP ready\r\n")
        authed = False
        selected = False
        while True:
            raw_line = _readline(tls_conn)
            if not raw_line:
                break
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            with log_file.open("a", encoding="utf-8") as log_fp:
                log_fp.write(line + "\n")
            parts = line.split(" ", 1)
            if len(parts) < 2:
                continue
            tag, rest = parts[0], parts[1]
            upper = rest.upper()
            if upper.startswith("CAPABILITY"):
                tls_conn.sendall(
                    b"* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n"
                    + f"{tag} OK CAPABILITY completed\r\n".encode()
                )
            elif upper.startswith("LOGIN "):
                m = re.match(r'^LOGIN\s+"?([^"\s]+)"?\s+"?([^"\s]+)"?$', rest, re.I)
                if m and m.group(1) == expected_user and m.group(2) == expected_pass:
                    authed = True
                    tls_conn.sendall(f"{tag} OK LOGIN completed\r\n".encode())
                else:
                    tls_conn.sendall(f"{tag} NO LOGIN failed\r\n".encode())
            elif upper.startswith("SELECT ") or upper.startswith("EXAMINE "):
                if not authed:
                    tls_conn.sendall(f"{tag} NO Authenticate first\r\n".encode())
                    continue
                selected = True
                items = _load_mailbox(mailbox_dir)
                tls_conn.sendall(
                    f"* {len(items)} EXISTS\r\n"
                    f"* FLAGS (\\Seen)\r\n"
                    f"{tag} OK [READ-ONLY] SELECT completed\r\n".encode()
                )
            elif upper.startswith("UID SEARCH"):
                if not selected:
                    tls_conn.sendall(f"{tag} NO Select INBOX first\r\n".encode())
                    continue
                items = _load_mailbox(mailbox_dir)
                uids = [str(item["uid"]) for _, item in items if not item.get("seen")]
                tls_conn.sendall(
                    f"* SEARCH {' '.join(uids)}\r\n{tag} OK UID SEARCH completed\r\n".encode()
                )
            elif upper.startswith("UID FETCH "):
                if not selected:
                    tls_conn.sendall(f"{tag} NO Select INBOX first\r\n".encode())
                    continue
                m = re.match(r"^UID FETCH\s+(\d+)\s+\((.+)\)$", rest, re.I)
                if not m:
                    tls_conn.sendall(f"{tag} BAD Invalid UID FETCH\r\n".encode())
                    continue
                target_uid = int(m.group(1))
                spec = m.group(2).upper()
                items = _load_mailbox(mailbox_dir)
                for seq, (path, item) in enumerate(items, start=1):
                    if item["uid"] == target_uid:
                        raw_bytes = base64.b64decode(item["raw_b64"])
                        if "BODY.PEEK" not in spec and "BODY[]" in spec:
                            item["seen"] = True
                            path.write_text(json.dumps(item), encoding="utf-8")
                        header = f"* {seq} FETCH (UID {target_uid} BODY[] {{{len(raw_bytes)}}}\r\n".encode()
                        tls_conn.sendall(header + raw_bytes + b")\r\n")
                        break
                tls_conn.sendall(f"{tag} OK UID FETCH completed\r\n".encode())
            elif upper.startswith("LOGOUT"):
                tls_conn.sendall(
                    f"* BYE KITPro-Test-IMAP logging out\r\n{tag} OK LOGOUT completed\r\n".encode()
                )
                break
            else:
                tls_conn.sendall(f"{tag} BAD Unsupported command\r\n".encode())
    except Exception:
        pass
    finally:
        try:
            tls_conn.close()
        except Exception:
            pass


def run_server(args: argparse.Namespace) -> None:
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    port = srv.getsockname()[1]
    print(json.dumps({"port": port}), flush=True)
    while True:
        conn, _ = srv.accept()
        if args.mode == "smtp":
            t = threading.Thread(
                target=_handle_smtp,
                args=(
                    conn,
                    ssl_ctx,
                    args.user,
                    args.password,
                    Path(args.data_dir),
                    args.fail_mode,
                ),
                daemon=True,
            )
        else:
            t = threading.Thread(
                target=_handle_imap,
                args=(
                    conn,
                    ssl_ctx,
                    args.user,
                    args.password,
                    Path(args.data_dir),
                    Path(args.log_file),
                ),
                daemon=True,
            )
        t.start()


class IsolatedServer:
    """Manage an isolated SMTP or IMAP subprocess on an ephemeral loopback port."""

    def __init__(
        self,
        mode: str,
        cert: Path,
        key: Path,
        user: str,
        password: str,
        data_dir: Path,
        fail_mode: str = "none",
        log_file: Path | None = None,
    ) -> None:
        data_dir.mkdir(parents=True, exist_ok=True)
        cmd = [
            sys.executable,
            __file__,
            "--mode",
            mode,
            "--cert",
            str(cert),
            "--key",
            str(key),
            "--user",
            user,
            "--password",
            password,
            "--data-dir",
            str(data_dir),
            "--fail-mode",
            fail_mode,
        ]
        if log_file is not None:
            cmd.extend(["--log-file", str(log_file)])
        self.proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert self.proc.stdout is not None
        line = self.proc.stdout.readline()
        if not line:
            stderr = self.proc.stderr.read() if self.proc.stderr else ""
            raise RuntimeError(f"Failed to start {mode} server: {stderr}")
        self.port = int(json.loads(line)["port"])

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("smtp", "imap"), required=True)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("--fail-mode", default="none")
    parser.add_argument("--log-file", default="/dev/null")
    run_server(parser.parse_args())
