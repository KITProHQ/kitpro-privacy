"""Integration tests for Phase 7 privacy discovery, exposure evidence, minimization, and v8->v9 migration."""

from __future__ import annotations

import base64
import http.server
import sqlite3
import threading

from backend import crypto, db, discovery, reminders
from tests.integration.test_workflows import (
    account,
    client,  # noqa: F401
    profile,
)


def test_discovery_capabilities_and_encrypted_exposure_lifecycle(client):  # noqa: F811
    headers = account(client)
    person = profile(client, headers)

    # 1. Verify all 5 discovery capability classes are represented or classified deterministically.
    assert (
        discovery.classify_broker_discovery({"id": "app-social"})[
            "discovery_capability"
        ]
        == "unsupported"
    )
    assert (
        discovery.classify_broker_discovery(
            {"id": "wp", "website": "https://www.whitepages.com"}
        )["discovery_capability"]
        == "public_lookup"
    )
    assert (
        discovery.classify_broker_discovery(
            {"id": "off", "rights_url": "https://broker.example/privacy"}
        )["discovery_capability"]
        == "official_lookup"
    )
    assert (
        discovery.classify_broker_discovery(
            {"id": "man", "website": "https://broker.example"}
        )["discovery_capability"]
        == "manual_investigation"
    )
    assert (
        discovery.classify_broker_discovery(
            {"id": "eml", "email": "privacy@broker.example"}
        )["discovery_capability"]
        == "no_public_lookup"
    )

    brokers = client.get(
        f"/api/v1/brokers?place=california&verification=verified&profile_id={person['id']}",
        headers=headers,
    ).json()
    target = [b for b in brokers if b["opt_out_method"] == "email"][0]

    # 2. Invalid URLs are rejected (javascript:, credentials, control chars).
    assert (
        client.post(
            "/api/v1/exposures",
            headers=headers,
            json={
                "profile_id": person["id"],
                "broker_id": target["id"],
                "status": "possible_match",
                "source_url": "javascript:alert(1)",
            },
        ).status_code
        == 422
    )

    # 3. Record manual possible_match with sensitive URL & notes; verify encrypted at rest.
    exp = client.post(
        "/api/v1/exposures",
        headers=headers,
        json={
            "profile_id": person["id"],
            "broker_id": target["id"],
            "status": "possible_match",
            "source_url": "https://example.com/synthetic-listing/123",
            "evidence_notes": "Synthetic listing matched Ada Synthetic in Oakland",
            "provenance": "manual",
            "recheck_days": 30,
        },
    )
    assert exp.status_code == 200, exp.text
    exp_id = exp.json()["id"]

    with sqlite3.connect(db.DB_FILE) as conn:
        raw_url, raw_notes = conn.execute(
            "SELECT source_url, evidence_notes FROM exposures WHERE id=?", (exp_id,)
        ).fetchone()
        assert isinstance(raw_url, bytes) and b"synthetic-listing" not in raw_url
        assert isinstance(raw_notes, bytes) and b"Ada Synthetic" not in raw_notes

    # 4. Human match confirmation transitions possible_match -> confirmed_exposure.
    conf = client.post(
        f"/api/v1/exposures/{exp_id}/confirm-match",
        headers=headers,
        json={"confirm": True, "notes": "Confirmed city and middle initial match"},
    )
    assert conf.status_code == 200 and conf.json()["status"] == "confirmed_exposure"

    summary = client.get(
        f"/api/v1/discovery/summary?profile_id={person['id']}", headers=headers
    ).json()
    assert summary["confirmed_exposure"] == 1
    assert summary["confirmed_requiring_action"] == 1

    # 5. Verification outcomes & due recheck reminders.
    ver = client.post(
        f"/api/v1/exposures/{exp_id}/verify",
        headers=headers,
        json={
            "outcome": "listing_not_found",
            "notes": "Public page no longer returns listing",
            "recheck_days": 15,
        },
    )
    assert ver.status_code == 200
    assert ver.json()["status"] == "verified_removal"
    assert "does not prove" in ver.json()["note"]

    # Force recheck_due_at into the past and verify due_exposure_rechecks picks it up.
    with db.transaction() as conn:
        conn.execute(
            "UPDATE exposures SET recheck_due_at='2020-01-01T00:00:00+00:00' WHERE id=?",
            (exp_id,),
        )
        due = reminders.due_exposure_rechecks(conn, person["id"])
        assert len(due) == 1 and due[0]["id"] == exp_id

    reapp = client.post(
        f"/api/v1/exposures/{exp_id}/verify",
        headers=headers,
        json={
            "outcome": "reappeared",
            "notes": "Listing observed again during periodic recheck",
            "recheck_days": 30,
        },
    )
    assert reapp.status_code == 200 and reapp.json()["status"] == "reappeared"

    # Key rotation preserves encrypted exposures and exposure_events.
    new_key = bytes(reversed(range(32)))
    db.rotate_key(new_key)
    import os

    os.environ["KITPRO_DATA_KEY"] = base64.urlsafe_b64encode(new_key).decode()
    detail = client.get(f"/api/v1/exposures/{exp_id}", headers=headers).json()
    assert "synthetic-listing" in detail["source_url"]
    assert len(detail["events"]) >= 4


def test_controlled_lookup_ssrf_and_no_auto_confirm(client, monkeypatch):  # noqa: F811
    headers = account(client)
    person = profile(client, headers)
    brokers = client.get(
        f"/api/v1/brokers?place=california&verification=verified&profile_id={person['id']}",
        headers=headers,
    ).json()
    b_match = brokers[0]
    b_none = brokers[1]
    b_captcha = brokers[2]

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/match":
                body = b"<html><body>Directory entry for Synthetic Example in Oakland</body></html>"
                self.send_response(200)
            elif self.path == "/captcha":
                body = (
                    b"<html><body>Please verify you are human (CAPTCHA)</body></html>"
                )
                self.send_response(200)
            else:
                body = b"<html><body>No records located</body></html>"
                self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # SSRF blocked when test host allowlist is not enabled.
        assert (
            client.post(
                "/api/v1/discovery/lookup-execute",
                headers=headers,
                json={
                    "profile_id": person["id"],
                    "broker_id": b_match["id"],
                    "target_url": f"http://127.0.0.1:{port}/match",
                    "approved_disclosure": True,
                },
            ).status_code
            == 422
        )

        # Disclosure approval is required.
        monkeypatch.setenv("KITPRO_ALLOW_TEST_DISCOVERY_HOSTS", "127.0.0.1")
        assert (
            client.post(
                "/api/v1/discovery/lookup-execute",
                headers=headers,
                json={
                    "profile_id": person["id"],
                    "broker_id": b_match["id"],
                    "target_url": f"http://127.0.0.1:{port}/match",
                    "approved_disclosure": False,
                },
            ).status_code
            == 422
        )

        def preview_digest(broker_id: str, url: str, fields=None):
            pv = client.post(
                "/api/v1/discovery/lookup-preview",
                headers=headers,
                json={
                    "profile_id": person["id"],
                    "broker_id": broker_id,
                    "target_url": url,
                    "included_fields": fields,
                },
            )
            assert pv.status_code == 200
            return pv.json()["disclosure_digest"]

        # Missing or stale disclosure_digest fails closed (409) and requires renewed approval.
        assert (
            client.post(
                "/api/v1/discovery/lookup-execute",
                headers=headers,
                json={
                    "profile_id": person["id"],
                    "broker_id": b_match["id"],
                    "target_url": f"http://127.0.0.1:{port}/match",
                    "approved_disclosure": True,
                },
            ).status_code
            == 409
        )
        d_match = preview_digest(b_match["id"], f"http://127.0.0.1:{port}/match")
        # Changing target_url after preview invalidates authorization (409).
        assert (
            client.post(
                "/api/v1/discovery/lookup-execute",
                headers=headers,
                json={
                    "profile_id": person["id"],
                    "broker_id": b_match["id"],
                    "target_url": f"http://127.0.0.1:{port}/none",
                    "approved_disclosure": True,
                    "disclosure_digest": d_match,
                },
            ).status_code
            == 409
        )
        # Changing disclosed profile data after preview invalidates authorization (409).
        assert (
            client.put(
                f"/api/v1/profiles/{person['id']}",
                headers=headers,
                json={
                    "name": "Changed Name",
                    "email": person["email"],
                    "place": "california",
                    "authorized": True,
                    "city": "Oakland",
                },
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/discovery/lookup-execute",
                headers=headers,
                json={
                    "profile_id": person["id"],
                    "broker_id": b_match["id"],
                    "target_url": f"http://127.0.0.1:{port}/match",
                    "approved_disclosure": True,
                    "disclosure_digest": d_match,
                },
            ).status_code
            == 409
        )
        # Renewing preview after material change allows execution (200).
        client.put(
            f"/api/v1/profiles/{person['id']}",
            headers=headers,
            json={
                "name": "Synthetic Example",
                "email": person["email"],
                "place": "california",
                "authorized": True,
                "city": "Oakland",
            },
        )
        d_match = preview_digest(b_match["id"], f"http://127.0.0.1:{port}/match")

        # Match produces possible_match (never auto-confirmed).
        res_match = client.post(
            "/api/v1/discovery/lookup-execute",
            headers=headers,
            json={
                "profile_id": person["id"],
                "broker_id": b_match["id"],
                "target_url": f"http://127.0.0.1:{port}/match",
                "approved_disclosure": True,
                "disclosure_digest": d_match,
            },
        )
        assert res_match.status_code == 200
        assert res_match.json()["status"] == "possible_match"

        # CAPTCHA page fails closed as lookup_unavailable.
        d_cap = preview_digest(b_captcha["id"], f"http://127.0.0.1:{port}/captcha")
        res_cap = client.post(
            "/api/v1/discovery/lookup-execute",
            headers=headers,
            json={
                "profile_id": person["id"],
                "broker_id": b_captcha["id"],
                "target_url": f"http://127.0.0.1:{port}/captcha",
                "approved_disclosure": True,
                "disclosure_digest": d_cap,
            },
        )
        assert res_cap.status_code == 200
        assert res_cap.json()["status"] == "lookup_unavailable"

        # Non-matching page records no_public_match.
        d_none = preview_digest(b_none["id"], f"http://127.0.0.1:{port}/none")
        res_none = client.post(
            "/api/v1/discovery/lookup-execute",
            headers=headers,
            json={
                "profile_id": person["id"],
                "broker_id": b_none["id"],
                "target_url": f"http://127.0.0.1:{port}/none",
                "approved_disclosure": True,
                "disclosure_digest": d_none,
            },
        )
        assert res_none.status_code == 200
        assert res_none.json()["status"] == "no_public_match"
    finally:
        server.shutdown()
        server.server_close()


def test_minimization_disclosure_preview_approval_invalidation_and_campaigns(
    client,  # noqa: F811
):
    headers = account(client)
    person = profile(client, headers)
    brokers = [
        b
        for b in client.get(
            f"/api/v1/brokers?place=california&verification=verified&profile_id={person['id']}",
            headers=headers,
        ).json()
        if b["opt_out_method"] == "email"
    ]
    b_confirmed = brokers[0]
    b_unknown = brokers[1]

    # Record confirmed exposure on b_confirmed.
    assert (
        client.post(
            "/api/v1/exposures",
            headers=headers,
            json={
                "profile_id": person["id"],
                "broker_id": b_confirmed["id"],
                "status": "confirmed_exposure",
                "evidence_notes": "Confirmed synthetic exposure",
            },
        ).status_code
        == 200
    )

    # Campaign with b_unknown fails with 409 unless acknowledge_unknown_exposure=True.
    assert (
        client.post(
            "/api/v1/campaigns",
            headers=headers,
            json={
                "name": "Blocked Unknown",
                "profile_id": person["id"],
                "broker_ids": [b_unknown["id"]],
                "acknowledge_unknown_exposure": False,
            },
        ).status_code
        == 409
    )

    # Campaign with confirmed exposure succeeds without unknown-exposure override.
    camp = client.post(
        "/api/v1/campaigns",
        headers=headers,
        json={
            "name": "Confirmed Only",
            "profile_id": person["id"],
            "broker_ids": [b_confirmed["id"]],
            "acknowledge_unknown_exposure": False,
        },
    )
    assert camp.status_code == 200, camp.text
    detail = client.get(
        f"/api/v1/campaigns/{camp.json()['id']}", headers=headers
    ).json()
    req_id = detail["requests"][0]["id"]

    # Disclosure preview defaults to minimal fields (name, email) and reflects confirmed exposure.
    disc = client.get(f"/api/v1/requests/{req_id}/disclosure", headers=headers).json()
    assert disc["exposure_status"] == "confirmed_exposure"
    assert disc["unknown_exposure_warning"] == ""
    assert set(disc["included_fields"]) == {"name", "email"}
    assert "Oakland" not in disc["outbound_body"]

    # Approve request, then regenerate with optional city -> approval is invalidated!
    assert (
        client.post(f"/api/v1/requests/{req_id}/approve", headers=headers).status_code
        == 200
    )
    minimized = client.put(
        f"/api/v1/requests/{req_id}/minimize",
        headers=headers,
        json={"included_fields": ["name", "email", "city"]},
    )
    assert minimized.status_code == 200
    assert minimized.json()["status"] == "draft"
    assert "city" in minimized.json()["included_fields"]
    req_after = client.get(f"/api/v1/requests/{req_id}", headers=headers).json()
    assert req_after["status"] == "draft"
    assert req_after["approved_at"] is None


def test_v8_to_v9_migration_preserves_data(tmp_path, monkeypatch):
    monkeypatch.setenv(
        "KITPRO_DATA_KEY", base64.urlsafe_b64encode(bytes(range(32))).decode()
    )
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_FILE", tmp_path / "privacy.sqlite3")

    db.migrate()
    secret = crypto.key()
    with sqlite3.connect(db.DB_FILE) as conn:
        conn.execute("DROP TABLE exposure_events")
        conn.execute("DROP TABLE exposures")
        conn.execute("DELETE FROM schema_migrations WHERE version >= 9")
        conn.execute(
            "INSERT INTO profiles(name,email,email2,city,region,country,place,represented,authorized,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                crypto.encrypt_with_key("Ada V8", secret),
                crypto.encrypt_with_key("adav8@example.com", secret),
                crypto.encrypt_with_key("", secret),
                crypto.encrypt_with_key("Oakland", secret),
                crypto.encrypt_with_key("CA", secret),
                crypto.encrypt_with_key("US", secret),
                "california",
                0,
                1,
                "2026-12-01T00:00:00Z",
            ),
        )
        conn.commit()
        assert (
            conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
            == 8
        )

    db.migrate()
    with db.transaction() as conn:
        assert (
            conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
            == 16
        )
        rows = db.rows(conn, "SELECT name,email FROM profiles")
        assert len(rows) == 1 and rows[0]["name"] == "Ada V8"
        assert (
            conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='exposures'"
            ).fetchone()
            is not None
        )


def test_ssrf_ipv6_dns_rebinding_redirect_and_proxy_bypass(monkeypatch):
    import socket

    import pytest

    # 1. IPv4-mapped IPv6 and non-global IPv6 addresses must be rejected.
    for addr in ("::ffff:127.0.0.1", "::ffff:10.0.0.1", "fc00::1", "fe80::1", "::1"):
        assert discovery._is_restricted_ip(addr) is True

    def fake_getaddrinfo_ipv6(host, port, type=0):
        return [
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                6,
                "",
                ("::ffff:127.0.0.1", port, 0, 0),
            )
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo_ipv6)
    with pytest.raises(ValueError, match="restricted"):
        discovery.resolve_and_validate_ssrf_target("https://rebind.example/check")

    # 2. DNS rebinding resistance: even if a second getaddrinfo would return 127.0.0.1,
    #    execute_controlled_lookup connects to the single pinned IP from the first call.
    calls = {"count": 0}
    connected_ips: list[str] = []

    def fake_getaddrinfo_rebind(host, port, type=0):
        calls["count"] += 1
        ip = "93.184.216.34" if calls["count"] == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    class FakeResp:
        status = 200

        def getheader(self, _name):
            return None

        def read(self, _n):
            return b"<html><body>No match</body></html>"

    class FakeHTTPSConn:
        def __init__(self, host, pinned_ip, port, timeout=5, context=None):
            connected_ips.append(pinned_ip)

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return FakeResp()

        def close(self):
            pass

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo_rebind)
    monkeypatch.setattr(discovery, "_PinnedHTTPSConnection", FakeHTTPSConn)
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9999")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9999")

    res = discovery.execute_controlled_lookup(
        "https://public.example/lookup", {"name": "Synthetic Example"}
    )
    assert res["status"] == "no_public_match"
    assert calls["count"] == 1
    assert connected_ips == ["93.184.216.34"]

    # 3. HTTPS -> HTTP redirect downgrade must be blocked.
    class RedirectDowngradeConn(FakeHTTPSConn):
        def getresponse(self):
            class R:
                status = 302

                def getheader(self, name):
                    return (
                        "http://public.example/downgraded"
                        if name == "Location"
                        else None
                    )

            return R()

    monkeypatch.setattr(discovery, "_PinnedHTTPSConnection", RedirectDowngradeConn)
    calls["count"] = 0
    res_downgrade = discovery.execute_controlled_lookup(
        "https://public.example/redirect", {"name": "Synthetic Example"}
    )
    assert res_downgrade["status"] == "lookup_unavailable"
    assert "downgrade" in res_downgrade["summary"].lower()


def test_manual_draft_edit_updates_disclosure_preview_and_no_pii_in_activity(client):  # noqa: F811
    headers = account(client)
    person = client.post(
        "/api/v1/profiles",
        headers=headers,
        json={
            "name": "Synthetic Example",
            "email": "synthetic@example.com",
            "city": "Oakland",
            "place": "california",
            "authorized": True,
        },
    ).json()
    brokers = [
        b
        for b in client.get(
            f"/api/v1/brokers?place=california&verification=verified&profile_id={person['id']}",
            headers=headers,
        ).json()
        if b["opt_out_method"] == "email"
    ]
    req = client.post(
        "/api/v1/requests",
        headers=headers,
        json={"profile_id": person["id"], "broker_id": brokers[0]["id"]},
    ).json()
    assert (
        client.post(
            f"/api/v1/requests/{req['id']}/approve", headers=headers
        ).status_code
        == 200
    )

    # Manually edit draft to include city ('Oakland') -> invalidates approval and updates disclosure preview.
    assert (
        client.put(
            f"/api/v1/requests/{req['id']}/draft",
            headers=headers,
            json={
                "subject": req["subject"],
                "body": req["body"] + "\nAdditional manual note: Oakland",
            },
        ).status_code
        == 200
    )
    after = client.get(f"/api/v1/requests/{req['id']}", headers=headers).json()
    assert after["status"] == "draft"
    assert after["approved_at"] is None

    disc = client.get(
        f"/api/v1/requests/{req['id']}/disclosure", headers=headers
    ).json()
    assert "city" in disc["included_fields"]
    assert disc["included_values"]["city"] == "Oakland"
    assert disc["manually_edited"] is True

    # Activity log must never contain profile PII.
    activity = client.get("/api/v1/activity", headers=headers).text
    assert "Synthetic Example" not in activity
    assert "synthetic@example.com" not in activity
    assert "Oakland" not in activity
