import asyncio
import base64
import json
import sqlite3

import httpx
import pytest

from backend import db
from backend.main import app, migrate_and_seed


class LocalClient:
    def __init__(self):
        self.cookies = httpx.Cookies()

    def request(self, method, path, **kwargs):
        async def run():
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://testserver", cookies=self.cookies
            ) as client:
                response = await client.request(method, path, **kwargs)
                self.cookies.update(client.cookies)
                return response

        return asyncio.run(run())

    def get(self, path, **kwargs):
        return self.request("GET", path, **kwargs)

    def post(self, path, **kwargs):
        return self.request("POST", path, **kwargs)

    def put(self, path, **kwargs):
        return self.request("PUT", path, **kwargs)

    def delete(self, path, **kwargs):
        return self.request("DELETE", path, **kwargs)


def seed_synthetic_brokers():
    # Tests use fictional local contacts; the public product defaults to zero.
    with db.transaction() as conn:
        for number in range(120):
            conn.execute(
                "INSERT INTO brokers(id,name,email,website,rights_url,source,coverage,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (
                    f"test-reviewed-{number:03d}",
                    f"Example Directory {number:03d}",
                    f"privacy-{number:03d}@example.invalid",
                    "https://example.invalid/",
                    "https://example.invalid/privacy",
                    "Synthetic test fixture",
                    json.dumps([]),
                    "2026-01-01T00:00:00+00:00",
                ),
            )
            conn.execute(
                "INSERT INTO brokers(id,name,email,website,rights_url,source,coverage,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (
                    f"test-unverified-{number:03d}",
                    f"Example Unverified {number:03d}",
                    "info@example.invalid",
                    "https://example.invalid/",
                    "https://example.invalid/privacy",
                    "Synthetic test fixture",
                    json.dumps([]),
                    "2026-01-01T00:00:00+00:00",
                ),
            )
        conn.execute(
            "INSERT INTO brokers(id,name,email,website,rights_url,source,coverage,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (
                "app-example",
                "Example App",
                "",
                "https://example.invalid/",
                "",
                "Synthetic test fixture",
                "[]",
                "2026-01-01T00:00:00+00:00",
            ),
        )
        conn.execute(
            "INSERT INTO brokers(id,name,email,website,rights_url,source,coverage,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (
                "test-form",
                "Example Form",
                "",
                "https://example.invalid/",
                "https://example.invalid/privacy",
                "Synthetic test fixture",
                "[]",
                "2026-01-01T00:00:00+00:00",
            ),
        )


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv(
        "KITPRO_DATA_KEY", base64.urlsafe_b64encode(bytes(range(32))).decode()
    )
    monkeypatch.setenv(
        "KITPRO_SETUP_TOKEN", "synthetic-setup-token-that-is-long-enough"
    )
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_FILE", tmp_path / "privacy.sqlite3")
    monkeypatch.setenv("KITPRO_DISABLE_BUNDLED_REGISTRY", "1")
    migrate_and_seed()
    seed_synthetic_brokers()
    yield LocalClient()


def account(client):
    result = client.post(
        "/api/v1/auth/setup",
        json={
            "username": "tester",
            "password": "SyntheticPassphrase123!",
            "setup_token": "synthetic-setup-token-that-is-long-enough",
        },
    )
    assert result.status_code == 200, result.text
    return {"X-CSRF-Token": result.json()["csrf"]}


def profile(client, headers):
    result = client.post(
        "/api/v1/profiles",
        headers=headers,
        json={
            "name": "Synthetic Example",
            "email": "synthetic@example.com",
            "place": "california",
            "authorized": True,
        },
    )
    assert result.status_code == 200, result.text
    return result.json()


def broker(client, headers):
    records = client.get("/api/v1/brokers", headers=headers).json()
    return next(x for x in records if x["email"])


def test_fresh_install_auth_csrf_and_bundled_registry(client):
    assert client.get("/api/v1/auth/state").json()["setup_required"]
    assert client.get("/api/v1/brokers").status_code == 401
    headers = account(client)
    assert not client.get("/api/v1/auth/state").json()["setup_required"]
    assert (
        client.post(
            "/api/v1/auth/setup",
            json={
                "username": "second",
                "password": "SyntheticPassphrase123!",
                "setup_token": "synthetic-setup-token-that-is-long-enough",
            },
        ).status_code
        == 409
    )
    assert (
        client.post(
            "/api/v1/profiles",
            json={
                "name": "Synthetic Example",
                "email": "synthetic@example.com",
                "place": "california",
            },
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/profiles",
            headers={**headers, "Origin": "https://evil.example"},
            json={
                "name": "Synthetic Example",
                "email": "synthetic@example.com",
                "place": "california",
            },
        ).status_code
        == 403
    )
    assert len(client.get("/api/v1/brokers", headers=headers).json()) > 100
    assert (
        client.get("/api/v1/settings", headers=headers)
        .json()["upstream_revision"]
        .startswith("26930d3a")
    )


def test_request_lifecycle_persistence_and_duplicate_prevention(client):
    headers = account(client)
    person = profile(client, headers)
    company = broker(client, headers)
    first = client.post(
        "/api/v1/requests",
        headers=headers,
        json={"profile_id": person["id"], "broker_id": company["id"]},
    )
    assert first.status_code == 200, first.text
    request = first.json()
    assert (
        "Synthetic Example" in request["body"]
        and request["recipient"] == company["email"]
    )
    assert "my own personal information" in request["body"]
    assert (
        client.post(
            "/api/v1/requests",
            headers=headers,
            json={"profile_id": person["id"], "broker_id": company["id"]},
        ).status_code
        == 409
    )
    assert (
        client.get(
            f"/api/v1/requests/{request['id']}/export", headers=headers
        ).status_code
        == 409
    )
    assert (
        client.post(
            f"/api/v1/requests/{request['id']}/approve", headers=headers
        ).status_code
        == 200
    )
    exported = client.get(f"/api/v1/requests/{request['id']}/export", headers=headers)
    assert exported.status_code == 200 and company["email"] in exported.text
    assert (
        client.post(
            f"/api/v1/requests/{request['id']}/mark-sent",
            headers=headers,
            json={"evidence": "Synthetic sent folder record"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/requests/{request['id']}/mark-sent",
            headers=headers,
            json={"evidence": "Duplicate"},
        ).status_code
        == 409
    )
    reply = client.post(
        "/api/v1/inbox",
        headers=headers,
        json={
            "request_id": request["id"],
            "sender": "broker@example.test",
            "body": "We received your request and will respond.",
        },
    )
    assert reply.status_code == 200 and reply.json()["classification"] == "received"
    assert (
        client.post(
            f"/api/v1/requests/{request['id']}/verify",
            headers=headers,
            json={
                "result": "confirmed",
                "evidence": "Synthetic broker confirmation and independent check",
            },
        ).status_code
        == 200
    )
    assert client.get("/api/v1/dashboard", headers=headers).json()["confirmed"] == 1
    assert (
        client.delete(f"/api/v1/profiles/{person['id']}", headers=headers).status_code
        == 409
    )
    assert client.post("/api/v1/registry/refresh", headers=headers).status_code == 200
    assert (
        client.get(f"/api/v1/brokers/{company['id']}", headers=headers).json()[
            "requests"
        ][0]["ref"]
        == request["ref"]
    )
    with sqlite3.connect(db.DB_FILE) as conn:
        assert (
            conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
            == 17
        )
        assert conn.execute("SELECT COUNT(*) FROM requests").fetchone()[0] == 1


def test_followup_reports_and_redaction(client):
    headers = account(client)
    person = profile(client, headers)
    company = broker(client, headers)
    request = client.post(
        "/api/v1/requests",
        headers=headers,
        json={"profile_id": person["id"], "broker_id": company["id"]},
    ).json()
    client.post(f"/api/v1/requests/{request['id']}/approve", headers=headers)
    client.post(
        f"/api/v1/requests/{request['id']}/mark-sent",
        headers=headers,
        json={"evidence": "Synthetic sent folder record"},
    )
    draft = client.post(
        f"/api/v1/requests/{request['id']}/follow-up", headers=headers
    ).json()
    assert company["email"] == draft["recipient"] and request["ref"] in draft["body"]
    exported = client.get("/api/v1/reports/export?format=csv", headers=headers).text
    assert request["ref"] in exported and "synthetic@example.com" not in exported
    assert "Synthetic Example" not in exported
    assert len(client.get("/api/v1/follow-ups", headers=headers).json()) == 1
    assert (
        client.put(
            "/api/v1/settings",
            headers=headers,
            json={"appearance": "dark", "reminder_days": 14},
        ).status_code
        == 200
    )
    assert client.get("/api/v1/settings", headers=headers).json()["reminder_days"] == 14


def test_mock_smtp_and_imap_never_auto_verify(client, monkeypatch):
    from email.message import EmailMessage

    from backend import main

    headers = account(client)
    person = profile(client, headers)
    company = broker(client, headers)
    request = client.post(
        "/api/v1/requests",
        headers=headers,
        json={"profile_id": person["id"], "broker_id": company["id"]},
    ).json()
    client.post(f"/api/v1/requests/{request['id']}/approve", headers=headers)
    for key, value in {
        "KITPRO_SMTP_HOST": "localhost",
        "KITPRO_SMTP_USER": "synthetic",
        "KITPRO_SMTP_PASSWORD": "synthetic",
        "KITPRO_SMTP_FROM": "synthetic@example.com",
        "KITPRO_IMAP_HOST": "localhost",
        "KITPRO_IMAP_USER": "synthetic",
        "KITPRO_IMAP_PASSWORD": "synthetic",
    }.items():
        monkeypatch.setenv(key, value)
    sent = []

    class FakeSMTP:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def starttls(self, **kwargs):
            pass

        def login(self, *args):
            pass

        def send_message(self, message):
            sent.append(message)

    monkeypatch.setattr(
        main,
        "_qualification_state",
        lambda *a: {"smtp_qualified": True, "imap_qualified": True},
    )
    assert (
        client.post(
            "/api/v1/settings/mail-safety",
            headers=headers,
            json={"acknowledge": True, "delivery_enabled": True, "imap_enabled": True},
        ).status_code
        == 200
    )
    monkeypatch.setattr(main.smtplib, "SMTP", FakeSMTP)
    response = client.post(f"/api/v1/requests/{request['id']}/send", headers=headers)
    assert response.status_code == 200 and len(sent) == 1
    assert (
        client.post(
            f"/api/v1/requests/{request['id']}/send", headers=headers
        ).status_code
        == 409
    )
    msg = EmailMessage()
    msg["Subject"] = f"Re: {request['ref']}"
    msg["From"] = "privacy@example.com"
    msg["Message-ID"] = "<synthetic-1@example.com>"
    msg.set_content("We have deleted your personal information.")

    class FakeIMAP:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def login(self, *args):
            pass

        def select(self, *args, **kwargs):
            return ("OK", [])

        def uid(self, command, *args):
            if command == "search":
                return ("OK", [b"1"])
            return ("OK", [(b"1", msg.as_bytes())])

    monkeypatch.setattr(main.imaplib, "IMAP4_SSL", FakeIMAP)
    assert client.post("/api/v1/inbox/import", headers=headers).json()["imported"] == 1
    assert client.post("/api/v1/inbox/import", headers=headers).json()["imported"] == 0
    responses = client.get("/api/v1/inbox", headers=headers).json()
    assert len(responses) == 1 and responses[0]["classification"] == "done"
    assert (
        client.get(f"/api/v1/requests/{request['id']}", headers=headers).json()[
            "status"
        ]
        == "responded"
    )
    assert (
        client.put(
            f"/api/v1/inbox/{responses[0]['id']}/classification",
            headers=headers,
            json={"classification": "unclear"},
        ).status_code
        == 200
    )

    client.put(
        f"/api/v1/inbox/{responses[0]['id']}/classification",
        headers=headers,
        json={"classification": "wants_id"},
    )
    suggested = client.post(
        f"/api/v1/inbox/{responses[0]['id']}/suggested-reply", headers=headers
    )
    assert suggested.status_code == 200 and request["ref"] in suggested.json()["body"]


def test_password_change_and_retention_confirmation(client):
    headers = account(client)
    assert (
        client.post(
            "/api/v1/settings/purge",
            headers=headers,
            json={"older_than_days": 1, "confirm": False},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/auth/password",
            headers=headers,
            json={
                "current_password": "wrong",
                "new_password": "AnotherSyntheticPass123!",
            },
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/auth/password",
            headers=headers,
            json={
                "current_password": "SyntheticPassphrase123!",
                "new_password": "AnotherSyntheticPass123!",
            },
        ).status_code
        == 200
    )
    assert client.post("/api/v1/auth/logout", headers=headers).status_code == 200
    assert (
        client.post(
            "/api/v1/auth/login",
            json={"username": "tester", "password": "SyntheticPassphrase123!"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/v1/auth/login",
            json={"username": "tester", "password": "AnotherSyntheticPass123!"},
        ).status_code
        == 200
    )


def test_profile_deletion_requires_explicit_history_choice(client):
    headers = account(client)
    person = profile(client, headers)
    company = broker(client, headers)
    request = client.post(
        "/api/v1/requests",
        headers=headers,
        json={"profile_id": person["id"], "broker_id": company["id"]},
    ).json()
    assert (
        client.delete(f"/api/v1/profiles/{person['id']}", headers=headers).status_code
        == 409
    )
    deleted = client.delete(
        f"/api/v1/profiles/{person['id']}?force=true", headers=headers
    )
    assert deleted.status_code == 200 and deleted.json()["deleted_requests"] == 1
    assert (
        client.get(f"/api/v1/requests/{request['id']}", headers=headers).status_code
        == 404
    )
