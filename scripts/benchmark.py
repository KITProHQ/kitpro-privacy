"""Reproducible synthetic workload benchmark for KITPro Privacy."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import statistics
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from backend import crypto, db, main
from scripts.backup import backup, restore


def _percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[idx]


async def _measure_endpoints(headers: dict[str, str], sample_req_id: int) -> dict:
    endpoints = [
        ("GET", "/api/v1/dashboard"),
        ("GET", "/api/v1/brokers"),
        ("GET", "/api/v1/brokers?q=data"),
        ("GET", "/api/v1/requests"),
        ("GET", f"/api/v1/requests/{sample_req_id}"),
        ("GET", "/api/v1/inbox"),
        ("GET", "/api/v1/follow-ups"),
        ("GET", "/api/v1/reports"),
        ("GET", "/api/v1/reports/export?format=csv"),
        ("POST", "/api/v1/reminders/scan"),
    ]
    results = {}
    transport = httpx.ASGITransport(app=main.app)
    async with httpx.AsyncClient(
        transport=transport, base_url="http://127.0.0.1:8000"
    ) as client:
        # Warm-up
        await client.get("/api/v1/health")
        # Authenticate cookie jar inside client
        res = await client.post(
            "/api/v1/auth/login",
            json={"username": "bench-user", "password": "SyntheticBenchPass123!"},
        )
        assert res.status_code == 200
        csrf_headers = {"X-CSRF-Token": res.json()["csrf"]}
        for method, path in endpoints:
            samples = []
            for _ in range(15):
                t0 = time.perf_counter()
                r = await client.request(method, path, headers=csrf_headers)
                assert r.status_code == 200, f"{method} {path} -> {r.status_code}"
                samples.append((time.perf_counter() - t0) * 1000.0)
            results[f"{method} {path}"] = {
                "p50_ms": round(statistics.median(samples), 2),
                "p95_ms": round(_percentile(samples, 95), 2),
                "max_ms": round(max(samples), 2),
            }
    return results


def run_benchmark() -> dict:
    with tempfile.TemporaryDirectory(prefix="kpp-bench-") as tmp:
        tmp_path = Path(tmp)
        os.environ["KITPRO_DATA_KEY"] = base64.urlsafe_b64encode(
            secrets.token_bytes(32)
        ).decode()
        os.environ["KITPRO_SETUP_TOKEN"] = "synthetic-bench-setup-token-1234567890"
        db.DATA_DIR = tmp_path
        db.DB_FILE = tmp_path / "privacy.sqlite3"
        main.migrate_and_seed()

        # Create synthetic account + 5 profiles + 200 requests + 150 responses + 100 follow-ups + 100 manual steps + 500 activity rows
        with db.transaction() as conn:
            salt = secrets.token_bytes(16)
            conn.execute(
                "INSERT INTO users(username,salt,password_hash,created_at) VALUES (?,?,?,?)",
                (
                    "bench-user",
                    salt,
                    main.password_hash("SyntheticBenchPass123!", salt),
                    main.now(),
                ),
            )
            profile_ids = []
            for i in range(5):
                cur = conn.execute(
                    "INSERT INTO profiles(name,email,email2,city,region,country,place,represented,authorized,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (
                        crypto.encrypt(f"Synthetic Bench {i}"),
                        crypto.encrypt(f"bench{i}@example.test"),
                        crypto.encrypt(""),
                        crypto.encrypt("Sacramento"),
                        crypto.encrypt("CA"),
                        crypto.encrypt("US"),
                        "california",
                        0,
                        1,
                        main.now(),
                    ),
                )
                profile_ids.append(cur.lastrowid)
            brokers = [
                r["id"]
                for r in conn.execute(
                    "SELECT id FROM brokers WHERE active=1 AND id NOT LIKE 'app-%' LIMIT 40"
                ).fetchall()
            ]
            statuses = [
                "draft",
                "approved",
                "sent",
                "responded",
                "confirmed",
                "rejected",
            ]
            now_dt = datetime.now(timezone.utc)
            req_ids = []
            for idx in range(200):
                p_id = profile_ids[idx // 40]
                b_id = brokers[idx % 40]
                st = statuses[idx % len(statuses)]
                due = (
                    (now_dt - timedelta(days=2)).isoformat()
                    if st in ("sent", "responded")
                    else None
                )
                cur = conn.execute(
                    "INSERT INTO requests(ref,profile_id,broker_id,recipient,subject,body,status,created_at,sent_at,due_at,evidence,method) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        f"KPP-BENCH{idx:04d}",
                        p_id,
                        b_id,
                        f"privacy{idx}@example.test",
                        crypto.encrypt(f"Synthetic request {idx}"),
                        crypto.encrypt("Synthetic request body " * 20),
                        st,
                        now_dt.isoformat(),
                        now_dt.isoformat() if st != "draft" else None,
                        due,
                        crypto.encrypt("Synthetic evidence"),
                        "email" if idx % 5 != 0 else "manual_form",
                    ),
                )
                req_ids.append(cur.lastrowid)
            for idx in range(150):
                conn.execute(
                    "INSERT INTO responses(request_id,sender,body,classification,received_at,source_id) VALUES (?,?,?,?,?,?)",
                    (
                        req_ids[idx],
                        crypto.encrypt(f"broker{idx}@example.test"),
                        crypto.encrypt("Synthetic broker reply text " * 15),
                        "received",
                        now_dt.isoformat(),
                        f"digest-{idx}",
                    ),
                )
            for idx in range(100):
                conn.execute(
                    "INSERT INTO followup_events(request_id,recipient,subject,body,status,created_at,sent_at,evidence) VALUES (?,?,?,?,?,?,?,?)",
                    (
                        req_ids[idx],
                        f"privacy{idx}@example.test",
                        crypto.encrypt("Synthetic follow-up"),
                        crypto.encrypt("Synthetic follow-up body " * 10),
                        "sent",
                        now_dt.isoformat(),
                        now_dt.isoformat(),
                        crypto.encrypt("Synthetic sent"),
                    ),
                )
                conn.execute(
                    "INSERT INTO manual_steps(request_id,step,evidence,created_at) VALUES (?,?,?,?)",
                    (
                        req_ids[idx],
                        "opened",
                        crypto.encrypt("Synthetic manual step"),
                        now_dt.isoformat(),
                    ),
                )
            for idx in range(500):
                conn.execute(
                    "INSERT INTO activity(request_id,action,detail,created_at) VALUES (?,?,?,?)",
                    (
                        req_ids[idx % 200],
                        "bench_event",
                        f"item:{idx}",
                        now_dt.isoformat(),
                    ),
                )

        db_size_bytes = db.DB_FILE.stat().st_size
        t_b0 = time.perf_counter()
        archive = tmp_path / "bench.kppbackup"
        backup(str(archive))
        backup_ms = round((time.perf_counter() - t_b0) * 1000.0, 2)
        backup_size_bytes = archive.stat().st_size

        t_r0 = time.perf_counter()
        restore(str(archive), replace=True)
        restore_ms = round((time.perf_counter() - t_r0) * 1000.0, 2)

        new_key = secrets.token_bytes(32)
        t_k0 = time.perf_counter()
        db.rotate_key(new_key)
        rotate_ms = round((time.perf_counter() - t_k0) * 1000.0, 2)
        os.environ["KITPRO_DATA_KEY"] = base64.urlsafe_b64encode(new_key).decode()
        db_after_rotate_bytes = db.DB_FILE.stat().st_size

        latencies = asyncio.run(_measure_endpoints({}, req_ids[0]))
        return {
            "workload": {
                "brokers": 1009,
                "profiles": 5,
                "requests": 200,
                "responses": 150,
                "followup_events": 100,
                "manual_steps": 100,
                "activity": 500,
            },
            "storage": {
                "db_bytes": db_size_bytes,
                "db_after_rotate_vacuum_bytes": db_after_rotate_bytes,
                "backup_bytes": backup_size_bytes,
            },
            "operations_ms": {
                "encrypted_backup_ms": backup_ms,
                "offline_restore_ms": restore_ms,
                "key_rotation_and_vacuum_ms": rotate_ms,
            },
            "api_latencies_ms": latencies,
        }


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2))
