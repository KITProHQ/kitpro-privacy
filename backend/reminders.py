"""Local-only, idempotent reminder identification. No mail or network calls."""

from datetime import datetime, timezone

from . import db


def now():
    return datetime.now(timezone.utc).isoformat()


def scan():
    created = 0
    with db.transaction() as conn:
        # Closed requests cannot keep actionable reminders.
        conn.execute(
            "UPDATE reminders SET status='resolved',updated_at=? WHERE status='pending' AND request_id IN (SELECT id FROM requests WHERE status NOT IN ('sent','responded'))",
            (now(),),
        )
        due = db.rows(
            conn,
            "SELECT id,due_at FROM requests WHERE status IN ('sent','responded') AND due_at IS NOT NULL AND due_at<=?",
            (now(),),
        )
        for request in due:
            result = conn.execute(
                "INSERT OR IGNORE INTO reminders(request_id,due_at,status,created_at,updated_at) VALUES (?,?,?,?,?)",
                (request["id"], request["due_at"], "pending", now(), now()),
            )
            created += result.rowcount
    return created


def list_all():
    with db.transaction() as conn:
        return db.rows(
            conn,
            "SELECT m.*,r.ref,r.status request_status,b.name broker_name,p.name profile_name FROM reminders m JOIN requests r ON r.id=m.request_id JOIN brokers b ON b.id=r.broker_id JOIN profiles p ON p.id=r.profile_id ORDER BY m.due_at DESC LIMIT 500",
        )


def dismiss(reminder_id: int):
    with db.transaction() as conn:
        return conn.execute(
            "UPDATE reminders SET status='dismissed',updated_at=? WHERE id=? AND status='pending'",
            (now(), reminder_id),
        ).rowcount


def due_exposure_rechecks(conn, profile_id: int | None = None):
    sql = (
        "SELECT e.*, b.name broker_name, p.name profile_name "
        "FROM exposures e "
        "JOIN brokers b ON b.id=e.broker_id "
        "JOIN profiles p ON p.id=e.profile_id "
        "WHERE e.recheck_due_at IS NOT NULL AND e.recheck_due_at<=? "
        "AND e.status IN ('confirmed_exposure','removal_requested','broker_reported_removal','verified_removal','reappeared')"
    )
    args: list = [now()]
    if profile_id is not None:
        sql += " AND e.profile_id=?"
        args.append(profile_id)
    sql += " ORDER BY e.recheck_due_at ASC LIMIT 200"
    return db.rows(conn, sql, tuple(args))


def due_breach_reviews(conn, profile_id: int | None = None):
    sql = (
        "SELECT bi.*, p.name profile_name "
        "FROM breach_incidents bi "
        "JOIN profiles p ON p.id=bi.profile_id "
        "WHERE bi.recheck_due_at IS NOT NULL AND bi.recheck_due_at!='' AND bi.recheck_due_at<=? "
        "AND bi.status IN ('open','in_progress')"
    )
    args: list = [now()]
    if profile_id is not None:
        sql += " AND bi.profile_id=?"
        args.append(profile_id)
    sql += " ORDER BY bi.recheck_due_at ASC LIMIT 200"
    return db.rows(conn, sql, tuple(args))


def due_account_reviews(conn, profile_id: int | None = None):
    sql = (
        "SELECT oa.*, p.name profile_name "
        "FROM online_accounts oa "
        "JOIN profiles p ON p.id=oa.profile_id "
        "WHERE oa.recheck_due_at IS NOT NULL AND oa.recheck_due_at!='' AND oa.recheck_due_at<=? "
        "AND oa.activity_status IN ('active','dormant','closure_requested')"
    )
    args: list = [now()]
    if profile_id is not None:
        sql += " AND oa.profile_id=?"
        args.append(profile_id)
    sql += " ORDER BY oa.recheck_due_at ASC LIMIT 200"
    return db.rows(conn, sql, tuple(args))


def due_remediation_steps(conn, profile_id: int | None = None):
    sql = (
        "SELECT bs.*, bi.profile_id, bi.breach_name, bi.affected_service, p.name profile_name "
        "FROM breach_remediation_steps bs "
        "JOIN breach_incidents bi ON bi.id=bs.breach_id "
        "JOIN profiles p ON p.id=bi.profile_id "
        "WHERE bs.status='deferred' AND bs.deferred_until!='' AND bs.deferred_until<=? "
        "AND bi.status IN ('open','in_progress')"
    )
    args: list = [now()]
    if profile_id is not None:
        sql += " AND bi.profile_id=?"
        args.append(profile_id)
    sql += " ORDER BY bs.deferred_until ASC LIMIT 200"
    return db.rows(conn, sql, tuple(args))
