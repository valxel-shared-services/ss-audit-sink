from __future__ import annotations

from typing import Any

import psycopg
import pytest

from audit_sink import postgres
from audit_sink.chain import GENESIS, link

from .conftest import event, record


def sink(db: Any) -> postgres.PostgresSink:
    postgres.setup(db)
    postgres.setup(db)  # idempotent
    return postgres.PostgresSink(db)


def test_events_are_stored_queryable_and_chained(db: Any) -> None:
    s = sink(db)
    e0, e1 = event(), event("tool.create_task", ("p-1", "t-9"))
    out = s.write([record(1, e1), record(0, e0)])
    assert (out.events, out.rejects, out.duplicates) == (2, 0, 0)
    rows = db.execute(
        'SELECT "offset", event_id, action, actor_id, resource_type, resource_ids, data_class, trace_id,'
        ' prev_hash, hash FROM audit_events ORDER BY "offset"'
    ).fetchall()
    assert [(r[0], r[1], r[2], r[3], r[4], r[5], r[6]) for r in rows] == [
        (0, e0["id"], "tool.find_patient", "nurse-7", "patient", ["p-1"], "phi"),
        (1, e1["id"], "tool.create_task", "nurse-7", "patient", ["p-1", "t-9"], "phi"),
    ]
    assert rows[0][7] == "ab" * 16
    assert rows[0][8] == GENESIS and rows[0][9] == link(GENESIS, "audit.v1", 0, 0, e0)
    assert rows[1][8] == rows[0][9]
    # Who touched patient p-1, from the index:
    assert (
        db.execute("SELECT count(*) FROM audit_events WHERE resource_ids @> ARRAY['p-1']").fetchone()[0] == 2
    )
    assert postgres.verify(db, "audit.v1", 0) == (2, None)


def test_redelivered_records_are_not_stored_twice_and_the_chain_continues(db: Any) -> None:
    s = sink(db)
    s.write([record(0), record(1)])
    out = s.write([record(1), record(2), record(0, partition=1)])  # a redelivery, then new records
    assert (out.events, out.duplicates) == (2, 1)
    assert postgres.verify(db, "audit.v1", 0) == (3, None)
    assert postgres.verify(db, "audit.v1", 1) == (1, None)
    assert postgres.partitions(db) == [("audit.v1", 0), ("audit.v1", 1)]


def test_messages_that_arent_audit_events_are_kept_aside(db: Any) -> None:
    s = sink(db)
    out = s.write(
        [record(0, b"not json"), record(1, {"type": "other"}), record(2), record(3, {**event(), "id": ""})]
    )
    assert (out.events, out.rejects) == (1, 3)
    reasons = [r[0] for r in db.execute('SELECT reason FROM audit_rejects ORDER BY "offset"')]
    assert (
        reasons[0].startswith("not JSON")
        and "not a valxel.audit.v1 event" in reasons[1]
        and reasons[2] == "missing id"
    )
    assert s.write([record(0, b"not json")]).duplicates == 1


def test_the_table_is_append_only(db: Any) -> None:
    s = sink(db)
    s.write([record(0)])
    for stmt in ("UPDATE audit_events SET action = 'x'", "DELETE FROM audit_events", "TRUNCATE audit_events"):
        with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
            db.execute(stmt)


def test_verify_finds_a_changed_or_missing_row(db: Any) -> None:
    s = sink(db)
    s.write([record(i) for i in range(4)])
    db.execute(
        "ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_change"
    )  # an attacker with owner rights
    db.execute(
        """UPDATE audit_events SET event = jsonb_set(event, '{data,actor,id}', '"someone-else"')"""
        """ WHERE "offset" = 2"""
    )
    n, broken = postgres.verify(db, "audit.v1", 0)
    assert n == 2 and broken is not None and broken.offset == 2 and "changed" in broken.reason
    db.execute("""DELETE FROM audit_events WHERE "offset" = 2""")
    n, broken = postgres.verify(db, "audit.v1", 0)
    assert broken is not None and broken.offset == 3 and "missing" in broken.reason


def test_the_writer_role_adds_rows_but_cannot_change_the_tables_or_their_triggers(db: Any) -> None:
    role = f"writer_{db.info.dbname[-6:]}"
    db.execute(f"DROP ROLE IF EXISTS {role}")
    db.execute(f"CREATE ROLE {role}")
    try:
        postgres.setup(db)
        postgres.grant(db, role)
        db.execute(f"SET ROLE {role}")
        db.execute(
            'INSERT INTO audit_rejects (topic, partition, "offset", reason, raw) VALUES (%s, 0, 1, %s, %s)',
            ("t", "bad", b"x"),
        )
        db.execute("UPDATE audit_rejects SET replayed_at = now()")
        assert db.execute("SELECT count(*) FROM audit_events").fetchone()[0] == 0
        for stmt in (
            "DROP TRIGGER audit_events_no_change ON audit_events",
            "UPDATE audit_rejects SET reason = 'x'",
            "TRUNCATE audit_rejects",
        ):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                db.execute(stmt)
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            postgres.setup(db)
    finally:
        db.execute("RESET ROLE")
        db.execute(f"DROP OWNED BY {role}")
        db.execute(f"DROP ROLE {role}")


@pytest.mark.parametrize(
    "bad",
    [
        event(ids=("p\x00",)),
        event(ids=("p\ud800",)),
        event(details={"n\x00": 1}),
        b'{"a":' * 200_000,
        {**event(), "time": "0001-01-01T00:00:00"},
    ],
    ids=["nul", "surrogate", "nul-key", "nested", "time"],
)
def test_a_record_that_can_never_be_stored_is_set_aside_alone(db: Any, bad: Any) -> None:
    s = sink(db)
    batch = [record(0), record(1, bad), record(2)]
    out = s.write(batch)
    assert (out.events, out.rejects, out.gaps) == (2, 1, 0)
    assert postgres.verify(db, "audit.v1", 0) == (2, None)
    assert s.write(batch).duplicates == 3  # a restart before the commit adds no second copy
    assert all(r.line() for r in batch)  # and the archive takes it too


def test_a_database_problem_is_retried_never_filed_as_a_reject(db: Any) -> None:
    s = sink(db)
    db.execute("ALTER TABLE audit_events RENAME COLUMN action TO gone")
    with pytest.raises(psycopg.errors.UndefinedColumn):
        s.write([record(0)])
    db.execute("ALTER TABLE audit_events RENAME COLUMN gone TO action")
    db.execute("ALTER TABLE audit_rejects RENAME TO away")
    with pytest.raises(psycopg.errors.UndefinedTable):  # nor is a reject that couldn't be kept skipped
        s.write([record(0), record(1, b"junk")])
    db.execute("ALTER TABLE away RENAME TO audit_rejects")
    assert (s.write([record(0), record(1, b"junk")]).rejects, postgres.verify(db, "audit.v1", 0)[0]) == (1, 1)


def test_a_resent_event_counts_once_and_a_conflicting_one_is_flagged(db: Any) -> None:
    s = sink(db)
    e = event()
    other = {**e, "data": {**e["data"], "outcome": "denied"}}
    elsewhere = {**other, "source": "emr/billing"}  # another source's ids are its own
    assert s.write([record(0, e), record(7, e, partition=1), record(1, elsewhere)]).conflicts == 0
    assert db.execute("SELECT count(*) FROM audit_events").fetchone()[0] == 3  # every delivery is kept
    assert db.execute("SELECT count(*) FROM audit_events_unique").fetchone()[0] == 2
    assert postgres.completeness(db) == {"rejects": 0, "repeats": 1, "conflicts": 0}
    assert s.write([record(2, other)]).conflicts == 1
    assert db.execute("SELECT count(*) FROM audit_events_unique").fetchone()[0] == 3  # both versions show
    assert db.execute(
        "SELECT source, event_id, versions, deliveries FROM audit_event_conflicts"
    ).fetchall() == [("emr/care", e["id"], 2, 3)]


def test_offsets_that_never_arrived_are_reported(db: Any) -> None:
    s = sink(db)
    assert s.write([record(5), record(6, b"junk"), record(7)]).gaps == 0  # a reject isn't a gap
    assert s.write([record(500)]).gaps == 1
    assert postgres.gaps(db, "audit.v1", 0) == [(8, 499)]
    assert postgres.verify(db, "audit.v1", 0) == (3, None)


@pytest.mark.parametrize("n", [1e16, 1e300, 0.1, 1e-7, 1.0, -0.0])
def test_numbers_verify_as_postgres_returns_them(db: Any, n: float) -> None:
    s = sink(db)
    s.write([record(0, event(details={"n": n})), record(1)])
    assert postgres.verify(db, "audit.v1", 0) == (2, None)


def test_a_reject_can_only_be_marked_replayed_once(db: Any) -> None:
    s = sink(db)
    s.write([record(0, b"junk")])
    postgres.mark_replayed(db, "audit.v1", [(0, 0)])
    for stmt in (
        "UPDATE audit_rejects SET replayed_at = NULL",
        "UPDATE audit_rejects SET reason = 'x'",
        "DELETE FROM audit_rejects",
        "TRUNCATE audit_rejects",
    ):
        with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
            db.execute(stmt)
