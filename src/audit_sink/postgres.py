"""The queryable copy: an append-only, hash-chained Postgres table.

Rows are keyed by their Kafka coordinates, so a redelivered batch (after a crash before the
offsets were committed) inserts nothing twice. Within a partition each row's hash covers the
previous row's (chain.py); writers take a per-partition advisory lock, so two replicas briefly
holding the same partition during a rebalance can't fork the chain. Triggers refuse UPDATE,
DELETE and TRUNCATE; grant the sink's database role INSERT and SELECT only, and keep table
ownership with a separate role.

Messages that aren't audit events, or that Postgres can never store (a NUL character, say), are kept
in `audit_rejects` with the reason, not dropped. Any other database error is raised, so the batch is
retried: an outage or a missing permission never turns a good record into a reject.

Producers resend an event whose acknowledgement they lost, with the same id, so one event can arrive
at two offsets. Both rows stay, as evidence and as links of the chain; `audit_events_unique` shows an
exact repeat once, and `audit_event_conflicts` lists ids that came with different content.

`replayable` finds the ones refused only for an event type the sink now accepts (valxel.audit.v1
before this sink knew it), so `audit-sink replay-rejects` can publish them to the topic again: they
join the chain at new offsets, never rewriting it.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from .chain import GENESIS, link
from .records import Record

log = logging.getLogger("audit_sink")

SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS audit_events (
        topic         text        NOT NULL,
        partition     integer     NOT NULL,
        "offset"      bigint      NOT NULL,
        event_id      text        NOT NULL,
        time          timestamptz NOT NULL,
        product       text        NOT NULL DEFAULT '',
        service       text        NOT NULL DEFAULT '',
        environment   text        NOT NULL DEFAULT '',
        data_class    text        NOT NULL DEFAULT '',
        action        text        NOT NULL,
        actor_id      text        NOT NULL DEFAULT '',
        actor_type    text        NOT NULL DEFAULT '',
        on_behalf_of  text        NOT NULL DEFAULT '',
        resource_type text        NOT NULL DEFAULT '',
        resource_ids  text[]      NOT NULL DEFAULT '{}',
        outcome       text        NOT NULL DEFAULT '',
        trace_id      text        NOT NULL DEFAULT '',
        event         jsonb       NOT NULL,
        prev_hash     text        NOT NULL,
        hash          text        NOT NULL,
        received_at   timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (topic, partition, "offset")
    )
    """,
    "CREATE INDEX IF NOT EXISTS audit_events_resource ON audit_events USING gin (resource_ids)",
    "CREATE INDEX IF NOT EXISTS audit_events_actor ON audit_events (actor_id, time)",
    "CREATE INDEX IF NOT EXISTS audit_events_time ON audit_events (time)",
    "CREATE INDEX IF NOT EXISTS audit_events_trace ON audit_events (trace_id) WHERE trace_id <> ''",
    "CREATE INDEX IF NOT EXISTS audit_events_event_id ON audit_events (event_id)",
    """
    CREATE TABLE IF NOT EXISTS audit_rejects (
        topic       text        NOT NULL,
        partition   integer     NOT NULL,
        "offset"    bigint      NOT NULL,
        reason      text        NOT NULL,
        raw         bytea       NOT NULL,
        received_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (topic, partition, "offset")
    )
    """,
    "ALTER TABLE audit_rejects ADD COLUMN IF NOT EXISTS replayed_at timestamptz",
    """
    CREATE OR REPLACE FUNCTION audit_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
        RAISE EXCEPTION 'the audit trail is append-only: % on % is not allowed', TG_OP, TG_TABLE_NAME;
    END $$
    """,
    "DROP TRIGGER IF EXISTS audit_events_no_change ON audit_events",
    """CREATE TRIGGER audit_events_no_change BEFORE UPDATE OR DELETE ON audit_events
       FOR EACH ROW EXECUTE FUNCTION audit_append_only()""",
    "DROP TRIGGER IF EXISTS audit_events_no_truncate ON audit_events",
    """CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events
       FOR EACH STATEMENT EXECUTE FUNCTION audit_append_only()""",
    # A reject is evidence too: it can only be marked replayed, once.
    "DROP TRIGGER IF EXISTS audit_rejects_no_change ON audit_rejects",
    """CREATE TRIGGER audit_rejects_no_change BEFORE UPDATE ON audit_rejects FOR EACH ROW
       WHEN (OLD.replayed_at IS NOT NULL OR (OLD.topic, OLD.partition, OLD."offset", OLD.reason, OLD.raw,
             OLD.received_at) IS DISTINCT FROM (NEW.topic, NEW.partition, NEW."offset", NEW.reason, NEW.raw,
             NEW.received_at))
       EXECUTE FUNCTION audit_append_only()""",
    "DROP TRIGGER IF EXISTS audit_rejects_no_delete ON audit_rejects",
    """CREATE TRIGGER audit_rejects_no_delete BEFORE DELETE ON audit_rejects
       FOR EACH ROW EXECUTE FUNCTION audit_append_only()""",
    "DROP TRIGGER IF EXISTS audit_rejects_no_truncate ON audit_rejects",
    """CREATE TRIGGER audit_rejects_no_truncate BEFORE TRUNCATE ON audit_rejects
       FOR EACH STATEMENT EXECUTE FUNCTION audit_append_only()""",
    # Hides only an exact repeat, so content that differs under one id always stays visible.
    """
    CREATE OR REPLACE VIEW audit_events_unique AS
    SELECT e.* FROM audit_events e WHERE NOT EXISTS (
        SELECT 1 FROM audit_events d
        WHERE d.event_id = e.event_id AND d.event = e.event
          AND (d.received_at, d.topic, d.partition, d."offset")
            < (e.received_at, e.topic, e.partition, e."offset")
    )
    """,
    """
    CREATE OR REPLACE VIEW audit_event_conflicts AS
    SELECT event->>'source' AS source, event_id, count(DISTINCT event) AS versions, count(*) AS deliveries
    FROM audit_events GROUP BY 1, 2 HAVING count(DISTINCT event) > 1
    """,
)


def setup(conn: psycopg.Connection[Any]) -> None:
    with conn.transaction():
        for stmt in SCHEMA:
            conn.execute(stmt)


def grant(conn: psycopg.Connection[Any], role: str, password: str = "") -> None:
    """What the sink's writer role may do, and nothing more: read and add audit rows, and mark a
    reject as replayed. The tables, triggers and this grant stay with their owner, so turning the
    triggers off takes a different credential. With a password, the role is created to log in
    (or its password reset)."""
    from psycopg import sql

    # Role names and passwords can't be bound parameters in DDL; psycopg.sql quotes them
    # (Identifier, Literal) and joins the parts, so no SQL is built from strings.
    def ddl(*parts: sql.Composable) -> sql.Composed:
        return sql.SQL(" ").join(parts)

    who = sql.Identifier(role)
    with conn.transaction():
        if password:
            exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone()
            verb = sql.SQL("ALTER ROLE") if exists else sql.SQL("CREATE ROLE")
            conn.execute(ddl(verb, who, sql.SQL("WITH LOGIN PASSWORD"), sql.Literal(password)))
        conn.execute(ddl(sql.SQL("GRANT SELECT, INSERT ON audit_events TO"), who))
        conn.execute(ddl(sql.SQL("GRANT SELECT ON audit_events_unique, audit_event_conflicts TO"), who))
        conn.execute(ddl(sql.SQL("GRANT SELECT, INSERT, UPDATE (replayed_at) ON audit_rejects TO"), who))


@dataclass
class Written:
    events: int = 0
    rejects: int = 0
    duplicates: int = 0  # the same Kafka record again
    conflicts: int = 0  # an id already stored with different content
    gaps: int = 0  # jumps in a partition's offsets


class PostgresSink:
    name = "postgres"

    def __init__(self, conn: psycopg.Connection[Any]) -> None:
        self.conn = conn

    def write(self, records: Iterable[Record]) -> Written:
        """Insert a batch in one transaction; the caller commits Kafka offsets after this returns."""
        out = Written()
        by_partition: dict[tuple[str, int], list[Record]] = {}
        for r in records:
            by_partition.setdefault((r.topic, r.partition), []).append(r)
        with self.conn.transaction():
            for (topic, partition), rows in sorted(by_partition.items()):
                self.conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s), %s)", (topic, partition))
                prev = self._last_hash(topic, partition)
                last = self._last_offset(topic, partition)
                for r in sorted(rows, key=lambda r: r.offset):
                    if self._seen(r):
                        out.duplicates += 1
                        continue
                    if last is not None and r.offset > last + 1:
                        out.gaps += 1
                        log.warning(
                            "offsets %d-%d of %s/%d never arrived", last + 1, r.offset - 1, topic, partition
                        )
                    last = r.offset if last is None else max(last, r.offset)
                    try:
                        # A savepoint: a record Postgres can't store is undone alone, not with its batch.
                        with self.conn.transaction():
                            event = self._as_stored(r.event())
                            h = link(prev, topic, partition, r.offset, event)
                            conflict = self._conflicts(event)
                            self._insert(r, event, prev, h)
                    except (ValueError, psycopg.DataError, psycopg.errors.ProgramLimitExceeded) as exc:
                        self.conn.execute(
                            'INSERT INTO audit_rejects (topic, partition, "offset", reason, raw)'
                            " VALUES (%s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
                            (topic, partition, r.offset, _printable(exc), r.raw),
                        )
                        out.rejects += 1
                        continue
                    if conflict:
                        out.conflicts += 1
                        log.warning(
                            "event %s at %s/%d/%d differs from the one stored under its id",
                            ascii(event["id"]),
                            topic,
                            partition,
                            r.offset,
                        )
                    prev = h
                    out.events += 1
        return out

    def _last_hash(self, topic: str, partition: int) -> str:
        row = self.conn.execute(
            "SELECT hash FROM audit_events WHERE topic = %s AND partition = %s"
            ' ORDER BY "offset" DESC LIMIT 1',
            (topic, partition),
        ).fetchone()
        return str(row[0]) if row else GENESIS

    def _last_offset(self, topic: str, partition: int) -> int | None:
        row = self.conn.execute(
            'SELECT greatest((SELECT max("offset") FROM audit_events WHERE topic = %s AND partition = %s),'
            ' (SELECT max("offset") FROM audit_rejects WHERE topic = %s AND partition = %s))',
            (topic, partition) * 2,
        ).fetchone()
        return int(row[0]) if row and row[0] is not None else None

    def _as_stored(self, event: dict[str, Any]) -> dict[str, Any]:
        """The event as Postgres gives it back (1e16 returns as an integer), which is what verify hashes."""
        row = self.conn.execute("SELECT %s::jsonb", (Jsonb(event),)).fetchone()
        assert row is not None
        stored: dict[str, Any] = row[0]
        return stored

    def _conflicts(self, event: dict[str, Any]) -> bool:
        return (
            self.conn.execute(
                "SELECT 1 FROM audit_events WHERE event_id = %s AND event->>'source' IS NOT DISTINCT FROM %s"
                " AND event <> %s LIMIT 1",
                (str(event["id"]), event.get("source"), Jsonb(event)),
            ).fetchone()
            is not None
        )

    def _seen(self, r: Record) -> bool:
        return (
            self.conn.execute(
                'SELECT 1 FROM audit_events WHERE topic = %s AND partition = %s AND "offset" = %s'
                " UNION ALL SELECT 1 FROM audit_rejects"
                ' WHERE topic = %s AND partition = %s AND "offset" = %s',
                (r.topic, r.partition, r.offset) * 2,
            ).fetchone()
            is not None
        )

    def _insert(self, r: Record, e: dict[str, Any], prev: str, h: str) -> None:
        d = e["data"]
        actor = d.get("actor") or {}
        resource = d.get("resource") or {}
        self.conn.execute(
            """INSERT INTO audit_events (topic, partition, "offset", event_id, time, product, service,
                   environment, data_class, action, actor_id, actor_type, on_behalf_of, resource_type,
                   resource_ids, outcome, trace_id, event, prev_hash, hash)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (
                r.topic,
                r.partition,
                r.offset,
                str(e["id"]),
                e["time"],
                str(d.get("product") or ""),
                str(d.get("service") or ""),
                str(d.get("environment") or ""),
                str(d.get("data_class") or ""),
                str(d.get("action") or ""),
                str(actor.get("id") or ""),
                str(actor.get("type") or ""),
                str(d.get("on_behalf_of") or ""),
                str(resource.get("type") or ""),
                [str(i) for i in resource.get("ids") or []],
                str(d.get("outcome") or ""),
                str(d.get("trace_id") or ""),
                Jsonb(e),
                prev,
                h,
            ),
        )


def _printable(exc: Exception) -> str:
    """The reason as text Postgres always stores: the error may quote what it couldn't."""
    return str(exc).encode("ascii", "backslashreplace").decode().replace("\0", "\\0")[:500]


@dataclass(frozen=True)
class Break:
    topic: str
    partition: int
    offset: int
    reason: str


def verify(conn: psycopg.Connection[Any], topic: str, partition: int) -> tuple[int, Break | None]:
    """Recompute a partition's chain. Returns how many rows were checked and the first break."""
    prev, n = GENESIS, 0
    for offset, event, stored_prev, stored in _rows(conn, topic, partition):
        if stored_prev != prev:
            return n, Break(
                topic, partition, offset, "previous hash doesn't match: a row is missing or was replaced"
            )
        expected = link(prev, topic, partition, offset, event)
        if stored != expected:
            return n, Break(topic, partition, offset, "hash doesn't match the event: the row was changed")
        prev, n = stored, n + 1
    return n, None


def gaps(conn: psycopg.Connection[Any], topic: str, partition: int) -> list[tuple[int, int]]:
    """Offset ranges (first, last) between stored records that never arrived. Not proof of loss: an aborted
    transaction leaves one too. Kafka expiring records while the sink was down looks the same."""
    rows = conn.execute(
        'SELECT prev + 1, "offset" - 1 FROM (SELECT "offset", lag("offset") OVER (ORDER BY "offset") AS prev'
        ' FROM (SELECT "offset" FROM audit_events WHERE topic = %s AND partition = %s'
        ' UNION SELECT "offset" FROM audit_rejects WHERE topic = %s AND partition = %s) o) g'
        ' WHERE "offset" > prev + 1 ORDER BY 1',
        (topic, partition) * 2,
    ).fetchall()
    return [(int(a), int(b)) for a, b in rows]


def completeness(conn: psycopg.Connection[Any]) -> dict[str, int]:
    """What an intact chain doesn't say: rejects never replayed, exact repeats, and conflicting ids."""
    row = conn.execute(
        "SELECT (SELECT count(*) FROM audit_rejects WHERE replayed_at IS NULL),"
        " (SELECT count(*) FROM audit_events) - (SELECT count(*) FROM audit_events_unique),"
        " (SELECT count(*) FROM audit_event_conflicts)"
    ).fetchone()
    assert row is not None
    return {"rejects": int(row[0]), "repeats": int(row[1]), "conflicts": int(row[2])}


def _rows(conn: psycopg.Connection[Any], topic: str, partition: int) -> Iterator[tuple[int, Any, str, str]]:
    with conn.transaction(), conn.cursor(name="audit_verify") as cur:
        cur.execute(
            'SELECT "offset", event, prev_hash, hash FROM audit_events'
            ' WHERE topic = %s AND partition = %s ORDER BY "offset"',
            (topic, partition),
        )
        for offset, event, prev, h in cur:
            yield int(offset), event if not isinstance(event, str) else json.loads(event), str(prev), str(h)


def partitions(conn: psycopg.Connection[Any]) -> list[tuple[str, int]]:
    rows = conn.execute(
        "SELECT topic, partition FROM audit_events"
        " UNION SELECT topic, partition FROM audit_rejects ORDER BY 1, 2"
    ).fetchall()
    return [(str(t), int(p)) for t, p in rows]


def replayable(conn: psycopg.Connection[Any], topic: str) -> list[tuple[int, int, bytes]]:
    """Rejects on `topic` that are audit events now (refused only for their type), not yet replayed:
    (partition, offset, raw), oldest first."""
    rows = conn.execute(
        'SELECT partition, "offset", raw FROM audit_rejects WHERE topic = %s AND replayed_at IS NULL'
        ' AND reason LIKE %s ORDER BY received_at, partition, "offset"',
        (topic, "not a %audit.v1 event"),
    ).fetchall()
    out = []
    for partition, offset, raw in rows:
        try:
            Record(topic, int(partition), int(offset), 0, "", bytes(raw)).event()
        except ValueError:
            continue  # still not an audit event
        out.append((int(partition), int(offset), bytes(raw)))
    return out


def mark_replayed(conn: psycopg.Connection[Any], topic: str, done: list[tuple[int, int]]) -> None:
    with conn.transaction():
        for partition, offset in done:
            conn.execute(
                "UPDATE audit_rejects SET replayed_at = now()"
                ' WHERE topic = %s AND partition = %s AND "offset" = %s',
                (topic, partition, offset),
            )
