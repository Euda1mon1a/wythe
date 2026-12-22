"""Schema changes for databases that already hold data.

An installed Wythe creates its tables with ``create_all``, which never alters a table that
exists, and the wheel does not ship Alembic. Each change here therefore runs from
``initialize_database`` as well as from its Alembic revision, and does nothing once applied.
"""

from __future__ import annotations

from sqlalchemy import (
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    UniqueConstraint,
    inspect,
    text,
)
from sqlalchemy.engine import Connection
from sqlalchemy.schema import CreateIndex, CreateTable

_BASELINES = "atlas_ratchet_baselines"
_REBUILT = "atlas_ratchet_baselines_rebuilt"
_POLICIES = "atlas_rule_policies"
_RULE_LINK = "fk_ratchet_baselines_rule_code"


def _baselines_table(name: str, *, rule_link: bool) -> Table:
    """The table as of this change. Later columns belong to later changes, not here."""
    meta = MetaData()
    Table("atlas_targets", meta, Column("id", Integer, primary_key=True))
    Table(_POLICIES, meta, Column("rule_code", String(32), primary_key=True))
    link = [ForeignKey(f"{_POLICIES}.rule_code", ondelete="CASCADE")] if rule_link else []
    return Table(
        name,
        meta,
        Column("id", Integer, primary_key=True),
        Column(
            "target_id", Integer, ForeignKey("atlas_targets.id", ondelete="CASCADE"), nullable=False
        ),
        Column("rule_code", String(32), *link, nullable=False),
        Column("max_allowed_count", Integer, nullable=False),
        Column("recorded_commit", String(64), nullable=False),
        Column("recorded_by", String(64), nullable=False),
        Column("recorded_at", DateTime(timezone=True), nullable=False),
        Column("note", Text, nullable=False),
        UniqueConstraint("target_id", "rule_code", name="uq_ratchet_target_rule"),
    )


def _rule_links(conn: Connection) -> list[str | None]:
    """Names of the foreign keys from baselines to rule policies (SQLite leaves them unnamed)."""
    return [
        fk["name"]
        for fk in inspect(conn).get_foreign_keys(_BASELINES)
        if fk["referred_table"] == _POLICIES
    ]


def _begin_immediate(conn: Connection) -> None:
    # The sqlite3 driver opens no transaction for DDL, so a failed rebuild would stay half done.
    if not conn.connection.dbapi_connection.in_transaction:
        conn.exec_driver_sql("BEGIN IMMEDIATE")


def _rebuild_sqlite_baselines(conn: Connection, *, rule_link: bool) -> None:
    """SQLite cannot drop or add a foreign key in place, so copy the rows to a new table."""
    new = _baselines_table(_REBUILT, rule_link=rule_link)
    names = [col.name for col in new.columns]
    found = {col["name"] for col in inspect(conn).get_columns(_BASELINES)}
    if found != set(names):
        raise RuntimeError(
            f"{_BASELINES} has unexpected columns {sorted(found ^ set(names))}; it was not changed."
        )
    cols = ", ".join(names)
    before = conn.execute(text(f"SELECT COUNT(*) FROM {_BASELINES}")).scalar_one()
    conn.execute(CreateTable(new))
    conn.execute(text(f"INSERT INTO {_REBUILT} ({cols}) SELECT {cols} FROM {_BASELINES}"))
    after = conn.execute(text(f"SELECT COUNT(*) FROM {_REBUILT}")).scalar_one()
    if after != before:
        raise RuntimeError(f"Copied {after} of {before} gate baselines; nothing was changed.")
    conn.execute(text(f"DROP TABLE {_BASELINES}"))
    conn.execute(text(f"ALTER TABLE {_REBUILT} RENAME TO {_BASELINES}"))
    current = _baselines_table(_BASELINES, rule_link=rule_link)
    conn.execute(CreateIndex(Index(f"ix_{_BASELINES}_target_id", current.c.target_id)))


def allow_plugin_rule_baselines(conn: Connection) -> bool:
    """Let a gate baseline name any rule the gate counts, including a plugin's (#174).

    Returns whether the table changed. Every saved baseline is kept.
    """
    if not _rule_links(conn):
        return False
    if conn.dialect.name == "sqlite":
        _begin_immediate(conn)
        if not _rule_links(conn):  # another process finished while this one waited
            return False
        _rebuild_sqlite_baselines(conn, rule_link=False)
        return True
    quote = conn.dialect.identifier_preparer.quote
    for name in _rule_links(conn):
        conn.execute(text(f"ALTER TABLE {_BASELINES} DROP CONSTRAINT IF EXISTS {quote(str(name))}"))
    return True


def require_builtin_rule_baselines(conn: Connection) -> bool:
    """Undo ``allow_plugin_rule_baselines``. Refuses while a plugin rule has a baseline.

    An older Wythe also runs on the changed table, so going back does not need this.
    """
    if _rule_links(conn):
        return False
    if conn.dialect.name == "sqlite":
        _begin_immediate(conn)
    extra = conn.execute(
        text(
            f"SELECT DISTINCT rule_code FROM {_BASELINES} "
            f"WHERE rule_code NOT IN (SELECT rule_code FROM {_POLICIES}) ORDER BY rule_code"
        )
    ).scalars().all()
    if extra:
        raise RuntimeError(
            "Gate baselines are saved for rules that are not built in: "
            + ", ".join(extra)
            + ". Delete those baselines before going back, or keep this version of the table."
        )
    if conn.dialect.name == "sqlite":
        _rebuild_sqlite_baselines(conn, rule_link=True)
    else:
        conn.execute(
            text(
                f"ALTER TABLE {_BASELINES} ADD CONSTRAINT {_RULE_LINK} FOREIGN KEY (rule_code) "
                f"REFERENCES {_POLICIES} (rule_code) ON DELETE CASCADE"
            )
        )
    return True
