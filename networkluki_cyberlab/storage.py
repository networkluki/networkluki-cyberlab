"""Local, parameterized result storage and atomic report export."""

from __future__ import annotations

from collections.abc import Callable, Iterable
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import tempfile
import unicodedata
from datetime import date, datetime, timedelta, timezone
from . import __version__
from . import intel as _intel

MAX_RESULT_BYTES = 2 * 1024 * 1024
MAX_HISTORY_BYTES = 16 * 1024 * 1024
MAX_CASE_RESULTS = 1000
CASE_MODULES = ("evidence", "disk_image", "memory", "metadata", "timeline", "assistant")
MAX_TASKS_PER_PROJECT = 1000
TASK_CATEGORIES = frozenset({"daily", "server", "development"})
TASK_STATUSES = frozenset({"open", "done"})
CUSTODY_ACTIONS = frozenset({"acquired", "verified", "analyzed", "transferred", "note"})
MAX_CUSTODY_EVENTS_PER_PROJECT = 10_000
MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_GRAPH_EXPORT_BYTES = 64 * 1024 * 1024
MAX_INTEL_EXPORT_EDGES = 1_000_000
CUSTODY_GENESIS = "0" * 64
MAX_INTEL_ENTITIES_PER_PROJECT = 100_000
MAX_INTEL_WATCHES_PER_PROJECT = 200
MAX_INTEL_PAYLOAD_BYTES = 256 * 1024
MIN_WATCH_MINUTES, MAX_WATCH_MINUTES = 60, 43_200
PREFERENCE_NAMES = frozenset({"language", "theme"})
MAX_PREFERENCE_CHARS = 32
_CUSTODY_FIELDS = ("project", "sequence", "created_at", "action", "examiner", "evidence",
                   "evidence_sha256", "note", "record_id", "previous_hash")
_LONE_SURROGATE = re.compile(r"[\ud800-\udfff]")


def _invalid_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant: {value}")


def data_directory() -> Path:
    """Return a platform-specific user directory, never the current directory."""
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        configured = os.environ.get("XDG_DATA_HOME", "")
        base = Path(configured) if configured and Path(configured).is_absolute() else Path.home() / ".local" / "share"
    if not base.is_absolute():
        raise ValueError("Application data directory must be absolute")
    return base / "NetworkLuki-CyberLab"


def _text(value: str, label: str, maximum: int) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be text")
    value = value.strip()
    if not value or len(value) > maximum or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError(f"{label} must be 1–{maximum} printable characters")
    return value


def _task_text(value: str, label: str, maximum: int) -> str:
    if isinstance(value, str) and not value.isprintable():
        raise ValueError(f"{label} must contain printable characters")
    return _text(value, label, maximum)


def _positive_id(value: int, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 2**63 - 1:
        raise ValueError(f"{label} must be a positive integer")
    return value


def _plain_name(value: str) -> str:
    """Turn no-break and other special spaces into ordinary ones and drop invisible format characters."""
    categories = ((char, unicodedata.category(char)) for char in value)
    return "".join(" " if category.startswith("Z") else char for char, category in categories if category != "Cf")


def _escape_surrogates(encoded_json: str) -> str:
    """Write undecodable file-name bytes as a visible \\uXXXX, like the Forensics lab, so the JSON can be saved as UTF-8."""
    return _LONE_SURROGATE.sub(lambda match: f"\\\\u{ord(match[0]):04x}", encoded_json)


def _comparable_path(value: str) -> str:
    """One spelling for a path, whether or not its unprintable characters were escaped when it was stored."""
    return os.path.normcase("".join(char if char.isprintable() else f"\\u{ord(char):04x}" for char in value))


def _file_identity(path: str | Path) -> tuple[int, int] | None:
    try:
        info = os.stat(path)
    except (OSError, ValueError):
        return None
    return (info.st_dev, info.st_ino) if info.st_ino else None


def _is_source(source: object, path: Path) -> bool:
    """Tell whether path is the file a stored source_path refers to, by name or as the same file on disk."""
    if not isinstance(source, str) or not source:
        return False
    stored = _comparable_path(source)
    names = {_comparable_path(str(path)), _comparable_path(str(path.resolve()))}
    if stored in names:
        return True
    if not path.exists():
        return False
    # The Forensics lab cuts stored paths at 1,024 characters.
    start = stored.removesuffix(" [truncated]")
    if start != stored and len(stored) >= 1024 and any(name.startswith(start) for name in names):
        return True
    identity = _file_identity(path)
    unescaped = re.sub(r"\\u([0-9a-f]{4})", lambda match: chr(int(match[1], 16)), source)
    return identity is not None and identity in (_file_identity(source), _file_identity(unescaped))


def _is_sha256(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _stored_text(value: bytes) -> str | bytes:
    """Keep damaged text that is not UTF-8 as bytes, so that its row can still be listed and fails verification."""
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError:
        return value


def _custody_hash(event: dict) -> str:
    """Hash a canonical encoding of every custody field, including the previous hash."""
    canonical = json.dumps({field: event[field] for field in _CUSTODY_FIELDS}, sort_keys=True,
                           ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(b"cyberlab-custody-v1\n" + canonical.encode("utf-8")).hexdigest()


def _task_due_date(value: str | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) != 10:
        raise ValueError("Due date must use YYYY-MM-DD or be omitted")
    try:
        parsed = date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError("Due date must be a valid YYYY-MM-DD date") from exc
    if parsed.isoformat() != value:
        raise ValueError("Due date must use YYYY-MM-DD")
    return value


class Store:
    """Open a new database connection per operation, with short transactions."""

    def __init__(self, directory: Path | None = None):
        self.directory = Path(directory) if directory is not None else data_directory()
        if self.directory.is_symlink():
            raise ValueError("Application data directory cannot be a symbolic link")
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix":
            info = self.directory.stat()
            if info.st_uid != os.getuid():
                raise PermissionError("Application data directory must belong to the current user")
            self.directory.chmod(0o700)
        self.path = self.directory / "results.sqlite3"
        if self.path.is_symlink():
            raise ValueError("Database cannot be a symbolic link")
        if self.path.exists():
            info = self.path.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("Database must be an ordinary file without hard links")
            if os.name == "posix" and info.st_uid != os.getuid():
                raise PermissionError("Database must belong to the current user")
        # Create with private permissions before SQLite opens the file.
        created_database = False
        try:
            descriptor = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(descriptor)
            created_database = True
        connection = self._connect()
        try:
            tables = {row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('results', 'tasks')"
            )}
            if not created_database and "results" in tables and "tasks" not in tables:
                self._backup_before_task_migration(connection)
            with connection:
                connection.execute("""CREATE TABLE IF NOT EXISTS results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project TEXT NOT NULL,
                    module TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    payload TEXT NOT NULL
                )""")
                connection.execute("""CREATE TABLE IF NOT EXISTS tasks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project TEXT NOT NULL,
                    title TEXT NOT NULL,
                    category TEXT NOT NULL CHECK(category IN ('daily', 'server', 'development')),
                    due_date TEXT,
                    status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open', 'done')),
                    source_record_id INTEGER REFERENCES results(id),
                    created_at TEXT NOT NULL
                )""")
                connection.execute("CREATE INDEX IF NOT EXISTS tasks_project_id ON tasks(project, id)")
                # Additive table; existing results and tasks are not modified.
                connection.execute("""CREATE TABLE IF NOT EXISTS custody_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project TEXT NOT NULL,
                    sequence INTEGER NOT NULL CHECK(sequence >= 1),
                    created_at TEXT NOT NULL,
                    action TEXT NOT NULL CHECK(action IN ('acquired', 'verified', 'analyzed', 'transferred', 'note')),
                    examiner TEXT NOT NULL,
                    evidence TEXT NOT NULL,
                    evidence_sha256 TEXT,
                    note TEXT NOT NULL,
                    record_id INTEGER REFERENCES results(id),
                    previous_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    UNIQUE(project, sequence)
                )""")
                # Infrastructure intelligence graph; additive tables.
                connection.execute("""CREATE TABLE IF NOT EXISTS intel_entities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    value TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    UNIQUE(project, kind, value)
                )""")
                connection.execute("""CREATE TABLE IF NOT EXISTS intel_edges (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project TEXT NOT NULL,
                    source_id INTEGER NOT NULL REFERENCES intel_entities(id),
                    target_id INTEGER NOT NULL REFERENCES intel_entities(id),
                    relation TEXT NOT NULL,
                    provenance TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    ended_at TEXT,
                    UNIQUE(project, source_id, target_id, relation, provenance)
                )""")
                connection.execute("CREATE INDEX IF NOT EXISTS intel_edges_target ON intel_edges(project, target_id)")
                connection.execute("""CREATE TABLE IF NOT EXISTS intel_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project TEXT NOT NULL,
                    entity_id INTEGER NOT NULL REFERENCES intel_entities(id),
                    provenance TEXT NOT NULL,
                    collected_at TEXT NOT NULL,
                    confirmed_at TEXT NOT NULL,
                    digest TEXT NOT NULL,
                    payload TEXT NOT NULL
                )""")
                connection.execute("CREATE INDEX IF NOT EXISTS intel_snapshots_entity ON intel_snapshots(entity_id, provenance, id)")
                connection.execute("""CREATE TABLE IF NOT EXISTS intel_changes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project TEXT NOT NULL,
                    detected_at TEXT NOT NULL,
                    entity_id INTEGER NOT NULL REFERENCES intel_entities(id),
                    provenance TEXT NOT NULL,
                    change TEXT NOT NULL
                )""")
                connection.execute("CREATE INDEX IF NOT EXISTS intel_changes_project ON intel_changes(project, id)")
                connection.execute("""CREATE TABLE IF NOT EXISTS intel_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project TEXT NOT NULL,
                    seed_kind TEXT NOT NULL,
                    seed_value TEXT NOT NULL,
                    run_at TEXT NOT NULL,
                    stats TEXT NOT NULL,
                    errors TEXT NOT NULL
                )""")
                connection.execute("""CREATE TABLE IF NOT EXISTS intel_watchlist (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    value TEXT NOT NULL,
                    interval_minutes INTEGER NOT NULL CHECK(interval_minutes BETWEEN 60 AND 43200),
                    options TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
                    created_at TEXT NOT NULL,
                    last_run_at TEXT,
                    next_run_at TEXT NOT NULL,
                    UNIQUE(project, kind, value)
                )""")
                # Additive table for interface preferences such as language and theme.
                connection.execute("""CREATE TABLE IF NOT EXISTS preferences (
                    name TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )""")
        finally:
            connection.close()
        if os.name == "posix":
            self.path.chmod(0o600)

    def _backup_before_task_migration(self, connection: sqlite3.Connection) -> None:
        """Publish one private, complete pre-migration backup without overwriting."""
        backup = self.directory / "results.pre-workspace.sqlite3"
        if backup.is_symlink():
            raise ValueError("Pre-workspace database backup cannot be a symbolic link")
        if backup.exists():
            raise FileExistsError("Pre-workspace backup already exists; preserve or move it before migrating")
        descriptor, filename = tempfile.mkstemp(prefix=".pre-workspace-", suffix=".sqlite3", dir=self.directory)
        os.close(descriptor)
        temporary = Path(filename)
        try:
            target = sqlite3.connect(temporary, timeout=5)
            try:
                # SQLite backup includes committed WAL data; file copying would not.
                # This must run before entering the schema-write transaction.
                connection.backup(target)
            finally:
                target.close()
            with temporary.open("r+b") as stream:
                stream.flush()
                os.fsync(stream.fileno())
            # Same-filesystem hard-link creation is atomic and fails if the
            # reserved destination appeared concurrently. Never replace it.
            os.link(temporary, backup)
        finally:
            temporary.unlink(missing_ok=True)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def project_name(self, value: str, check: Callable[[str, str, int], str] = _task_text) -> str:
        """Return the name a project is stored under, so every page reads and writes the same project.

        A pasted no-break space or invisible character means the project with the plain name. Results that
        0.3.0 or earlier saved under exactly the pasted name keep that name, so the project stays in one piece.
        """
        name = _text(value, "Project", 100)
        if name.isprintable():
            return name
        connection = self._connect()
        try:
            stored = connection.execute("SELECT 1 FROM results WHERE project = ? LIMIT 1", (name,)).fetchone()
        finally:
            connection.close()
        return name if stored is not None else check(_plain_name(name), "Project", 100)

    @staticmethod
    def _preference_name(name: str) -> str:
        if not isinstance(name, str) or name not in PREFERENCE_NAMES:
            raise ValueError("Unknown preference")
        return name

    @staticmethod
    def _preference_value(value: str) -> str:
        if not isinstance(value, str) or not 1 <= len(value) <= MAX_PREFERENCE_CHARS \
                or not value.isascii() or not value.isprintable():
            raise ValueError(f"Preference value must be 1–{MAX_PREFERENCE_CHARS} printable ASCII characters")
        return value

    def get_preference(self, name: str) -> str | None:
        """Return a stored interface preference; callers validate it against their own allow list."""
        name = self._preference_name(name)
        connection = self._connect()
        try:
            row = connection.execute("SELECT value FROM preferences WHERE name = ?", (name,)).fetchone()
        finally:
            connection.close()
        if row is None:
            return None
        try:
            return self._preference_value(row["value"])
        except ValueError:
            return None

    def set_preference(self, name: str, value: str) -> None:
        name, value = self._preference_name(name), self._preference_value(value)
        connection = self._connect()
        try:
            with connection:
                connection.execute("INSERT INTO preferences(name, value) VALUES (?, ?) "
                                   "ON CONFLICT(name) DO UPDATE SET value = excluded.value", (name, value))
        finally:
            connection.close()

    def add_task(self, project: str, title: str, category: str = "daily",
                 due_date: str | None = None, source_record_id: int | None = None) -> int:
        """Save a human-managed task; linking evidence never executes an action."""
        project = self.project_name(project)
        title = _task_text(title, "Task title", 200)
        if not isinstance(category, str) or category not in TASK_CATEGORIES:
            raise ValueError("Task category must be daily, server or development")
        due_date = _task_due_date(due_date)
        if source_record_id is not None:
            source_record_id = _positive_id(source_record_id, "Source record ID")
        timestamp = datetime.now(timezone.utc).isoformat()
        connection = self._connect()
        try:
            with connection:
                # Serialize the limit check and insertion across app instances.
                connection.execute("BEGIN IMMEDIATE")
                count = connection.execute("SELECT COUNT(*) FROM tasks WHERE project = ?", (project,)).fetchone()[0]
                if count >= MAX_TASKS_PER_PROJECT:
                    raise ValueError(f"A project can contain at most {MAX_TASKS_PER_PROJECT} tasks")
                if source_record_id is not None and connection.execute(
                    "SELECT id FROM results WHERE id = ? AND project = ?", (source_record_id, project)
                ).fetchone() is None:
                    raise ValueError("Source record does not belong to the selected project")
                cursor = connection.execute(
                    "INSERT INTO tasks(project, title, category, due_date, status, source_record_id, created_at) "
                    "VALUES (?, ?, ?, ?, 'open', ?, ?)",
                    (project, title, category, due_date, source_record_id, timestamp),
                )
                return int(cursor.lastrowid)
        finally:
            connection.close()

    def list_tasks(self, project: str, limit: int = 200) -> list[dict]:
        project = self.project_name(project)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("Task limit must be between 1 and 1000")
        connection = self._connect()
        try:
            rows = connection.execute(
                "SELECT id, project, title, category, due_date, status, source_record_id, created_at "
                "FROM tasks WHERE project = ? ORDER BY id DESC LIMIT ?", (project, limit)
            )
            tasks = []
            for row in rows:
                task = dict(row)
                _positive_id(task["id"], "Stored task ID")
                _task_text(task["title"], "Stored task title", 200)
                _task_due_date(task["due_date"])
                if task["category"] not in TASK_CATEGORIES or task["status"] not in TASK_STATUSES:
                    raise ValueError("Stored task category or status is invalid")
                if task["source_record_id"] is not None:
                    _positive_id(task["source_record_id"], "Stored source record ID")
                tasks.append(task)
            return tasks
        finally:
            connection.close()

    def set_task_status(self, project: str, task_id: int, status: str) -> None:
        project = self.project_name(project)
        task_id = _positive_id(task_id, "Task ID")
        if not isinstance(status, str) or status not in TASK_STATUSES:
            raise ValueError("Task status must be open or done")
        connection = self._connect()
        try:
            with connection:
                cursor = connection.execute("UPDATE tasks SET status = ? WHERE id = ? AND project = ?",
                                            (status, task_id, project))
                if cursor.rowcount != 1:
                    raise ValueError("Task not found in the selected project")
        finally:
            connection.close()

    def task_counts(self, project: str) -> dict[str, int]:
        """Count all project tasks; overdue means an open due date before local today."""
        project = self.project_name(project)
        connection = self._connect()
        try:
            row = connection.execute(
                "SELECT COALESCE(SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END), 0) AS open, "
                "COALESCE(SUM(CASE WHEN status = 'done' THEN 1 ELSE 0 END), 0) AS done, "
                "COALESCE(SUM(CASE WHEN status = 'open' AND due_date < ? THEN 1 ELSE 0 END), 0) AS overdue "
                "FROM tasks WHERE project = ?", (date.today().isoformat(), project)
            ).fetchone()
            return {name: int(row[name]) for name in ("open", "done", "overdue")}
        finally:
            connection.close()

    def add_custody_event(self, project: str, action: str, examiner: str, evidence: str,
                          evidence_sha256: str | None = None, note: str = "",
                          record_id: int | None = None) -> dict:
        """Append one hash-chained custody event; events are never updated or deleted."""
        project = self.project_name(project)
        if not isinstance(action, str) or action not in CUSTODY_ACTIONS:
            raise ValueError("Custody action must be acquired, verified, analyzed, transferred or note")
        examiner = _task_text(examiner, "Examiner", 100)
        evidence = _task_text(evidence, "Evidence description", 1024)
        if evidence_sha256 is not None:
            if not isinstance(evidence_sha256, str) or len(evidence_sha256) != 64 or any(
                    c not in "0123456789abcdef" for c in evidence_sha256):
                raise ValueError("Evidence SHA-256 must be 64 lowercase hexadecimal characters")
        if not isinstance(note, str):
            raise ValueError("Custody note must be text")
        note = note.strip()
        if note and not note.isprintable() or len(note) > 2000:
            raise ValueError("Custody note must be at most 2,000 printable characters")
        if record_id is not None:
            record_id = _positive_id(record_id, "Result record ID")
        connection = self._connect()
        try:
            with connection:
                # Serialize sequence allocation across application instances.
                connection.execute("BEGIN IMMEDIATE")
                if record_id is not None and connection.execute(
                    "SELECT id FROM results WHERE id = ? AND project = ?", (record_id, project)
                ).fetchone() is None:
                    raise ValueError("Result record does not belong to the selected project")
                last = connection.execute(
                    "SELECT sequence, entry_hash FROM custody_events WHERE project = ? ORDER BY sequence DESC LIMIT 1",
                    (project,)).fetchone()
                sequence = 1 if last is None else int(last["sequence"]) + 1
                if sequence > MAX_CUSTODY_EVENTS_PER_PROJECT:
                    raise ValueError(f"A project can contain at most {MAX_CUSTODY_EVENTS_PER_PROJECT} custody events")
                event = {"project": project, "sequence": sequence,
                         "created_at": datetime.now(timezone.utc).isoformat(), "action": action,
                         "examiner": examiner, "evidence": evidence, "evidence_sha256": evidence_sha256,
                         "note": note, "record_id": record_id,
                         "previous_hash": CUSTODY_GENESIS if last is None else str(last["entry_hash"])}
                event["entry_hash"] = _custody_hash(event)
                connection.execute(
                    "INSERT INTO custody_events(project, sequence, created_at, action, examiner, evidence, "
                    "evidence_sha256, note, record_id, previous_hash, entry_hash) "
                    "VALUES (:project, :sequence, :created_at, :action, :examiner, :evidence, "
                    ":evidence_sha256, :note, :record_id, :previous_hash, :entry_hash)", event)
                return event
        finally:
            connection.close()

    def list_custody_events(self, project: str) -> list[dict]:
        """Return the log as it is stored; in a damaged database any value can have an unexpected type."""
        project = self.project_name(project)
        connection = self._connect()
        connection.text_factory = _stored_text
        try:
            rows = connection.execute(
                "SELECT project, sequence, created_at, action, examiner, evidence, evidence_sha256, note, "
                "record_id, previous_hash, entry_hash FROM custody_events WHERE project = ? "
                "ORDER BY sequence ASC LIMIT ?", (project, MAX_CUSTODY_EVENTS_PER_PROJECT + 1))
            return [dict(row) for row in rows]
        finally:
            connection.close()

    def verify_custody_chain(self, project: str) -> dict:
        """Recompute every entry hash and link. Tail truncation needs an external head hash."""
        project = self.project_name(project)
        events = self.list_custody_events(project)
        problems: list[str] = []
        previous = CUSTODY_GENESIS
        for expected, event in enumerate(events, 1):
            if len(problems) >= 20:
                problems.append("Further problems omitted.")
                break
            if event["sequence"] != expected:
                problems.append(f"Sequence gap or reordering at event {expected} (found {event['sequence']}).")
            if event["previous_hash"] != previous or not _is_sha256(previous):
                problems.append(f"Event {event['sequence']} does not link to the previous entry hash.")
            if not _is_sha256(event["entry_hash"]):
                problems.append(f"Event {event['sequence']} does not have a valid SHA-256 entry hash.")
            try:
                if _custody_hash(event) != event["entry_hash"]:
                    problems.append(f"Event {event['sequence']} content does not match its entry hash.")
            except Exception:  # stored content of an unexpected type is a finding, never a match
                problems.append(f"Event {event['sequence']} content cannot be hashed; it was not written by CyberLab.")
            previous = event["entry_hash"]
        return {"project": project, "valid": not problems, "events": len(events),
                "head_hash": events[-1]["entry_hash"] if events else None, "problems": problems,
                "verified_at": datetime.now(timezone.utc).isoformat(),
                "note": "Hash chaining detects edits, insertions and deletions inside the log. Deleting the newest "
                        "events or rebuilding the whole chain is only detectable against an externally kept head hash."}

    # ------------------------------------------------------------------ infrastructure intel

    @staticmethod
    def _intel_entity(connection, project: str, kind: str, value: str, now: str, cache: dict) -> int:
        if kind not in _intel.ENTITY_KINDS or not isinstance(value, str) or not 1 <= len(value) <= 512 \
                or not value.isprintable():
            raise ValueError("Invalid intelligence entity")
        key = (kind, value)
        if key in cache:
            return cache[key]
        row = connection.execute("SELECT id FROM intel_entities WHERE project = ? AND kind = ? AND value = ?",
                                 (project, kind, value)).fetchone()
        if row is None:
            entity_id = connection.execute(
                "INSERT INTO intel_entities(project, kind, value, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)",
                (project, kind, value, now, now)).lastrowid
        else:
            entity_id = row["id"]
            connection.execute("UPDATE intel_entities SET last_seen = ? WHERE id = ?", (now, entity_id))
        cache[key] = int(entity_id)
        return int(entity_id)

    @staticmethod
    def _intel_payload(payload: dict) -> str:
        canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        if len(canonical.encode("utf-8")) > MAX_INTEL_PAYLOAD_BYTES:
            raise ValueError("An intelligence observation exceeds 256 KiB")
        return canonical

    @staticmethod
    def _intel_change(connection, project: str, now: str, entity_id: int, provenance: str, change: dict) -> None:
        connection.execute("INSERT INTO intel_changes(project, detected_at, entity_id, provenance, change) VALUES (?, ?, ?, ?, ?)",
                           (project, now, entity_id, provenance, json.dumps(change, ensure_ascii=False, sort_keys=True)))

    def _join_former_certificates(self, connection, project: str, observed: list[str]) -> int:
        """Join certificates that live TLS stored under another ID than Certificate Transparency up to 0.3.1.

        Snapshots, relations and changes keep their dates and move to the certificate's one ID, and an organization that
        was read wrongly from the issuer's name is replaced. Text that is already written in a change or a result still
        names the former ID. Returns how many certificates were joined.
        """
        # An ID that another source used as well is no former ID, but the whole name of an issuer.
        former_ids = {row["value"]: row for row in connection.execute(
            "SELECT id, value, first_seen, last_seen FROM intel_entities e WHERE project = ? AND kind = 'certificate' "
            "AND NOT EXISTS (SELECT 1 FROM intel_snapshots WHERE entity_id = e.id AND provenance <> 'tls')", (project,))}
        stored = {row["value"]: row["id"] for row in connection.execute(
            "SELECT id, value FROM intel_entities WHERE project = ? AND kind = 'certificate' ORDER BY id", (project,))} if former_ids else {}
        serials = {value.partition("@")[0] for value in former_ids}
        joined = []
        for value in dict.fromkeys([*stored, *observed]):
            if value.partition("@")[0] not in serials:
                continue
            former = _intel.former_certificate(value)[0]
            if former == value or former not in former_ids:
                continue
            old = former_ids.pop(former)
            entity_id = stored.get(value, old["id"])
            if entity_id == old["id"]:
                connection.execute("UPDATE intel_entities SET value = ? WHERE id = ?", (value, entity_id))
            else:
                connection.execute("UPDATE intel_entities SET first_seen = min(first_seen, ?), last_seen = max(last_seen, ?) "
                                   "WHERE id = ?", (old["first_seen"], old["last_seen"], entity_id))
                for table in ("intel_snapshots", "intel_changes"):
                    connection.execute(f"UPDATE {table} SET entity_id = ? WHERE entity_id = ?", (entity_id, old["id"]))
                for edge in connection.execute("SELECT * FROM intel_edges WHERE project = ? AND (source_id = ? OR target_id = ?) "
                                               "ORDER BY id", (project, old["id"], old["id"])).fetchall():
                    self._move_edge(connection, edge, *(entity_id if end == old["id"] else end
                                                        for end in (edge["source_id"], edge["target_id"])))
                connection.execute("DELETE FROM intel_entities WHERE id = ?", (old["id"],))
            joined.append(value)
        self._correct_issuers(connection, project, [*joined, *observed])
        return len(joined)

    def _correct_issuers(self, connection, project: str, certificates: list[str]) -> None:
        """Replace organizations that 0.3.1 read wrongly from the issuer's name, as part of a name with a comma."""
        replaced = set()
        for value in dict.fromkeys(certificates):
            _, former, organization = _intel.former_certificate(value)
            for provenance, name in former.items():
                edge = None if name in (None, organization) else connection.execute(
                    "SELECT e.* FROM intel_edges e JOIN intel_entities c ON c.id = e.source_id JOIN intel_entities o ON o.id = e.target_id "
                    "WHERE c.project = ? AND c.kind = 'certificate' AND c.value = ? AND e.project = c.project "
                    "AND e.relation = 'issued_by' AND e.provenance = ? AND o.value = ?", (project, value, provenance, name)).fetchone()
                if edge is None:
                    continue
                replaced.add(edge["target_id"])
                if organization is None:  # the whole name is one that is not stored as an organization
                    connection.execute("DELETE FROM intel_edges WHERE id = ?", (edge["id"],))
                    continue
                connection.execute(  # with the dates of the relation: this run has not seen the organization yet
                    "INSERT INTO intel_entities(project, kind, value, first_seen, last_seen) VALUES (?, 'organization', ?, ?, ?) "
                    "ON CONFLICT(project, kind, value) DO UPDATE SET first_seen = min(first_seen, excluded.first_seen), "
                    "last_seen = max(last_seen, excluded.last_seen)", (project, organization, edge["first_seen"], edge["last_seen"]))
                self._move_edge(connection, edge, edge["source_id"], connection.execute(
                    "SELECT id FROM intel_entities WHERE project = ? AND kind = 'organization' AND value = ?",
                    (project, organization)).fetchone()["id"])
        for entity_id in replaced:  # a wrong name is no organization, unless something else refers to it
            connection.execute(
                "DELETE FROM intel_entities WHERE id = ? AND NOT EXISTS (SELECT 1 FROM intel_edges WHERE source_id = ? "
                "OR target_id = ?) AND NOT EXISTS (SELECT 1 FROM intel_snapshots WHERE entity_id = ?) "
                "AND NOT EXISTS (SELECT 1 FROM intel_changes WHERE entity_id = ?)", (entity_id,) * 5)

    @staticmethod
    def _move_edge(connection, edge: sqlite3.Row, source_id: int, target_id: int) -> None:
        """Give a relation other ends; if that relation is stored already, the later observation decides if it ended.

        A run of 0.3.1 that read an organization wrongly ended the right relation while it saw the wrong one, so at the
        same time the relation that was seen decides.
        """
        same = connection.execute(
            "SELECT id, first_seen, last_seen, ended_at FROM intel_edges WHERE project = ? AND source_id = ? AND target_id = ? "
            "AND relation = ? AND provenance = ?", (edge["project"], source_id, target_id, edge["relation"], edge["provenance"])).fetchone()
        if same is None:
            connection.execute("UPDATE intel_edges SET source_id = ?, target_id = ? WHERE id = ?", (source_id, target_id, edge["id"]))
        elif same["id"] != edge["id"]:
            latest = max(same, edge, key=lambda item: (item["ended_at"] or item["last_seen"], item["ended_at"] is None))
            connection.execute("UPDATE intel_edges SET first_seen = ?, last_seen = ?, ended_at = ? WHERE id = ?",
                               (min(same["first_seen"], edge["first_seen"]), max(same["last_seen"], edge["last_seen"]),
                                latest["ended_at"], same["id"]))
            connection.execute("DELETE FROM intel_edges WHERE id = ?", (edge["id"],))

    def ingest_intel(self, project: str, collection: dict) -> dict:
        """Merge one validated collection into the graph and record what changed since the last run.

        A value from a source that cannot be stored is skipped and listed in "skipped", so that one source cannot
        discard what the others found. An unknown kind, relation or source name rejects the whole collection.
        A coverage item with "relations" ends only those relations, and one with "ip_version" (4 or 6) only relations
        to addresses of that family.
        """
        project = self.project_name(project)
        if not isinstance(collection, dict):
            raise ValueError("Collection must be an object")
        observations, edges = collection.get("observations"), collection.get("edges")
        coverage, seed = collection.get("coverage") or [], collection.get("seed")
        if not isinstance(observations, list) or not isinstance(edges, list) or not isinstance(coverage, list) \
                or len(observations) > 5000 or len(edges) > 20000 or len(coverage) > 10000 or not isinstance(seed, dict):
            raise ValueError("Collection structure is invalid or exceeds limits")
        now = datetime.now(timezone.utc).isoformat()
        summary = {"run_at": now, "snapshots_new": 0, "snapshots_unchanged": 0, "edges_new": 0,
                   "edges_restored": 0, "edges_ended": 0, "changes": 0, "certificates_joined": 0, "skipped": [],
                   "skipped_total": 0}
        unsure: set[tuple] = set()  # (kind, value, source) of entities with a relation that was skipped

        def skip(source: str, subject: object, error: Exception) -> None:
            summary["skipped_total"] += 1
            if len(summary["skipped"]) < 100:
                summary["skipped"].append({"source": source, "subject": _intel._clean(subject, 120),
                                           "error": _intel._clean(error)})

        connection = self._connect()
        try:
            with connection:
                connection.execute("BEGIN IMMEDIATE")
                cache: dict = {}
                seed_id = self._intel_entity(connection, project, seed.get("kind"), seed.get("value"), now, cache)
                summary["certificates_joined"] = self._join_former_certificates(connection, project, [
                    item["value"] for item in observations if item.get("kind") == "certificate"
                    and isinstance(item.get("value"), str) and len(item["value"]) <= 512 and item["value"].isprintable()])
                for observation in observations:
                    provenance = observation.get("provenance")
                    if provenance not in _intel.PROVENANCES or not isinstance(observation.get("payload"), dict) \
                            or observation.get("kind") not in _intel.ENTITY_KINDS:
                        raise ValueError("Invalid intelligence observation")
                    payload, kept = observation["payload"], []
                    try:
                        canonical = self._intel_payload(payload)
                        entity_id = self._intel_entity(connection, project, observation["kind"],
                                                       observation.get("value"), now, cache)
                        previous = connection.execute(
                            "SELECT id, digest, payload FROM intel_snapshots WHERE entity_id = ? AND provenance = ? "
                            "ORDER BY id DESC LIMIT 1", (entity_id, provenance)).fetchone()
                        if previous is not None and payload.get("unanswered"):
                            payload, kept = _intel.keep_unanswered(json.loads(previous["payload"]), payload)
                            canonical = self._intel_payload(payload)
                    except (TypeError, ValueError) as exc:
                        skip(provenance, observation.get("value"), exc)
                        continue
                    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                    if previous is not None and previous["digest"] == digest:
                        if not kept:  # a value that was kept from the last snapshot has not been confirmed
                            connection.execute("UPDATE intel_snapshots SET confirmed_at = ? WHERE id = ?", (now, previous["id"]))
                        summary["snapshots_unchanged"] += 1
                        continue
                    connection.execute(
                        "INSERT INTO intel_snapshots(project, entity_id, provenance, collected_at, confirmed_at, digest, payload) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)", (project, entity_id, provenance, now, now, digest, canonical))
                    summary["snapshots_new"] += 1
                    difference = _intel.snapshot_changes(json.loads(previous["payload"]), payload) if previous is not None else {}
                    if any(difference.values()):  # a list in another order has no difference to report
                        change = {"type": "observation_changed", **difference, **({"kept": kept} if kept else {})}
                        self._intel_change(connection, project, now, entity_id, provenance, change)
                        summary["changes"] += 1
                for edge in edges:
                    relation, provenance = edge.get("relation"), edge.get("provenance")
                    source, target = edge.get("source"), edge.get("target")
                    if relation not in _intel.RELATIONS or provenance not in _intel.PROVENANCES \
                            or not isinstance(source, list) or not isinstance(target, list) or len(source) != 2 or len(target) != 2 \
                            or source[0] not in _intel.ENTITY_KINDS or target[0] not in _intel.ENTITY_KINDS:
                        raise ValueError("Invalid intelligence relation")
                    try:
                        source_id = self._intel_entity(connection, project, source[0], source[1], now, cache)
                        target_id = self._intel_entity(connection, project, target[0], target[1], now, cache)
                    except ValueError as exc:
                        skip(provenance, f"{relation}: {source[1]} -> {target[1]}", exc)
                        unsure.update({(source[0], str(source[1]), provenance), (target[0], str(target[1]), provenance)})
                        continue
                    row = connection.execute(
                        "SELECT id, ended_at FROM intel_edges WHERE project = ? AND source_id = ? AND target_id = ? "
                        "AND relation = ? AND provenance = ?", (project, source_id, target_id, relation, provenance)).fetchone()
                    detail = {"relation": relation, "other_kind": target[0], "other_value": target[1]}
                    if row is not None:
                        connection.execute("UPDATE intel_edges SET last_seen = ?, ended_at = NULL WHERE id = ?", (now, row["id"]))
                        if row["ended_at"] is not None:
                            self._intel_change(connection, project, now, source_id, provenance, {"type": "relation_restored", **detail})
                            summary["edges_restored"] += 1
                            summary["changes"] += 1
                        continue
                    connection.execute(
                        "INSERT INTO intel_edges(project, source_id, target_id, relation, provenance, first_seen, last_seen) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)", (project, source_id, target_id, relation, provenance, now, now))
                    summary["edges_new"] += 1
                    seen_before = connection.execute(
                        "SELECT 1 FROM intel_snapshots WHERE entity_id = ? AND provenance = ? AND collected_at < ? LIMIT 1",
                        (source_id, provenance, now)).fetchone()
                    if seen_before is not None:
                        self._intel_change(connection, project, now, source_id, provenance, {"type": "relation_added", **detail})
                        summary["changes"] += 1
                for item in coverage:
                    relations = item.get("relations") if isinstance(item, dict) else None
                    if not isinstance(item, dict) or item.get("provenance") not in _intel.PROVENANCES \
                            or item.get("direction") not in ("out", "in") or item.get("kind") not in _intel.ENTITY_KINDS \
                            or relations is not None and not (isinstance(relations, list) and all(r in _intel.RELATIONS for r in relations)) \
                            or item.get("ip_version") not in (None, 4, 6):
                        raise ValueError("Invalid intelligence coverage")
                    version = item.get("ip_version")
                    if (item["kind"], str(item.get("value")), item["provenance"]) in unsure:
                        continue  # the relation that was skipped may be one that is already stored
                    try:
                        entity_id = self._intel_entity(connection, project, item["kind"], item.get("value"), now, cache)
                    except ValueError as exc:
                        skip(item["provenance"], item.get("value"), exc)
                        continue
                    column, other = ("source_id", "target_id") if item["direction"] == "out" else ("target_id", "source_id")
                    stale = connection.execute(
                        f"SELECT e.id, e.relation, e.source_id, o.kind, o.value FROM intel_edges e "
                        f"JOIN intel_entities o ON o.id = e.{other} WHERE e.project = ? AND e.{column} = ? "
                        "AND e.provenance = ? AND e.ended_at IS NULL AND e.last_seen < ?",
                        (project, entity_id, item["provenance"], now)).fetchall()
                    for edge in stale:
                        if relations is not None and edge["relation"] not in relations:
                            continue
                        if version is not None and (edge["kind"] != "ip" or (6 if ":" in edge["value"] else 4) != version):
                            continue
                        connection.execute("UPDATE intel_edges SET ended_at = ? WHERE id = ?", (now, edge["id"]))
                        self._intel_change(connection, project, now, entity_id, item["provenance"],
                                           {"type": "relation_ended", "relation": edge["relation"],
                                            "other_kind": edge["kind"], "other_value": edge["value"]})
                        summary["edges_ended"] += 1
                        summary["changes"] += 1
                if connection.execute("SELECT COUNT(*) FROM intel_entities WHERE project = ?",
                                      (project,)).fetchone()[0] > MAX_INTEL_ENTITIES_PER_PROJECT:
                    raise ValueError(f"A project can contain at most {MAX_INTEL_ENTITIES_PER_PROJECT} intelligence entities")
                errors = collection.get("errors") if isinstance(collection.get("errors"), list) else []
                stats = collection.get("stats") if isinstance(collection.get("stats"), dict) else {}
                connection.execute("INSERT INTO intel_runs(project, seed_kind, seed_value, run_at, stats, errors) VALUES (?, ?, ?, ?, ?, ?)",
                                   (project, seed["kind"], seed["value"], now, json.dumps({**stats, **summary}),
                                    json.dumps((errors + summary["skipped"])[:100], ensure_ascii=False)))
                summary["seed_entity_id"] = seed_id
                return summary
        finally:
            connection.close()

    def intel_graph(self, project: str, focus_id: int | None = None, depth: int = 2, limit: int = 200) -> dict:
        """Return a bounded neighbourhood: around one entity, or around the latest collected seeds.

        An entity that no longer exists, because another window or a scheduled run joined it with its duplicate, gives
        the view around the seeds.
        """
        project = self.project_name(project)
        if not isinstance(depth, int) or not 0 <= depth <= 4 or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("Invalid graph bounds")
        connection = self._connect()
        try:
            start = [] if focus_id is None else [row["id"] for row in connection.execute(
                "SELECT id FROM intel_entities WHERE project = ? AND id = ?", (project, _positive_id(focus_id, "Entity ID")))]
            if not start:
                start = [row["id"] for row in connection.execute(
                    "SELECT DISTINCT e.id FROM intel_runs r JOIN intel_entities e ON e.project = r.project "
                    "AND e.kind = r.seed_kind AND e.value = r.seed_value WHERE r.project = ? ORDER BY r.id DESC LIMIT 5",
                    (project,))]
            selected, frontier, truncated = list(dict.fromkeys(start)), set(start), False
            for _ in range(depth):
                if not frontier:
                    break
                found = []
                ids = sorted(frontier)
                for index in range(0, len(ids), 400):
                    chunk = ids[index:index + 400]
                    marks = ",".join("?" * len(chunk))
                    for row in connection.execute(
                            f"SELECT source_id, target_id FROM intel_edges WHERE project = ? AND "
                            f"(source_id IN ({marks}) OR target_id IN ({marks})) ORDER BY ended_at IS NOT NULL, id LIMIT 5000",
                            (project, *chunk, *chunk)):
                        found += [row["source_id"], row["target_id"]]
                frontier = set()
                for entity_id in found:
                    if entity_id not in selected:
                        if len(selected) >= limit:
                            truncated = True
                            break
                        selected.append(entity_id)
                        frontier.add(entity_id)
            nodes, edges = [], []
            for index in range(0, len(selected), 400):
                chunk = selected[index:index + 400]
                marks = ",".join("?" * len(chunk))
                nodes += [dict(row) for row in connection.execute(
                    f"SELECT id, kind, value, first_seen, last_seen FROM intel_entities WHERE project = ? AND id IN ({marks})",
                    (project, *chunk))]
            if selected:
                wanted = set(selected)
                for index in range(0, len(selected), 400):
                    chunk = selected[index:index + 400]
                    marks = ",".join("?" * len(chunk))
                    for row in connection.execute(
                            f"SELECT id, source_id, target_id, relation, provenance, first_seen, last_seen, ended_at "
                            f"FROM intel_edges WHERE project = ? AND source_id IN ({marks})", (project, *chunk)):
                        if row["target_id"] in wanted:
                            edges.append({"id": row["id"], "source": row["source_id"], "target": row["target_id"],
                                          "relation": row["relation"], "provenance": row["provenance"],
                                          "first_seen": row["first_seen"], "last_seen": row["last_seen"],
                                          "ended_at": row["ended_at"]})
            return {"nodes": nodes, "edges": edges, "truncated": truncated, "focus": start[0] if start else None}
        finally:
            connection.close()

    def intel_export(self, project: str) -> dict:
        """Every entity and relation of a project, for export; bounded by the project entity cap."""
        project = self.project_name(project)
        connection = self._connect()
        try:
            nodes = [dict(row) for row in connection.execute(
                "SELECT id, kind, value, first_seen, last_seen FROM intel_entities WHERE project = ? ORDER BY id", (project,))]
            if connection.execute("SELECT COUNT(*) FROM intel_edges WHERE project = ?", (project,)).fetchone()[0] \
                    > MAX_INTEL_EXPORT_EDGES:
                raise ValueError(f"The project has more than {MAX_INTEL_EXPORT_EDGES:,} relations; export a focused view instead")
            edges = [{"id": row["id"], "source": row["source_id"], "target": row["target_id"], "relation": row["relation"],
                      "provenance": row["provenance"], "first_seen": row["first_seen"], "last_seen": row["last_seen"],
                      "ended_at": row["ended_at"]} for row in connection.execute(
                "SELECT id, source_id, target_id, relation, provenance, first_seen, last_seen, ended_at FROM intel_edges "
                "WHERE project = ? ORDER BY id", (project,))]
            return {"nodes": nodes, "edges": edges, "truncated": False, "focus": None}
        finally:
            connection.close()

    def intel_find(self, project: str, text: str) -> int | None:
        project = self.project_name(project)
        if not isinstance(text, str) or not text.strip() or len(text) > 512:
            return None
        needle = text.strip().casefold().rstrip(".")
        connection = self._connect()
        try:
            # SQLite's lower() only changes ASCII letters, so names with Å, Ä or Ö would never match.
            connection.create_function("casefold", 1, lambda value: str(value).casefold(), deterministic=True)
            row = connection.execute("SELECT id FROM intel_entities WHERE project = ? AND casefold(value) = ? ORDER BY id LIMIT 1",
                                     (project, needle)).fetchone()
            if row is None:
                escaped = needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                row = connection.execute("SELECT id FROM intel_entities WHERE project = ? AND casefold(value) LIKE ? ESCAPE '\\' "
                                         "ORDER BY length(value), id LIMIT 1", (project, f"%{escaped}%")).fetchone()
            return None if row is None else int(row["id"])
        finally:
            connection.close()

    def intel_entity(self, project: str, entity_id: int) -> dict:
        project = self.project_name(project)
        entity_id = _positive_id(entity_id, "Entity ID")
        connection = self._connect()
        try:
            row = connection.execute("SELECT id, kind, value, first_seen, last_seen FROM intel_entities WHERE project = ? AND id = ?",
                                     (project, entity_id)).fetchone()
            if row is None:
                raise ValueError("Entity not found in the selected project")
            snapshots = {}
            for snapshot in connection.execute(
                    "SELECT provenance, collected_at, confirmed_at, payload, (SELECT COUNT(*) FROM intel_snapshots h "
                    "WHERE h.entity_id = s.entity_id AND h.provenance = s.provenance) AS versions FROM intel_snapshots s "
                    "WHERE s.entity_id = ? AND s.id = (SELECT MAX(id) FROM intel_snapshots m WHERE m.entity_id = s.entity_id "
                    "AND m.provenance = s.provenance)", (entity_id,)):
                snapshots[snapshot["provenance"]] = {"collected_at": snapshot["collected_at"], "confirmed_at": snapshot["confirmed_at"],
                                                     "versions": snapshot["versions"], "payload": json.loads(snapshot["payload"])}
            relations = [dict(edge) for edge in connection.execute(
                "SELECT e.relation, e.provenance, e.first_seen, e.last_seen, e.ended_at, "
                "CASE WHEN e.source_id = ? THEN 'out' ELSE 'in' END AS direction, o.kind AS other_kind, o.value AS other_value "
                "FROM intel_edges e JOIN intel_entities o ON o.id = CASE WHEN e.source_id = ? THEN e.target_id ELSE e.source_id END "
                "WHERE e.project = ? AND (e.source_id = ? OR e.target_id = ?) ORDER BY e.ended_at IS NOT NULL, e.relation LIMIT 300",
                (entity_id, entity_id, project, entity_id, entity_id))]
            return {**dict(row), "snapshots": snapshots, "relations": relations,
                    "changes": self.intel_changes(project, entity_id=entity_id, limit=50)}
        finally:
            connection.close()

    def intel_changes(self, project: str, entity_id: int | None = None, limit: int = 200) -> list[dict]:
        project = self.project_name(project)
        if not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("Invalid change limit")
        query = ("SELECT c.id, c.detected_at, c.provenance, c.change, e.kind, e.value, e.id AS entity_id FROM intel_changes c "
                 "JOIN intel_entities e ON e.id = c.entity_id WHERE c.project = ?")
        parameters: list = [project]
        if entity_id is not None:
            query += " AND c.entity_id = ?"
            parameters.append(_positive_id(entity_id, "Entity ID"))
        connection = self._connect()
        try:
            return [{**dict(row), "change": json.loads(row["change"])}
                    for row in connection.execute(query + " ORDER BY c.id DESC LIMIT ?", (*parameters, limit))]
        finally:
            connection.close()

    def add_intel_watch(self, project: str, seed: str, interval_minutes: int, sources: list[str], resolver: str) -> int:
        project = self.project_name(project)
        kind, value = _intel.normalize_seed(seed)
        if isinstance(interval_minutes, bool) or not isinstance(interval_minutes, int) \
                or not MIN_WATCH_MINUTES <= interval_minutes <= MAX_WATCH_MINUTES:
            raise ValueError("Collection interval must be between 60 minutes and 30 days")
        if not sources or not set(sources) <= set(_intel.SOURCES):
            raise ValueError("Choose at least one known source")
        options = json.dumps({"sources": sorted(set(sources)), "resolver": _intel.validate_resolver(resolver)})
        now = datetime.now(timezone.utc).isoformat()
        connection = self._connect()
        try:
            with connection:
                connection.execute("BEGIN IMMEDIATE")
                if connection.execute("SELECT COUNT(*) FROM intel_watchlist WHERE project = ?", (project,)).fetchone()[0] \
                        >= MAX_INTEL_WATCHES_PER_PROJECT:
                    raise ValueError(f"A project can watch at most {MAX_INTEL_WATCHES_PER_PROJECT} seeds")
                try:
                    cursor = connection.execute(
                        "INSERT INTO intel_watchlist(project, kind, value, interval_minutes, options, enabled, created_at, next_run_at) "
                        "VALUES (?, ?, ?, ?, ?, 1, ?, ?)", (project, kind, value, interval_minutes, options, now, now))
                except sqlite3.IntegrityError as exc:
                    raise ValueError("This seed is already on the watchlist") from exc
                return int(cursor.lastrowid)
        finally:
            connection.close()

    def list_intel_watches(self, project: str | None = None, *, due_before: str | None = None) -> list[dict]:
        query = "SELECT id, project, kind, value, interval_minutes, options, enabled, created_at, last_run_at, next_run_at FROM intel_watchlist"
        clauses, parameters = [], []
        if project is not None:
            clauses.append("project = ?")
            parameters.append(self.project_name(project))
        if due_before is not None:
            clauses.append("enabled = 1 AND next_run_at <= ?")
            parameters.append(due_before)
        query += (" WHERE " + " AND ".join(clauses) if clauses else "") + " ORDER BY next_run_at, id LIMIT 1000"
        connection = self._connect()
        try:
            return [{**dict(row), "options": json.loads(row["options"]), "enabled": bool(row["enabled"])}
                    for row in connection.execute(query, parameters)]
        finally:
            connection.close()

    def update_intel_watch(self, project: str, watch_id: int, *, enabled: bool | None = None,
                           ran_at: datetime | None = None, next_run_at: datetime | None = None, remove: bool = False) -> None:
        """Change one entry. After a run, the next one is due an interval after ran_at unless next_run_at is given."""
        project = self.project_name(project)
        watch_id = _positive_id(watch_id, "Watch ID")
        connection = self._connect()
        try:
            with connection:
                row = connection.execute("SELECT interval_minutes FROM intel_watchlist WHERE project = ? AND id = ?",
                                         (project, watch_id)).fetchone()
                if row is None:
                    raise ValueError("Watchlist entry not found in the selected project")
                if remove:
                    connection.execute("DELETE FROM intel_watchlist WHERE id = ?", (watch_id,))
                    return
                if enabled is not None:
                    connection.execute("UPDATE intel_watchlist SET enabled = ? WHERE id = ?", (1 if enabled else 0, watch_id))
                if ran_at is not None:
                    due = next_run_at or ran_at + timedelta(minutes=row["interval_minutes"])
                    connection.execute("UPDATE intel_watchlist SET last_run_at = ?, next_run_at = ? WHERE id = ?",
                                       (ran_at.isoformat(), due.isoformat(), watch_id))
        finally:
            connection.close()

    def add_result(self, project: str, module: str, result: dict) -> int:
        project = self.project_name(project, check=_text)
        module = _text(module, "Module", 50)
        if not isinstance(result, dict):
            raise ValueError("Result must be an object")
        payload = _escape_surrogates(json.dumps(result, ensure_ascii=False, allow_nan=False))
        if len(payload.encode("utf-8")) > MAX_RESULT_BYTES:
            raise ValueError("Result exceeds the 2 MiB storage limit")
        timestamp = datetime.now(timezone.utc).isoformat()
        connection = self._connect()
        try:
            with connection:
                cursor = connection.execute(
                    "INSERT INTO results(project, module, created_at, payload) VALUES (?, ?, ?, ?)",
                    (project, module, timestamp, payload),
                )
                return int(cursor.lastrowid)
        finally:
            connection.close()

    def case_records(self, project: str) -> tuple[list[dict], dict[str, int]]:
        """Load the saved results for a case report and count, per module, the older ones left out.

        Evidence records are loaded first, against a size budget of their own, so that later analyses,
        AI drafts or results of other modules can never push out a baseline or a hash mismatch.
        """
        project = self.project_name(project, check=_text)
        records: list[dict] = []
        connection = self._connect()
        try:
            connection.execute("BEGIN")  # One consistent view for the counts and the records.
            marks = ", ".join("?" * len(CASE_MODULES))
            omitted = {row["module"]: row["total"] for row in connection.execute(
                f"SELECT module, COUNT(*) AS total FROM results WHERE project = ? AND module IN ({marks}) GROUP BY module",
                (project, *CASE_MODULES))}
            for modules, limit in ((CASE_MODULES[:1], -1), (CASE_MODULES[1:], MAX_CASE_RESULTS)):  # -1: no row limit
                marks = ", ".join("?" * len(modules))
                total_bytes = 0
                for row in connection.execute(
                        "SELECT id, project, module, created_at, CASE WHEN length(CAST(payload AS BLOB)) <= ? THEN payload "
                        f"ELSE NULL END AS payload FROM results WHERE project = ? AND module IN ({marks}) "
                        "ORDER BY id DESC LIMIT ?", (MAX_RESULT_BYTES, project, *modules, limit)):
                    if not isinstance(row["payload"], str):
                        raise ValueError("Stored result is invalid or exceeds the size limit")
                    total_bytes += len(row["payload"].encode("utf-8"))
                    if total_bytes > MAX_HISTORY_BYTES:
                        break
                    result = json.loads(row["payload"], parse_constant=_invalid_constant)
                    if not isinstance(result, dict):
                        raise ValueError("Stored result must be a JSON object")
                    records.append({"id": row["id"], "project": row["project"], "module": row["module"],
                                    "created_at": row["created_at"], "result": result})
                    omitted[row["module"]] -= 1
        finally:
            connection.close()
        return records, {module: omitted[module] for module in CASE_MODULES if omitted.get(module)}

    def list_results(self, project: str | None = None, limit: int = 200) -> list[dict]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("Result limit must be between 1 and 1000")
        connection = self._connect()
        try:
            selection = "SELECT id, project, module, created_at, CASE WHEN length(CAST(payload AS BLOB)) <= ? THEN payload ELSE NULL END AS payload FROM results"
            if project is None:
                rows = connection.execute(selection + " ORDER BY id DESC LIMIT ?", (MAX_RESULT_BYTES, limit))
            else:
                project = self.project_name(project, check=_text)
                rows = connection.execute(
                    selection + " WHERE project = ? ORDER BY id DESC LIMIT ?", (MAX_RESULT_BYTES, project, limit)
                )
            records = []
            total_bytes = 0
            for row in rows:
                if not isinstance(row["payload"], str):
                    raise ValueError("Stored result is invalid or exceeds the size limit")
                total_bytes += len(row["payload"].encode("utf-8"))
                if total_bytes > MAX_HISTORY_BYTES:
                    break
                result = json.loads(row["payload"], parse_constant=_invalid_constant)
                if not isinstance(result, dict):
                    raise ValueError("Stored result must be a JSON object")
                records.append({
                    "id": row["id"], "project": row["project"], "module": row["module"],
                    "created_at": row["created_at"], "result": result,
                })
            return records
        finally:
            connection.close()

    def source_paths(self, project: str) -> list[str]:
        """List every analyzed source path in a project's saved results, for exports that must not replace evidence."""
        project = self.project_name(project)
        connection = self._connect()
        try:
            rows = connection.execute("SELECT DISTINCT json_extract(payload, '$.source_path') FROM results "
                                      "WHERE project = ? AND json_valid(payload)", (project,))
            return [row[0] for row in rows if isinstance(row[0], str)]
        finally:
            connection.close()

    def _export_destination(self, path: Path, protected_sources: Iterable[object] = ()) -> Path:
        path = Path(path).absolute()
        if path.is_symlink() or path.resolve().is_relative_to(self.directory.resolve()):
            raise ValueError("Choose a report path outside the application data directory and symbolic links")
        if any(_is_source(source, path) for source in protected_sources):
            raise ValueError("An export cannot overwrite the analyzed source file")
        if path.exists() and not path.is_file():
            raise ValueError("Export destination must be a regular file")
        return path

    def _atomic_write(self, path: Path, encoded: bytes) -> None:
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode="wb", dir=path.parent, prefix=".cyberlab-", suffix=".tmp", delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    def export_text_report(self, text: str, path: Path, max_bytes: int = MAX_REPORT_BYTES,
                           protected_sources: Iterable[object] = ()) -> None:
        """Atomically write a generated text export; GUI confirms overwrites, except of a protected source file."""
        path = self._export_destination(path, protected_sources)
        if not isinstance(text, str):
            raise ValueError("Report must be text")
        encoded = text.encode("utf-8")
        if len(encoded) > max_bytes:
            raise ValueError(f"Export exceeds the {max_bytes // (1024 * 1024)} MiB limit")
        self._atomic_write(path, encoded)

    def export_result(self, record: dict, path: Path, protected_sources: Iterable[object] = ()) -> None:
        """Atomically write a result; GUI confirms overwrites, except of its own or another protected source file."""
        path = self._export_destination(path, [record.get("result", {}).get("source_path"), *protected_sources])
        report = {
            "schema_version": 1,
            "application": "NetworkLuki CyberLab",
            "application_version": __version__,
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "evidence_note": "Local observation; not a signed or tamper-evident chain of custody.",
            "record": record,
        }
        encoded = (_escape_surrogates(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False)) + "\n").encode("utf-8")
        if len(encoded) > 4 * MAX_RESULT_BYTES:
            raise ValueError("Export exceeds size limit")
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode="wb", dir=path.parent, prefix=".cyberlab-", suffix=".tmp", delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
