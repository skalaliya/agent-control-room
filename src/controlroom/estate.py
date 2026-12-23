"""The fictional company that the agents protect: people, devices, logs, email and alerts.

Everything is invented. Kestrel Freight does not exist, and all addresses are from ranges reserved
for documentation. The same database also remembers which actions were carried out.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

SCHEMA = """
CREATE TABLE users (id TEXT PRIMARY KEY, name TEXT, email TEXT, job TEXT, kind TEXT, vip INTEGER,
                    home_country TEXT);
CREATE TABLE devices (id TEXT PRIMARY KEY, hostname TEXT, kind TEXT, owner_id TEXT);
CREATE TABLE signins (at TEXT, user_id TEXT, device_id TEXT, ip TEXT, country TEXT, result TEXT,
                      mfa TEXT);
CREATE TABLE emails (id TEXT PRIMARY KEY, at TEXT, sender TEXT, recipient_id TEXT, subject TEXT,
                     body TEXT, link_domain TEXT, clicked INTEGER);
CREATE TABLE processes (at TEXT, device_id TEXT, name TEXT, sha256 TEXT, started_by TEXT);
CREATE TABLE indicators (value TEXT PRIMARY KEY, kind TEXT, reputation TEXT, note TEXT);
CREATE TABLE alerts (id TEXT PRIMARY KEY, at TEXT, type TEXT, severity TEXT, title TEXT,
                     entities TEXT);
CREATE TABLE actions (key TEXT PRIMARY KEY, tool TEXT, target TEXT, at TEXT);
"""

BAD, GOOD, UNKNOWN = "malicious", "trusted", "unknown"


def sha(letter: str) -> str:
    return letter * 64


USERS = [
    ("U001", "Priya Raman", "priya@kestrel.example", "Chief financial officer", "person", 1, "AU"),
    ("U002", "Tom Whitlock", "tom@kestrel.example", "Dispatcher", "person", 0, "AU"),
    ("U003", "Mei Tan", "mei@kestrel.example", "Accounts officer", "person", 0, "AU"),
    ("U004", "Luca Moretti", "luca@kestrel.example", "Sales manager", "person", 0, "AU"),
    ("U005", "Aisha Noor", "aisha@kestrel.example", "Developer", "person", 0, "AU"),
    ("U006", "Backup service", "svc-backup@kestrel.example", "Service account", "service", 0, "AU"),
    ("U007", "Jack Doyle", "jack@kestrel.example", "Driver", "person", 0, "AU"),
    ("U008", "Hana Sato", "hana@kestrel.example", "HR partner", "person", 0, "AU"),
    ("U009", "Owen Clarke", "owen@kestrel.example", "IT administrator", "person", 0, "AU"),
    ("U010", "Grace Li", "grace@kestrel.example", "Chief executive", "person", 1, "AU"),
]
DEVICES = [
    *[(f"D{n:03d}", f"KF-LT-{n:03d}", "laptop", f"U{n:03d}") for n in (1, 2, 3, 4, 5, 7, 8, 9, 10)],
    ("D100", "KF-FILES-01", "server", "U009"),
    ("D101", "KF-DISPATCH-01", "server", "U009"),
]
INDICATORS = [
    ("203.0.113.10", "ip", GOOD, "Kestrel VPN exit"),
    ("203.0.113.66", "ip", BAD, "Used in password attacks this month"),
    ("203.0.113.77", "ip", BAD, "Known proxy for stolen accounts"),
    ("198.51.100.23", "ip", UNKNOWN, "Hotel network, no reports"),
    ("198.51.100.40", "ip", UNKNOWN, "Mobile network, no reports"),
    ("invoice-portal.example", "domain", BAD, "Collects passwords"),
    ("kestrel-login.example", "domain", BAD, "Copies the Kestrel sign-in page"),
    ("freightnews.example", "domain", GOOD, "Industry newsletter"),
    ("parcel-survey.example", "domain", UNKNOWN, "Registered nine days ago"),
    (sha("a"), "hash", BAD, "Password stealer"),
    (sha("b"), "hash", BAD, "Ransomware loader"),
    (sha("c"), "hash", GOOD, "Remote support tool, signed, used by IT"),
    (sha("d"), "hash", UNKNOWN, "Never seen before"),
]


class Builder:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def add(self, table: str, *rows: tuple) -> None:
        marks = ", ".join("?" * len(rows[0]))
        self.conn.executemany(f"INSERT INTO {table} VALUES ({marks})", rows)

    def alert(self, key: str, at: str, kind: str, severity: str, title: str, **entities) -> None:
        self.add("alerts", (key, at, kind, severity, title, json.dumps(entities)))

    def email(self, key, at, sender, to, subject, body, domain, clicked=0) -> None:
        self.add("emails", (key, at, sender, to, subject, body, domain, clicked))


def _signin(at, user, ip, country, result="success", mfa="passed", device=None):
    return (at, user, device or f"D{user[1:]}", ip, country, result, mfa)


def populate(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    b = Builder(conn)
    b.add("users", *USERS)
    b.add("devices", *DEVICES)
    b.add("indicators", *INDICATORS)
    for day in range(1, 8):  # a normal week
        b.add(
            "signins",
            *[
                _signin(f"2026-08-{day:02d}T08:{n:02d}:00", f"U{n:03d}", "203.0.113.10", "AU")
                for n in (1, 2, 3, 4, 5, 7, 8, 9, 10)
            ],
        )

    # Sign-in alerts
    b.add(
        "signins",
        _signin("2026-08-10T02:11:00", "U003", "203.0.113.77", "RO", mfa="not asked", device=None),
        _signin("2026-08-10T09:05:00", "U005", "203.0.113.10", "SG"),
        _signin("2026-08-10T21:40:00", "U004", "198.51.100.23", "JP"),
        _signin("2026-08-11T03:00:00", "U001", "203.0.113.77", "RO", mfa="passed after 9 prompts"),
        _signin(
            "2026-08-11T04:00:00", "U006", "203.0.113.66", "RO", mfa="not asked", device="D100"
        ),
        _signin("2026-08-11T06:20:00", "U007", "198.51.100.40", "NZ"),
    )
    b.alert(
        "A-101",
        "2026-08-10T02:12:00",
        "impossible_travel",
        "high",
        "Sign-in from Romania four hours after Sydney",
        user="U003",
        ip="203.0.113.77",
    )
    b.alert(
        "A-102",
        "2026-08-10T09:06:00",
        "impossible_travel",
        "medium",
        "Sign-in from Singapore ten minutes after Sydney",
        user="U005",
        ip="203.0.113.10",
    )
    b.alert(
        "A-103",
        "2026-08-10T21:41:00",
        "impossible_travel",
        "medium",
        "First sign-in from Japan",
        user="U004",
        ip="198.51.100.23",
    )
    b.alert(
        "A-104",
        "2026-08-11T03:01:00",
        "impossible_travel",
        "critical",
        "Finance chief signs in from Romania",
        user="U001",
        ip="203.0.113.77",
    )
    b.alert(
        "A-105",
        "2026-08-11T04:01:00",
        "impossible_travel",
        "high",
        "Service account used from outside",
        user="U006",
        ip="203.0.113.66",
    )
    b.alert(
        "A-106",
        "2026-08-11T06:21:00",
        "impossible_travel",
        "low",
        "First sign-in from New Zealand",
        user="U007",
        ip="198.51.100.40",
    )

    # Email alerts
    b.email(
        "M-201",
        "2026-08-10T10:00:00",
        "billing@invoice-portal.example",
        "U002",
        "Overdue invoice",
        "Please sign in to see the invoice.",
        "invoice-portal.example",
    )
    b.email(
        "M-202",
        "2026-08-10T10:30:00",
        "news@freightnews.example",
        "U004",
        "This week in freight",
        "Diesel prices, port delays and more.",
        "freightnews.example",
    )
    b.email(
        "M-203",
        "2026-08-10T11:00:00",
        "it-help@kestrel-login.example",
        "U008",
        "Your password ends today",
        "Keep your password by signing in.",
        "kestrel-login.example",
        clicked=1,
    )
    b.add("signins", _signin("2026-08-10T11:20:00", "U008", "203.0.113.77", "RO", mfa="not asked"))
    b.email(
        "M-204",
        "2026-08-10T12:00:00",
        "hello@parcel-survey.example",
        "U007",
        "Win a parcel",
        "Two questions and you can win.",
        "parcel-survey.example",
    )
    b.email(
        "M-205",
        "2026-08-10T12:30:00",
        "it-help@kestrel-login.example",
        "U003",
        "Your mailbox is full",
        "Sign in to get more space.",
        "kestrel-login.example",
    )
    for key, mail, title, user in (
        ("A-201", "M-201", "Reported email about an invoice", "U002"),
        ("A-202", "M-202", "Reported newsletter", "U004"),
        ("A-203", "M-203", "Password email, link opened", "U008"),
        ("A-204", "M-204", "Reported prize email", "U007"),
        ("A-205", "M-205", "Reported mailbox email", "U003"),
    ):
        b.alert(
            key, "2026-08-10T13:00:00", "reported_email", "medium", title, email=mail, user=user
        )

    # Device alerts
    b.add(
        "processes",
        ("2026-08-12T09:00:00", "D002", "invoice.pdf.exe", sha("a"), "U002"),
        ("2026-08-12T09:10:00", "D005", "support-tool.exe", sha("c"), "U009"),
        ("2026-08-12T09:20:00", "D100", "update.dll", sha("b"), "U006"),
        ("2026-08-12T09:30:00", "D004", "label-printer.exe", sha("d"), "U004"),
        ("2026-08-12T09:40:00", "D101", "support-tool.exe", sha("c"), "U009"),
    )
    for key, device, digest, title in (
        ("A-301", "D002", "a", "Unusual program on a laptop"),
        ("A-302", "D005", "c", "Remote control tool on a laptop"),
        ("A-303", "D100", "b", "Unusual library on the file server"),
        ("A-304", "D004", "d", "New program on a laptop"),
        ("A-305", "D101", "c", "Remote control tool on a server"),
    ):
        b.alert(
            key,
            "2026-08-12T10:00:00",
            "suspicious_process",
            "high",
            title,
            device=device,
            hash=sha(digest),
        )

    # Password attack: one address tries many people and gets into one account
    b.add(
        "signins",
        *[
            _signin(
                f"2026-08-13T01:{n:02d}:00", f"U{n:03d}", "203.0.113.66", "RO", "failure", "none"
            )
            for n in (1, 2, 3, 4, 5, 7, 8, 9)
        ],
        _signin("2026-08-13T01:30:00", "U007", "203.0.113.66", "RO", mfa="not asked"),
        *[
            _signin(f"2026-08-13T08:0{n}:00", "U010", "203.0.113.10", "AU", "failure", "none")
            for n in range(3)
        ],
        _signin("2026-08-13T08:04:00", "U010", "203.0.113.10", "AU"),
    )
    b.alert(
        "A-401",
        "2026-08-13T01:31:00",
        "failed_signins",
        "high",
        "Many failed sign-ins from one address",
        ip="203.0.113.66",
    )
    b.alert(
        "A-402",
        "2026-08-13T08:05:00",
        "failed_signins",
        "low",
        "Three failed sign-ins, then success",
        ip="203.0.113.10",
        user="U010",
    )
    conn.commit()


def create(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    with closing(sqlite3.connect(path)) as conn:
        populate(conn)


class Estate:
    def __init__(self, path: Path) -> None:
        self.path = path

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def rows(self, sql: str, *params) -> list[dict]:
        with closing(self.connect()) as conn:
            return [dict(r) for r in conn.execute(sql, params)]

    def one(self, table: str, key: str) -> dict | None:
        found = self.rows(f"SELECT * FROM {table} WHERE id = ?", key)
        return found[0] if found else None

    def alert(self, key: str) -> dict:
        row = self.one("alerts", key)
        if row is None:
            raise KeyError(key)
        return row | {"entities": json.loads(row["entities"])}

    def alerts(self) -> list[dict]:
        rows = self.rows("SELECT * FROM alerts ORDER BY at, id")
        return [r | {"entities": json.loads(r["entities"])} for r in rows]

    def act(self, key: str, tool: str, target: str) -> bool:
        """Carry out an action once. A second call with the same key changes nothing."""
        now = datetime.now(UTC).isoformat(timespec="seconds")
        with closing(self.connect()) as conn, conn:
            done = conn.execute(
                "INSERT OR IGNORE INTO actions VALUES (?, ?, ?, ?)", (key, tool, target, now)
            )
            return done.rowcount == 1

    def actions(self) -> list[dict]:
        return self.rows("SELECT * FROM actions ORDER BY at, key")

    def in_scope(self, alert: dict) -> dict[str, set[str]]:
        """What an investigation of this alert may act on. Worked out from the logs by this code.

        The model has no say in it. An email can tell the agent to disable the finance chief, but
        unless the logs connect that person to this alert, the request goes nowhere.
        """
        e = alert["entities"]
        users, devices, domains, ips = set(), set(), set(), set()
        if "user" in e and "email" not in e:  # the person who reported an email did nothing wrong
            users.add(e["user"])
        if "device" in e:
            devices.add(e["device"])
        if "ip" in e:
            ips.add(e["ip"])
            users |= {
                r["user_id"]
                for r in self.rows(
                    "SELECT DISTINCT user_id FROM signins WHERE ip = ? AND result = 'success' "
                    "AND ? NOT IN (SELECT value FROM indicators WHERE reputation = 'trusted')",
                    e["ip"], e["ip"],
                )
            }  # fmt: skip
        if "email" in e:
            sender = self.one("emails", e["email"])["sender"]
            domains.add(sender.split("@")[-1])
            users |= {
                r["recipient_id"]
                for r in self.rows(
                    "SELECT recipient_id FROM emails WHERE sender = ? AND clicked = 1", sender
                )
            }
        return {"user": users, "device": devices, "domain": domains}
