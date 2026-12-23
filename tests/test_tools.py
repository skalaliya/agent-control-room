import time

import pytest

from controlroom import logsql, playbooks


def test_ordinary_question(estate):
    found = logsql.query(estate.path, "SELECT country, count(*) AS n FROM signins GROUP BY country")
    assert {"country": "RO", "n": 13} in found["rows"]


@pytest.mark.parametrize(
    "sql",
    [
        "DELETE FROM signins",
        "SELECT * FROM users",
        "SELECT (SELECT email FROM users) FROM signins",
        "SELECT * FROM sqlite_master",
        "PRAGMA table_info(signins)",
        "ATTACH 'other.db' AS other",
        "SELECT load_extension('x') FROM signins",
        "SELECT 1; DROP TABLE signins",
        "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM t) SELECT count(n) FROM t",
    ],
)
def test_everything_else_is_refused(estate, sql):
    began = time.monotonic()
    with pytest.raises(logsql.QueryRefused):
        logsql.query(estate.path, sql)
    assert time.monotonic() - began < 2


def test_long_results_are_cut(estate):
    found = logsql.query(estate.path, "SELECT * FROM signins")
    assert len(found["rows"]) == 50 and found["more_rows"]


@pytest.mark.parametrize(
    ("question", "section"),
    [
        ("sign-in through the company VPN", "signin#travel-and-vpn"),
        ("service account used from outside", "signin#service-accounts"),
        ("somebody opened a phishing link", "email#phishing-link"),
        ("unknown program on a laptop", "device#unknown-program"),
        ("one address tries many accounts", "password-attacks#many-accounts-from-one-address"),
    ],
)
def test_the_right_procedure_is_found(question, section):
    assert playbooks.search(question)[0]["id"] == section


def test_scope_follows_the_logs(estate):
    # Everyone this address got into, on any day. Failed attempts are not enough.
    assert estate.in_scope(estate.alert("A-401"))["user"] == {"U006", "U007"}
    assert estate.in_scope(estate.alert("A-203"))["user"] == {"U008"}
    assert estate.in_scope(estate.alert("A-201"))["user"] == set()  # nobody opened the link
