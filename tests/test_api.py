import pytest
from fastapi.testclient import TestClient

from advisory_rag import ingest
from advisory_rag.api import app


@pytest.fixture
def ask(conn, record):
    ingest.store(
        conn,
        [
            record(
                "GHSA-aaaa-bbbb-cccc",
                aliases=["CVE-2024-1111"],
                summary="Path traversal in uploads",
                events=[("introduced", "1.0"), ("fixed", "2.0")],
                database_specific={"severity": "HIGH"},
            ),
            # The same issue from the other database, which thinks 2.0 is affected too.
            record(
                "PYSEC-2024-1",
                aliases=["CVE-2024-1111"],
                events=[("introduced", "1.0"), ("fixed", "2.1")],
            ),
            record("PYSEC-2024-2", events=[("introduced", "0"), ("fixed", "0.5")]),
            record("MAL-2024-1", package="evil", summary="Malicious code in evil"),
        ],
    )
    ingest.embed_missing(conn)
    conn.commit()
    with TestClient(app) as client:
        yield lambda text: client.post("/ask", json={"question": text}).json()


def test_affected_version_lists_the_issue_once(ask):
    body = ask("is demo 1.5 safe?")
    assert body["status"] == "affected"
    (issue,) = body["issues"]
    assert issue["id"] == "CVE-2024-1111"
    assert issue["fixed_in"] == ["2.0"]
    assert len(issue["links"]) == 2
    assert "[CVE-2024-1111]" in body["answer"]


def test_affected_if_either_source_says_so(ask):
    assert ask("is demo 2.0 safe?")["status"] == "affected"
    assert ask("is demo 2.1 safe?")["status"] == "not_affected"


def test_id_with_a_version(ask):
    assert ask("does CVE-2024-1111 affect demo 2.1?")["answer"].startswith(
        "CVE-2024-1111 does not affect demo 2.1."
    )


def test_open_question(ask):
    body = ask("unsafe uploads")
    assert body["status"] == "found"
    assert [issue["id"] for issue in body["issues"]] == ["CVE-2024-1111"]


def test_topic_reorders_but_never_hides(ask):
    body = ask("unsafe uploads in demo")
    assert [issue["id"] for issue in body["issues"]] == ["CVE-2024-1111", "PYSEC-2024-2"]
    body = ask("is demo 0.1 affected by sql injection")
    assert body["status"] == "affected"
    assert "None of them clearly matches" in body["answer"]


def test_malicious_package(ask):
    assert ask("is the evil package safe?")["issues"][0]["severity"] == "CRITICAL"


@pytest.mark.parametrize("text", ["CVE-2030-12345", "is leftpad 1.0 safe?", "capital of France"])
def test_no_match(ask, text):
    body = ask(text)
    assert body["status"] == "no_match"
    assert body["answer"].startswith("I don't know")
    assert body["issues"] == []
