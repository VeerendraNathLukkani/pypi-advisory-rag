import httpx

from advisory_rag import ingest


def test_changes_stop_at_the_last_entry_seen():
    listing = "2024-03-01T00:00:00Z,C\n2024-02-01T00:00:00Z,B\n2024-01-01T00:00:00Z,A\n"
    assert ingest.changes_since(listing, "2024-01-01T00:00:00Z") == (
        "2024-03-01T00:00:00Z",
        ["C", "B"],
    )
    assert ingest.changes_since(listing, "2024-03-01T00:00:00Z")[1] == []


def test_sync_fetches_only_what_changed(conn, record):
    files = {
        "modified_id.csv": "2024-01-01T00:00:00Z,PYSEC-1\n",
        "PYSEC-1.json": record("PYSEC-1"),
    }
    requested = []

    def serve(request):
        name = request.url.path.rsplit("/", 1)[1]
        requested.append(name)
        body = files[name]
        return (
            httpx.Response(200, text=body)
            if name.endswith("csv")
            else httpx.Response(200, json=body)
        )

    with httpx.Client(transport=httpx.MockTransport(serve)) as client:
        assert ingest.sync(conn, client) == 1
        assert ingest.sync(conn, client) == 0

        files["modified_id.csv"] = "2024-02-01T00:00:00Z,PYSEC-2\n" + files["modified_id.csv"]
        files["PYSEC-2.json"] = record("PYSEC-2")
        requested.clear()
        assert ingest.sync(conn, client) == 1
    assert requested == ["modified_id.csv", "PYSEC-2.json"]


def searchable(conn):
    return {row[0] for row in conn.execute("SELECT id FROM advisories WHERE searchable")}


def test_one_searchable_record_per_issue(conn, record):
    cve = ["CVE-2024-1"]
    ingest.store(
        conn,
        [
            record("PYSEC-1", aliases=cve),
            record("GHSA-1", aliases=cve),
            record("MAL-1", package="evil"),
        ],
    )
    assert searchable(conn) == {"GHSA-1"}

    ingest.store(conn, [record("GHSA-1", aliases=cve, withdrawn="2024-02-01T00:00:00Z")])
    assert searchable(conn) == {"PYSEC-1"}


def test_record_that_gains_a_cve_leaves_its_old_issue(conn, record):
    ingest.store(conn, [record("GHSA-1"), record("PYSEC-1", aliases=["GHSA-1"])])
    assert searchable(conn) == {"GHSA-1"}
    ingest.store(conn, [record("GHSA-1", aliases=["CVE-2024-1"])])
    assert searchable(conn) == {"GHSA-1", "PYSEC-1"}


def test_vector_is_redone_only_when_the_text_changes(conn, record):
    ingest.store(conn, [record("PYSEC-1")])
    assert ingest.embed_missing(conn) == 1
    ingest.store(conn, [record("PYSEC-1", versions=["1.0"])])
    assert ingest.embed_missing(conn) == 0
    ingest.store(conn, [record("PYSEC-1", details="New text")])
    assert ingest.embed_missing(conn) == 1
