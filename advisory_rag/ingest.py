"""Loads the PyPI advisories from OSV.dev and keeps them up to date.

python -m advisory_rag.ingest            fetch what changed since the last run
python -m advisory_rag.ingest FILE.zip   load a saved OSV export instead
"""

import io
import json
import logging
import sys
import zipfile
from collections.abc import Iterable, Iterator
from pathlib import Path

import httpx
import psycopg
from psycopg.types.json import Jsonb

from advisory_rag import models
from advisory_rag.db import connect
from advisory_rag.osv import Advisory, parse_record

BUCKET = "https://storage.googleapis.com/osv-vulnerabilities/PyPI"
FULL_EXPORT_ABOVE = 1000  # past this many changes, one large download beats many small ones

log = logging.getLogger("ingest")


def sync(conn: psycopg.Connection, client: httpx.Client) -> int:
    """Store new and changed advisories and return how many there were."""
    row = conn.execute("SELECT modified FROM sync_state").fetchone()
    last_seen = row[0] if row else ""

    # Read the list before the records. A record that changes in between is then fetched
    # again next time, instead of being missed.
    listing = client.get(f"{BUCKET}/modified_id.csv").raise_for_status().text
    newest, changed = changes_since(listing, last_seen)
    if not changed:
        return 0

    if len(changed) > FULL_EXPORT_ABOVE:
        archive = client.get(f"{BUCKET}/all.zip").raise_for_status().content
        records = read_export(io.BytesIO(archive))
    else:
        records = (client.get(f"{BUCKET}/{id_}.json").raise_for_status().json() for id_ in changed)

    count = store(conn, records)
    conn.execute(
        "INSERT INTO sync_state (modified) VALUES (%s) "
        "ON CONFLICT (singleton) DO UPDATE SET modified = excluded.modified",
        [newest],
    )
    # One commit for the records and the position, so a failed run is simply repeated.
    conn.commit()
    return count


def changes_since(listing: str, last_seen: str) -> tuple[str, list[str]]:
    """The listing is sorted newest first, so stop at the first entry already loaded."""
    newest, changed = last_seen, []
    for line in listing.splitlines():
        modified, id_ = line.split(",", 1)
        if modified <= last_seen:
            break
        newest = max(newest, modified)
        changed.append(id_)
    return newest, changed


def read_export(source: io.BytesIO | Path) -> Iterator[dict]:
    with zipfile.ZipFile(source) as archive:
        for name in archive.namelist():
            yield json.loads(archive.read(name))


def store(conn: psycopg.Connection, records: Iterable[dict]) -> int:
    advisories = [parse_record(record) for record in records]
    ids = [advisory.id for advisory in advisories]
    # A record can move to another issue, for example when it is given a CVE number. Both the
    # old and the new issue then need their searchable record chosen again.
    issues = {advisory.issue for advisory in advisories}
    issues.update(
        row[0] for row in conn.execute("SELECT issue FROM advisories WHERE id = ANY(%s)", [ids])
    )
    with conn.cursor() as cur:
        cur.executemany(UPSERT, [_row(advisory) for advisory in advisories])
        cur.execute("DELETE FROM affected WHERE advisory_id = ANY(%s)", [ids])
        cur.executemany(
            "INSERT INTO affected VALUES (%s, %s, %s, %s)",
            [
                (a.id, p.package, p.versions, Jsonb(p.ranges))
                for a in advisories
                for p in a.affected
            ],
        )
        cur.execute(CHOOSE_SEARCHABLE, [list(issues)])
        cur.execute("REFRESH MATERIALIZED VIEW word_weights")
    return len(advisories)


def _row(advisory: Advisory) -> dict:
    return vars(advisory) | {"packages": " ".join(p.package for p in advisory.affected)}


# The vector is kept unless the text it was made from has changed.
UPSERT = """
INSERT INTO advisories
    (id, issue, aliases, summary, details, severity, published, withdrawn, packages)
VALUES
    (%(id)s, %(issue)s, %(aliases)s, %(summary)s, %(details)s, %(severity)s, %(published)s,
     %(withdrawn)s, %(packages)s)
ON CONFLICT (id) DO UPDATE SET
    issue = excluded.issue, aliases = excluded.aliases, summary = excluded.summary,
    details = excluded.details, severity = excluded.severity, published = excluded.published,
    withdrawn = excluded.withdrawn, packages = excluded.packages,
    embedding = CASE
        WHEN (advisories.packages, advisories.summary, advisories.details)
           = (excluded.packages, excluded.summary, excluded.details)
        THEN advisories.embedding
    END
"""

# GitHub's records have titles and usually more text, so they are preferred. Reports of
# malicious packages are near-identical boilerplate: they are found by package name only.
CHOOSE_SEARCHABLE = """
UPDATE advisories SET searchable = ranked.position = 1 AND NOT ranked.excluded
FROM (
    SELECT id,
           withdrawn OR id LIKE 'MAL-%%' AS excluded,
           row_number() OVER (
               PARTITION BY issue
               ORDER BY withdrawn OR id LIKE 'MAL-%%', id NOT LIKE 'GHSA-%%', id
           ) AS position
    FROM advisories WHERE issue = ANY(%s)
) AS ranked
WHERE advisories.id = ranked.id
"""


def embed_missing(conn: psycopg.Connection, batch: int = 256) -> int:
    """Add vectors where they are missing. Commits per batch, so it can be interrupted."""
    done = 0
    while rows := conn.execute(
        "SELECT id, packages || ': ' || summary || E'\\n' || left(details, 4000) "
        "FROM advisories WHERE searchable AND embedding IS NULL "
        "ORDER BY length(details) LIMIT %s",
        [batch],
    ).fetchall():
        vectors = models.embed([text for _, text in rows])
        with conn.cursor() as cur:
            cur.executemany(
                "UPDATE advisories SET embedding = %s WHERE id = %s",
                [(vector, id_) for (id_, _), vector in zip(rows, vectors, strict=True)],
            )
        conn.commit()
        done += len(rows)
        log.info("embedded %d advisories", done)
    return done


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    with connect() as conn:
        if len(sys.argv) > 1:
            count = store(conn, read_export(Path(sys.argv[1])))
            conn.commit()
        else:
            with httpx.Client(timeout=120, transport=httpx.HTTPTransport(retries=3)) as client:
                count = sync(conn, client)
        log.info("stored %d advisories", count)
        embed_missing(conn)


if __name__ == "__main__":
    main()
