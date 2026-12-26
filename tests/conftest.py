import hashlib

import numpy as np
import psycopg
import pytest

from advisory_rag import db, models


@pytest.fixture(scope="session")
def database_url():
    """A throwaway database next to the configured one."""
    name = "advisories_test"
    with psycopg.connect(db.DATABASE_URL, autocommit=True) as admin:
        admin.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
        admin.execute(f"CREATE DATABASE {name}")
        yield psycopg.conninfo.make_conninfo(db.DATABASE_URL, dbname=name)
        admin.execute(f"DROP DATABASE {name} WITH (FORCE)")


@pytest.fixture
def conn(database_url, monkeypatch):
    monkeypatch.setattr(db, "DATABASE_URL", database_url)
    # Stand-ins for the real models, which are measured in evals/ instead.
    monkeypatch.setattr(models, "embed", lambda texts: [_fake_vector(t) for t in texts])
    monkeypatch.setattr(
        models, "relevance", lambda question, texts: [_shared(question, t) for t in texts]
    )
    with db.connect() as conn:
        conn.execute("TRUNCATE advisories, affected, sync_state")
        conn.commit()
        yield conn


def _fake_vector(text):
    seed = int.from_bytes(hashlib.sha256(text.encode()).digest()[:4])
    return np.random.default_rng(seed).random(384)


def _shared(question, text):
    shared = set(question.lower().split()) & set(text.lower().split())
    return 5.0 if shared else -10.0


@pytest.fixture
def record():
    """Builds a minimal OSV record."""

    def build(id_, package="demo", events=(("introduced", "0"),), versions=(), **fields):
        return {
            "id": id_,
            "summary": f"Problem in {package}",
            "details": "",
            "published": "2024-01-01T00:00:00Z",
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": package},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{k: v} for k, v in events]}],
                    "versions": list(versions),
                }
            ],
        } | fields

    return build
