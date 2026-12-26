import os
from importlib.resources import files

import psycopg
from pgvector.psycopg import register_vector
from psycopg_pool import ConnectionPool

DATABASE_URL = os.environ.get(
    "DATABASE_URL", "postgresql://postgres:postgres@localhost:5432/advisories"
)


def connect() -> psycopg.Connection:
    """Open a connection, creating the tables if this is a new database."""
    conn = psycopg.connect(DATABASE_URL)
    conn.execute(files("advisory_rag").joinpath("schema.sql").read_text())
    conn.commit()
    register_vector(conn)
    return conn


def pool() -> ConnectionPool:
    connect().close()
    return ConnectionPool(DATABASE_URL, configure=register_vector, min_size=1, max_size=8)
