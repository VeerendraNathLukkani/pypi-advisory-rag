"""Hybrid search: keywords and vectors find candidates, ranks merge them, a reranker decides."""

import psycopg

from advisory_rag import models

CANDIDATES = 50  # taken from each search
RERANKED = 10  # the slow step. Reading 30 or 50 took two to four times as long, with equal scores
RRF_K = 60  # the usual constant: keeps one first place from outweighing two good places
MIN_RELEVANCE = -6.0  # below this, "no match". The highest value that refused no tuning question

KEYWORD = """
SELECT advisory_id FROM word_weights
WHERE word = ANY(tsvector_to_array(to_tsvector('english', %(question)s)))
  AND (%(among)s::text[] IS NULL OR advisory_id = ANY(%(among)s))
GROUP BY advisory_id
ORDER BY sum(weight) DESC, advisory_id
LIMIT %(limit)s
"""

# No approximate index: comparing all 7,000 or so vectors takes a few milliseconds and never
# misses a neighbour.
VECTOR = """
SELECT id FROM advisories
WHERE searchable AND embedding IS NOT NULL
  AND (%(among)s::text[] IS NULL OR id = ANY(%(among)s))
ORDER BY embedding <=> %(vector)s, id
LIMIT %(limit)s
"""


def keyword_search(
    conn: psycopg.Connection, question: str, among: list[str] | None = None
) -> list[str]:
    params = {"question": question, "among": among, "limit": CANDIDATES}
    return [row[0] for row in conn.execute(KEYWORD, params)]


def vector_search(
    conn: psycopg.Connection, question: str, among: list[str] | None = None
) -> list[str]:
    vector = models.embed_question(question)
    params = {"vector": vector, "among": among, "limit": CANDIDATES}
    return [row[0] for row in conn.execute(VECTOR, params)]


def fuse(*rankings: list[str]) -> list[str]:
    """Reciprocal rank fusion. Uses positions only, since the two scores aren't comparable."""
    scores: dict[str, float] = {}
    for ranking in rankings:
        for position, id_ in enumerate(ranking, start=1):
            scores[id_] = scores.get(id_, 0) + 1 / (RRF_K + position)
    return sorted(scores, key=lambda id_: (-scores[id_], id_))


def rerank(conn: psycopg.Connection, question: str, ids: list[str]) -> list[tuple[str, float]]:
    rows = conn.execute(
        "SELECT id, summary || E'\\n' || left(details, 1500) FROM advisories WHERE id = ANY(%s)",
        [ids],
    ).fetchall()
    if not rows:
        return []
    scores = models.relevance(question, [text for _, text in rows])
    scored = [(id_, score) for (id_, _), score in zip(rows, scores, strict=True)]
    return sorted(scored, key=lambda item: (-item[1], item[0]))


def search(conn: psycopg.Connection, question: str, among: list[str] | None = None) -> list[str]:
    """Return matching advisory IDs, best first, optionally only from the given ones."""
    merged = fuse(keyword_search(conn, question, among), vector_search(conn, question, among))
    ranked = rerank(conn, question, merged[:RERANKED])
    return [id_ for id_, score in ranked if score >= MIN_RELEVANCE]
