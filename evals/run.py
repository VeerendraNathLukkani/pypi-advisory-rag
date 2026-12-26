"""Scores the assistant on fixed questions over a fixed copy of the advisories.

python evals/run.py            score the answers, exit 1 if a score fell below baseline.json
python evals/run.py --search   compare keyword, vector, merged and reranked search
python evals/run.py --ranges   check the version logic against OSV's own lists of versions
python evals/run.py --cutoff   compare "no match" cutoffs on a separate set of questions
"""

import json
import lzma
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path

import psycopg
from packaging.utils import canonicalize_name

from advisory_rag import answer, db, search
from advisory_rag.assistant import investigate
from advisory_rag.ingest import embed_missing, store
from advisory_rag.osv import issue_key, parse_record
from advisory_rag.versions import Verdict, check

HERE = Path(__file__).parent
TOLERANCE = 0.03  # about one question, because floating point differs a little between machines


def read_jsonl(name: str) -> list[dict]:
    return [json.loads(line) for line in (HERE / name).read_text().splitlines()]


def read_snapshot() -> list[dict]:
    with lzma.open(HERE / "snapshot.jsonl.xz", "rt", encoding="utf-8") as file:
        return [json.loads(line) for line in file]


def open_database(records: list[dict]) -> psycopg.Connection:
    """Use a separate database, so the scores don't depend on what the live one holds."""
    name = "advisories_eval"
    with psycopg.connect(db.DATABASE_URL, autocommit=True) as admin:
        if not admin.execute("SELECT 1 FROM pg_database WHERE datname = %s", [name]).fetchone():
            admin.execute(f"CREATE DATABASE {name}")
    db.DATABASE_URL = psycopg.conninfo.make_conninfo(db.DATABASE_URL, dbname=name)
    conn = db.connect()
    if conn.execute("SELECT count(*) FROM advisories").fetchone()[0] != len(records):
        store(conn, records)
        conn.commit()
    embed_missing(conn)
    return conn


def expected_issues(records: list[dict], package: str, version: str) -> set[str]:
    """Issues whose published list names this exact version. Doesn't use advisory_rag.versions."""
    return {
        issue_key(record)
        for record in records
        if "withdrawn" not in record
        for entry in record["affected"]
        if canonicalize_name(entry["package"]["name"]) == package
        and version in entry.get("versions", [])
    }


def compare_searches(conn: psycopg.Connection, questions: list[dict]) -> None:
    """Compare the search stages on open questions, where one advisory is the right answer."""
    issue_of = dict(conn.execute("SELECT id, issue FROM advisories WHERE searchable").fetchall())

    def merged(text: str) -> list[str]:
        return search.fuse(search.keyword_search(conn, text), search.vector_search(conn, text))

    def reranked(depth: int):
        return lambda text: [id_ for id_, _ in search.rerank(conn, text, merged(text)[:depth])]

    stages = {
        "keyword only": lambda text: search.keyword_search(conn, text),
        "vector only": lambda text: search.vector_search(conn, text),
        "merged": merged,
        "merged, top 10 reranked": reranked(10),
        "merged, top 30 reranked": reranked(30),
        "merged, top 50 reranked": reranked(50),
    }
    print(f"{'search':26}{'first':>7}{'top 5':>7}{'mrr':>7}{'ms':>7}")
    for name, run in stages.items():
        run(questions[0]["question"])  # load the models before timing
        ranks, times = [], []
        for item in questions:
            start = time.perf_counter()
            found = [issue_of[id_] for id_ in run(item["question"])]
            times.append(time.perf_counter() - start)
            ranks.append(found.index(item["expected"]) + 1 if item["expected"] in found else None)
        first = sum(rank == 1 for rank in ranks) / len(ranks)
        top5 = sum(rank is not None and rank <= 5 for rank in ranks) / len(ranks)
        mrr = sum(1 / rank for rank in ranks if rank) / len(ranks)
        ms = statistics.median(times) * 1000
        print(f"{name:26}{first:7.2f}{top5:7.2f}{mrr:7.2f}{ms:7.0f}")


def score_answers(conn: psycopg.Connection, records: list[dict], questions: list[dict]) -> dict:
    """Run every question from start to finish."""
    checks = defaultdict(list)
    correct = reported = wanted = 0
    for item in questions:
        finding = investigate(conn, item["question"])
        found = [issue.id for issue in finding.issues]
        if item["kind"] == "version":
            expected = expected_issues(records, item["package"], item["version"])
            correct += len(expected & set(found))
            reported += len(found)
            wanted += len(expected)
            checks["version: exact list"].append(set(found) == expected)
            if set(found) != expected:
                print(
                    f"  {item['question']!r}: missed {sorted(expected - set(found))}, "
                    f"extra {sorted(set(found) - expected)}"
                )
        elif item["kind"] == "id":
            checks["id: right advisory"].append(found == [item["expected"]])
        elif item["kind"] == "open":
            checks["open: right one in 5"].append(item["expected"] in found)
        else:
            checks["none: says no match"].append(finding.status == "no_match")
            if finding.status != "no_match":
                print(f"  {item['question']!r}: should have no match, got {found}")
        if answer.LLM_URL and finding.issues:
            shown = finding.issues[: answer.EXPLAINED]
            accepted = answer.explain(item["question"], shown)
            checks["model: explanations accepted"] += [issue.id in accepted for issue in shown]
    scores = {name: sum(passed) / len(passed) for name, passed in checks.items()}
    scores["version: issues found"] = correct / wanted
    scores["version: issues correct"] = correct / reported
    return scores


def compare_cutoffs(conn: psycopg.Connection) -> None:
    best = {"open": [], "none": []}
    for item in read_jsonl("tuning_questions.jsonl"):
        merged = search.fuse(
            search.keyword_search(conn, item["question"]),
            search.vector_search(conn, item["question"]),
        )
        ranked = search.rerank(conn, item["question"], merged[: search.RERANKED])
        best[item["kind"]].append(ranked[0][1] if ranked else float("-inf"))
    print("cutoff  answered  refused")
    for cutoff in range(-9, 3):
        answered = sum(score >= cutoff for score in best["open"])
        refused = sum(score < cutoff for score in best["none"])
        print(f"{cutoff:6}  {answered:5}/{len(best['open'])}  {refused:4}/{len(best['none'])}")


def check_ranges(records: list[dict]) -> None:
    """Most advisories give ranges and also list each affected version. Do the two agree?"""
    agreed = missed = extra = 0
    for advisory in map(parse_record, records):
        for entry in advisory.affected:
            if not entry.versions or not entry.ranges:
                continue
            for version in entry.versions:
                verdict = check(version, [], entry.ranges)
                agreed += verdict == Verdict.AFFECTED
                missed += verdict == Verdict.NOT_AFFECTED
            fixes = {
                event["fixed"] for events in entry.ranges for event in events if "fixed" in event
            }
            extra += sum(check(fix, [], entry.ranges) == Verdict.AFFECTED for fix in fixes)
    share = agreed / (agreed + missed)
    print(f"listed versions the ranges also call affected: {agreed:,} ({share:.2%})")
    print(f"listed versions the ranges leave out:          {missed:,}")
    print(f"fixed versions the ranges call affected:       {extra:,}")


def main() -> None:
    records = read_snapshot()
    if "--ranges" in sys.argv:
        check_ranges(records)
        return
    conn = open_database(records)
    questions = read_jsonl("questions.jsonl")
    if "--search" in sys.argv:
        for name in ("tuning_questions.jsonl", "questions.jsonl"):
            print(name)
            compare_searches(conn, [q for q in read_jsonl(name) if q["kind"] == "open"])
        return
    if "--cutoff" in sys.argv:
        compare_cutoffs(conn)
        return

    scores = score_answers(conn, records, questions)
    baseline = json.loads((HERE / "baseline.json").read_text())
    failed = False
    for name, score in sorted(scores.items()):
        low = score < baseline.get(name, 0) - TOLERANCE
        failed |= low
        print(f"{name:32}{score:6.3f}{'  below baseline' if low else ''}")
    sys.exit(failed)


if __name__ == "__main__":
    main()
