# pypi-advisory-rag

[![CI](https://github.com/VeerendraNathLukkani/pypi-advisory-rag/actions/workflows/ci.yml/badge.svg)](https://github.com/VeerendraNathLukkani/pypi-advisory-rag/actions/workflows/ci.yml)

Ask whether a Python package has known security problems, and get an answer with its sources.

![Three questions asked in a terminal. "Is flask 2.2.2 safe?" gets two issues with severities, fixed versions and CVE numbers. "Users stay logged in after password reset" finds five related advisories. "Is leftpad 1.2.0 safe?" gets "I don't know".](docs/demo.gif)

`ask` is a small shell function that sends the question to the API and prints the answer. The waiting
time is cut.

Search finds the advisories, Python code decides which ones apply, and a language model may only
put them in plainer words. Models are bad at questions like "does 4.2.10 come before 4.2.9?", and
here a wrong answer means a missed vulnerability. So the verdict, the severities, the fixed versions
and the sources always come from code.

## Results

Measured on a copy of the data from 26 December 2026: 15,157 records describing 7,866 separate
issues.

| What is tested | Score |
|---|---|
| Version questions with exactly the right list of issues | 30 of 30 |
| Listed affected versions that the range check finds without the list | 99.88% of 1,477,841 |
| ID questions that return the right advisory | 10 of 10 |
| Open questions with the right advisory in the top 5 | 38 of 44 |
| Questions with no answer in the data that get "I don't know" | 10 of 16 |

**Search stages**, on open questions where one advisory is the right answer (median time on 4 CPU
cores):

| | Everyday wording (43): top 5 | MRR | Closer wording (44): top 5 | MRR | Time |
|---|---|---|---|---|---|
| Keyword only (BM25) | 63% | 0.56 | 89% | 0.72 | 11 ms |
| Vector only | 67% | 0.48 | 82% | 0.70 | 26 ms |
| Merged | 63% | 0.55 | 86% | 0.77 | 36 ms |
| **Merged, top 10 reranked** | **70%** | **0.61** | **86%** | **0.76** | **335 ms** |
| Merged, top 30 reranked | 70% | 0.61 | 86% | 0.75 | 753 ms |
| Merged, top 50 reranked | 70% | 0.60 | 86% | 0.75 | 1,225 ms |

Reranking helps when people describe a problem in their own words, and does nothing when they
already use the advisory's words. Reading more than 10 results only adds time. With about 44
questions per column, a gap of one or two questions (2 to 5 points) is noise.

## Run it

```
docker compose up --build
```

The first start downloads the advisories and computes their vectors, which takes several minutes on
four cores. After that it fetches changes once a day. Then:

```
curl localhost:8000/ask -H 'content-type: application/json' \
  -d '{"question": "Is requests 2.31.0 safe?"}'
```

Or open http://localhost:8000/docs.

Without a language model, each issue is shown with its advisory title. To get a plain explanation
instead, point to any server with an OpenAI-style API, such as vLLM:

```
LLM_URL=http://host.docker.internal:8001/v1 LLM_MODEL=qwen3-4b docker compose up
```

Tests and scores:

```
docker compose up -d db
uv sync
uv run pytest
uv run python evals/run.py            # the answers; fails if a score drops
uv run python evals/run.py --ranges   # the version check against 1.5 million listed versions
uv run python evals/run.py --search   # the search table above
```

## How it works

```mermaid
flowchart TD
    osv[OSV.dev] -->|once a day, only what changed| issues[One issue per vulnerability] --> db[(Postgres)]
    question[Question] --> parse[Find the package, version and IDs]
    parse -->|named| lookup[Look it up]
    parse -->|not named| hybrid[BM25 + vectors, merged by rank, top 10 reranked]
    db --> lookup & hybrid
    lookup --> check[Check the version in code]
    check --> verdict[Verdict, severity, fix and source from code]
    hybrid --> verdict
    verdict --> answer[Answer]
    model[Language model, optional] -->|one checked sentence per issue| answer
```

| File | What it does |
|---|---|
| `ingest.py`, `osv.py` | Loads the data, fetches only what changed, groups records into issues |
| `versions.py` | Decides whether a version is affected |
| `question.py` | Finds the package, version and IDs in a question |
| `search.py` | Keyword search, vector search, rank fusion, reranking |
| `assistant.py` | Puts those together into a finding |
| `answer.py` | Writes the answer and checks what the model wrote |

## Choices worth knowing

**Both the ranges and the version lists are used.** Each advisory gives ranges ("from 3.2, fixed in
3.2.4") and usually a list of versions. In the data, neither is complete. The PYSEC-2024-225 list
includes cryptography 2.4, but its range starts at 38.0.0. The lists also skip some releases that
are inside their own range. A version counts as affected if either says so. If neither can be read,
the answer is "I can't tell".

**Records are grouped before searching.** GitHub and PyPA publish most vulnerabilities separately.
Ungrouped, one CVE would be counted twice and fill two search results. When the two disagree on a
version, it counts as affected, because a false alarm costs less than a missed hole.

**BM25 replaced Postgres's own ranking.** `ts_rank_cd` ignores how rare a word is. It put the right
advisory in the top 5 for only 30% of the 44 questions, and merging it with vector search made the
vector results worse. BM25 weights, computed in SQL when the data changes, raised that to 89%.

**A topic changes the order, never the list.** An early version filtered by topic. It read "what do
we need to worry about?" as a topic and hid 20 of the issues affecting Django 2.2.28. Now every
affected issue is always listed.

**The model writes one sentence per issue, and nothing that must be right.** At first it wrote whole
bullets, and got fixes wrong: one advisory said "through 3.10.1" and it claimed 3.10.2 was the fix,
and for a Jinja2 issue fixed in 3.1.5 it said there was no fix. Now code adds the versions. A sentence
that still mentions a fix, or an ID or version that isn't in the advisory, is dropped and the title is
used instead. With Qwen3 4B (4-bit) on 21 of the test questions, 77 of 82 sentences were used.

**There is no vector index.** Comparing a question with all 7,330 vectors is fast enough, and an
approximate index could miss results.

## Limits

- It covers PyPI packages only, and only published advisories. "No known issues" doesn't mean safe.
- Security questions about other products, such as "BGP hijacking on Cisco routers", often get the
  closest Python advisories instead of "I don't know". No reranker cutoff separated them from real
  questions without also refusing real ones.
- The check on the model compares IDs, versions and words about fixes. It can't tell if a sentence
  misreads its advisory in another way.
- The open questions were written for this project from a random sample of advisories, after reading
  them, so they are easier than questions from strangers. The 43 in everyday wording were also used
  to choose the number of results to rerank and the "no match" cutoff. The other 44 were not, but
  their first scores did prompt the switch to BM25.
- For the 30 version questions, the expected issues come from the advisories' version lists. The
  assistant reads those lists too, so the 99.88% above is the independent check of the range logic.

## Data

The advisories come from the [GitHub Advisory Database](https://github.com/github/advisory-database)
and the [PyPI Advisory Database](https://github.com/pypa/advisory-database), both under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), and from
[OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages) (Apache 2.0), through
[OSV.dev](https://osv.dev). `evals/snapshot.jsonl.xz` is a shortened copy: it leaves out malware
reports, references and credits, and cuts long descriptions.
