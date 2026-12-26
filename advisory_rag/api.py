from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from pydantic import BaseModel, Field

from advisory_rag import db
from advisory_rag.answer import write_answer
from advisory_rag.assistant import investigate


class Ask(BaseModel):
    question: str = Field(
        min_length=3, max_length=500, examples=["Is Django 4.2.1 affected by anything serious?"]
    )


class Source(BaseModel):
    id: str
    packages: list[str]
    severity: str
    summary: str
    verdict: str | None
    fixed_in: list[str]
    published: str
    withdrawn: bool
    links: list[str]


class Answer(BaseModel):
    answer: str
    status: str
    issues: list[Source]


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    with db.pool() as pool:
        app.state.pool = pool
        yield


app = FastAPI(title="PyPI advisory assistant", lifespan=lifespan)


@app.post("/ask")
def ask(body: Ask, request: Request) -> Answer:
    with request.app.state.pool.connection() as conn:
        finding = investigate(conn, body.question)
    # The model can take many seconds, so it runs after the database connection is given back.
    answer = write_answer(finding)
    return Answer(
        answer=answer,
        status=finding.status,
        issues=[
            Source(
                **{name: getattr(issue, name) for name in Source.model_fields if name != "links"},
                links=[f"https://osv.dev/vulnerability/{id_}" for id_ in issue.sources],
            )
            for issue in finding.issues
        ],
    )


@app.get("/health")
def health(request: Request) -> dict:
    with request.app.state.pool.connection() as conn:
        count, newest = conn.execute(
            "SELECT count(*), (SELECT modified FROM sync_state) FROM advisories"
        ).fetchone()
    return {"advisories": count, "data_as_of": newest}
