FROM python:3.12-slim
RUN pip install --no-cache-dir uv==0.11.32
WORKDIR /app
ENV FASTEMBED_CACHE_PATH=/models UV_LINK_MODE=copy PATH=/app/.venv/bin:$PATH

COPY pyproject.toml uv.lock README.md ./
COPY advisory_rag advisory_rag
RUN uv sync --locked --no-dev

# Download the models now, so containers start quickly and don't need the internet for them.
RUN python -c "from advisory_rag.models import relevance; relevance('a', ['b'])" \
 && python -c "from advisory_rag.models import embed_question; embed_question('a')" \
 && chmod -R a+rX /models

USER nobody
CMD ["uvicorn", "advisory_rag.api:app", "--host", "0.0.0.0", "--port", "8000"]
