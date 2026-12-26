"""The two local models: one turns text into vectors, one scores a question against a text."""

from collections.abc import Iterable
from functools import cache

import numpy as np
from fastembed import TextEmbedding
from fastembed.rerank.cross_encoder import TextCrossEncoder


@cache
def _embedder() -> TextEmbedding:
    return TextEmbedding("BAAI/bge-small-en-v1.5")


@cache
def _reranker() -> TextCrossEncoder:
    return TextCrossEncoder("Xenova/ms-marco-MiniLM-L-6-v2")


def embed(texts: list[str]) -> Iterable[np.ndarray]:
    return _embedder().embed(texts, batch_size=16)


def embed_question(question: str) -> np.ndarray:
    # The model was trained with this instruction in front of questions, but not of texts.
    text = f"Represent this sentence for searching relevant passages: {question}"
    return next(iter(embed([text])))


def relevance(question: str, texts: list[str]) -> list[float]:
    return list(_reranker().rerank(question, texts, batch_size=8))
