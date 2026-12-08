"""Deterministic offline models for tests and local development (no network, no cost)."""

import hashlib
import math

from threatloom.llm.base import ChatResponse


class FakeChatModel:
    """Returns a canned, input-dependent answer and records every call.

    Tests can set `reply` to control the text; `calls` lets them assert what was sent.
    """

    model_id = "fake-chat"

    def __init__(self, reply: str | None = None) -> None:
        self.reply = reply
        self.calls: list[tuple[str, str]] = []

    async def complete(self, system: str, prompt: str, max_tokens: int = 1024) -> ChatResponse:
        self.calls.append((system, prompt))
        digest = hashlib.sha256(prompt.encode()).hexdigest()[:8]
        text = self.reply or (
            f"[offline model {digest}] No LLM is configured (LLM_PROVIDER=fake). "
            "The evidence above is the deterministic part of the analysis."
        )
        return ChatResponse(text=text, model=self.model_id, input_tokens=len(prompt) // 4)


class FakeEmbeddingModel:
    """Hashing-trick bag-of-words embeddings: similar texts get similar vectors, so
    retrieval code paths can be tested meaningfully without Bedrock."""

    model_id = "fake-embed"

    def __init__(self, dimensions: int = 256) -> None:
        self.dimensions = dimensions

    async def embed(self, texts: list[str]) -> list[list[float]]:
        return [self._embed_one(t) for t in texts]

    def _embed_one(self, text: str) -> list[float]:
        vec = [0.0] * self.dimensions
        for token in text.lower().split():
            h = int(hashlib.md5(token.encode(), usedforsecurity=False).hexdigest(), 16)
            vec[h % self.dimensions] += 1.0 if (h >> 8) & 1 else -1.0
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]
