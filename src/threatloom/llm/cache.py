"""Response cache in front of any ChatModel, stored in Postgres (`llm_cache`).

The key is a SHA-256 of everything that determines the answer (model, system prompt, user
prompt, max_tokens), so a repeated question (the same finding explained twice, a demo
clicked again) costs nothing. Cached answers are marked `cached=True`.
"""

import hashlib
import json
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager

from sqlalchemy import update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from threatloom.db.models import LlmCache
from threatloom.llm.base import ChatModel, ChatResponse

SessionFactory = Callable[[], AbstractAsyncContextManager[AsyncSession]]


def cache_key(model: str, system: str, prompt: str, max_tokens: int) -> str:
    payload = json.dumps([model, system, prompt, max_tokens], ensure_ascii=False)
    return hashlib.sha256(payload.encode()).hexdigest()


class CachedChatModel:
    def __init__(self, inner: ChatModel, sessions: SessionFactory) -> None:
        self.inner = inner
        self.model_id = inner.model_id
        self._sessions = sessions

    async def complete(self, system: str, prompt: str, max_tokens: int = 1024) -> ChatResponse:
        key = cache_key(self.model_id, system, prompt, max_tokens)
        async with self._sessions() as session:
            row = await session.get(LlmCache, key)
            if row is not None:
                await session.execute(
                    update(LlmCache).where(LlmCache.key == key).values(hits=LlmCache.hits + 1)
                )
                await session.commit()
                return ChatResponse(**{**row.response, "cached": True})

        response = await self.inner.complete(system, prompt, max_tokens)
        if response.stop_reason in {"end_turn", "stop_sequence"}:  # never cache failures
            async with self._sessions() as session:
                await session.execute(
                    insert(LlmCache)
                    .values(key=key, model=self.model_id, response=response.to_dict(), hits=0)
                    .on_conflict_do_nothing(index_elements=[LlmCache.key])
                )
                await session.commit()
        return response
