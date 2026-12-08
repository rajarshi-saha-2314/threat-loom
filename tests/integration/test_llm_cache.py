import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from threatloom.db.models import LlmCache
from threatloom.llm.base import ChatResponse
from threatloom.llm.cache import CachedChatModel
from threatloom.llm.fake import FakeChatModel

pytestmark = [pytest.mark.integration, pytest.mark.anyio]


class Truncating(FakeChatModel):
    async def complete(self, system: str, prompt: str, max_tokens: int = 1024) -> ChatResponse:
        self.calls.append((system, prompt))
        return ChatResponse(text="partial", model=self.model_id, stop_reason="max_tokens")


async def test_identical_requests_hit_the_cache(sessions: async_sessionmaker[AsyncSession]) -> None:
    inner = FakeChatModel(reply="answer")
    llm = CachedChatModel(inner, sessions)
    first = await llm.complete("sys", "question")
    second = await llm.complete("sys", "question")
    other = await llm.complete("sys", "another question")
    assert (first.cached, second.cached, other.cached) == (False, True, False)
    assert second.text == "answer" and len(inner.calls) == 2
    async with sessions() as session:
        rows = {r.hits for r in (await session.execute(LlmCache.__table__.select())).all()}
    assert rows == {0, 1}


async def test_failed_or_truncated_answers_are_not_cached(
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    inner = Truncating()
    llm = CachedChatModel(inner, sessions)
    await llm.complete("sys", "q")
    await llm.complete("sys", "q")
    assert len(inner.calls) == 2
