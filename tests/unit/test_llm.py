import math

import pytest

from threatloom.config import Settings
from threatloom.llm.cache import cache_key
from threatloom.llm.factory import make_chat_model, make_embedding_model
from threatloom.llm.fake import FakeChatModel, FakeEmbeddingModel

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def test_default_provider_is_offline() -> None:
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert settings.llm_provider == "fake"
    assert isinstance(make_chat_model(settings, sessions=None), FakeChatModel)  # type: ignore[arg-type]
    assert isinstance(make_embedding_model(settings), FakeEmbeddingModel)


def test_cache_key_depends_on_every_input() -> None:
    base = cache_key("m", "s", "p", 100)
    assert base == cache_key("m", "s", "p", 100)
    assert (
        len(
            {
                base,
                cache_key("m2", "s", "p", 100),
                cache_key("m", "s2", "p", 100),
                cache_key("m", "s", "p2", 100),
                cache_key("m", "s", "p", 200),
            }
        )
        == 5
    )


async def test_fake_embeddings_are_normalised_and_similarity_preserving() -> None:
    emb = FakeEmbeddingModel(dimensions=64)
    a, b, c = await emb.embed(["stop cloudtrail logging", "cloudtrail stop logging now", "pizza"])
    dot = lambda x, y: sum(i * j for i, j in zip(x, y, strict=True))  # noqa: E731
    assert math.isclose(dot(a, a), 1.0)
    assert dot(a, b) > dot(a, c)
