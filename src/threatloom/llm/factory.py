"""Build the configured chat/embedding models (fake by default; Bedrock when enabled)."""

from threatloom.config import Settings
from threatloom.llm.base import ChatModel, EmbeddingModel
from threatloom.llm.cache import CachedChatModel, SessionFactory
from threatloom.llm.fake import FakeChatModel, FakeEmbeddingModel


def make_chat_model(settings: Settings, sessions: SessionFactory) -> ChatModel:
    if settings.llm_provider == "bedrock":
        from threatloom.llm.bedrock_client import BedrockChatModel

        return CachedChatModel(
            BedrockChatModel(settings.chat_model, settings.bedrock_region), sessions
        )
    return FakeChatModel()


def make_embedding_model(settings: Settings) -> EmbeddingModel:
    if settings.llm_provider == "bedrock":
        from threatloom.llm.bedrock_client import BedrockEmbeddingModel

        return BedrockEmbeddingModel(
            settings.embedding_model, settings.bedrock_region, settings.embedding_dimensions
        )
    return FakeEmbeddingModel()
