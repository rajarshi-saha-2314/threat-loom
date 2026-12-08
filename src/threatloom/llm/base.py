"""Provider-neutral interfaces for chat and embeddings.

Agents depend on these protocols, never on Bedrock directly, so tests and local dev use the
deterministic `FakeChatModel` and CI can never reach a paid API.
"""

from dataclasses import asdict, dataclass
from typing import Any, Protocol


@dataclass(frozen=True)
class ChatResponse:
    text: str
    model: str
    input_tokens: int = 0
    output_tokens: int = 0
    stop_reason: str = "end_turn"
    cached: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ChatModel(Protocol):
    model_id: str

    async def complete(self, system: str, prompt: str, max_tokens: int = 1024) -> ChatResponse: ...


class EmbeddingModel(Protocol):
    model_id: str
    dimensions: int

    async def embed(self, texts: list[str]) -> list[list[float]]: ...
