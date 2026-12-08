"""Amazon Bedrock clients: Claude for chat, Titan for embeddings.

* Chat goes through the Anthropic SDK's Bedrock client (`AsyncAnthropicBedrockMantle`),
  which signs requests with the standard AWS credential chain: the EC2 instance role in
  production, a local AWS profile in development. No API keys are stored anywhere.
* Embeddings use Amazon Titan Text Embeddings V2 through boto3's `bedrock-runtime`.

Model IDs and region come from settings (`CHAT_MODEL`, `EMBEDDING_MODEL`, `BEDROCK_REGION`).
Every chat call should go through `CachedChatModel` (llm/cache.py); see `make_chat_model`.
"""

import asyncio
import json
from typing import Any

from threatloom.llm.base import ChatResponse
from threatloom.logging import get_logger

log = get_logger(__name__)


class BedrockChatModel:
    def __init__(self, model_id: str, region: str) -> None:
        from anthropic import AsyncAnthropicBedrockMantle

        self.model_id = model_id
        self._client = AsyncAnthropicBedrockMantle(aws_region=region)

    async def complete(self, system: str, prompt: str, max_tokens: int = 1024) -> ChatResponse:
        response = await self._client.messages.create(
            model=self.model_id,
            max_tokens=max_tokens,
            system=system,
            messages=[{"role": "user", "content": prompt}],
            output_config={"effort": "low"},  # short factual write-ups; keeps cost and latency low
        )
        text = "".join(block.text for block in response.content if block.type == "text")
        if response.stop_reason == "refusal":
            text = "The model declined to answer this request."
        log.info(
            "bedrock chat",
            extra={
                "model": self.model_id,
                "input_tokens": response.usage.input_tokens,
                "output_tokens": response.usage.output_tokens,
                "stop_reason": response.stop_reason,
            },
        )
        return ChatResponse(
            text=text,
            model=self.model_id,
            input_tokens=response.usage.input_tokens,
            output_tokens=response.usage.output_tokens,
            stop_reason=str(response.stop_reason),
        )


class BedrockEmbeddingModel:
    def __init__(self, model_id: str, region: str, dimensions: int = 1024) -> None:
        import boto3

        self.model_id = model_id
        self.dimensions = dimensions
        self._client: Any = boto3.client("bedrock-runtime", region_name=region)

    def _embed_one(self, text: str) -> list[float]:
        body = json.dumps({"inputText": text, "dimensions": self.dimensions, "normalize": True})
        response = self._client.invoke_model(modelId=self.model_id, body=body)
        payload = json.loads(response["body"].read())
        embedding: list[float] = payload["embedding"]
        return embedding

    async def embed(self, texts: list[str]) -> list[list[float]]:
        # Titan V2 embeds one text per call; boto3 is synchronous, so run it in a thread.
        return [await asyncio.to_thread(self._embed_one, t) for t in texts]
