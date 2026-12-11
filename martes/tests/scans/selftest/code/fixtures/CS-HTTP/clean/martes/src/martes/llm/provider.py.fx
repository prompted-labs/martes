from __future__ import annotations

from typing import TYPE_CHECKING

import openai

if TYPE_CHECKING:
    import httpx2


def make(client: httpx2.AsyncClient):
    return OpenAIProvider(base_url="u", api_key="k", http_client=client)
