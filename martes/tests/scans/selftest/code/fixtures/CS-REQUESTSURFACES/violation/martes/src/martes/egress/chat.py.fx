"""Planted retired request surfaces in a daemon-facing package: the old chat body is back."""

RETIRED_BODY = {
    "model": "m",
    "images": [],
    "options": {"temperature": 0},
    "format": "json",
    "think": True,
    "stream": False,
}


async def send(http, *, options=None):
    extra = dict(options or {})
    return await http.post("/api/chat", json={**RETIRED_BODY, **extra}, think=False)
