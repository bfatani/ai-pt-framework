"""Thin OpenRouter client (OpenAI-compatible chat completions)."""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from typing import Any

import requests

from .config import GatewayConfig


def _close_truncated(s: str) -> str | None:
    """Close any unterminated string and open containers (in LIFO order) so a
    truncated JSON prefix becomes parseable. Returns None if the structure is
    mismatched (not just truncated)."""
    stack: list[str] = []
    in_string = False
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if in_string:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                in_string = False
            i += 1
            continue
        if c == '"':
            in_string = True
        elif c == "{":
            stack.append("}")
        elif c == "[":
            stack.append("]")
        elif c in "}]":
            if stack and stack[-1] == c:
                stack.pop()
            else:
                return None  # mismatched close — not a clean truncation
        i += 1
    if in_string:
        s += '"'
    return s + "".join(reversed(stack))


def _repair_truncated(s: str) -> Any | None:
    """Recover a truncated JSON object/array by keeping the longest valid prefix and
    re-closing any unterminated string/container. Best-effort — the LLM sometimes cuts
    off mid-generation at its output-token limit."""
    if not s or s[0] not in "{[":
        return None
    decoder = json.JSONDecoder()
    for end in range(len(s), 0, -1):
        closed = _close_truncated(s[:end])
        if closed is None:
            continue
        try:
            return decoder.raw_decode(closed)[0]
        except json.JSONDecodeError:
            continue
    return None


def _extract_json(text: str) -> Any:
    """Parse JSON from a completion, tolerating markdown fences / surrounding prose
    and truncated output."""
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        pass
    m = re.search(r"```(?:json)?\s*([\[{].*?[\]}])\s*```", text, re.DOTALL)
    if m:
        try:
            return json.loads(m.group(1))
        except (json.JSONDecodeError, TypeError):
            pass
    # find the first `{` or `[` and take everything from there (a truncated reply has
    # no closing brace, so a `[{...}]`-anchored regex would miss it).
    start = min((i for i in (text.find("{"), text.find("[")) if i >= 0), default=-1)
    if start >= 0:
        s = re.split(r"```", text[start:])[0]  # cut at any trailing fence
        try:
            return json.loads(s)
        except json.JSONDecodeError:
            repaired = _repair_truncated(s)
            if repaired is not None:
                return repaired
    raise ValueError("could not parse JSON from completion content")


def ensure_json_instruction(messages: list[dict]) -> list[dict]:
    """Return a copy of `messages` guaranteed to request JSON output.

    `response_format={"type":"json_object"}` requires the word "json" in the
    prompt; if absent, prepend a system instruction.
    """
    msgs = [dict(m) for m in messages]
    if any("json" in json.dumps(m, ensure_ascii=False).lower() for m in msgs):
        return msgs
    return [{"role": "system", "content": "Respond with valid JSON only, no prose or markdown."}, *msgs]


@dataclass
class CompletionResult:
    content: str | None
    tool_calls: list[dict] | None
    model: str
    raw: dict
    usage: dict | None = None

    def json(self) -> Any:
        if not self.content:
            raise ValueError("completion has no text content to parse as JSON")
        return _extract_json(self.content)


class OpenRouterClient:
    def __init__(self, config: GatewayConfig):
        self.config = config
        self._session = requests.Session()

    def complete(
        self,
        messages: list[dict],
        *,
        model: str | None = None,
        temperature: float | None = None,
        tools: list[dict] | None = None,
        tool_choice: Any = None,
        response_format: dict | None = None,
        **extra: Any,
    ) -> CompletionResult:
        model = model or self.config.model
        if not model:
            raise ValueError("no model configured: set OPENROUTER_MODEL or pass model=")

        payload: dict[str, Any] = {"model": model, "messages": messages}
        if temperature is not None:
            payload["temperature"] = temperature
        if tools is not None:
            payload["tools"] = tools
        if tool_choice is not None:
            payload["tool_choice"] = tool_choice
        if response_format is not None:
            payload["response_format"] = response_format
        payload.update(extra)

        headers = {
            "Authorization": f"Bearer {self.config.api_key}",
            "Content-Type": "application/json",
        }
        if self.config.http_referer:
            headers["HTTP-Referer"] = self.config.http_referer
        if self.config.app_title:
            headers["X-Title"] = self.config.app_title

        url = f"{self.config.base_url}/chat/completions"
        last_exc: Exception | None = None
        for attempt in range(self.config.max_retries):
            try:
                resp = self._session.post(url, headers=headers, json=payload, timeout=self.config.timeout)
                resp.raise_for_status()
                return self._parse(resp.json(), model)
            except (requests.RequestException, ValueError, KeyError) as exc:
                last_exc = exc
                time.sleep(2 ** attempt)  # simple exponential backoff

        raise RuntimeError(f"OpenRouter call failed after {self.config.max_retries} attempts: {last_exc}")

    def complete_json(self, messages: list[dict], *, model: str | None = None, schema: dict | None = None, **kwargs: Any) -> Any:
        msgs = ensure_json_instruction(messages)
        if schema is not None:
            kwargs["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "response", "schema": schema, "strict": True},
            }
        else:
            kwargs.setdefault("response_format", {"type": "json_object"})
        return self.complete(msgs, model=model, **kwargs).json()

    @staticmethod
    def _parse(data: dict, model: str) -> CompletionResult:
        choice = (data.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        return CompletionResult(
            content=msg.get("content"),
            tool_calls=msg.get("tool_calls"),
            model=data.get("model", model),
            raw=data,
            usage=data.get("usage"),
        )
