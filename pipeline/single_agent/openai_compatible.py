from __future__ import annotations

import json
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def decode_json_response(raw: str) -> dict:
    try:
        value, _ = json.JSONDecoder().raw_decode(raw.lstrip())
    except json.JSONDecodeError as error:
        raise RuntimeError(f"API returned invalid JSON: {raw[-1000:]}") from error
    if not isinstance(value, dict):
        raise RuntimeError("API returned a non-object JSON response")
    return value


class OpenAICompatibleClient:
    def __init__(
        self,
        model: str = "unsloth/Qwen4-35B-A3B-GGUF:UD-Q4_K_M",
        base_url: str = "http://100.116.215.48:9931/v1",
        timeout: int = 600,
        max_tokens: int = 6144,
        reasoning_effort: str = "low",
    ):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.wall_clock_timeout = 300  # hard cap per call; defeats slow-trickle keep-alives
        self.max_tokens = max_tokens
        self.reasoning_effort = reasoning_effort
        self.last_usage: dict = {}
        self.total_tokens_used: int = 0

    def _request(self, path: str, payload: dict | None = None) -> dict:
        data = json.dumps(payload).encode() if payload is not None else None
        request = Request(
            self.base_url + path,
            data=data,
            headers={"Content-Type": "application/json"} if data is not None else {},
            method="POST" if data is not None else "GET",
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                return decode_json_response(response.read().decode("utf-8"))
        except HTTPError as error:
            message = error.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"LLM API HTTP {error.code}: {message[-1000:]}") from error
        except (URLError, TimeoutError) as error:
            raise RuntimeError(f"Cannot reach LLM API at {self.base_url}: {error}") from error

    def doctor(self) -> dict:
        try:
            document = self._request("/models")
            models = [item.get("id") for item in document.get("data", []) if isinstance(item, dict)]
            available = self.model in models
            return {
                "ready": available,
                "base_url": self.base_url,
                "model": self.model,
                "model_available": available,
                "model_count": len(models),
            }
        except Exception as error:
            return {
                "ready": False,
                "base_url": self.base_url,
                "model": self.model,
                "error": str(error),
            }

    def generate(self, system: str, user: str, temperature: float) -> str:
        """Wall-clock guarded: a stalled upstream (slow-trickle keep-alive) must not
        block the search loop longer than wall_clock_timeout seconds per attempt."""
        from concurrent.futures import ThreadPoolExecutor, TimeoutError as _TC
        with ThreadPoolExecutor(max_workers=1) as _pool:
            fut = _pool.submit(self._generate_inner, system, user, temperature)
            try:
                return fut.result(timeout=self.wall_clock_timeout)
            except _TC:
                for _m in fut._wf_futures if False else []:  # pragma: no cover
                    pass
                raise RuntimeError(
                    f"LLM call exceeded wall-clock cap {self.wall_clock_timeout}s (stalled upstream); treated as failure")

    def _generate_inner(self, system: str, user: str, temperature: float) -> str:
        models_to_try = [self.model]
        if "127.0.0.1:20128" in self.base_url or "localhost:20128" in self.base_url:
            for fallback in (
                "cf/@cf/qwen/qwen2.5-coder-32b-instruct",
                "ag/claude-sonnet-4-6",
                "cf/@cf/meta/llama-3.3-70b-instruct-fp8-fast",
                "nvidia/poolside/laguna-xs-2.1",
            ):
                if fallback not in models_to_try:
                    models_to_try.append(fallback)

        last_error = None
        for model_name in models_to_try:
            try:
                payload = {
                    "model": model_name,
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": user},
                    ],
                    "stream": False,
                    "temperature": temperature,
                    "max_tokens": self.max_tokens,
                }
                if "qwen" in model_name.lower():
                    if "127.0.0.1:20128" in self.base_url or "localhost:20128" in self.base_url:
                        payload["reasoning_effort"] = self.reasoning_effort
                    elif self.reasoning_effort in ("none", "low"):
                        payload["chat_template_kwargs"] = {"enable_thinking": False}
                    else:
                        payload["reasoning_effort"] = self.reasoning_effort
                response = self._request("/chat/completions", payload)
                if response.get("error"):
                    raise RuntimeError(f"LLM API error: {response['error']}")
                choices = response.get("choices")
                content = choices[0].get("message", {}).get("content") if isinstance(choices, list) and choices else None
                if isinstance(content, str) and content.strip():
                    usage = response.get("usage")
                    self.last_usage = usage if isinstance(usage, dict) else {}
                    self.total_tokens_used += int(self.last_usage.get("total_tokens", 0) or 0)
                    return content
            except Exception as error:
                last_error = error
                continue

        raise RuntimeError(f"All LLM candidate models failed: {last_error}")
