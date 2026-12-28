from __future__ import annotations

import json
import threading
import time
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
        max_tokens: int = 16384,
        reasoning_effort: str = "low",
    ):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.wall_clock_timeout = 300  # hard cap per call; defeats slow-trickle keep-alives
        self.per_model_timeout = 120   # rotate to next model if one stalls
        self.max_tokens = max_tokens
        self.reasoning_effort = reasoning_effort
        self.last_usage: dict = {}
        self.last_model: str | None = None
        self.total_tokens_used: int = 0
        self._local = threading.local()
        self._usage_lock = threading.Lock()

    def get_last_metadata(self) -> dict:
        return {
            "model": getattr(self._local, "model", None),
            "usage": dict(getattr(self._local, "usage", {}) or {}),
        }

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
        """Wall-clock guarded per model: rotate to fallback models when one stalls."""
        self._local.model = None
        self._local.usage = {}
        self.last_model = None
        self.last_usage = {}
        deadline = time.monotonic() + self.wall_clock_timeout
        last_error: Exception | None = None
        for model_name in self._candidate_models():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                last_error = RuntimeError(
                    f"LLM call exceeded total wall-clock cap {self.wall_clock_timeout}s"
                )
                break
            cap = min(self.per_model_timeout, remaining)
            outcome: dict = {}

            def _run(current_model: str = model_name):
                try:
                    outcome["value"] = self._generate_with_model(
                        current_model, system, user, temperature
                    )
                    outcome["meta"] = {
                        "model": getattr(self._local, "model", None),
                        "usage": dict(getattr(self._local, "usage", {}) or {}),
                    }
                except BaseException as error:  # noqa: BLE001 - propagate to caller thread
                    outcome["error"] = error

            worker = threading.Thread(target=_run, daemon=True)
            worker.start()
            worker.join(cap)
            if worker.is_alive():
                last_error = RuntimeError(
                    f"LLM call model={model_name} exceeded wall-clock cap "
                    f"{cap:.0f}s (stalled upstream)"
                )
                continue
            if "error" in outcome:
                last_error = outcome["error"]
                continue
            meta = outcome.get("meta", {})
            self._local.model = meta.get("model")
            self._local.usage = meta.get("usage", {})
            self.last_model = self._local.model
            self.last_usage = dict(self._local.usage)
            return outcome["value"]

        raise RuntimeError(f"All LLM candidate models failed: {last_error}")

    def _candidate_models(self) -> list[str]:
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
        return models_to_try

    def _generate_with_model(self, model_name: str, system: str, user: str, temperature: float) -> str:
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
        is_local = "127.0.0.1:20128" in self.base_url or "localhost:20128" in self.base_url
        if "qwen" in model_name.lower() or "deepseek" in model_name.lower():
            if is_local:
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
            usage = usage if isinstance(usage, dict) else {}
            self._local.model = model_name
            self._local.usage = usage
            with self._usage_lock:
                self.total_tokens_used += int(usage.get("total_tokens", 0) or 0)
            return content
        raise RuntimeError(f"Empty response from model {model_name}")
