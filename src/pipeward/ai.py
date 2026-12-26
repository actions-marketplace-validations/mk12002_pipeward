"""Optional AI notes for ``pipeward explain --ai``, from the provider of your
choice: Anthropic, OpenAI, Google Gemini, OpenRouter, Azure OpenAI, or any
OpenAI-compatible endpoint (Ollama, LM Studio, vLLM, Groq, Mistral, DeepSeek…).

Design rules, all tested:

* **Opt-in and separate from detection.** Nothing here runs during a scan; an
  AI note never changes a finding, a score or a gate.
* **No repository content is sent.** The prompt is built only from Pipeward's
  own catalog text for the check (its title and explanation).
* **Standard library only.** One small HTTP request per provider, so Pipeward
  keeps its single runtime dependency.
* **HTTPS only**, except plain HTTP to a local endpoint (localhost) for
  self-hosted models.
* **Untrusted output.** Model text is sanitized before it reaches the terminal.
* Keys are read from each provider's standard environment variable and are
  never printed.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from pipeward.core.sanitize import clean

# provider -> (default model, key env vars in priority order)
PROVIDERS: dict[str, tuple[str, tuple[str, ...]]] = {
    "anthropic": ("claude-opus-5-5", ("ANTHROPIC_API_KEY",)),
    "openai": ("gpt-5-mini", ("OPENAI_API_KEY",)),
    "gemini": ("gemini-2.5-flash", ("GEMINI_API_KEY", "GOOGLE_API_KEY")),
    "openrouter": ("openrouter/auto", ("OPENROUTER_API_KEY",)),
    # Azure needs a deployment name (passed as the model) and an endpoint.
    "azure": ("", ("AZURE_OPENAI_API_KEY",)),
    # Any OpenAI-compatible server; a key is optional (local models).
    "openai-compatible": ("", ("PIPEWARD_AI_API_KEY", "OPENAI_API_KEY")),
}
# Auto-detection order when no provider is chosen.
_DETECT_ORDER = ("anthropic", "openai", "gemini", "openrouter", "azure")
AZURE_DEFAULT_API_VERSION = "2024-10-21"
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class AIConfigError(ValueError):
    """The user's provider settings are incomplete or unsafe."""


@dataclass(frozen=True)
class AIConfig:
    provider: str
    model: str
    key: str
    base_url: str = ""  # azure endpoint or openai-compatible base URL
    api_version: str = ""


def _key(provider: str, env: Mapping[str, str]) -> str:
    for name in PROVIDERS[provider][1]:
        value = env.get(name, "").strip()
        if value:
            return value
    return ""


def resolve(
    provider: str | None = None,
    model: str | None = None,
    env: Mapping[str, str] | None = None,
) -> AIConfig:
    """Pick the provider, model and credentials. Explicit flags win over
    PIPEWARD_AI_* variables, which win over auto-detection from API keys."""
    env = os.environ if env is None else env
    chosen = (provider or env.get("PIPEWARD_AI_PROVIDER", "")).strip().lower()
    if chosen and chosen not in PROVIDERS:
        raise AIConfigError(
            f"unknown AI provider '{chosen}'. Choose one of: {', '.join(PROVIDERS)}"
        )
    if not chosen:
        if env.get("PIPEWARD_AI_BASE_URL", "").strip():
            chosen = "openai-compatible"
        else:
            chosen = next(
                (
                    p
                    for p in _DETECT_ORDER
                    if _key(p, env) and (p != "azure" or env.get("AZURE_OPENAI_ENDPOINT"))
                ),
                "",
            )
    if not chosen:
        raise AIConfigError(
            "no AI provider configured. Set one key, e.g. ANTHROPIC_API_KEY, "
            "OPENAI_API_KEY, GEMINI_API_KEY, OPENROUTER_API_KEY or "
            "AZURE_OPENAI_API_KEY (+ AZURE_OPENAI_ENDPOINT), or point "
            "PIPEWARD_AI_BASE_URL at an OpenAI-compatible server. "
            "See `pipeward explain --help`."
        )

    chosen_model = (model or env.get("PIPEWARD_AI_MODEL", "") or PROVIDERS[chosen][0]).strip()
    key = _key(chosen, env)
    base_url = ""
    api_version = ""

    if chosen == "azure":
        base_url = env.get("AZURE_OPENAI_ENDPOINT", "").strip()
        chosen_model = chosen_model or env.get("AZURE_OPENAI_DEPLOYMENT", "").strip()
        api_version = env.get("AZURE_OPENAI_API_VERSION", "").strip() or AZURE_DEFAULT_API_VERSION
        if not base_url:
            raise AIConfigError(
                "azure needs AZURE_OPENAI_ENDPOINT (https://<name>.openai.azure.com)"
            )
        if not chosen_model:
            raise AIConfigError(
                "azure needs a deployment name: --ai-model NAME or AZURE_OPENAI_DEPLOYMENT"
            )
    elif chosen == "openai-compatible":
        base_url = env.get("PIPEWARD_AI_BASE_URL", "").strip()
        if not base_url:
            raise AIConfigError(
                "openai-compatible needs PIPEWARD_AI_BASE_URL (e.g. http://localhost:11434/v1)"
            )
        if not chosen_model:
            raise AIConfigError(
                "openai-compatible needs a model: --ai-model NAME or PIPEWARD_AI_MODEL"
            )

    if not key and chosen != "openai-compatible":
        names = " or ".join(PROVIDERS[chosen][1])
        raise AIConfigError(f"{chosen} needs {names} to be set")
    if base_url:
        _check_url(base_url)
    return AIConfig(chosen, chosen_model, key, base_url.rstrip("/"), api_version)


def _check_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme == "https":
        return
    if parsed.scheme == "http" and (parsed.hostname or "") in _LOCAL_HOSTS:
        return
    raise AIConfigError(
        f"refusing AI endpoint {url!r}: use https (plain http is allowed only for localhost)"
    )


def build_request(cfg: AIConfig, prompt: str) -> tuple[str, dict[str, str], dict[str, Any]]:
    """(url, headers, json body) for one request. Pure, so tests can check
    every provider's wire format without a network."""
    headers = {"content-type": "application/json", "user-agent": "pipeward-explain"}
    chat = [{"role": "user", "content": prompt}]
    if cfg.provider == "anthropic":
        headers.update(
            {
                "x-api-key": cfg.key,
                "anthropic-version": "2023-06-01",
                # Server-side refusal fallback: the API re-runs a declined
                # request on a suitable model instead of returning nothing.
                "anthropic-beta": "server-side-fallback-2026-07-01",
            }
        )
        body: dict[str, Any] = {
            "model": cfg.model,
            # Thinking is always on for current models and counts against
            # max_tokens, so leave headroom; effort keeps the note short.
            "max_tokens": 16000,
            "output_config": {"effort": "low"},
            "fallbacks": "default",
            "messages": chat,
        }
        return "https://api.anthropic.com/v1/messages", headers, body
    if cfg.provider == "gemini":
        headers["x-goog-api-key"] = cfg.key
        model = urllib.parse.quote(cfg.model, safe="")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        return url, headers, {"contents": [{"role": "user", "parts": [{"text": prompt}]}]}
    if cfg.provider == "azure":
        headers["api-key"] = cfg.key
        deployment = urllib.parse.quote(cfg.model, safe="")
        url = (
            f"{cfg.base_url}/openai/deployments/{deployment}/chat/completions"
            f"?api-version={urllib.parse.quote(cfg.api_version, safe='')}"
        )
        return url, headers, {"messages": chat}
    # OpenAI, OpenRouter and OpenAI-compatible servers share one wire format.
    if cfg.key:
        headers["authorization"] = f"Bearer {cfg.key}"
    if cfg.provider == "openai":
        url = "https://api.openai.com/v1/chat/completions"
    elif cfg.provider == "openrouter":
        url = "https://openrouter.ai/api/v1/chat/completions"
        headers["x-title"] = "Pipeward"
    else:
        url = f"{cfg.base_url}/chat/completions"
    return url, headers, {"model": cfg.model, "messages": chat}


def parse_response(provider: str, payload: dict[str, Any]) -> str:
    """Extract the answer text from a provider's JSON response."""
    if provider == "anthropic":
        if payload.get("stop_reason") == "refusal":
            return "(the model declined to answer)"
        return "".join(
            b.get("text", "") for b in payload.get("content", []) if b.get("type") == "text"
        ).strip()
    if provider == "gemini":
        parts = (payload.get("candidates") or [{}])[0].get("content", {}).get("parts", [])
        return "".join(p.get("text", "") for p in parts).strip()
    message = (payload.get("choices") or [{}])[0].get("message", {})
    content = message.get("content") or ""
    if isinstance(content, list):  # some servers return content parts
        content = "".join(p.get("text", "") for p in content if isinstance(p, dict))
    return str(content).strip()


def prompt_for(kind: str, title: str, explanation: str) -> str:
    return (
        "You are helping a developer harden a CI/CD pipeline. In 3-4 sentences, "
        f"explain the security check '{kind}' ({title}) and give one concrete "
        "example of how it is exploited and how to fix it. Be precise and "
        f"non-generic; plain text, no markdown. Context: {explanation}"
    )


Opener = Callable[..., Any]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the key to another address."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def explain(
    kind: str,
    title: str,
    explanation: str,
    *,
    provider: str | None = None,
    model: str | None = None,
    env: Mapping[str, str] | None = None,
    opener: Opener | None = None,
    timeout: float = 60.0,
) -> str:
    """Return a labelled, sanitized AI note, or a one-line reason it is not
    available. Never raises for configuration or network problems."""
    try:
        cfg = resolve(provider, model, env)
    except AIConfigError as exc:
        return f"  AI note unavailable: {exc}"
    url, headers, body = build_request(cfg, prompt_for(kind, title, explanation))
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=headers)
    open_url = opener or urllib.request.build_opener(_NoRedirect).open
    try:
        # The URL is a fixed https host, or a user endpoint checked by _check_url.
        with open_url(req, timeout=timeout) as resp:  # noqa: S310  # nosec B310
            payload = json.loads(resp.read().decode("utf-8"))
        text = parse_response(cfg.provider, payload)
    except urllib.error.HTTPError as exc:
        hint = " (check the model name with --ai-model)" if exc.code in (400, 404) else ""
        return f"  AI note unavailable: {cfg.provider} returned HTTP {exc.code}{hint}."
    except (
        urllib.error.URLError,
        TimeoutError,
        ValueError,
        KeyError,
        IndexError,
        AttributeError,
    ) as exc:
        return f"  AI note unavailable ({type(exc).__name__}). The explanation above is complete."
    if not text:
        return f"  AI note unavailable: {cfg.provider} returned no text."
    safe = clean(text)
    label = (
        f"  AI note ({cfg.provider} / {cfg.model}; generated, not part of Pipeward's "
        "detection; no repository content was sent):"
    )
    return label + "\n" + "\n".join(f"  {line}" for line in safe.splitlines())
