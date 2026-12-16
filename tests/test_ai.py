"""Tests for the optional, multi-provider `explain --ai` notes. No test opens a
network connection: requests go through a fake opener."""

from __future__ import annotations

import io
import json
import urllib.error

import pytest

from pipeward import ai


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def opener_returning(payload, calls):
    def _open(req, timeout=None):
        calls.append(req)
        return FakeResponse(json.dumps(payload).encode("utf-8"))

    return _open


def explain(env, payload, **kw):
    calls: list = []
    out = ai.explain(
        "pwn-request", "Pwn request", "ctx", env=env, opener=opener_returning(payload, calls), **kw
    )
    return out, calls


# --- resolve -----------------------------------------------------------------


def test_no_provider_configured_raises_with_every_option_named():
    with pytest.raises(ai.AIConfigError) as exc:
        ai.resolve(env={})
    msg = str(exc.value)
    for name in (
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "OPENROUTER_API_KEY",
        "AZURE_OPENAI_API_KEY",
        "PIPEWARD_AI_BASE_URL",
    ):
        assert name in msg


@pytest.mark.parametrize(
    ("env", "provider"),
    [
        ({"ANTHROPIC_API_KEY": "a"}, "anthropic"),
        ({"OPENAI_API_KEY": "o"}, "openai"),
        ({"GEMINI_API_KEY": "g"}, "gemini"),
        ({"GOOGLE_API_KEY": "g"}, "gemini"),
        ({"OPENROUTER_API_KEY": "r"}, "openrouter"),
        (
            {
                "AZURE_OPENAI_API_KEY": "z",
                "AZURE_OPENAI_ENDPOINT": "https://x.openai.azure.com",
                "AZURE_OPENAI_DEPLOYMENT": "dep",
            },
            "azure",
        ),
        (
            {"PIPEWARD_AI_BASE_URL": "http://localhost:11434/v1", "PIPEWARD_AI_MODEL": "llama3"},
            "openai-compatible",
        ),
    ],
)
def test_auto_detects_provider_from_environment(env, provider):
    assert ai.resolve(env=env).provider == provider


def test_azure_key_without_endpoint_is_not_auto_detected():
    with pytest.raises(ai.AIConfigError, match="no AI provider configured"):
        ai.resolve(env={"AZURE_OPENAI_API_KEY": "z"})


def test_flag_beats_env_beats_autodetect():
    env = {"ANTHROPIC_API_KEY": "a", "OPENAI_API_KEY": "o", "PIPEWARD_AI_PROVIDER": "openai"}
    assert ai.resolve(env=env).provider == "openai"
    assert ai.resolve("anthropic", env=env).provider == "anthropic"


def test_model_precedence_and_defaults():
    env = {"OPENAI_API_KEY": "o"}
    assert ai.resolve(env=env).model == ai.PROVIDERS["openai"][0]
    assert ai.resolve(env={**env, "PIPEWARD_AI_MODEL": "m-env"}).model == "m-env"
    assert ai.resolve(model="m-flag", env={**env, "PIPEWARD_AI_MODEL": "m-env"}).model == "m-flag"


def test_unknown_provider_is_rejected():
    with pytest.raises(ai.AIConfigError, match="unknown AI provider"):
        ai.resolve("skynet", env={})


def test_chosen_provider_without_key_names_the_variable():
    with pytest.raises(ai.AIConfigError, match="GEMINI_API_KEY or GOOGLE_API_KEY"):
        ai.resolve("gemini", env={})


def test_azure_requires_endpoint_and_deployment():
    with pytest.raises(ai.AIConfigError, match="AZURE_OPENAI_ENDPOINT"):
        ai.resolve("azure", env={"AZURE_OPENAI_API_KEY": "z"})
    with pytest.raises(ai.AIConfigError, match="deployment"):
        ai.resolve("azure", env={"AZURE_OPENAI_API_KEY": "z", "AZURE_OPENAI_ENDPOINT": "https://x"})


def test_openai_compatible_requires_base_url_and_model_but_no_key():
    with pytest.raises(ai.AIConfigError, match="PIPEWARD_AI_BASE_URL"):
        ai.resolve("openai-compatible", env={})
    with pytest.raises(ai.AIConfigError, match="needs a model"):
        ai.resolve("openai-compatible", env={"PIPEWARD_AI_BASE_URL": "https://h/v1"})
    cfg = ai.resolve(
        "openai-compatible", "m", env={"PIPEWARD_AI_BASE_URL": "http://127.0.0.1:1234/v1/"}
    )
    assert cfg.key == "" and cfg.base_url == "http://127.0.0.1:1234/v1"


@pytest.mark.parametrize(
    "url", ["http://example.com/v1", "ftp://localhost/v1", "file:///etc/passwd", "javascript:x"]
)
def test_insecure_endpoints_are_refused(url):
    with pytest.raises(ai.AIConfigError, match="refusing AI endpoint"):
        ai.resolve("openai-compatible", "m", env={"PIPEWARD_AI_BASE_URL": url})


@pytest.mark.parametrize("url", ["http://localhost:11434/v1", "http://[::1]:8000/v1"])
def test_plain_http_allowed_only_for_localhost(url):
    assert ai.resolve("openai-compatible", "m", env={"PIPEWARD_AI_BASE_URL": url})


def test_azure_endpoint_must_be_https():
    env = {
        "AZURE_OPENAI_API_KEY": "z",
        "AZURE_OPENAI_ENDPOINT": "http://evil.example",
        "AZURE_OPENAI_DEPLOYMENT": "d",
    }
    with pytest.raises(ai.AIConfigError, match="refusing"):
        ai.resolve(env=env)


# --- request shape -----------------------------------------------------------


def test_anthropic_request_shape():
    cfg = ai.AIConfig("anthropic", "claude-opus-5-5", "KEY")
    url, headers, body = ai.build_request(cfg, "hi")
    assert url == "https://api.anthropic.com/v1/messages"
    assert headers["x-api-key"] == "KEY"
    assert headers["anthropic-version"] == "2023-06-01"
    assert headers["anthropic-beta"] == "server-side-fallback-2026-07-01"
    assert body["fallbacks"] == "default"
    assert body["output_config"] == {"effort": "low"}
    assert body["max_tokens"] >= 16000
    assert "temperature" not in body and "thinking" not in body
    assert body["messages"] == [{"role": "user", "content": "hi"}]


def test_openai_and_openrouter_request_shape():
    url, headers, body = ai.build_request(ai.AIConfig("openai", "gpt-x", "K"), "hi")
    assert url == "https://api.openai.com/v1/chat/completions"
    assert headers["authorization"] == "Bearer K"
    assert body == {"model": "gpt-x", "messages": [{"role": "user", "content": "hi"}]}
    url, headers, _ = ai.build_request(ai.AIConfig("openrouter", "openrouter/auto", "K"), "hi")
    assert url == "https://openrouter.ai/api/v1/chat/completions"
    assert headers["x-title"] == "Pipeward"


def test_gemini_request_shape_keeps_key_out_of_url():
    url, headers, body = ai.build_request(ai.AIConfig("gemini", "gemini-2.5-flash", "K"), "hi")
    assert url.endswith("/v1beta/models/gemini-2.5-flash:generateContent")
    assert "K" not in url and headers["x-goog-api-key"] == "K"
    assert body["contents"][0]["parts"][0]["text"] == "hi"


def test_azure_request_shape():
    cfg = ai.AIConfig("azure", "my dep", "K", "https://r.openai.azure.com", "2024-10-21")
    url, headers, body = ai.build_request(cfg, "hi")
    assert url == (
        "https://r.openai.azure.com/openai/deployments/my%20dep/chat/completions"
        "?api-version=2024-10-21"
    )
    assert headers["api-key"] == "K" and "authorization" not in headers
    assert "model" not in body


def test_openai_compatible_without_key_sends_no_auth_header():
    cfg = ai.AIConfig("openai-compatible", "llama3", "", "http://localhost:11434/v1")
    url, headers, _ = ai.build_request(cfg, "hi")
    assert url == "http://localhost:11434/v1/chat/completions"
    assert "authorization" not in headers


def test_prompt_contains_only_catalog_text():
    prompt = ai.prompt_for("pwn-request", "Pwn request", "catalog explanation")
    assert "pwn-request" in prompt and "catalog explanation" in prompt


# --- parsing -----------------------------------------------------------------


def test_parse_each_provider():
    assert (
        ai.parse_response(
            "anthropic",
            {"content": [{"type": "thinking", "thinking": ""}, {"type": "text", "text": "A"}]},
        )
        == "A"
    )
    assert ai.parse_response("anthropic", {"stop_reason": "refusal", "content": []}) == (
        "(the model declined to answer)"
    )
    assert (
        ai.parse_response(
            "gemini", {"candidates": [{"content": {"parts": [{"text": "G1"}, {"text": "G2"}]}}]}
        )
        == "G1G2"
    )
    assert ai.parse_response("openai", {"choices": [{"message": {"content": " O "}}]}) == "O"
    assert (
        ai.parse_response(
            "openai-compatible",
            {"choices": [{"message": {"content": [{"type": "text", "text": "P"}]}}]},
        )
        == "P"
    )
    assert ai.parse_response("openai", {}) == ""
    assert ai.parse_response("gemini", {}) == ""


# --- explain end to end (fake opener) ----------------------------------------


def test_explain_success_is_labelled_and_sends_one_request():
    out, calls = explain(
        {"OPENAI_API_KEY": "o"}, {"choices": [{"message": {"content": "line1\nline2"}}]}
    )
    assert len(calls) == 1 and calls[0].full_url == "https://api.openai.com/v1/chat/completions"
    assert "AI note (openai / gpt-5-mini" in out
    assert "not part of Pipeward's detection" in out
    assert "  line1\n  line2" in out


def test_explain_sanitizes_model_output():
    evil = "ok\x1b]8;;https://evil\x07click\x1b]8;;\x07 \x1b[2J::error::pwned"
    out, _ = explain({"OPENAI_API_KEY": "o"}, {"choices": [{"message": {"content": evil}}]})
    assert "\x1b" not in out and "\x07" not in out


def test_explain_never_prints_the_key():
    out, _ = explain(
        {"OPENAI_API_KEY": "sk-secret-123"}, {"choices": [{"message": {"content": "x"}}]}
    )
    assert "sk-secret-123" not in out


def test_explain_without_config_makes_no_request():
    out, calls = explain({}, {})
    assert calls == [] and "AI note unavailable: no AI provider configured" in out


def test_explain_http_error_gives_model_hint():
    def _open(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 404, "nf", {}, None)  # type: ignore[arg-type]

    out = ai.explain("k", "t", "e", env={"OPENAI_API_KEY": "o"}, opener=_open)
    assert "HTTP 404" in out and "--ai-model" in out

    def _open401(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 401, "no", {}, None)  # type: ignore[arg-type]

    out = ai.explain("k", "t", "e", env={"OPENAI_API_KEY": "o"}, opener=_open401)
    assert "HTTP 401" in out and "--ai-model" not in out


def test_explain_network_and_parse_errors_degrade_gracefully():
    def _down(req, timeout=None):
        raise urllib.error.URLError("down")

    out = ai.explain("k", "t", "e", env={"OPENAI_API_KEY": "o"}, opener=_down)
    assert "AI note unavailable (URLError)" in out

    def _garbage(req, timeout=None):
        return FakeResponse(b"not json")

    out = ai.explain("k", "t", "e", env={"OPENAI_API_KEY": "o"}, opener=_garbage)
    assert "AI note unavailable" in out


def test_explain_empty_answer():
    out, _ = explain({"GEMINI_API_KEY": "g"}, {"candidates": []})
    assert "returned no text" in out


def test_explain_anthropic_refusal_is_reported_plainly():
    out, _ = explain({"ANTHROPIC_API_KEY": "a"}, {"stop_reason": "refusal", "content": []})
    assert "declined to answer" in out
