"""Report colors must keep the 4.5:1 contrast that WCAG 2 AA asks for, in every color scheme."""

from __future__ import annotations

import re

import pytest
from conftest import scan_fixture

from pipeward.core.engine import scan
from pipeward.emitters import emit_html
from pipeward.emitters.html_emitter import _CSS

_BLOCKS = [
    dict(re.findall(r"--([\w-]+):(#\w+)", block))
    for block in re.findall(r":root \{(.*?)\}", _CSS, re.S)
]
SCHEMES = {
    "light": _BLOCKS[0],
    "dark": {**_BLOCKS[0], **_BLOCKS[1]},
    "print": {**_BLOCKS[0], **_BLOCKS[2]},
}
TEXT = ("text", "muted", "accent", "p0-text", "p1-text", "p2-text", "ok-text")


def _luminance(color: str) -> float:
    digits = color.lstrip("#")
    digits = "".join(c * 2 for c in digits) if len(digits) == 3 else digits
    channels = [int(digits[i : i + 2], 16) / 255 for i in (0, 2, 4)]
    linear = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def contrast(a: str, b: str) -> float:
    high, low = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


@pytest.mark.parametrize("scheme", SCHEMES)
def test_text_contrast(scheme):
    colors = SCHEMES[scheme]
    pairs = [(text, back) for text in TEXT for back in ("bg", "panel", "code")]
    low = {p: round(contrast(colors[p[0]], colors[p[1]]), 2) for p in pairs}
    assert not {p: c for p, c in low.items() if c < 4.5}


@pytest.mark.parametrize("scheme", SCHEMES)
def test_pill_contrast(scheme):
    colors = SCHEMES[scheme]
    assert all(contrast("#ffffff", colors[c]) >= 4.5 for c in ("p0", "p1", "p3", "ok"))
    assert contrast("#1b1b1b", colors["p2"]) >= 4.5


def test_no_color_bypasses_the_checked_variables():
    rules = re.sub(r":root \{.*?\}", "", _CSS, flags=re.S)
    assert set(re.findall(r"#[0-9a-f]{3,8}\b", rules)) <= {"#fff", "#1b1b1b"}
    assert not re.search(r"(?<![-\w])color:var\(--(p0|p1|p2|p3|ok)\)", rules)


def test_structure(tmp_path):
    for html in (emit_html(scan_fixture("chain")), emit_html(scan(tmp_path))):
        assert html.count("<main>") == html.count("</main>") == 1
        assert "<th>" not in html and html.count('class="scroll" tabindex="0" role="region"') == 2
