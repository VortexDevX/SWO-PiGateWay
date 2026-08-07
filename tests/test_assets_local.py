import re
from pathlib import Path


def test_templates_have_no_external_http():
    base = Path(__file__).resolve().parents[1] / "portal" / "templates"
    assert base.is_dir(), f"Template directory missing: {base}"
    bad = []
    templates = list(base.rglob("*.html"))
    assert templates, f"No templates found under: {base}"
    for path in templates:
        content = path.read_text(encoding="utf-8", errors="ignore")
        if re.search(
            r"(?:src|href|action)\s*=\s*['\"]https?://|url\(\s*['\"]?https?://",
            content,
            flags=re.IGNORECASE,
        ):
            bad.append(path)
    assert not bad, f"External URLs found in: {bad}"
