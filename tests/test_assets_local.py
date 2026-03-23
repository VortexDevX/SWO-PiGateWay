import os, re

def test_templates_have_no_external_http():
    base = "/opt/pi-gateway-v2/portal/templates"
    bad = []
    for root, _, files in os.walk(base):
        for f in files:
            if f.endswith(".html"):
                p = os.path.join(root, f)
                s = open(p, "r", encoding="utf-8", errors="ignore").read()
                if re.search(r'https?://', s):
                    bad.append(p)
    assert not bad, f"External URLs found in: {bad}"