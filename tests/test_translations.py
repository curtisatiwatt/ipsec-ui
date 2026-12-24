"""Every catalog is complete and keeps the placeholders and the markup of the original."""
import pathlib
import re

import pytest

DIR = pathlib.Path(__file__).resolve().parent.parent / "ipsecui" / "web" / "translations"
CATALOGS = sorted(DIR.glob("*/LC_MESSAGES/messages.po"))


def entries(path):
    """[(msgid, [translations])] of a .po or .pot file, without the header."""
    result = []
    for block in re.split(r"\n\s*\n", path.read_text(encoding="utf-8")):
        found = {}
        for key, body in re.findall(r'^(msgid|msgid_plural|msgstr(?:\[\d\])?) ((?:"(?:[^"\\]|\\.)*"\s*)+)', block, re.M):
            found[key] = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', body)).replace('\\"', '"').replace("\\n", "\n")
        if found.get("msgid"):
            result.append((found["msgid"], [v for k, v in found.items() if k.startswith("msgstr")]))
    return result


@pytest.mark.parametrize("path", CATALOGS, ids=lambda p: p.parent.parent.name)
def test_catalog(path):
    template = dict(entries(DIR / "messages.pot"))
    catalog = dict(entries(path))
    assert set(catalog) == set(template)
    for original, translations in catalog.items():
        for text in translations:
            assert text, original
            for pattern in (r"%\(\w+\)s|%%", r"</?[a-z]+", r'href="[^"]*"'):
                assert sorted(set(re.findall(pattern, text))) == sorted(set(re.findall(pattern, original))), original


def test_there_is_at_least_one():
    assert CATALOGS
