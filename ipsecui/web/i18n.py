"""Translations: standard gettext catalogs, English as the source language.

Texts in Python go through `_()` and `ngettext()`, texts in templates through `{{ _('...') }}`.
To add a language, see CONTRIBUTING.md.
"""
import functools
import gettext as _gettext
import os

from flask import g, has_request_context, request

LANGUAGES = {"en": "English", "zh_CN": "简体中文"}
DEFAULT = "en"
COOKIE = "lang"
_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "translations")


@functools.cache
def _catalog(language):
    return _gettext.translation("messages", _DIR, languages=[language], fallback=True)


def _from_header():
    """The visitor's preferred language among those we have. "zh", "zh-Hans", "zh-TW" and so on
    all get Chinese: better than English for someone who asked for Chinese."""
    by_prefix = {code.split("_")[0]: code for code in LANGUAGES}
    for value in request.accept_languages.values():
        code = by_prefix.get(value.replace("_", "-").split("-")[0].lower())
        if code:
            return code
    return DEFAULT


def language():
    if not has_request_context():
        return DEFAULT
    if "language" not in g:
        chosen = request.cookies.get(COOKIE)
        g.language = chosen if chosen in LANGUAGES else _from_header()
    return g.language


def _(text, **values):
    text = _catalog(language()).gettext(text) if text else ""
    return text % values if values else text


def ngettext(singular, plural, num, **values):
    return _catalog(language()).ngettext(singular, plural, num) % dict(values, num=num)


def sentences(*texts):
    """One after the other. Chinese has no space between them."""
    return ("" if language() == "zh_CN" else " ").join(texts)


def html_lang():
    return language().replace("_", "-")


def init_app(app):
    app.jinja_env.add_extension("jinja2.ext.i18n")
    app.jinja_env.install_gettext_callables(
        lambda text: _catalog(language()).gettext(text),
        lambda singular, plural, num: _catalog(language()).ngettext(singular, plural, num),
        newstyle=True)
