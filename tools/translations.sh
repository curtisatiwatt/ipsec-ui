#!/bin/sh
# Keeps the translation catalogs in step with the texts in the code. Needs Docker only.
#
#   tools/translations.sh update       collect new texts into messages.pot and every messages.po
#   tools/translations.sh new fr       start a catalog for another language
#   tools/translations.sh check        fail if something is missing (runs in CI)
set -e
cd "$(dirname "$0")/.."
image=ipsec-ui-translations
printf 'FROM python:3.14-alpine\nRUN apk add --no-cache gettext && pip install -q --root-user-action=ignore babel==2.19.0 jinja2 setuptools\n' |
    docker build -q -t $image - >/dev/null
[ "$1" = check ] && mount=ro || mount=rw
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/src:$mount" -w /src -e HOME=/tmp $image sh -ec '
dir=ipsecui/web/translations
extract() {
    pybabel -q extract -F babel.cfg --no-wrap --sort-output --no-location --project ipsec-ui \
        --msgid-bugs-address https://github.com/curtisatiwatt/ipsec-ui/issues \
        --copyright-holder "the ipsec-ui contributors" -o "$1" .
}
texts() { grep -v "^\"POT-Creation-Date\|^\"PO-Revision-Date\|^\"Generated-By\|^# " "$1"; }
case "$1" in
    update)
        extract $dir/messages.pot
        pybabel -q update -i $dir/messages.pot -d $dir --no-wrap --no-fuzzy-matching --ignore-obsolete ;;
    new)
        pybabel init -i $dir/messages.pot -d $dir -l "$2" --no-wrap
        echo "Now add \"$2\" to LANGUAGES in ipsecui/web/i18n.py" ;;
    check)
        extract /tmp/messages.pot
        texts $dir/messages.pot > /tmp/old; texts /tmp/messages.pot > /tmp/new
        diff /tmp/old /tmp/new || { echo "Texts have changed: run tools/translations.sh update"; exit 1; }
        for po in $dir/*/LC_MESSAGES/messages.po; do
            echo "$po: $(msgfmt --check --statistics -o /dev/null "$po" 2>&1)"
            [ -z "$(msgattrib --untranslated --no-obsolete "$po")$(msgattrib --only-fuzzy --no-obsolete "$po")" ]
        done ;;
    *)
        echo "usage: tools/translations.sh update | new LANGUAGE | check" >&2; exit 2 ;;
esac' sh "$@"
