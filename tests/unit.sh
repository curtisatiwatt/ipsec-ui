#!/bin/sh
# The unit tests, inside the image they are meant for. Needs Docker only.
#
#   docker build -t ipsec-ui:test . && tests/unit.sh ipsec-ui:test
set -e
cd "$(dirname "$0")/.."
docker run --rm -v "$PWD:/src:ro" --entrypoint sh "${1:-ghcr.io/curtisatiwatt/ipsec-ui:latest}" -ec '
    apk add -q py3-pytest py3-pytest-xdist gettext
    cp -r /src /tmp/src && cd /tmp/src
    for po in ipsecui/web/translations/*/LC_MESSAGES/messages.po; do msgfmt -o "${po%.po}.mo" "$po"; done
    python3 -m pytest -q -n auto tests'
