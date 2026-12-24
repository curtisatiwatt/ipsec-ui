#!/bin/sh
# Takes the pictures in docs/images again, from tools/demo.py. Needs Docker only.
#
#   IMAGE=ipsec-ui:test TIME_ZONE=Asia/Tokyo tools/screenshots.sh
#
# Pick a time zone where it is late afternoon: that is when the traffic chart looks best.
set -e
cd "$(dirname "$0")/.."
name=ipsec-ui-screenshots
zone=${TIME_ZONE:-UTC}
printf '%s\n' 'FROM mcr.microsoft.com/playwright/python:v1.66.1-noble' \
    'RUN pip install -q --break-system-packages playwright==1.66.1 && apt-get update -qq \' \
    ' && apt-get install -y -qq --no-install-recommends fonts-noto-cjk fonts-inter fonts-jetbrains-mono' |
    docker build -q -t $name - >/dev/null
trap 'docker rm -f -v $name >/dev/null 2>&1' EXIT
mkdir -p docs/images
docker run -d --name $name -e TZ="$zone" -e PYTHONDONTWRITEBYTECODE=1 \
    -v "$PWD/tools:/opt/ipsec-ui/tools:ro" -v "$PWD/tests:/opt/ipsec-ui/tests:ro" --entrypoint python3 \
    "${IMAGE:-ghcr.io/curtisatiwatt/ipsec-ui:latest}" /opt/ipsec-ui/tools/demo.py 5000 >/dev/null
for second in 1 2 3 4 5 6 7 8 9 10; do
    docker exec $name wget -q -O /dev/null http://127.0.0.1:5000/login 2>/dev/null && break
    sleep 1
done
# the same network, because browsers keep the login cookie only over https or on 127.0.0.1
docker run --rm --network container:$name -v "$PWD/tools:/tools:ro" -v "$PWD/docs/images:/out" -u "$(id -u):$(id -g)" \
    -e HOME=/tmp $name python3 /tools/screenshots.py http://127.0.0.1:5000 /out "$zone"
