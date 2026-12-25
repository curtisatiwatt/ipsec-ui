#!/bin/sh
# Starts the server for the tests with real clients:  server.sh HOST
# Has a device named pc, and a network behind it with a name server that has one answer to everything.
set -e
cd "$(dirname "$0")/../.."
printf 'VPN_HOST=%s\nVPN_MODE=split\n' "$1" > .env
docker build -q -t "$(sed -n 's/^ *image: //p' compose.yaml)" .
docker compose up -d --wait
docker exec ipsec-ui vpn add pc
docker exec ipsec-ui ip addr add 192.168.200.1/32 dev lo
docker run -d --net container:ipsec-ui alpine sh -c \
    'apk add -q dnsmasq && exec dnsmasq -k --no-resolv --bind-interfaces --listen-address=192.168.200.1 --address=/#/192.0.2.77'
for second in $(seq 60); do
    docker exec ipsec-ui nslookup -type=a example.com 192.168.200.1 >/dev/null 2>&1 && exit
    sleep 1
done
echo "the name server does not answer" >&2
exit 1
