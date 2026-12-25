#!/bin/sh
# l2tp-connect NAME PASSWORD KEY SERVER: what a router does for L2TP over IPsec
set -e
[ -c /dev/ppp ] || mknod /dev/ppp c 108 0
cat > /etc/swanctl/conf.d/l2tp.conf <<X
connections { l2tp {
  version = 1
  remote_addrs = $4
  proposals = aes256-sha256-modp2048
  local { auth = psk }
  remote { auth = psk
    id = $4 }
  children { l2tp {
    mode = transport
    local_ts = dynamic[udp/1701]
    remote_ts = dynamic[udp/1701]
    esp_proposals = aes256-sha256
  } }
} }
secrets { ike-l2tp { secret = "$3" } }
X
printf '[lac vpn]\nlns = %s\npppoptfile = /tmp/ppp-options\nautodial = yes\nredial = no\n' "$4" > /tmp/xl2tpd.conf
printf 'name "%s"\npassword "%s"\nnoauth\nnoccp\nmtu 1280\nmru 1280\nnodefaultroute\nusepeerdns\n' "$1" "$2" > /tmp/ppp-options
swanctl --load-all --noprompt >/dev/null
swanctl --initiate --child l2tp --timeout 10 >/dev/null
mkdir -p /run/xl2tpd /run/ppp && rm -f /run/xl2tpd.pid /run/xl2tpd/control /run/ppp/resolv.conf
xl2tpd -c /tmp/xl2tpd.conf -C /run/xl2tpd/control -p /run/xl2tpd.pid
