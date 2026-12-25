# A VPN client with stock packages: strongSwan for IKEv2, xl2tpd and pppd for L2TP.
FROM alpine:3.25
RUN apk add --no-cache strongswan xl2tpd ppp-daemon ppp-l2tp iptables iputils-ping curl openssl socat
# Here, clients share a subnet with the server. Stock strongSwan never encrypts within a subnet.
# And its DHCP plugin takes the port from which the test asks what Windows asks.
RUN for plugin in bypass-lan dhcp; do printf "$plugin {\n    load = no\n}\n" > /etc/strongswan.d/charon/$plugin.conf; done
COPY l2tp.sh /usr/local/bin/l2tp-connect
RUN chmod 755 /usr/local/bin/l2tp-connect
CMD ["sleep", "infinity"]
