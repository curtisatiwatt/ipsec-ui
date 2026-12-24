# A VPN client with stock packages: strongSwan for IKEv2, xl2tpd and pppd for L2TP.
FROM alpine:3.25
RUN apk add --no-cache strongswan xl2tpd ppp-daemon ppp-l2tp iptables iputils-ping curl openssl
# Here, clients share a subnet with the server. Stock strongSwan never encrypts within a subnet.
RUN printf 'bypass-lan {\n    load = no\n}\n' > /etc/strongswan.d/charon/bypass-lan.conf
COPY --chmod=755 l2tp.sh /usr/local/bin/l2tp-connect
CMD ["sleep", "infinity"]
