# syntax=docker/dockerfile:1
FROM alpine:3.25 AS build
RUN apk add --no-cache gettext
COPY rootfs /out
COPY ipsecui /out/opt/ipsec-ui/ipsecui
# The modes do not depend on the umask of the checkout: pppd refuses scripts that others may write to
RUN chmod -R u=rwX,go=rX /out \
 && cd /out/opt/ipsec-ui/ipsecui/web \
 && for po in translations/*/LC_MESSAGES/messages.po; do msgfmt --check -o "${po%.po}.mo" "$po"; done \
 && rm -f translations/*/LC_MESSAGES/*.po translations/*.pot

FROM alpine:3.25
# Everything comes from Alpine's signed packages: no pip, no npm, no downloads.
RUN apk add --no-cache \
        strongswan openssl xl2tpd ppp-daemon ppp-l2tp iptables iptables-legacy \
        python3 py3-flask py3-gunicorn nginx libqrencode-tools tini tzdata \
 && addgroup -S -g 10001 ipsecui \
 && adduser -S -D -H -u 10001 -G ipsecui -s /sbin/nologin ipsecui \
 && ln -sf /run/ipsec-ui/private/chap-secrets /etc/ppp/chap-secrets
COPY --from=build /out/ /
ENV PYTHONPATH=/opt/ipsec-ui PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 500/udp 4500/udp 9500/tcp
VOLUME /data
HEALTHCHECK --interval=30s --timeout=10s --start-period=90s --retries=3 CMD ["vpn", "health"]
ENTRYPOINT ["/sbin/tini", "--", "python3", "-P", "-m", "ipsecui.agent"]
