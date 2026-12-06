# CyberTrap controlled LAN ingress gateway (laboratory only).
# Built and started by ./scripts/remote_access.sh enable; never by hand.
# Standard library only: no packages are installed.
FROM python:3.12-alpine

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LOG_FILE=/var/log/cybertrap/ingress.json

RUN addgroup -g 10003 ingress \
    && adduser -D -H -u 10003 -G ingress ingress \
    && mkdir -p /var/log/cybertrap \
    && chown 10003:10003 /var/log/cybertrap

COPY gateway.py /opt/cybertrap/gateway.py
RUN chmod 0555 /opt/cybertrap/gateway.py

USER 10003:10003
VOLUME ["/var/log/cybertrap"]
EXPOSE 2222 8080

ENTRYPOINT ["python3", "/opt/cybertrap/gateway.py"]
