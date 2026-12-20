FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

LABEL maintainer="Internet Radiation / AgentPot Contributors"
LABEL org.opencontainers.image.licenses="AGPL-3.0-only"

RUN apk --no-cache upgrade && \
    apk --no-cache add python3 && \
    addgroup -g 2000 agentpot && \
    adduser -S -H -u 2000 -G agentpot agentpot && \
    mkdir -p /opt/agentpot /var/log/agentpot && \
    chown -R agentpot:agentpot /opt/agentpot /var/log/agentpot

COPY dist/agentpot.py /opt/agentpot/agentpot.py

USER agentpot:agentpot
WORKDIR /opt/agentpot
EXPOSE 3000 4000 5678 8000 11434 18789

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["python3", "/opt/agentpot/agentpot.py", "--healthcheck"]

ENTRYPOINT ["python3", "/opt/agentpot/agentpot.py"]
CMD ["--bind", "0.0.0.0", "--ports", "3000,4000,5678,8000,11434,18789", "--log-file", "/var/log/agentpot/agentpot.json"]
