FROM alpine:3.21

LABEL maintainer="Internet Radiation / AgentPot Contributors"
LABEL org.opencontainers.image.licenses="AGPL-3.0-only"

RUN apk --no-cache add python3 && \
    addgroup -g 2000 agentpot && \
    adduser -S -H -u 2000 -G agentpot agentpot && \
    mkdir -p /opt/agentpot /var/log/agentpot && \
    chown -R agentpot:agentpot /opt/agentpot /var/log/agentpot

COPY dist/agentpot.py /opt/agentpot/agentpot.py

USER agentpot:agentpot
WORKDIR /opt/agentpot
EXPOSE 3000 4000 8000 11434

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["python3", "-c", "import urllib.request, sys; ok=False\nfor p in (11434, 3000, 8000, 4000):\n  try:\n    urllib.request.urlopen(f'http://127.0.0.1:{p}/api/health', timeout=2)\n    ok=True; break\n  except Exception: pass\nsys.exit(0 if ok else 1)"]

ENTRYPOINT ["python3", "/opt/agentpot/agentpot.py"]
CMD ["--bind", "0.0.0.0", "--ports", "3000,4000,8000,11434", "--log-file", "/var/log/agentpot/agentpot.json"]
