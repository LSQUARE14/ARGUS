FROM ghcr.io/astral-sh/uv:latest AS uv

FROM kalilinux/kali-rolling:latest

ENV PATH="/opt/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    PYTHONUNBUFFERED=1 \
    MPLBACKEND=Agg \
    UV_PYTHON_INSTALL_DIR=/opt/uv-python \
    UV_LINK_MODE=copy

WORKDIR /workspace

COPY --from=uv /uv /uvx /usr/local/bin/

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates \
        dirb \
        dirsearch \
        nmap \
        nuclei \
        subfinder \
    && rm -rf /var/lib/apt/lists/*

# Keep Kali's Dirsearch wrapper on the interpreter that owns its APT dependencies.
RUN sed -i 's|^exec python3 |exec /usr/bin/python3 |' /usr/bin/dirsearch

RUN uv python install 3.12 \
    && uv venv --python 3.12 /opt/venv

COPY pyproject.toml /tmp/pyproject.toml
RUN uv pip install --python /opt/venv/bin/python -r /tmp/pyproject.toml \
    && rm /tmp/pyproject.toml

RUN mkdir -p /opt/wordlists /opt/nuclei-templates/official /opt/nuclei-templates/local \
    && cp /usr/share/dirb/wordlists/common.txt /opt/wordlists/common.txt \
    && nuclei -ut -ud /opt/nuclei-templates/official

COPY --chmod=0644 <<'EOF' /opt/nuclei-templates/local/e2e-marker.yaml
id: e2e-marker
info:
  name: E2E Marker
  author: recon-platform
  severity: info
  description: Deterministic local template for loopback integration tests.
  tags: e2e,local
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
      - type: word
        part: body
        words:
          - e2e-marker
EOF

CMD ["sh", "-c", "alembic upgrade head && exec uvicorn app.main:app --loop asyncio --host 0.0.0.0 --port 8000 --workers 1"]
