FROM python:3.11-slim

# ─────────────────────────────────────────────
#  ShieldOps v2.0 — AI Container Security Scanner
#  • Trivy  : scans locally inside container
#  • Groq   : AI analysis via API (free, fast)
#  • NVD    : CVE enrichment (public database)
#  Your container layers NEVER leave your machine.
#  Only public CVE IDs are sent to Groq for analysis.
# ─────────────────────────────────────────────

# Install system deps + Trivy binary
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        curl \
        wget \
        ca-certificates && \
    curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
        | sh -s -- -b /usr/local/bin && \
    pip install --no-cache-dir requests && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY scanner.py .

# ─────────────────────────────────────────────
#  Environment variables
#  Pass these at runtime via -e flags:
#
#  Required for AI analysis:
#    GROQ_API_KEY   — free at https://console.groq.com
#
#  Optional for faster NVD lookups (removes rate limit):
#    NVD_API_KEY    — free at https://nvd.nist.gov/developers/request-an-api-key
# ─────────────────────────────────────────────
ENV GROQ_API_KEY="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"
ENV NVD_API_KEY="93d2813b-3e7b-45f5-a4ad-33981a17314a"

ENTRYPOINT ["python", "scanner.py"]



