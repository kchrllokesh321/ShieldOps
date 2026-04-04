FROM python:3.11-slim

# Install Trivy binary directly — lightweight, no Docker needed inside container
RUN apt-get update && apt-get install -y curl wget apt-transport-https gnupg && \
    wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | apt-key add - && \
    echo "deb https://aquasecurity.github.io/trivy-repo/deb generic main" \
    | tee /etc/apt/sources.list.d/trivy.list && \
    apt-get update && apt-get install -y trivy && \
    pip install requests --no-cache-dir && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY scanner.py .

ENTRYPOINT ["python", "scanner.py"]