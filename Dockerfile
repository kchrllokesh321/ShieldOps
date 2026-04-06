FROM python:3.11-slim

# Install Trivy + Docker CLI (for pulling private images)
RUN apt-get update && \
    apt-get install -y curl wget ca-certificates && \
    # Install Trivy
    curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
    | sh -s -- -b /usr/local/bin && \
    # Install Docker CLI only (not daemon)
    curl -fsSL https://download.docker.com/linux/static/stable/x86_64/docker-27.0.3.tgz \
    | tar xz --strip-components=1 -C /usr/local/bin docker/docker && \
    pip install requests --no-cache-dir && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY scanner.py .

ENTRYPOINT ["python", "scanner.py"]