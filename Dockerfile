FROM python:3.11-slim


RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        curl \
        ca-certificates && \
    rm -rf /var/lib/apt/lists/*


RUN curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
        | sh -s -- -b /usr/local/bin

RUN pip install --no-cache-dir requests


WORKDIR /app
COPY scanner.py .



ENTRYPOINT ["python", "scanner.py"]




