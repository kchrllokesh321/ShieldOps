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


ENV GROQ_API_KEY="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"
ENV NVD_API_KEY="93d2813b-3e7b-45f5-a4ad-33981a17314a"

ENTRYPOINT ["python", "scanner.py"]




