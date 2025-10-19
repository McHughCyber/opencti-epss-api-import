# Multi-stage build for optimization
FROM python:3.12-alpine AS builder

# Set connector type
ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

# SBOM and metadata labels
LABEL org.opencontainers.image.title="OpenCTI EPSS API Connector"
LABEL org.opencontainers.image.description="EPSS (Exploit Prediction Scoring System) data connector for OpenCTI platform - updates vulnerabilities with exploitation probability scores"
LABEL org.opencontainers.image.vendor="McHughCyber"
LABEL org.opencontainers.image.licenses="Apache-2.0"
LABEL org.opencontainers.image.source="https://github.com/McHughCyber/opencti-epss-api-connector"
LABEL org.opencontainers.image.documentation="https://github.com/McHughCyber/opencti-epss-api-connector/blob/main/README.md"
LABEL org.opencontainers.image.url="https://github.com/McHughCyber/opencti-epss-api-connector"
LABEL org.opencontainers.image.version="1.0.0"
LABEL org.opencontainers.image.revision=""
LABEL org.opencontainers.image.created=""
LABEL org.opencontainers.image.authors="McHughCyber"

# Install build dependencies
RUN apk --no-cache add \
    git \
    build-base \
    libmagic \
    libffi-dev \
    gcc \
    musl-dev

WORKDIR /opt/opencti-connector

# Copy and install Python dependencies
COPY requirements.txt .
RUN pip3 install --no-cache-dir --user -r requirements.txt

# Final runtime image
FROM python:3.12-alpine

# Set connector type
ENV CONNECTOR_TYPE=EXTERNAL_IMPORT

# Copy SBOM and metadata labels from builder
LABEL org.opencontainers.image.title="OpenCTI EPSS API Connector"
LABEL org.opencontainers.image.description="EPSS (Exploit Prediction Scoring System) data connector for OpenCTI platform - updates vulnerabilities with exploitation probability scores"
LABEL org.opencontainers.image.vendor="McHughCyber"
LABEL org.opencontainers.image.licenses="Apache-2.0"
LABEL org.opencontainers.image.source="https://github.com/McHughCyber/opencti-epss-api-connector"
LABEL org.opencontainers.image.documentation="https://github.com/McHughCyber/opencti-epss-api-connector/blob/main/README.md"
LABEL org.opencontainers.image.url="https://github.com/McHughCyber/opencti-epss-api-connector"
LABEL org.opencontainers.image.version="1.0.0"
LABEL org.opencontainers.image.revision=""
LABEL org.opencontainers.image.created=""
LABEL org.opencontainers.image.authors="McHughCyber"

# Install runtime dependencies
RUN apk --no-cache add \
    libmagic \
    libffi \
    curl \
    procps \
    gzip \
    && adduser -D -s /bin/sh connector

WORKDIR /opt/opencti-connector

# Copy Python packages from builder
COPY --from=builder /root/.local /home/connector/.local

# Copy application code
COPY src/ ./src/
COPY config.yml ./

# Setup directories and permissions
RUN mkdir -p /tmp/epss-cache \
    && chown -R connector:connector /opt/opencti-connector \
    && chown -R connector:connector /tmp/epss-cache

USER connector
ENV PATH=/home/connector/.local/bin:$PATH

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD pgrep -f "python3 src/main.py" > /dev/null || exit 1

CMD ["python3", "src/main.py"]

