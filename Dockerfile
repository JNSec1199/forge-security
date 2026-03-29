FROM python:3.11-slim

LABEL maintainer="JNSec1199"
LABEL description="The Forge — Adversarial Co-Evolution Security Scanner"

WORKDIR /forge

# Install dependencies first for layer caching
COPY pyproject.toml .
RUN pip install --no-cache-dir .

# Copy source
COPY forge/ forge/
COPY seeds/ seeds/
COPY README.md .

# Default config location
VOLUME ["/forge/config", "/forge/output"]

ENTRYPOINT ["forge"]
CMD ["run", "--config", "/forge/config/forge.yaml", "--output", "/forge/output"]
