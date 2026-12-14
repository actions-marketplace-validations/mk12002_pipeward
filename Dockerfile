# Portcullis container image: `docker run --rm -v "$PWD:/repo" portcullis scan . --format md`
FROM python:3.12-slim

LABEL org.opencontainers.image.title="portcullis" \
      org.opencontainers.image.description="Static security analyzer for CI/CD pipeline definitions" \
      org.opencontainers.image.source="https://github.com/mk12002/Portcullis" \
      org.opencontainers.image.licenses="Apache-2.0"

WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m pip install --no-cache-dir --disable-pip-version-check . \
    && useradd --create-home --uid 10001 scanner \
    && rm -rf /build

USER scanner
WORKDIR /repo
ENTRYPOINT ["portcullis"]
CMD ["scan", ".", "--format", "md", "--out", "/tmp/portcullis-report"]
