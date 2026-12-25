# iacaudit:ignore DKR006 a command-line tool that exits when its scan is done, not a service to probe
FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    MPLCONFIGDIR=/tmp/matplotlib

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install ".[measure]" \
    && useradd --system --no-create-home --uid 10001 iacaudit

# No root, and a read-only root filesystem works: the tool only reads the folder mounted at /src and writes
# where -o points. Usage: docker run --rm -v "$PWD:/src:ro" iacaudit scan /src
USER 10001
WORKDIR /src
ENTRYPOINT ["iacaudit"]
CMD ["scan", "/src"]
