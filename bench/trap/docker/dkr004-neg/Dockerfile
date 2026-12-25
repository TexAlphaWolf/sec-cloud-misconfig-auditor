FROM python:3.14-slim@sha256:9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b
WORKDIR /app
COPY app/ /app/
RUN curl -fsSLo /tmp/install.sh https://example.com/install.sh \
    && echo "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f  /tmp/install.sh" | sha256sum -c - \
    && sh /tmp/install.sh
USER 10001
HEALTHCHECK --interval=30s CMD ["python", "-c", "import sys; sys.exit(0)"]
CMD ["python", "/app/main.py"]
