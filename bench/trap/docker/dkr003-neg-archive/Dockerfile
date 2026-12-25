FROM python:3.14-slim@sha256:9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b
WORKDIR /app
COPY app/ /app/
ADD vendor.tar.gz /opt/vendor/
USER 10001
HEALTHCHECK --interval=30s CMD ["python", "-c", "import sys; sys.exit(0)"]
CMD ["python", "/app/main.py"]
