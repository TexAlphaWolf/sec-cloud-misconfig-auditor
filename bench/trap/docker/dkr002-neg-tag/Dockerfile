FROM python:3.14-slim
WORKDIR /app
COPY app/ /app/
USER 10001
HEALTHCHECK --interval=30s CMD ["python", "-c", "import sys; sys.exit(0)"]
CMD ["python", "/app/main.py"]
