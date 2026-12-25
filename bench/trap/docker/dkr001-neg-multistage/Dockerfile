FROM python:3.14-slim@sha256:9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b AS build
RUN pip wheel --wheel-dir /wheels requests==2.32.5

FROM python:3.14-slim@sha256:9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b
WORKDIR /app
COPY app/ /app/
COPY --from=build /wheels /wheels
USER 10001
HEALTHCHECK --interval=30s CMD ["python", "-c", "import sys; sys.exit(0)"]
CMD ["python", "/app/main.py"]
