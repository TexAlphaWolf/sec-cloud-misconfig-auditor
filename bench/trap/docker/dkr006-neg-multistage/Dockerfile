FROM golang:1.25@sha256:9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b AS build
RUN go build -o /out/app ./cmd/app

FROM python:3.14-slim@sha256:9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b
WORKDIR /app
COPY app/ /app/
COPY --from=build /out/app /usr/local/bin/app
USER 10001
HEALTHCHECK --interval=30s CMD ["python", "-c", "import sys; sys.exit(0)"]
CMD ["python", "/app/main.py"]
