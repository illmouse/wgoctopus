ARG AWG_GO_REF=v3.1.20261116
FROM golang:1.25-alpine AS node-binaries
ARG AWG_GO_REF
ARG VERSION=dev
RUN apk add --no-cache git
RUN git clone --depth 1 --branch "$AWG_GO_REF" https://github.com/amnezia-vpn/amneziawg-go /awg
WORKDIR /awg
COPY agent/patches/0001-wgoctopus-bind-ip.patch /tmp/wgoctopus-bind-ip.patch
RUN git apply --check /tmp/wgoctopus-bind-ip.patch && git apply /tmp/wgoctopus-bind-ip.patch
RUN for arch in amd64 arm64; do mkdir -p /out/$arch; CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags='-s -w' -o /out/$arch/amneziawg-go ./; done
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN for arch in amd64 arm64; do CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/$arch/wgoctopus-agent ./cmd/wgoctopus-agent; done

FROM python:3.12-slim AS build
WORKDIR /build
COPY orchestrator/pyproject.toml ./orchestrator/pyproject.toml
COPY orchestrator/src ./orchestrator/src
COPY orchestrator/migrations ./orchestrator/migrations
COPY orchestrator/alembic.ini ./orchestrator/alembic.ini
RUN pip install --no-cache-dir --prefix=/install ./orchestrator

FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 WGOCTOPUS_API_HOST=0.0.0.0 WGOCTOPUS_RECOVERY_HOST=0.0.0.0 WGOCTOPUS_RECOVERY_PORT=8080 WGOCTOPUS_DATABASE_URL=sqlite:////var/lib/wgoctopus/orchestrator.db WGOCTOPUS_SCHEMA_PATH=/app/schema/state.schema.json WGOCTOPUS_MIGRATIONS_PATH=/app/migrations WGOCTOPUS_ALEMBIC_CONFIG=/app/alembic.ini
COPY --from=build /install /usr/local
COPY --from=node-binaries /out /app/node-binaries
COPY schema/state.schema.json /app/schema/state.schema.json
COPY orchestrator/migrations /app/migrations
COPY orchestrator/alembic.ini /app/alembic.ini
RUN chmod -R a+rX /app && useradd --uid 10001 --create-home orch && mkdir -p /var/lib/wgoctopus && chown 10001:10001 /var/lib/wgoctopus
USER 10001
VOLUME /var/lib/wgoctopus
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/livez',timeout=2)"
CMD ["python", "-m", "wgoctopus_orch"]
