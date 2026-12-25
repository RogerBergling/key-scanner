# syntax=docker/dockerfile:1.7

FROM golang:1.27.5-alpine AS build
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE}" \
    -o /out/key-scanner .

FROM alpine:3.25
RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates tzdata \
    && addgroup -S -g 10001 key-scanner \
    && adduser -S -D -H -u 10001 -G key-scanner key-scanner \
    && mkdir -p /data \
    && chown key-scanner:key-scanner /data \
    && chmod 0700 /data
COPY --from=build /out/key-scanner /usr/local/bin/key-scanner
USER 10001:10001
VOLUME ["/data"]
EXPOSE 8080 9090
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1
ENTRYPOINT ["/usr/local/bin/key-scanner"]
