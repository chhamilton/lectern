FROM golang:1.27-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/

ARG VERSION=0.1.0-dev
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/lectern ./cmd/lectern

FROM alpine:3.21

RUN apk add --no-cache git ca-certificates tzdata \
    && git config --system --add safe.directory '*' \
    && addgroup -g 1000 -S lectern \
    && adduser -u 1000 -S -G lectern -h /var/lib/lectern lectern \
    && mkdir -p /data \
    && chown -R lectern:lectern /data /var/lib/lectern

COPY --from=builder /out/lectern /usr/local/bin/lectern

USER 1000:1000
WORKDIR /data
ENTRYPOINT ["lectern"]
