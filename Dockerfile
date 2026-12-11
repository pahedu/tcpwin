# syntax=docker/dockerfile:1

FROM golang:1.22-bookworm AS builder

ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

RUN apt-get update && apt-get install -y --no-install-recommends \
    clang \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY bpf/ ./bpf/
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN go generate ./...

RUN GOARCH_VAL="${TARGETARCH:-$(go env GOARCH)}" && \
    CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${GOARCH_VAL}" \
    go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${BUILD_DATE}" \
    -o /out/tcpwin ./cmd/tcpwin

FROM alpine:3.20

RUN apk add --no-cache ca-certificates && mkdir -p /output

COPY --from=builder /out/tcpwin /usr/local/bin/tcpwin

WORKDIR /output

ENTRYPOINT ["/usr/local/bin/tcpwin"]
CMD ["-output", "/output/tcp_window_changes.csv"]
