# Compile on the build platform instead of under emulation.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS builder

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ENV CGO_ENABLED=0
RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -ldflags="-s -w" -o /out/controller ./cmd/controller \
    && GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -ldflags="-s -w" -o /out/forwarder ./cmd/forwarder \
    && GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -ldflags="-s -w" -o /out/proxy ./cmd/proxy

# Target-platform package installation requires QEMU for cross-platform builds.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

RUN apk add --no-cache nftables

COPY --from=builder /out/controller /usr/local/bin/controller
COPY --from=builder /out/forwarder /usr/local/bin/forwarder
COPY --from=builder /out/proxy /usr/local/bin/proxy
