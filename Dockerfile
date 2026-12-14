# Stage 1: Build React + Tailwind Web Console natively on BUILDPLATFORM
FROM --platform=$BUILDPLATFORM node:22-alpine AS web
WORKDIR /src/web/console/ui
COPY web/console/ui/package*.json ./
RUN npm ci
COPY web/console/ui/ ./
RUN npm run build

# Stage 2: Cross-compile pure-Go server, relay & CLI natively on BUILDPLATFORM
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/console/dist ./web/console/dist
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/peergate-server ./cmd/peergate-server \
 && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/peergate-relay ./cmd/peergate-relay \
 && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/peergate ./cmd/peergate

# Stage 3: Minimal all-in-one runtime image (control plane + stateless relay + Linux client)
FROM alpine:3.21
LABEL org.opencontainers.image.source="https://github.com/star5o/PeerGate" \
      org.opencontainers.image.description="PeerGate all-in-one container image (control plane, stateless relay, and Linux client)" \
      org.opencontainers.image.licenses="MIT"
RUN apk add --no-cache ca-certificates tzdata iproute2
WORKDIR /app
COPY --from=builder /out/peergate-server /usr/local/bin/peergate-server
COPY --from=builder /out/peergate-relay /usr/local/bin/peergate-relay
COPY --from=builder /out/peergate /usr/local/bin/peergate
COPY deploy/client-entrypoint.sh /usr/local/bin/peergate-client-entrypoint.sh
RUN chmod +x /usr/local/bin/peergate-client-entrypoint.sh
VOLUME ["/data"]
EXPOSE 31080
ENTRYPOINT ["peergate-server"]
CMD ["--listen", "0.0.0.0:31080", "--data", "/data"]
