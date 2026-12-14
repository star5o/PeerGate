# Stage 1: Build WorkBuddy-style React + Tailwind Web Console
FROM node:22-alpine AS web
WORKDIR /src/web/console/ui
COPY web/console/ui/package*.json ./
RUN npm ci
COPY web/console/ui/ ./
RUN npm run build

# Stage 2: Build pure-Go peergate-server (Control Plane + HK built-in WSS Relay)
FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/console/dist ./web/console/dist
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/peergate-server ./cmd/peergate-server

# Stage 3: Minimal runtime image
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=builder /out/peergate-server /usr/local/bin/peergate-server
VOLUME ["/data"]
EXPOSE 31080
ENTRYPOINT ["peergate-server"]
CMD ["--listen", "0.0.0.0:31080", "--data", "/data"]
