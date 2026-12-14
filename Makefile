.PHONY: web test build server relay cli clean

web:
	cd web/console/ui && npm ci && npm run build

test:
	go test -race -v ./...

build: web
	mkdir -p dist
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o dist/peergate-server ./cmd/peergate-server
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o dist/peergate-relay ./cmd/peergate-relay
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o dist/peergate ./cmd/peergate

server:
	CGO_ENABLED=0 go build -o dist/peergate-server ./cmd/peergate-server

relay:
	CGO_ENABLED=0 go build -o dist/peergate-relay ./cmd/peergate-relay

cli:
	CGO_ENABLED=0 go build -o dist/peergate ./cmd/peergate

clean:
	rm -rf dist
