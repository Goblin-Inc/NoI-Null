.PHONY: all relay cli desktop test fuzz vet clean

all: relay cli desktop

relay:
	go build -trimpath -ldflags="-s -w" -o bin/noi-null-relay ./cmd/relay

cli:
	go build -trimpath -ldflags="-s -w" -o bin/noi-null ./cmd/cli

desktop:
	go build -trimpath -ldflags="-s -w" -tags "desktop,production,webkit2_41" -o bin/noi-null-desktop ./cmd/desktop

vet:
	go vet -tags "desktop,production,webkit2_41" ./...

test:
	go test -race -v ./...

fuzz:
	go test -fuzz=FuzzDecodeEnvelope -fuzztime=5s ./tests

clean:
	rm -rf bin/
