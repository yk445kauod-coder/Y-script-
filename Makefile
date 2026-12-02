GO ?= go
BIN := bin

.PHONY: all build windows test vet fmt lab bench check clean

all: build

build:
	mkdir -p $(BIN)
	$(GO) build -o $(BIN)/namesd ./cmd/namesd
	$(GO) build -o $(BIN)/namesctl ./cmd/namesctl
	$(GO) build -o $(BIN)/names-probe ./cmd/names-probe

windows:
	mkdir -p $(BIN)
	GOOS=windows GOARCH=amd64 $(GO) build -o $(BIN)/namesd.exe ./cmd/namesd
	GOOS=windows GOARCH=amd64 $(GO) build -o $(BIN)/namesctl.exe ./cmd/namesctl
	GOOS=windows GOARCH=amd64 $(GO) build -o $(BIN)/names-probe.exe ./cmd/names-probe

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w cmd internal

lab: build
	sudo bash lab/run.sh

bench: build
	sudo bash lab/bench.sh

check: build
	$(BIN)/namesd -config config/names.school.json -check
	$(BIN)/namesd -config config/names.lab.json -check

clean:
	rm -rf $(BIN)
