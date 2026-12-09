VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
BIN     := bin/expirivo

export CGO_ENABLED=0

.PHONY: all build test race lint vet fmt tidy run clean cross docker

all: fmt vet lint test build

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/expirivo

test:
	go test -count=1 ./...

# The race detector needs cgo, so this target enables it for this run only.
race:
	CGO_ENABLED=1 go test -race -count=1 ./...

vet:
	go vet ./...

lint:
	golangci-lint run ./...

fmt:
	gofmt -l -w .

tidy:
	go mod tidy

run: build
	EXPIRIVO_MASTER_KEY=$${EXPIRIVO_MASTER_KEY:?run "./bin/expirivo genkey" and export EXPIRIVO_MASTER_KEY} ./$(BIN) serve

# Cross compile every supported target into dist/.
cross:
	@mkdir -p dist
	@for os in linux windows darwin; do for arch in amd64 arm64; do \
		ext=""; [ $$os = windows ] && ext=".exe"; \
		echo "building $$os/$$arch"; \
		GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o dist/expirivo-$$os-$$arch$$ext ./cmd/expirivo || exit 1; \
	done; done

docker:
	docker build --build-arg VERSION=$(VERSION) -t expirivo:$(VERSION) .

clean:
	rm -rf bin dist
