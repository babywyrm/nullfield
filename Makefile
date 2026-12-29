APP       := nullfield
IMAGE     := ghcr.io/babywyrm/$(APP)
VERSION   := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
GOFLAGS   := -ldflags="-s -w -X main.version=$(VERSION)"

.PHONY: build build-all build-compile build-controller build-injector build-extauthz build-extauthz-linux build-extproc build-extproc-linux build-tetragon build-tetragon-linux run test lint docker docker-extauthz docker-extproc docker-tetragon push clean

build:
	CGO_ENABLED=0 go build $(GOFLAGS) -o bin/$(APP) ./cmd/$(APP)

build-compile:
	CGO_ENABLED=0 go build $(GOFLAGS) -o bin/$(APP)-compile ./cmd/$(APP)-compile

build-controller:
	CGO_ENABLED=0 go build $(GOFLAGS) -o bin/$(APP)-controller ./cmd/$(APP)-controller

build-injector:
	CGO_ENABLED=0 go build $(GOFLAGS) -o bin/$(APP)-injector ./cmd/$(APP)-injector

build-extauthz:
	CGO_ENABLED=0 go build $(GOFLAGS) -o bin/$(APP)-extauthz ./cmd/$(APP)-extauthz

build-extproc:
	CGO_ENABLED=0 go build $(GOFLAGS) -o bin/$(APP)-extproc ./cmd/$(APP)-extproc

build-tetragon:
	CGO_ENABLED=0 go build $(GOFLAGS) -o bin/$(APP)-tetragon ./cmd/$(APP)-tetragon

# The lab clusters are x86_64 while development happens on arm64. Building
# without this produces an image that pulls cleanly and then crash-loops with
# "exec format error", which reads like a broken binary rather than a wrong one.
build-extauthz-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS) -o bin/$(APP)-extauthz-linux-amd64 ./cmd/$(APP)-extauthz

build-extproc-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS) -o bin/$(APP)-extproc-linux-amd64 ./cmd/$(APP)-extproc

build-tetragon-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS) -o bin/$(APP)-tetragon-linux-amd64 ./cmd/$(APP)-tetragon

build-all: build build-compile build-controller build-injector build-extauthz build-extproc build-tetragon

run: build
	./bin/$(APP)

test:
	go test -race -cover ./...

lint:
	golangci-lint run ./...

docker:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) -t $(IMAGE):latest .

docker-extauthz:
	docker build --platform linux/amd64 --build-arg VERSION=$(VERSION) -f Dockerfile.extauthz \
		-t $(IMAGE)-extauthz:$(VERSION) -t $(IMAGE)-extauthz:latest .

docker-extproc:
	docker build --platform linux/amd64 --build-arg VERSION=$(VERSION) -f Dockerfile.extproc \
		-t $(IMAGE)-extproc:$(VERSION) -t $(IMAGE)-extproc:latest .

docker-tetragon:
	docker build --platform linux/amd64 --build-arg VERSION=$(VERSION) -f Dockerfile.tetragon \
		-t $(IMAGE)-tetragon:$(VERSION) -t $(IMAGE)-tetragon:latest .

push: docker
	docker push $(IMAGE):$(VERSION)
	docker push $(IMAGE):latest

clean:
	rm -rf bin/
