.PHONY: all build vet test roundtrip examples lint fmt

# Modules that import the generated API types. They are built only when the
# generated directories are present.
GENERATED_MODULES := internal/roundtrip/apitypes examples
HAVE_GENERATED := $(wildcard apis/cloud/v1alpha1)

all: build vet test roundtrip examples lint

build:
	go build ./...

vet:
	go vet ./...

test:
	go test -race -count=1 ./...

# The OpenAPI round trip: every field of every kind in openapi/ must survive a
# decode into the Go type and an encode back, and every Go field must be in
# the schema.
roundtrip:
ifeq ($(HAVE_GENERATED),)
	@echo "generated API types not present; skipping the round trip"
else
	cd internal/roundtrip/apitypes && go test -count=1 -v ./...
endif

examples:
ifeq ($(HAVE_GENERATED),)
	@echo "generated API types not present; skipping the examples"
else
	cd examples && go build ./... && go vet ./... && go test -race -count=1 ./...
endif

lint:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "run: make fmt"; exit 1; }
	golangci-lint run ./...
ifneq ($(HAVE_GENERATED),)
	go mod tidy -diff
	for m in $(GENERATED_MODULES); do (cd $$m && go mod tidy -diff && golangci-lint run ./...) || exit 1; done
endif

fmt:
	gofmt -w .
