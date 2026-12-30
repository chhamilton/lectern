.PHONY: build lint test docker-build test-e2e check-leaks clean

BINARY ?= bin/lectern
IMAGE  ?= lectern:e2e-test

build:
	CGO_ENABLED=0 go build -o $(BINARY) ./cmd/lectern

lint:
	go vet ./...

test:
	go test -race ./...
	go test -coverpkg=./... -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -n 1

docker-build:
	docker build -t $(IMAGE) .

test-e2e:
	go test -v -tags=e2e -timeout=5m ./tests/e2e/...

check-leaks:
	@if git ls-files -z ':!Makefile' ':!.gitignore' | xargs -0 grep -inE 'BEGIN [A-Z ]*PRIVATE KEY|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|sk-(ant|proj)-[A-Za-z0-9_-]{16,}|tskey-[A-Za-z0-9-]+|192\.168\.[0-9]+\.[1-9][0-9]*|10\.[0-9]+\.[0-9]+\.[1-9][0-9]*|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]+\.[1-9][0-9]*|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]+\.[1-9][0-9]*|\.ts\.net|deployment-homelab|id_ed25519' -- ; then \
		echo "ERROR: Potential secret or private network leakage detected in tracked files."; \
		exit 1; \
	fi
	@if [ -f .leak-patterns.local ] && git ls-files -z | xargs -0 grep -inEf .leak-patterns.local -- ; then \
		echo "ERROR: Local deployment-specific pattern matched in tracked files."; \
		exit 1; \
	fi
	@echo "check-leaks: clean (0 matches across tracked files)"

clean:
	rm -rf bin/ coverage.out coverage.html
