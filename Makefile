.PHONY: build lint test test-frontend docker-build docker-push test-e2e check-leaks clean

BINARY      ?= bin/lectern
IMAGE       ?= lectern:e2e-test
VERSION     ?= $(shell tr -d '[:space:]' < VERSION)
DOCKER_REPO ?= chhamilton/lectern

build:
	CGO_ENABLED=0 go build -ldflags="-s -w -X main.version=$(VERSION)" -o $(BINARY) ./cmd/lectern

lint:
	go vet ./...

test:
	go test -race ./...
	go test -count=1 -coverprofile=coverage.unit.out ./... | tee coverage.pkgs.txt
	@awk '/^ok/ && /coverage:/ { pkg=$$2; for(i=1;i<=NF;i++) if($$i=="coverage:") { pct=$$(i+1); gsub("%","",pct); if(pct+0 < 84.0) { printf "ERROR: Isolated unit coverage for %s is %.1f%% (< 84.0%% floor)\n", pkg, pct; bad=1 } } } END { if(bad) exit 1 }' coverage.pkgs.txt
	@unit_total=$$(go tool cover -func=coverage.unit.out | awk '/^total:/ {gsub("%","",$$3); print $$3}'); \
		echo "Isolated unit statement coverage: $${unit_total}%"; \
		awk -v t="$$unit_total" 'BEGIN { if (t + 0 < 85.0) { printf "ERROR: Isolated unit coverage %.1f%% < 85.0%%\n", t; exit 1 } }'
	go test -coverpkg=./... -coverprofile=coverage.out ./...
	@total=$$(go tool cover -func=coverage.out | awk '/^total:/ {gsub("%","",$$3); print $$3}'); \
		echo "Full-module statement coverage: $${total}%"; \
		awk -v t="$$total" 'BEGIN { if (t + 0 < 85.0) { printf "ERROR: Full-module coverage %.1f%% < 85.0%%\n", t; exit 1 } }'

test-frontend:
	node --test tests/frontend/prefs.test.mjs tests/frontend/app.test.mjs

docker-build:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE) .

docker-push:
	docker build --platform linux/amd64 --build-arg VERSION=$(VERSION) -t $(DOCKER_REPO):$(VERSION) -t $(DOCKER_REPO):latest .
	docker push $(DOCKER_REPO):$(VERSION)
	docker push $(DOCKER_REPO):latest

test-e2e:
	go test -v -tags=e2e -timeout=5m ./tests/e2e/...

check-leaks:
	@if git ls-files -co --exclude-standard -z ':!Makefile' ':!.gitignore' | xargs -0 grep -inE 'BEGIN [A-Z ]*PRIVATE KEY|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|sk-(ant|proj)-[A-Za-z0-9_-]{16,}|tskey-[A-Za-z0-9-]+|192\.168\.[0-9]+\.[1-9][0-9]*|10\.[0-9]+\.[0-9]+\.[1-9][0-9]*|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]+\.[1-9][0-9]*|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]+\.[1-9][0-9]*|\.ts\.net|deployment-homelab|id_ed25519' -- ; then \
		echo "ERROR: Potential secret or private network leakage detected in workspace files."; \
		exit 1; \
	fi
	@if [ -f .leak-patterns.local ] && git ls-files -co --exclude-standard -z | xargs -0 grep -inEf .leak-patterns.local -- ; then \
		echo "ERROR: Local deployment-specific pattern matched in workspace files."; \
		exit 1; \
	fi
	@echo "check-leaks: clean (0 matches across tracked and non-ignored workspace files)"

clean:
	rm -rf bin/ coverage*.out coverage*.txt coverage.html
