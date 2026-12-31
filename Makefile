.PHONY: fmt-check lint prebuild-contract test-quick test-unit test-contract \
        test-e2e-unit test-e2e-live test-e2e-outer test-e2e-full \
        e2e-sync e2e-creds-init e2e-creds-check e2e-creds-fix e2e-preflight \
        update-manifests verify verify-fast verify-ci verify-all install-hooks \
        release-assets release-smoke release-fudgectl release-package

FUDGE_E2E_CREDENTIALS_FILE ?= $(HOME)/.config/fudgedr/e2e.env
export FUDGE_E2E_CREDENTIALS_FILE

RELEASE_GOOS ?= $(shell go env GOOS)
RELEASE_GOARCH ?= $(shell go env GOARCH)
RELEASE_OUTPUT ?= build/fudgectl-$(RELEASE_GOOS)-$(RELEASE_GOARCH)
RELEASE_VERSION ?= $(shell awk -F'"' '/^const Version = / {print $$2}' internal/buildinfo/version.go)

fmt-check:
	@unformatted=$$(gofmt -l .); \
	if [ -n "$$unformatted" ]; then \
		echo "Unformatted Go files (run: gofmt -w .):" >&2; \
		printf '%s\n' "$$unformatted" >&2; \
		exit 1; \
	fi

lint: fmt-check
	go vet ./...
	go tool gocognit -test=false -over 20 .

prebuild-contract:
	FUDGE_CONTRACT_BUILD_ONLY=1 go test $(if $(filter 1,$(RACE)),-race) ./contract -run '^$$' -count=1

test-unit:
	go test -count=1 ./internal/... ./cmd/...

test-quick: test-unit

test-contract: prebuild-contract
	go test -count=1 ./contract

e2e-sync:
	uv sync --frozen --project e2e

test-e2e-unit:
	uv run --frozen --project e2e pytest e2e/test_*.py -q

e2e-creds-init:
	uv run --frozen --project e2e python scripts/e2e_credentials.py init

e2e-creds-check:
	uv run --frozen --project e2e python scripts/e2e_credentials.py check --tier live

e2e-creds-fix:
	uv run --frozen --project e2e python scripts/e2e_credentials.py fix --tier live

e2e-preflight: e2e-sync
	uv run --frozen --project e2e python scripts/e2e_credentials.py check --tier live --preflight

test-e2e-live: e2e-preflight
	uv run --frozen --project e2e pytest e2e/live -q

test-e2e-outer: e2e-preflight
	uv run --frozen --project e2e pytest e2e/outer -q

test-e2e-full: e2e-preflight
	uv run --frozen --project e2e pytest e2e/live -q
	uv run --frozen --project e2e pytest e2e/outer -q

update-manifests:
	PYTHONPATH=e2e uv run --frozen --project e2e python -m harness.required_tests --update

verify:
	bash scripts/verify.sh

verify-fast:
	bash scripts/verify.sh --fast

verify-ci:
	bash scripts/verify.sh --timing

verify-all:
	bash scripts/verify.sh --with-e2e

install-hooks:
	git config core.hooksPath .githooks
	@echo "Installed git hooks from .githooks"

release-assets:
	python3 scripts/build_release_assets.py --output internal/provision/assets --ldflags-file build/release-ldflags.txt --metadata-file build/release-assets.json

release-fudgectl: release-assets
	mkdir -p "$(dir $(RELEASE_OUTPUT))"
	CGO_ENABLED=0 go build -tags release -trimpath -buildvcs=false -ldflags="$$(cat build/release-ldflags.txt) -s -w" -o "$(RELEASE_OUTPUT)" ./cmd/fudgectl

release-smoke: release-assets
	go test -tags release -count=1 -ldflags="$$(cat build/release-ldflags.txt)" ./internal/provision -run '^TestEmbeddedReleaseArtifacts$$'
	go vet -tags release ./internal/provision ./cmd/fudgectl
	mkdir -p build
	CGO_ENABLED=0 go build -tags release -trimpath -buildvcs=false -ldflags="$$(cat build/release-ldflags.txt) -s -w" -o build/fudgectl-smoke ./cmd/fudgectl
	./build/fudgectl-smoke --version
	@test "$$(./build/fudgectl-smoke --version)" = "fudgectl $(RELEASE_VERSION)" || { echo "fudgectl --version does not match RELEASE_VERSION=$(RELEASE_VERSION)" >&2; exit 1; }
	@test -f THIRD_PARTY_NOTICES.md || { echo "THIRD_PARTY_NOTICES.md is missing" >&2; exit 1; }
	@grep -q 'restic' THIRD_PARTY_NOTICES.md && grep -q 'BSD 2-Clause' THIRD_PARTY_NOTICES.md || { echo "THIRD_PARTY_NOTICES.md must mention restic BSD-2-Clause" >&2; exit 1; }

release-package: release-smoke
	python3 scripts/build_release.py build \
		--version "$(RELEASE_VERSION)" \
		--output-dir build/release \
		--assets-dir internal/provision/assets \
		--ldflags-file build/release-ldflags.txt \
		--assets-metadata-file build/release-assets.json
	python3 scripts/build_release.py verify --version "$(RELEASE_VERSION)" --output-dir build/release
