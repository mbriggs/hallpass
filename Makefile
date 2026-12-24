# Build hallpass, run its tests or lint, or cross-build release binaries.
VERSION ?= dev
# The guard checks the checkout that holds this Makefile, not the directory
# make runs from.
WORKTREE := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))bin/worktree
GOBUILD := CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)"

.PHONY: build app app-test test race vuln drift lint fuzz fuzz-targets mutate schema install dist

build:
	$(GOBUILD) -o bin/hallpass ./cmd/hallpass

# The Mac app, as bin/Hallpass.app. Needs Xcode.
app:
	app/build.sh

# HALLPASS_TEST_BIN has the tests read what this checkout's hallpass prints.
app-test: build
	cd app && HALLPASS_TEST_BIN=$(abspath bin/hallpass) swift test

test:
	go vet ./...
	GOOS=darwin go vet ./...
	go test -count=1 ./...

race:
	go test -race -count=1 ./...

# Fails when the code can reach a known vulnerability, in a dependency or in
# the Go release go.mod names.
GOVULNCHECK_VERSION := v1.11.0
vuln:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

# Fails when code the branch-ledger model covers changed since the model was
# last confirmed. It only compares hashes, so it needs no Java.
drift:
	verify/branch-ledger/check.sh --drift

# golangci-lint must be built with this module's Go to load its packages, so
# make builds the pinned version into bin/ rather than using one on PATH.
# ./... skips the verify-hallpass fakes because their directory starts with
# a dot, so they're named here.
GOLANGCI_LINT_VERSION := v2.15.0
GOLANGCI_LINT := bin/golangci-lint-$(GOLANGCI_LINT_VERSION)
lint: $(GOLANGCI_LINT)
	go run ./tools/filesize
	$(GOLANGCI_LINT) run ./... ./.claude/skills/verify-hallpass/scripts/...
	GOOS=darwin $(GOLANGCI_LINT) run ./...

$(GOLANGCI_LINT):
	GOBIN=$(abspath tmp/golangci-lint) go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	mv tmp/golangci-lint/golangci-lint $@

# Fuzzes the parsers that read what agents send, for FUZZTIME each: pushes,
# packs, GraphQL requests, repo names, and the audit log lines that hold
# them, and GitHub's answer to a push. go test runs the seeds on every
# make test. A failing input lands in the package's testdata/fuzz/; commit
# it with the fix so the seeds keep it.
FUZZTIME ?= 30s
FUZZ_TARGETS := gitpolicy:FuzzReadPush gitpolicy:FuzzReadPack gitpolicy:FuzzWorkflowChanges \
  gitpolicy:FuzzApplyDelta gitpolicy:FuzzReportStatus \
  apipolicy:FuzzGraphQLReprint apipolicy:FuzzCodeSearchRepo \
  awssts:FuzzParseSourceCreds awssts:FuzzParseAssumeRoleResponse config:FuzzValidAWSProfileName \
  gitref:FuzzParseRepo audit:FuzzParse sshgate:FuzzCopyRequest sshgate:FuzzReadCapabilities
fuzz:
	for t in $(FUZZ_TARGETS); do \
	  go test -run '^$$' -fuzz "^$${t#*:}$$" -fuzztime $(FUZZTIME) ./internal/$${t%%:*}/ || exit 1; \
	done

# Prints FUZZ_TARGETS as a JSON list. The nightly workflow runs one job for
# each, so adding a target never pushes the others past a time limit. Fails
# when a fuzz function in the tree isn't listed.
fuzz-targets:
	@for f in $$(grep -rhoE '^func Fuzz[A-Za-z0-9_]+' internal | cut -d' ' -f2); do \
	  case " $(FUZZ_TARGETS) " in *":$$f "*) ;; *) echo "$$f isn't in FUZZ_TARGETS" >&2; exit 1 ;; esac; \
	done
	@printf '%s\n' $(FUZZ_TARGETS) | jq -Rnc '[inputs]'

# Mutates PKG's code and runs the whole suite against each mutant, for a
# manual audit, not CI. .claude/skills/mutation-audit says how to read the
# report, which lists every mutant in tmp/. gremlins is built into bin/ with
# this module's Go, as golangci-lint is.
#   -count=1        gremlins times each mutant from its coverage run, and a
#                   cached coverage run makes every mutant time out.
#   --integration --coverpkg
#                   PKG's own tests alone miss what other packages' tests
#                   reach and catch, like sshgate's push relay, which only
#                   cmd/hallpass's tests drive.
#   --timeout-coefficient
#                   Each mutant gets 3 coverage runs by default, which a
#                   suite run beside a dozen others overruns, so mutants
#                   that live report TIMED OUT.
#   --invert-*      && and || swaps and break and continue swaps, which can
#                   flip an allow or a deny, are off by default.
GREMLINS_VERSION := v0.6.0
GREMLINS := bin/gremlins-$(GREMLINS_VERSION)
PKG ?= ./internal/apipolicy ./internal/gitpolicy
mutate: $(GREMLINS)
	mkdir -p tmp
	for p in $(PKG); do \
	  out="tmp/mutate-$$(echo "$$p" | sed 's|^\./||; s|/|_|g').json"; \
	  GOFLAGS=-count=1 $(GREMLINS) unleash --integration --coverpkg "$$p" --timeout-coefficient 10 \
	    --invert-logical --invert-loopctrl -S lct -o "$$out" "$$p" || exit 1; \
	done

$(GREMLINS):
	GOBIN=$(abspath tmp/gremlins) go install github.com/go-gremlins/gremlins/cmd/gremlins@$(GREMLINS_VERSION)
	mv tmp/gremlins/gremlins $@

# Replaces the embedded GraphQL schema with GitHub's current one and lists
# the new fields to review, then checks the policy tables still match it.
schema:
	go run ./tools/ghschema
	go test -count=1 ./internal/apipolicy/

# Builds, then copies the binary into /opt/hallpass/bin and starts the broker.
# Refuses in a lane: the live broker runs main, installed from the primary
# checkout by bin/worktree sync after a PR merges. sync passes SUDO='sudo -n ',
# so a missing sudo credential fails at once instead of prompting.
SUDO ?= sudo
install:
	@$(WORKTREE) guard --deny "make install"
	$(GOBUILD) -o bin/hallpass ./cmd/hallpass
	@# install copies the app if it's there. The broker doesn't need it, so a
	@# Mac without Xcode still installs.
	@if [ "$$(uname)" = Darwin ]; then $(MAKE) app || echo "Couldn't build the Mac app. Any earlier build of it is installed instead." >&2; fi
	$(SUDO) ./bin/hallpass install
	@# bin/worktree sync reads this to tell whether the live broker runs main,
	@# so an install run by hand counts too.
	git rev-parse HEAD > "$$(git rev-parse --path-format=absolute --git-common-dir)/worktree-installed"

dist:
	rm -rf dist && mkdir -p dist
	for os in linux darwin; do \
	  for arch in amd64 arm64; do \
	    GOOS=$$os GOARCH=$$arch $(GOBUILD) -o dist/hallpass-$$os-$$arch ./cmd/hallpass || exit 1; \
	  done; \
	done
	cd dist && sha256sum hallpass-* > SHA256SUMS
