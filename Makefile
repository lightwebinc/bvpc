GO ?= go
export GOWORK := off

# How long each Fuzz target runs under `make fuzz`.
FUZZTIME ?= 30s

.PHONY: all build test test-race vet lint fuzz vectors vectors-check sizes bgw-verify routers rsc border

all: vet test

# The command and the bvpc-engine overlay host, into bin/.
build:
	$(GO) build -o bin/bvpc ./cmd/bvpc
	cd engine && $(GO) build -o ../bin/bvpc-engine ./cmd/bvpc-engine

test:
	$(GO) test ./...
	cd engine && $(GO) test ./...

test-race:
	$(GO) test -race ./...
	cd engine && $(GO) test -race ./...

vet:
	$(GO) vet ./...
	cd engine && $(GO) vet ./...

lint:
	golangci-lint run
	cd engine && golangci-lint run

# Every Fuzz target in the module, one at a time (go test -fuzz takes one
# target per package run), each for FUZZTIME. Targets are found by name, so a
# new Fuzz function is picked up without editing this file.
fuzz:
	@set -e; \
	for pkg in $$($(GO) list ./...); do \
	  dir=$$($(GO) list -f '{{.Dir}}' $$pkg); \
	  for fn in $$(grep -ho '^func Fuzz[A-Za-z0-9_]*' $$dir/*_test.go 2>/dev/null | sed 's/^func //'); do \
	    echo ">> $$pkg $$fn ($(FUZZTIME))"; \
	    $(GO) test -run '^$$' -fuzz "^$$fn$$" -fuzztime $(FUZZTIME) $$pkg; \
	  done; \
	done

# The record vectors, from the generator that shares no code with the
# package. It runs isolated, from a directory that holds no Python of ours.
vectors:
	cd /var/tmp && python3 -I $(CURDIR)/tools/vectors/gen.py $(CURDIR)/vrec/testdata

vectors-check:
	cd /var/tmp && python3 -I $(CURDIR)/tools/vectors/gen.py --check $(CURDIR)/vrec/testdata

# The size of each record and signed envelope (docs/records.md quotes them).
sizes:
	$(GO) test -count=1 -run '^TestSizes$$' -v ./vrec

# bgateway's own `bgw-site grants verify` on a static file this command
# exports. BGATEWAY is a bgateway checkout.
bgw-verify:
	tools/bgw-verify.sh $(BGATEWAY)

# The stock router rig: FRR and StayRTR in network namespaces, fed from
# `bvpc export assertions` (docs/stock-routers.md). It is not part of
# `make test`. DIR, when given, is an empty directory that keeps the run.
routers:
	test/routers/run.sh $(DIR)

# The border rig: FRR announcing only what `bvpc export bgp` lets it, to an
# upstream that validates origin against the lab trust anchor
# (docs/border.md). Not part of `make test`. DIR keeps the run.
border:
	test/border/run.sh $(DIR)

# The RSC lab trial: a lab trust anchor, an RSC over a binding, checked by
# Routinator and rpki-client (docs/rsc.md); then the evidence package's live
# test, each refusal end to end through both (docs/evidence.md). Needs those
# tools; `make test` skips the live test where they are missing.
rsc:
	test/rsc/run.sh
	$(GO) test -count=1 -run '^TestLive$$' -v ./evidence
