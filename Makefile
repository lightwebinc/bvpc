GO ?= go
export GOWORK := off

# How long each Fuzz target runs under `make fuzz`.
FUZZTIME ?= 30s

.PHONY: all test test-race vet lint fuzz vectors vectors-check sizes

all: vet test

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
