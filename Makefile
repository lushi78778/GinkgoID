.PHONY: check test test-race vet docs-check fmt-check
check: fmt-check docs-check vet test-race

fmt-check:
	@files=$$(gofmt -l src docs test) || exit 1; if [ -n "$$files" ]; then printf '%s\n' "$$files"; exit 1; fi

docs-check:
	cd docs && go run ./internal/docgen -check

vet:
	go vet ./...

test:
	go run ./test op -count=1

test-race:
	go run ./test op -race -count=1 $(TEST_FLAGS)
