PORT ?= 8000

.PHONY: help docs docs-api

help:
	@echo "make docs       serve the docs on 127.0.0.1 and open them (first free port from $(PORT); PORT=... to change)"
	@echo "make docs-api   build the Rust API reference (cargo doc) and open it"

docs:
	@python3 scripts/serve_docs.py $(PORT)

docs-api:
	cargo doc -p blindmatch --no-deps --open
