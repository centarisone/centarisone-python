# `shasum` ships with macOS and the Ubuntu runners; GNU `sha256sum` reads the same file format.
SHASUM ?= shasum -a 256

CONTRACT_DIR := contract
CHECKSUMS := $(CONTRACT_DIR)/SHA256SUMS
HUB_COMMIT_FILE := $(CONTRACT_DIR)/HUB_COMMIT

# `contract-refresh` source: a hub checkout, and optionally a commit in it.
# Without HUB_REF the checkout's working tree is copied as is.
HUB ?= ../openapi
HUB_REF ?=

.PHONY: check contract-verify contract-refresh

check:
	uv sync --locked
	uv run ruff format --check .
	uv run ruff check .
	uv run pytest

contract-verify:
	uv run pytest tests/test_contract.py

# It deletes nothing: a file that the hub no longer has is named by the check at the end.
contract-refresh:
	@git -C "$(HUB)" rev-parse --git-dir >/dev/null 2>&1 || { echo "contract-refresh: $(HUB) is not a git checkout of the hub" >&2; exit 1; }
	@set -e; ref="$(HUB_REF)"; \
		if [ -n "$$ref" ]; then files=$$(git -C "$(HUB)" ls-tree -r --name-only "$$ref" -- auth); \
		else files=$$(git -C "$(HUB)" ls-files -co --exclude-standard -- auth); fi; \
		[ -n "$$files" ] || { echo "contract-refresh: the hub has no auth folder" >&2; exit 1; }; \
		for f in $$files; do \
			mkdir -p "$(CONTRACT_DIR)/$$(dirname "$$f")"; \
			if [ -n "$$ref" ]; then git -C "$(HUB)" show "$$ref:$$f" > "$(CONTRACT_DIR)/$$f"; \
			else cp "$(HUB)/$$f" "$(CONTRACT_DIR)/$$f"; fi; \
		done; \
		(cd $(CONTRACT_DIR) && printf '%s\n' $$files | LC_ALL=C sort | xargs $(SHASUM)) > $(CHECKSUMS); \
		commit=$$(git -C "$(HUB)" rev-parse "$${ref:-HEAD}^{commit}"); \
		if [ -z "$$ref" ] && [ -n "$$(git -C "$(HUB)" status --porcelain -- auth)" ]; then commit="$$commit-dirty"; fi; \
		echo "$$commit" > $(HUB_COMMIT_FILE)
	@echo "contract: vendored from $(HUB) at $$(cat $(HUB_COMMIT_FILE))"
	@$(MAKE) --no-print-directory contract-verify
