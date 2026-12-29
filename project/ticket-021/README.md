# Ticket 021: Add read-only DockURI manifest and live conformance tests

- **ID**: ticket-021
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add `standard/dockuri.json` (`wellmanifest.dockuri/manifest/v1`, `grants_execution_authority: false`) exposing 4 read-only/pure `skills_*` operations and `standard/test_dockuri_manifest.py` verifying closed shape, secret-free contents, signature alignment, and live invocation.

## Acceptance criteria

- [x] AC-01: Closed read-only manifest and live conformance tests pass without altering existing validators or adding runtime dependencies.
