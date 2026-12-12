# kube-ssh Refactor

Use this skill when moving, splitting, merging, or deleting behavior. A
refactor preserves every caller-visible guarantee while improving ownership,
dependency direction, or the canonical flow.

## Workflow

1. **Pin the behavior.** Identify the public seam and add or reuse tests that
   fail when the behavior changes. Cover success, rejection, failure, cleanup,
   and concurrency where they apply. Completion: the tests pass before the move
   and exercise the guarantees the refactor must preserve.
2. **Name the owner and the move.** State which module owns the behavior before
   and after, and classify the move as internal or contract-changing. Completion:
   every moved behavior has one destination owner, and the interface delta is
   explicit.
3. **Fix dependency direction first.** Place the seam before moving the body.
   Prefer moving a contract to the lower-level owner, or inject a port from the
   composition root, over adding an adapter-to-policy import. Completion: the
   new imports keep the graph acyclic and point toward the owner.
4. **Create one canonical flow.** Move the implementation, keep one path for
   equivalent triggers, and delete the old branch. Update callers in the same
   change. Completion: searching for the old entry point returns no live caller.
5. **Collapse duplicated facts.** When the move exposes a duplicate default,
   constant, or writable state, leave one authoritative definition and make the
   other site read it. Completion: each fact has one declaration and one
   mutation path.
6. **Update the declarative surface.** Remove or add CRD fields, configuration,
   command flags, generated artifacts, and documentation in the same change.
   Keep the declared input and the derived runtime consistent. Completion: the
   generated artifacts are reproducible and no stale field or flag remains.
7. **Verify the graph and the behavior.** Run the repository checks, the
   focused package tests, and the race tests. Run e2e when a protocol, helper,
   extension, or deployment contract changed. Completion: all checks pass and
   the new tests fail if the old behavior returns.

## Repo recipes

| Refactor | Direction |
| --- | --- |
| Split `pkg/extension` | Keep the wire format and stream helpers in `extension`; move the gateway client, extension server, directory resolver, and gateway guardrails to separate packages so the extension client/server does not import gateway protocol packages. |
| Unify capability names | Choose `apis/ssh/v1.Capability` or a neutral constants package; make `pkg/authz` and `pkg/accesspolicy` read that one representation. |
| Deduplicate extension defaults | Define max outbound streams, start timeout, grace period, and environment allowlist in one owner; gateway configuration and `podssh` read the same values. |
| Remove `accesspolicy` → `sshproxy` | Move External target construction to a target-owned constructor, or inject a target factory from `gateway`; policy keeps no adapter import. |
| Deduplicate helper startup | Extract the pipe, goroutine, stderr buffer, and terminal result from `startHelperSession` and `Executor.Extension` into one helper-process launcher; keep the SPDY client and extension client wrappers thin. |
| Split session behavior | Keep `podssh.serverSession` as the owner; separate request handling, environment merge, extension routing, and channel proxying into focused files with their tests. |

## Checks

- `gofmt -l .`
- `go build ./...`
- `go vet ./...`
- `go test ./...`
- `go test -race ./pkg/podssh ./pkg/extension ./pkg/gateway`
- `make test-e2e FOCUS=...` for protocol or deployment changes
- `go list -deps ./pkg/...` to review new import edges
- `grep` for the removed flag, path, term, or entry point

Use the failure of a focused test as the signal that the refactor changed a
guarantee; repair the owner instead of adding a compatibility branch.

## Output

Produce:

1. The preserved contract and its tests.
2. The old and new owner, and the seam move.
3. The dependency edges added or removed.
4. The duplicated facts collapsed and their single owner.
5. Generated and documented surfaces updated.
6. Checks run and any unavailable check reported.
