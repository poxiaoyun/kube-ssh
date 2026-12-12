# kube-ssh Design

Use this skill when adding a module, changing an interface, or reviewing a
cross-package flow. The goal is a deep module: a small interface that hides a
complete capability, at a seam where callers and tests can exercise it.

## Workflow

1. **Name the outcome and its owner.** State the caller-visible result and the
   one module that guarantees it. Identify the trigger, the authoritative facts
   the module reads, and the effects it owns. Completion: one owner is named for
   every effect, and no second module must coordinate to make the result true.
2. **Trace the canonical flow.** Write the path from trigger to effect, naming
   each module and the guarantee it adds. Merge equivalent triggers before the
   first shared decision. Completion: every step changes a fact or adds a
   guarantee; remove any pass-through hop.
3. **Check dependency direction.** List every import edge the change adds.
   `gateway` may compose protocol adapters and backends; adapters point down to
   their transport and helper seams; policy, wire protocols, and protocol clients do not
   import the composition root. Completion: the new edges keep the graph
   acyclic and point toward lower-level owners.
4. **Build the facts table.** For each state or decision, name its owner, its
   readers, and its mutation path. Check for duplicate defaults, duplicate
   constants, cached mutable state, and two writers. Completion: each row has
   one owner and no second writable representation.
5. **Fix the data direction.** Commands and intent flow to the owner. Results,
   snapshots, and events flow out. Protocol adapters may be bidirectional on the
   wire, but they publish one canonical result into the domain. Completion: no
   callback mutates a caller's state and no module synchronizes two writable
   copies.
6. **Place the declarative boundary.** Declare desired policy in CRDs or
   gateway configuration; derive runtime state in one flow. A default lives in
   one place. Completion: an operator can predict behavior from declared input,
   and the code does not hide a second source of defaults.
7. **Write the interface contract.** Cover inputs, results, invariants,
   ordering, failure modes, lifecycle, concurrency, and caller obligations.
   Name what the caller must not learn. Completion: a caller can use the module
   without reading its implementation, and a test can exercise every guarantee
   through the interface.
8. **Walk acceptance scenarios.** Include success, rejection, failure,
   repeated triggers, concurrent triggers, and cleanup. Identify which existing
   tests can fail if the guarantee breaks. Completion: every scenario has an
   observable result and a test seam.

## Repo checks

| Principle | Question for this repository |
| --- | --- |
| Single responsibility | Does the module own one domain outcome, or does it mix policy, transport, and hosting? |
| Minimal flow | Can a real trigger reach its effect with fewer hops without losing a guarantee? |
| DAG dependencies | Does the new edge point from the composition root toward an owner? |
| Single source of truth | Are capability names, defaults, session environment, and target facts defined once? |
| Unidirectional flow | Does every mutation reach its owner, with reads flowing back as snapshots? |
| Declarative boundary | Is desired state declared in CRD or config, and derived in one runtime path? |

Known hotspots to inspect:

- `pkg/extension` currently mixes the wire protocol, gateway client, extension
  server, directory resolution, and gateway guardrails. Treat a split as a
  dependency-direction decision, not a file move.
- Built-in capability names exist in both `apis/ssh/v1` and `pkg/authz`. Name
  the authoritative representation before adding a capability.
- Gateway defaults and `podssh.ExtensionOptions.withDefaults` both define
  extension limits. Pick one default owner.
- `pkg/accesspolicy` imports `pkg/sshproxy` to construct an External target.
  Prefer a target constructor or an injected port over policy depending on an
  adapter.
- `pkg/podssh/session_handler.go` owns request decoding, environment merge,
  extension routing, and channel proxying. Keep the session as the owner, and
  separate the behaviors when the file obscures their contracts.

## Output

Produce:

1. The owner and interface contract.
2. The canonical flow, with removed hops called out.
3. A dependency table: new edge, direction, reason.
4. A facts table: fact, owner, readers, mutation path.
5. Acceptance scenarios and the test seam.
6. Open decisions, with the smallest compliant alternative.
