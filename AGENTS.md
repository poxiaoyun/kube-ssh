# kube-ssh Development Entry

- Load the workspace guidance from the adjacent `../AGENTS.md` and
  `../AGENTS/AGENTS.md` first.
- Before changing SSH protocol handling, the Pod backend, container extension
  wiring, authentication, authorization, audit, or deployment, read
  [DESIGN.md](DESIGN.md) and [EXTENSION_DESIGN.md](EXTENSION_DESIGN.md).
  The extension wire contract is
  [extension-protocol/PROTOCOL.md](extension-protocol/PROTOCOL.md).
- Before designing a module, an interface, or a cross-package flow, read
  [skills/design/SKILL.md](skills/design/SKILL.md).
- Before moving, splitting, or deleting code, configuration, schema, or
  documentation, read [skills/refactor/SKILL.md](skills/refactor/SKILL.md).
- Run the checks in [DEVELOPMENT.md](DEVELOPMENT.md); protocol changes also
  need the integration suite, and deployment changes also need the e2e suite.

## Architecture invariants

- `gateway` is the composition root. `podssh` and `sshproxy` are connection
  protocol adapters. `backend` (apiserver, cri, nodehost, helper) is below them,
  and `node` is the standalone `kube-ssh-node` daemon package. The extension
  wire protocol and extension client/server stay independent of gateway
  packages.
- Each fact has one owner and one mutation path. Read it through that owner;
  do not maintain a second writable copy.
- Commands and mutation intent flow toward the owner. Results, snapshots, and
  effects flow outward. Do not add paired writers or write-back callbacks.
- CRDs and gateway configuration declare desired state. Runtime code derives
  behavior and applies one canonical flow.
- Use **extension** for container extensions, **extension root** for a
  configured directory, **extension entry** for `(kind, name)`, and
  **extension process** for the hosted process. The word **plugin** belongs to
  Kubernetes device plugins and third-party systems.
