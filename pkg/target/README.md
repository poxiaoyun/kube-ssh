# target

`target.Target` is the resolved destination of one SSH connection. Resolvers
populate its `Kind`, its `Options`, its owning `Access` (when applicable), and
the typed binding for that kind: `Pod` for a bound Pod instance, `Node` for a
bound Kubernetes Node, and `External` for an Access endpoint. `String` returns
the canonical target path used by authorization, audit, and logs.

`Target` is not a wire type and has no serialization tags. Bindings carry
trusted resolver-to-adapter facts; resolver-owned selection state follows the
resolver context and is not stored in this value.

## SSH username locator specification

`ResolveInput.SSHUser` is the raw SSH username. kube-ssh treats it strictly as
a target locator—never as caller identity and never as a Linux login name.
Authentication produces caller identity independently and never selects a
target.

### Design constraints

- **SSH and shell compatibility**: locators must work unquoted in `ssh`, `scp`,
  `sftp`, `.ssh/config`, and `ssh://` URIs. Characters with special meaning in
  SSH or URI syntax (`/`, `:`, `@`) and shell metacharacters are excluded.
- **Disjoint from Kubernetes names**: Kubernetes namespace and container names
  use `[a-z0-9-]`; Access, Pod, and Node names use `[a-z0-9.-]` (dots are
  common in Node names such as `cn-hangzhou.192.168.1.10` or
  `ip-10-0-1-23.ec2.internal`). Separator characters for top-level kinds and
  instance selection are chosen outside `[a-z0-9.-]`.
- **Single meaning per separator**:
  - `+` separates a top-level target kind prefix from its target value
    (`<kind>+<target>`).
  - `~` selects a concrete instance under a policy object (`<access>~<pod>`
    or `node+<nodeAccess>~<nodeName>`).
  - `.` separates `<namespace>` from `<access>` and optionally appends
    `.<container>` in `Access` locators.

### Grammar

```text
locator        = node-locator / access-locator

node-locator   = "node+" [ node-access "~" ] node-name
node-access    = 1*VCHAR                     ; cluster-scoped NodeAccess name (no "~")
node-name      = 1*VCHAR                     ; exact Kubernetes Node name (dots allowed, no "~")

access-locator = namespace "." access-part [ "~" pod-part ]
access-part    = access-name [ "." container-name ]
pod-part       = pod-name [ "." container-name ]
```

Top-level dispatch checks for a `+` kind prefix before applying the namespaced
`Access` grammar:

1. **Node locator (`node+<nodeName>` or `node+<nodeAccess>~<nodeName>`)**:
   - Recognized when the username starts with `node+`.
   - Without `~` (`node+<nodeName>`): direct Node target governed by
     gateway-level identity and RBAC (`nodes/ssh`) or an authorization webhook.
   - With `~` (`node+<nodeAccess>~<nodeName>`): Node target governed by the
     named cluster-scoped `NodeAccess` policy (node allowlist, local
     credentials, capabilities, and session policy).
   - Dots in `<nodeName>` are preserved verbatim; there is no container split.
   - A namespace literally named `node` (`node.team.access`) has no `+` prefix
     and remains an `Access` locator.
2. **Access locator (`<namespace>.<access>[~<pod>][.<container>]`)**:
   - Default shorthand for `Access`-backed targets (`Pod` and `External`).
   - When `access-part` or `pod-part` contains dots, resolution prefers the
     longest exact `Access` or `Pod` name before interpreting the final
     `.segment` as a container name.

### Validation and failure semantics

- Empty usernames, bare names without `+` or `.` (e.g. `node`, `root`), empty
  kind suffixes (`node+`), unknown `<kind>+` prefixes, leading/trailing or
  consecutive dots in `Access` locators, and multiple `~` separators are
  invalid.
- Invalid locators, disabled target kinds (such as `node+` when Node SSH is
  disabled), and non-existent targets fail during authentication with the same
  generic authentication rejection so the gateway does not expose a
  pre-authentication oracle.

### Examples

| SSH username | Parsed form | Meaning |
| --- | --- | --- |
| `node+worker-1` | `node-locator` (direct) | Exact Kubernetes Node `worker-1` via gateway auth + RBAC/webhook |
| `node+gpu-ops~worker-1` | `node-locator` (`NodeAccess`) | Node `worker-1` governed by cluster-scoped `NodeAccess` `gpu-ops` |
| `node+gpu-ops~cn-hangzhou.192.168.1.10` | `node-locator` (`NodeAccess`) | Dotted Node name governed by `NodeAccess` `gpu-ops` |
| `node+cn-hangzhou.192.168.1.10` | `node-locator` (direct) | Exact Kubernetes Node with dots in its name |
| `node+10.0.0.11` | `node-locator` (direct) | Exact IP-named Kubernetes Node |
| `default.notebook` | `access-locator` | Access `default/notebook`, resolver selects target |
| `default.notebook.app` | `access-locator` | Access `default/notebook.app`, or `default/notebook` container `app` |
| `default.notebook~notebook-0` | `access-locator` | Access `default/notebook`, explicit Pod `notebook-0` |
| `default.notebook~notebook-0.app` | `access-locator` | Access `default/notebook`, Pod `notebook-0`, container `app` |
| `node.team.access` | `access-locator` | Namespace `node`, Access `team.access` (does not collide with `node+`) |
| `node` / `node+` / `root` | invalid | Rejected generically |
