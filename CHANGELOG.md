# Changelog

## [1.2.0] - 2026-12-14

### Added

- Add container extensions for Pod SSH. `kube-ssh-helper exec-extension` hosts
  executables from the extension roots and routes non-built-in session
  requests, subsystems, and channels to operation-scoped execs.
- Share bounded stream prefixes and half-close adapters with external entries
  through the standalone `extension-protocol` module.
- Let external entries choose `stdio` or `yamux` with a `Hello`/`Mode`
  handshake before any operation setup. Channels, requests, and subsystems can
  use either mode; only `yamux` supports reverse channels.

### Changed

- Execute SFTP, SCP, and non-loopback dialing directly over stdio. Reverse
  forwarding uses one yamux session per operation. Local dial failures are
  returned before SSH channel confirmation.
- Bump the helper protocol to `v4alpha1`. External extension executables must
  implement the new `Hello`/`Mode` handshake and the updated stream formats
  when upgrading the gateway and helper.
- Route Pod X11 forwarding through a container `requests/x11-req` extension and
  the `ssh_extension` capability. External Access continues to pass X11 through
  `ssh_extension`.
- Replace mutual TLS node authentication with selectable `kubernetes`,
  `oidc`, and `signed` modes. The `kubernetes` mode validates the gateway's
  projected ServiceAccount token with the in-cluster JWKS endpoint.
- Rename gateway node transport flags: `--cri-port`, `--cri-server-name`,
  `--cri-ca-file` become `--node-port`, `--node-server-name`,
  `--node-ca-file`.
- The Helm chart always configures the `kubernetes` authentication mode.
  Node TLS remains server-only; the gateway mounts only the node CA.
- Move policy, authentication, authorization, Access policy, helper, and SSH
  proxy timeout defaults into the gateway binary. The chart only renders
  deployment-specific settings.
- Make Access the only target source and always enable it. The gateway locates
  the Access named by the SSH username before verifying a credential; a
  username that names no Access fails as a generic authentication error.
- Make Access `spec.credentials` optional. Static, webhook, and anonymous
  identities can use an Access without local credentials under the gateway
  default capabilities and the Access container constraints.
- Always advertise the gateway-wide authentication methods from the `none`
  probe. Access credential types no longer narrow the advertised list.
- Reject duplicate credential usernames on the authentication path so the
  Access credential selected for authorization is unambiguous.

### Removed

- Helper `serve`, `dial`, `sftp`, and `scp` subcommands, the SPDY helper
  client and server, and `pkg/spdyrpc`.
- `x11_forward`, the built-in `pkg/x11` display implementation, and the
  `kube-ssh-helper` X11 capability. Pod extension authorization now maps to
  `pods/exec` (create) through `ssh_extension`.
- Mutual TLS client authentication and its flags: `--cri-cert-file`,
  `--cri-key-file`, `--tls-ca-file`, and `--tls-client-name`.
- `kubeSsh.node.expectedClientName` and the shared node/gateway certificate
  layout.
- Chart values for policy, authentication, authorization, Access policy,
  helper, external SSH timeout, metrics path, and node management port.
- `--access-policy-enabled` and `ACCESS_POLICY_ENABLED`; the gateway always
  watches Access.
- The bare-Pod binding resolver and `target.Chain`; every resolved target now
  comes from an Access.

## [1.1.0] - 2026-09-08

### Added

- Full SSH proxy support for External Access targets, including endpoint
  selection, authorization, and audit.
- Explicit upstream credentials with multiple private keys or passwords,
  inline values or Secret references, and pinned SSH host keys.

### Changed

- Separate gateway connection handling, Pod SSH execution through apiserver or
  node-local CRI, and upstream SSH proxying into independently owned packages.
- Exclude `ssh_extension` from the default capability list; enable it explicitly
  when upstream protocol extensions are required.
- Modernize Go code, generated clients, and sequential benchmarks.

### Fixed

- Default `insecureSkipVerification` to `false` in the Access schema so omitted
  values can be validated with pinned host keys.
- Correct the Access informer resource identifier and use context-aware
  list/watch callbacks.

### Upgrading from 1.0.0

This release includes configuration and Go API changes that are not
backward-compatible with 1.0.0. Review existing settings before upgrading.

| Previous setting | Replacement |
| --- | --- |
| `--backend-mode=kubernetes` | `--managed-transport=apiserver` |
| `--backend-mode=node` | `--managed-transport=cri` |
| `--node-port`, `--node-server-name`, `--node-ca-file`, `--node-cert-file`, `--node-key-file` | Corresponding `--cri-*` flags |
| `kubeSsh.backend.mode` | `kubeSsh.managed.transport`: `kubernetes` becomes `apiserver`, `node` becomes `cri` |
| `kubeSsh.backend.node` | `kubeSsh.managed.cri` |
| `kubeSsh.node.enabled` | Remove this setting; selecting the CRI transport enables the node DaemonSet |

External Access endpoints require a stable `name`, an upstream `username`, and
explicit upstream authentication. Replace singular `privateKey/privateKeyFrom`
fields with `privateKeys/privateKeysFrom` lists. Endpoint `labels` and `params`
have been removed. Configure pinned host public keys unless explicitly opting
into `insecureSkipVerification`. See the [External Access example](examples/access-external.yaml).

Review existing Access resources and update the
[Access CRD](deploy/kube-ssh/crds/ssh.xiaoshiai.cn_accesses.yaml) as part of the
upgrade. Helm does not upgrade existing CRDs from the chart's `crds/` directory;
see [Helm CRD guidance](https://helm.sh/docs/chart_best_practices/custom_resource_definitions/).

Go consumers must update renamed packages and changed interfaces, including
`pkg/server` to `pkg/gateway` and the Pod SSH backend packages.

[1.2.0]: https://github.com/poxiaoyun/kube-ssh/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/poxiaoyun/kube-ssh/compare/v1.0.0...v1.1.0
