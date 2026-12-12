# Access policy design

The module is the policy projection owner for the `Access` resource. It owns
credential matching, candidate target selection, connection affinity and
least-connection accounting, per-Access authorization, and Valid/Ready status
projection. Each adapter implements the corresponding `authn`, `target`, or
`authz` seam without moving those shared domain interfaces into this package.

A selected target is tied to the resolver context for connection-lifetime
accounting. Pod targets are bound to the selected live Pod identity exactly
once and carry the Access that produced them. Target values do not own
selection-release callbacks.

The resolver is the only target source. The gateway locates the Access from the
SSH username before any credential is verified; an SSH username that names no
Access is a generic authentication failure. Access credentials are optional:
when an Access declares none, static, webhook, or anonymous identities can still
target it under the gateway defaults and the Access container constraints.

The module does not implement SSH protocol state or Pod SSH transport behavior.
