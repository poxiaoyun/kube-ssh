# target

`target.Target` is the resolved destination of one SSH connection. Resolvers
populate its `Kind`, its `Options`, the `Access` that produced it, and the typed
binding for that kind: `Pod` for a bound Pod instance and `External` for an
Access endpoint. `String` returns the canonical target path used by
authorization, audit, and logs.

`Target` is not a wire type and has no serialization tags. Bindings carry
trusted resolver-to-adapter facts; resolver-owned selection state follows the
resolver context and is not stored in this value.

Every target comes from an Access. `ResolveInput.SSHUser` is the SSH username
interpreted as an Access locator (`namespace.access`, refined with `~pod` or
`.container`); `ResolveInput.UserName` is the authenticated identity. The
gateway locates the Access before verifying any credential, so a username that
names no Access cannot authenticate. Authentication produces identity only and
never selects a target.
