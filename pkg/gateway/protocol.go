package gateway

import (
	"fmt"
	"strconv"

	"github.com/anmitsu/go-shlex"
	"xiaoshiai.cn/kube-ssh/pkg/authz"
	"xiaoshiai.cn/kube-ssh/pkg/metrics"
	"xiaoshiai.cn/kube-ssh/pkg/podssh"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
	"xiaoshiai.cn/kube-ssh/pkg/sshproxy"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

func (s *gateway) selectConnectionProtocol(ctx *connectionState, tgt *target.Target, policy effectiveSessionPolicy) (sshprotocol.ConnectionProtocol, error) {
	switch tgt.Kind {
	case target.KindPod:
		if s.podBackend == nil {
			return nil, fmt.Errorf("pod SSH backend is not configured")
		}
		return podssh.NewProtocol(
			ctx,
			tgt,
			s.podBackend,
			s.connectionBeginOperation(ctx),
			s.metrics,
			policy.DefaultShell,
			policy.envAllowed,
			podssh.ExtensionOptions{
				ExtensionRoots:      s.opts.Extension.ExtensionRoots,
				EnvOverrides:        s.opts.Extension.EnvOverrides,
				MaxOutboundStreams:  s.opts.Extension.MaxOutboundStreams,
				ListenerStopTimeout: s.opts.Extension.ListenerStopTimeout,
				GracePeriod:         s.opts.Extension.GracePeriod,
			},
		), nil
	case target.KindNode:
		if s.nodeBackend == nil {
			return nil, fmt.Errorf("node SSH backend is not configured")
		}
		return podssh.NewProtocol(
			ctx,
			tgt,
			s.nodeBackend,
			s.connectionBeginOperation(ctx),
			s.metrics,
			policy.DefaultShell,
			policy.envAllowed,
			podssh.ExtensionOptions{
				Disabled:            true,
				MaxOutboundStreams:  s.opts.Extension.MaxOutboundStreams,
				ListenerStopTimeout: s.opts.Extension.ListenerStopTimeout,
				GracePeriod:         s.opts.Extension.GracePeriod,
			},
		), nil
	case target.KindExternalSSH:
		if s.sshProxy == nil {
			return nil, fmt.Errorf("upstream SSH connector is not configured")
		}
		return sshproxy.NewProtocol(
			ctx,
			tgt,
			s.sshProxy,
			s.connectionBeginOperation(ctx),
			policy.envAllowed,
		), nil
	default:
		return nil, fmt.Errorf("target kind %q has no SSH protocol implementation", tgt.Kind)
	}
}

// connectionBeginOperation authorizes each operation of one connection. A denied
// operation returns the denial reason and a finish callback that records it.
func (s *gateway) connectionBeginOperation(ctx *connectionState) sshprotocol.BeginOperationFunc {
	return func(operation sshprotocol.Operation) (sshprotocol.FinishOperation, error) {
		return s.beginConnectionOperation(ctx, operation)
	}
}

func (s *gateway) beginConnectionOperation(ctx *connectionState, operation sshprotocol.Operation) (sshprotocol.FinishOperation, error) {
	sc := newOperationContext(ctx)
	spec := connectionOperationSpec(sc, operation)
	finish := s.startOperation(sc, spec)
	reason, allowed := s.authorizeOperation(sc, spec)
	complete := func(exitCode int, err error) {
		if !allowed {
			// Pod and Node shell, exec, SCP, and SFTP report denial as SSH exit status 1.
			if spec.reportsExitStatus && (sc.target.Kind == target.KindPod || sc.target.Kind == target.KindNode) {
				sc.audit.Fields["exit_code"] = "1"
			}
			finish(metrics.ResultDenied)
			return
		}
		if spec.reportsExitStatus {
			sc.audit.Fields["exit_code"] = strconv.Itoa(exitCode)
		}
		if err != nil {
			sc.audit.Fields["error"] = err.Error()
		}
		finish(metrics.Result(exitCode, err))
	}
	if !allowed {
		return complete, fmt.Errorf("operation denied: %s", reason)
	}
	return complete, nil
}

func connectionOperationSpec(sc *operationContext, operation sshprotocol.Operation) operationSpec {
	switch {
	case operation.ChannelType == sshprotocol.ChannelDirectTCPIP:
		return localForwardOperationSpec(sc, operation)
	case operation.RequestType == sshprotocol.RequestTCPIPForward:
		return connectionRemoteForwardOperationSpec(sc, operation)
	case operation.RequestType == sshprotocol.RequestAgentForward:
		return connectionAgentForwardOperationSpec(sc)
	case operation.RequestType == sshprotocol.RequestX11:
		return connectionX11ForwardOperationSpec(sc)
	case operation.ChannelType == sshprotocol.ChannelSession && (operation.RequestType == sshprotocol.RequestShell || operation.RequestType == sshprotocol.RequestExec):
		argv, _ := shlex.Split(operation.Command, true)
		return connectionSessionOperationSpec(*sc.target, operation.RequestType, argv, operation.Command)
	case operation.ChannelType == sshprotocol.ChannelSession && operation.RequestType == sshprotocol.RequestSubsystem && operation.Subsystem == sshprotocol.SubsystemSFTP:
		return connectionSFTPOperationSpec(*sc.target)
	default:
		return connectionExtensionOperationSpec(sc, operation)
	}
}

func localForwardOperationSpec(sc *operationContext, operation sshprotocol.Operation) operationSpec {
	destinationPort := strconv.FormatUint(uint64(operation.DestinationPort), 10)
	originPort := strconv.FormatUint(uint64(operation.OriginPort), 10)
	return operationSpec{
		name:       "portforward",
		capability: authz.CapabilityLocalForward,
		attrs: authz.Attributes{
			Action: string(authz.CapabilityLocalForward),
			Resources: append(targetResources(*sc.target),
				authz.AttributeResource{Resource: "hosts", Name: operation.DestinationHost},
				authz.AttributeResource{Resource: "ports", Name: destinationPort},
			),
			Path: sc.target.String() + "/hosts/" + operation.DestinationHost + "/ports/" + destinationPort,
			Extra: map[string][]string{
				"destination_host": {operation.DestinationHost},
				"destination_port": {destinationPort},
				"origin_host":      {operation.OriginHost},
				"origin_port":      {originPort},
			},
		},
		auditFields: map[string]string{
			"destination_host": operation.DestinationHost,
			"destination_port": destinationPort,
			"origin_host":      operation.OriginHost,
			"origin_port":      originPort,
		},
	}
}

func connectionRemoteForwardOperationSpec(sc *operationContext, operation sshprotocol.Operation) operationSpec {
	port := strconv.FormatUint(uint64(operation.BindPort), 10)
	return operationSpec{
		name:       "remote_forward",
		capability: authz.CapabilityRemoteForward,
		attrs: authz.Attributes{
			Action: string(authz.CapabilityRemoteForward),
			Resources: append(targetResources(*sc.target),
				authz.AttributeResource{Resource: "bind_hosts", Name: operation.BindHost},
				authz.AttributeResource{Resource: "bind_ports", Name: port},
			),
			Path: sc.target.String() + "/remote-forwards/" + operation.BindHost + "/" + port,
			Extra: map[string][]string{
				"bind_host": {operation.BindHost},
				"bind_port": {port},
			},
		},
		auditFields: map[string]string{"bind_host": operation.BindHost, "bind_port": port},
	}
}

func connectionAgentForwardOperationSpec(sc *operationContext) operationSpec {
	return targetOperationSpec(*sc.target, "agent_forward", authz.CapabilityAgentForward, sc.target.String()+"/agent-forward", nil, nil)
}

func connectionX11ForwardOperationSpec(sc *operationContext) operationSpec {
	return targetOperationSpec(*sc.target, "x11_forward", authz.CapabilityX11Forward, sc.target.String()+"/x11-forward", nil, nil)
}

func connectionSessionOperationSpec(tgt target.Target, requestType string, argv []string, command string) operationSpec {
	capability := authz.CapabilityExec
	switch requestType {
	case sshprotocol.RequestShell:
		capability = authz.CapabilityShell
	case sshprotocol.RequestExec:
		if sshprotocol.IsSCPCommand(argv) {
			capability = authz.CapabilitySCP
		}
	}
	name := "session"
	if capability == authz.CapabilitySCP {
		name = "scp"
	}
	extra := map[string][]string{}
	if command != "" {
		extra["command"] = []string{command}
	}
	return targetOperationSpec(tgt, name, capability, tgt.String(), extra, map[string]string{"command": command})
}

func connectionSFTPOperationSpec(tgt target.Target) operationSpec {
	return targetOperationSpec(tgt, "sftp", authz.CapabilitySFTP, tgt.String(), nil, nil)
}

// targetOperationSpec describes an operation whose resources are the target
// itself. Operations that run a process report its exit status.
func targetOperationSpec(tgt target.Target, name string, capability authz.Capability, path string, extra map[string][]string, auditFields map[string]string) operationSpec {
	return operationSpec{
		name:        name,
		capability:  capability,
		attrs:       authz.Attributes{Action: string(capability), Resources: targetResources(tgt), Path: path, Extra: extra},
		auditFields: auditFields,
		reportsExitStatus: capability == authz.CapabilityShell || capability == authz.CapabilityExec ||
			capability == authz.CapabilitySCP || capability == authz.CapabilitySFTP,
	}
}

func targetResources(tgt target.Target) []authz.AttributeResource {
	resources := []authz.AttributeResource{{Resource: "targets", Name: tgt.Kind}}
	for _, option := range tgt.Options {
		resources = append(resources, authz.AttributeResource{Resource: option.Key, Name: option.Value})
	}
	if tgt.Access != nil && tgt.Access.Name != "" {
		found := false
		for _, resource := range resources {
			if resource.Resource == "accesses" {
				found = true
				break
			}
		}
		if !found {
			resources = append(resources, authz.AttributeResource{Resource: "accesses", Name: tgt.Access.Name})
		}
	}
	return resources
}

func connectionExtensionOperationSpec(sc *operationContext, operation sshprotocol.Operation) operationSpec {
	extra := map[string][]string{}
	auditFields := map[string]string{}
	add := func(key, value string) {
		if value == "" {
			return
		}
		extra[key] = []string{value}
		auditFields[key] = value
	}
	add("channel_type", operation.ChannelType)
	add("request_type", operation.RequestType)
	add("subsystem", operation.Subsystem)
	spec := targetOperationSpec(*sc.target, "ssh_extension", authz.CapabilitySSHExtension, extensionOperationPath(sc.target.String(), operation), extra, auditFields)
	spec.reportsExitStatus = operation.RequestType == sshprotocol.RequestSubsystem
	return spec
}

func extensionOperationPath(targetPath string, operation sshprotocol.Operation) string {
	switch {
	case operation.ChannelType != "" && operation.RequestType != "":
		path := targetPath + "/channels/" + operation.ChannelType + "/requests/" + operation.RequestType
		if operation.Subsystem != "" {
			path += "/subsystems/" + operation.Subsystem
		}
		return path
	case operation.ChannelType != "":
		return targetPath + "/channels/" + operation.ChannelType
	case operation.RequestType != "":
		return targetPath + "/requests/" + operation.RequestType
	default:
		return targetPath
	}
}
