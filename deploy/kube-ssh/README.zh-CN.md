# kube-ssh

kube-ssh 为不运行 `sshd` 的 Kubernetes 容器和已经提供完整 SSH 服务的
目标提供统一 SSH 入口。Access 资源负责选择目标，并定义入站凭据和操作策略。

## 对外访问地址

可以通过 `kubeSsh.advertiseAddresses` 显式填写用户能够访问的 `host:port`：

```yaml
kubeSsh:
  advertiseAddresses:
    - ssh.example.com:2222
```

可以配置多个地址。显式地址会发布到 Access 状态，供平台展示 SSH 连接信息。

未显式配置地址且 Service 类型为 `NodePort` 时，Chart 自动根据
`kubeSsh.service.nodePorts.ssh` 发布 `{NodeIP}:<nodePort>`。Installer 将该模板展开为
Cloud 允许发布的 Node Host/IP；Access 状态本身保留模板。

## 多网关

默认网关只处理未指定 `gatewayClassName` 的 Access。需要为不同网络入口部署独立网关时，设置网关类名：

```yaml
kubeSsh:
  gatewayClassName: default-gateway
  advertiseAddresses:
    - ssh-a.example.com:2222
    - ssh-b.example.com:2222
```

Access 中的 `spec.gatewayClassName` 必须与网关类名完全一致。同一类名的网关副本应配置相同的对外访问地址。

## Service

Service 默认为 `NodePort`，端口为 `30022`。可根据集群网络环境选择 `ClusterIP`、`NodePort` 或 `LoadBalancer`。`advertiseAddresses` 应填写用户实际访问的地址，而不是仅在集群内部可用的 Service 地址。

## 高级配置

Chart 只负责 Kubernetes 入口、Host Key 和 Access/SAR 集成。认证方式、会话策略、
Webhook、metrics 路径及上游 SSH 超时沿用程序默认值，需要修改时使用 `kubeSsh.extraArgs`：

```yaml
kubeSsh:
  extraArgs:
    - --authentication-method=publickey
    - --policy-default-idle-timeout=15m
```

网关默认允许 `publickey` 和 `password`。`none` 探测对所有 SSH 用户名返回网关
配置的方法，Access 的凭据类型不会收窄通告列表；只有用户名命中 Access 后才进行
凭据匹配。

升级时，将原 `authentication`、`authorization`、`policy`、`accessPolicy`、`helper`、
`externalSSH` 和 `metrics.path` 中的自定义配置迁移到命令行参数。敏感值通过
`extraEnvVars` 的 `secretKeyRef` 或 `extraEnvVarsSecret` 注入；文件通过
`extraVolumes` / `extraVolumeMounts` 挂载。命令行参数优先于环境变量。
Chart 启用 Access 和 Kubernetes SAR，并关闭 allow-all；这些是部署所需的默认差异。
节点组件的高级参数使用 `kubeSsh.node.extraArgs`。

## SSH 主机密钥

Chart 会自动生成 Ed25519 主机密钥并保存到 Secret，Pod 重启和升级不会改变 SSH 指纹。如需复用统一管理的密钥，可设置 `kubeSsh.hostKey.existingSecret`；Secret 中必须包含 `kubeSsh.hostKey.secretKey` 指定的键。运维也可以通过 `kubeSsh.hostKey.privateKey` 直接传入私钥。优先级依次为 `existingSecret`、`privateKey`、自动生成。设置 `kubeSsh.hostKey.autoGenerate=false` 可禁用主机密钥管理，由网关使用临时密钥。静态 `deploy/install.yaml` 会主动使用该配置，避免向所有用户分发同一私钥。

## Pod SSH Node 数据面

设置 `kubeSsh.managed.transport=cri` 后，Chart 会在每个 Linux 节点部署
`kube-ssh-node`。SSH 大流量从网关通过 TLS 直连目标节点的 `10443`
端口，再由 Node 组件使用 CRI v1 streaming 连接容器；apiserver 仅承载 Pod
查询/监听、Access 策略、Secret 监听和 SubjectAccessReview。Node 组件不可用时
会直接失败，不会回退到 `pods/exec` 或 `pods/portforward`。

Chart 默认只读挂载宿主机 `/run` 目录，Node 进程会依次探测常见的
containerd、CRI-O、K3s、K0s 和 cri-dockerd socket，并使用第一个就绪的
CRI v1 endpoint。可以通过 `kubeSsh.node.runtimeEndpoints` 指定有序的
`unix:///...` 列表覆盖自动探测。网关必须能访问所有节点 HostIP 的 Node
流端口。

`kubeSsh.node.tls.existingSecret` 为空时，Chart 会生成并保留一套发布级
Node 服务端证书。使用已有 PKI 时，将 `existingSecret` 设置为已有 Secret 的名称；
该标准 TLS Secret 必须包含 `ca.crt`、`tls.crt`、`tls.key`，证书 SAN 必须覆盖
配置的 Node server name。`kubeSsh.node.tls.mountPath` 指定这些文件的挂载目录；
Gateway 只挂载 `ca.crt`，并从 `<mountPath>/ca.crt` 读取。Node 进程会动态加载挂载文件中的
服务端证书，轮换后新连接无需重启 DaemonSet 即可使用新凭据。

Chart 默认使用 `kubernetes` 认证模式：为网关签发 audience 为
`kube-ssh-node` 的 projected token，并授予 Node 读取集群 JWKS 的权限。
设置 `kubeSsh.node.auth.mode=signed` 和
`kubeSsh.node.auth.signed.existingSecret` 可切换到 Ed25519 请求签名；
Secret 中的 `private.pem` 挂给 Gateway，`public.pem` 挂给 Node。
额外的 Gateway 参数通过 `kubeSsh.extraArgs` 配置，Node 参数通过
`kubeSsh.node.extraArgs` 配置。Policy 默认值来自二进制；需要覆盖时把
`--policy-*` 参数写进 `kubeSsh.extraArgs`。

## SSH Proxy

`spec.type: External` 的 Access 会把完整 SSH 协议代理到已有 sshd。
上游可以位于 Pod、集群内其他位置或任何可达主机，所在位置不改变代理语义。
每个 endpoint 直接配置 `address`、`port`、上游 `username`、网关显式配置的凭据和
固定的主机公钥。集群内 Service 也直接把 DNS 名写入 `address`，没有单独的 Service 字段；
入站用户的密码或密钥不会作为上游凭据，也不会在网关凭据缺失时回退使用。
connector 只接受普通 DNS 名称或 IP，并把连接绑定到选中的 endpoint；部署级出站
可达性限制由集群 NetworkPolicy 负责。
