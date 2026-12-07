# X11 转发设计

## 目标与授权

| 目标 | Capability | Display 和 Xauthority 的所有者 |
| --- | --- | --- |
| Pod SSH | `x11_forward` | 目标容器内的 `kube-ssh-helper` |
| External Access | `ssh_extension` | 上游 sshd |

Pod SSH 在建立 display 前授权每个 `x11-req`。`x11_forward` 默认关闭，显式允许该 capability 或配置 `allow: ["*"]` 可启用。Kubernetes SAR 使用目标容器对应的 `pods/exec` 权限。授权属性使用结构化目标资源、`<target>/x11` 路径和 `screen`、`single_connection` 两项请求元数据。

External Access 使用 SSH 扩展代理转发 `x11-req` 和上游发起的 `x11` channel，要求策略允许 `ssh_extension`。该 capability 同时开放其他 SSH 扩展。上游 OpenSSH 需要 `X11Forwarding yes` 和 `xauth`，并负责上游 session 的 display 和 cookie 生命周期。

## Pod display 的建立

Pod SSH 在执行 shell 或命令前处理 `x11-req`，同一 session 可以建立一个 forward。认证协议名要求为 1 到 64 字节的可打印 ASCII。Cookie 使用 RFC 4254 §6.3.1 定义的十六进制编码，解码后的长度为 1 到 4096 字节。Screen 为 uint32，作为 display 后缀。

授权通过后，backend 为目标容器启动 helper session。helper 在 Pod 网络 namespace 中顺序寻找 `127.0.0.1:6010–6063` 的可用端口，display number 为端口减去 6000。使用 TCP loopback 可避开目标容器对 X11 Unix socket 目录和既有 socket 的依赖。listener 和 Xauthority 就绪后，网关才确认请求成功。请求被拒绝或 display 建立失败时，session 仍可执行 shell 或命令。

Xauthority 位于目标容器的私有临时目录。目录权限为 0700，文件权限为 0600。文件包含 `FamilyWild`、以容器 hostname 为地址的 `FamilyLocal`，以及以 `127.0.0.1` 为地址的 `FamilyInternet` 条目。每条使用大端序、display number、原始认证协议名和解码后的 cookie。`pkg/x11` 直接编码文件，目标容器可以使用现有 SSH helper 和 X11 应用依赖运行，无需额外安装 `xauth`。

获准的 session 在环境变量过滤之后为 shell 或 exec 写入 `DISPLAY=127.0.0.1:<display>.<screen>` 和 helper 返回的 `XAUTHORITY` 路径，覆盖客户端提交的同名变量。SFTP 和 SCP 使用各自的执行入口。

## 数据路径与生命周期

```text
Pod X11 应用 ↔ loopback listener ↔ helper SPDY stream ↔ Gateway SSH x11 channel ↔ SSH 客户端 ↔ 用户 X server
```

每条连接由 Pod 内应用发起。网关将来源地址和端口编码到服务端发起的 `x11` channel 中，授权沿用建立 display 时的结果。Pod SSH 拒绝客户端发起的 `x11` channel。数据两向按各自顺序传输，并保留半关闭语义。客户端拒绝某条 channel 时，对应的应用连接关闭。

每个 forward 最多同时处理 64 条连接，超出的新连接会被关闭。在 `single_connection` 模式中，第一次接受 TCP 连接后停止 listener。远端 `Forward.Accept` 交付该连接，之后返回 `x11.ErrStopped`。

| 事件 | Listener 和 Xauthority | 已建立的流 |
| --- | --- | --- |
| Session 结束 | `StopAccepting` 关闭 listener 并删除临时文件 | 继续传输 |
| SSH connection 结束 | `Close` 释放 forward 及其 helper session | 全部关闭 |
| Helper 异常退出 | listener 随进程结束，临时文件可能留在容器内 | helper 连接结束时释放 |

`StopAccepting` 和 `Close` 可重复调用，并可解除等待中 `Accept` 的阻塞。网关以 SSH connection 持有活动 forward，等 listener 停止且所有已建立的流结束后，完成该 `x11` operation 的审计。

## Cookie 与容器边界

认证策略由 SSH 客户端和用户的 X server 决定。OpenSSH 的 spoofing 机制会把 fake cookie 交给远端，在收到 X11 setup 时校验并替换为本地保存的 real 或 untrusted cookie。网关和 helper 按字节转发 setup，Xauthority 使用请求给出的 cookie。客户端直接发送 real cookie 时，目标容器会取得该凭据。

同一 Pod 的容器共享 loopback 网络。Xauthority 的可读范围由目标容器的文件系统、用户和临时目录权限决定。共享临时目录卷可能扩大 cookie 的可读范围。`hostNetwork` Pod 的 listener 位于节点网络 namespace，其 loopback 可被同节点的其他进程访问。

审计记录 `x11_forward` operation 的常规结果及 `display`、`screen` 和 `single_connection`。凭据和 X11 payload 不进入审计或指标。流指标使用 `kind="x11"` 记录连接生命周期与双向字节数。

## 模块所有权

| 模块 | 责任 |
| --- | --- |
| `pkg/gateway`、`pkg/authz` | Capability 映射、授权、审计和指标 |
| `pkg/podssh` | Pod SSH 请求与 channel，session 环境，以及 listener 与 active stream 的两段生命周期 |
| `pkg/podssh/backend` | 在目标容器取得 helper session，并通过 `X11Forward` 提供 display、接受连接和清理 |
| `pkg/podssh/backend/helper` | 容器侧 helper 运行时和共享 SPDY 连接，注册 X11 适配 |
| `pkg/x11` | 请求校验、display 分配、TCP listener、Xauthority 和 `Forward` 契约 |
| `pkg/x11/spdy` | `x11.listen`、`x11.stop`、`x11.connection`，来源元数据映射与已交付流的回收 |
| `pkg/spdyrpc` | 为 X11、TCP 和 agent 转发提供建流、中继和待交付队列 |
| `pkg/sshproxy` | External SSH 扩展透传 |

`pkg/x11` 的核心接口只依赖标准库。backend 通过 `Transport.ExecHelper` 使用 API Server 或 CRI 传输，display 建立和数据转发在同一条 helper 路径收敛。
