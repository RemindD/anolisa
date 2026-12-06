# AgentSecCore 与 AgentSight 的 Kubernetes 容器 cgroup 身份实施计划

基线为 ANOLISA `17857f5e9d07`。本期由 SecCore 在 `shareProcessNamespace: false` 的 Pod 中识别指定的业务容器，取得其 cgroup，并将当前文件策略绑定到该实例。只有受信部署配置显式选择 `kubernetes_container_cgroup` 时才启动此流程。SecCore 已在上海 ACS Lifsea 5.10 验证容器发现、Binding 和策略更新恢复。执行端使用 AgentSight 协议替身。两个实测实例的 BPF-LSM 文件探针均未收到回调，详见 §6.4。

**本期通过条件**

1. 在支持的运行时和容量内，目标实例和策略意图稳定、依赖恢复后，SecCore 最终为该实例下发当前策略。允许在容器首次启动和重建后短暂待绑定，窗口内的文件操作可能放行。
2. 只绑定指定容器的当前实例。身份不明时保留待发现状态，禁止猜测 ID、选取同 Pod 的其他容器或扩大到整个 Pod。
3. Policy 创建成功以策略已持久化并可按 ID、revision 查询为准。对外判定保护已生效，以**当前实例、当前期望策略版本**对应的 Binding 的 `status.phase == READY` 为准。

## 1. 用两种身份回答两个问题

| 对象 | 建议保存的身份 | 生效范围和寿命 |
| --- | --- | --- |
| Scope 选择器 | `kind=kubernetes_container_cgroup`、`podUid`、`containerName` | 表达“保护这个 Pod 中名为 agent 的容器”。业务容器重建时沿用；新 Pod UID 是新目标。namespace 和 Pod 名供 API 定位，返回 UID 必须匹配。 |
| Binding 的具体实例 | 同一个 `kind` 与逻辑目标，加完整 `containerId`、执行内核的启动身份、cgroup 层级与 `cgroupId` | 表达这次实际安装到哪里。容器换代或内核重启须重新解析。v2 记录统一层级，v1 记录双方共同使用的控制器（本次为 memory）。 |

例如，受信引导为文件策略提供以下目标：

```json
{
  "kind": "kubernetes_container_cgroup",
  "podUid": "343bd98a-16aa-4103-8d11-5c57025f8727",
  "containerName": "agent"
}
```

沿用 `ScopeSelector` 的 `kind` 分派。现有 `pid`、`process` 继续发现进程；现有 `cgroup_id` 表示调用者提供的数值，保持当前 PAP 对该分配的拒绝行为。即使处于 Pod、存在 ServiceAccount token、环境中有 Pod UID，以上类型也不触发 Kubernetes API。未知类型、缺少受信配置、跨 Pod UID、实例类型与 Scope 不符均返回明确错误。容器名、路径和 cgroup ID 均不能作为业务容器自行申报的授权证据。[现有选择器](../../v2/crates/asc-policy-types/src/scope.rs) · [现有 Binding 身份](../../v2/crates/asc-policy-types/src/binding.rs)

PAP 持久关联受信的部署目标和稳定的文件 Policy ID，使后续同一 Policy 的授权更新可以重新派生 Scope。沿用现有自动分组的稳定 ID 机制，给新类型使用独立的键编码；既有进程分组的输入字节与 Scope ID 保持兼容。对于带进程或 UID 限制的现有策略，须保留其选择条件；将其扩大到整个容器需要显式授权。[自动分组与 ID 派生](../../v2/crates/asc-pap/src/automatic.rs)

## 2. 从入口到内核

1. **引导与策略。** 编排层将部署模式、目标容器名和本 Pod 元数据注入受信的 `osharness`。SecCore daemon 在恢复 Scope worker 前读取随镜像发布的策略，经 PAP 在同一事务中幂等创建 Policy 与 Scope。保留可持久识别的引导记录，使防护容器重启时不会新建重复策略、覆盖用户修改或复活已授权撤销的策略。PAP 只为明确关联此目标的 ActPlane 文件策略派生新类型的 Scope。普通进程策略继续按原主体选择；现有 Cedar 语句选择与授权边界仍然生效。Gateway、Sandbox 与凭据策略不继承整容器授权。[公开方法](../../v2/crates/asc-daemon-protocol/src/method.rs) · [现有自动 Scope 派生](../../v2/crates/asc-pap/src/automatic.rs)
2. **监听容器实例。** Scope worker 启动或恢复时，用已有 HTTPS 客户端 GET 本 namespace 的具名 Pod，校验集群 CA 和注入的 Pod UID。先处理已有目标，再从响应的 `metadata.resourceVersion` 开始 watch，带上 `fieldSelector=metadata.name=<实际 Pod 名>`。事件、短 watch 超时、断线或 `410 Gone` 都会触发重新 GET，worker 核实当前状态后从新的 resourceVersion 继续 watch。普通业务容器按名称读 `status.containerStatuses`，原生 sidecar 形式的 osharness 从 `status.initContainerStatuses` 取自身实例。业务容器有 `state.running` 和完整 `containerID` 即可开始发现，无需等待 Pod Ready 或无关 sidecar 就绪。osharness 的 startupProbe 只检查自身能否开始工作。[发现 worker](../../v2/apps/asc-daemon/src/scope_discovery.rs) · [工作区 HTTP 依赖](../../v2/Cargo.toml) · [Kubernetes watch 语义](https://kubernetes.io/docs/reference/using-api/api-concepts/#efficient-detection-of-changes) · [原生 sidecar 启动顺序](https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/#sidecar-containers-and-pod-lifecycle)
3. **匹配 cgroup 并生成 Binding。** 对运行中的目标，按 §2.1 从受信的目录句柄或内核快照取得同一实例、同一层级的 cgroup ID。若 Pod 状态先到而内核暂不可见，worker 独立重试，即使此后没有 Pod 事件也能收敛。提交前重读 Pod 核对 UID、运行实例，并按当前 Scope generation 提交。多条策略复用同一实例观测。PAP 按实例和 Policy 幂等创建 Binding，跟踪旧安装的撤销责任。API 超时、权限错误或不完整快照保留已有安装并报告观察失败。防护侧重启后对账持久化意图与 AgentSight 实际安装，按 §4.2 更新相应 Binding。[PAP 恢复与对账](../../v2/crates/asc-pap/src/service.rs) · [SQLite 实例同步](../../v2/crates/asc-policy-repository-sqlite/src/pap.rs)
4. **翻译与执行。** SecCore 将已确认的 Kubernetes 容器实例翻译为通用的 `cgroup_id` 执行目标，沿用原文件策略。AgentSight 在文件 hook 中匹配当前任务所属目标容器及其子 cgroup；用未选中的同 Pod 容器作反例。Host 进程树仍按 PID/domain 执行。执行侧若不认识新目标或不支持该层级，返回不支持及原因。业务独占 PVC 的路径必须按业务挂载视图解析；cgroup 身份本身无法解析文件对象，路径不可验证时不得宣告文件防护成功。[SecCore 翻译器](../../v2/crates/asc-policy-translator-agentsight/src/translate.rs) · [AgentSight 协议](../../../agentsight/crates/enforcement-protocol/src/lib.rs) · [现有内核 domain 查找](../../../agentsight/crates/ebpf-ifc-engine/process.bpf.c)

### 2.1 发现 agent 容器需要哪些权限

| 环境和发现方式 | osharness 启动所需 | 常驻发现进程 | 实测边界 |
| --- | --- | --- | --- |
| ECS，平台显式提供只读 cgroupfs | 读取目标 Pod 的容器目录，无需额外 Linux capability | 零 capability，读取目录句柄 | 已验证 cgroup v2。在上海 ACS，所测试的 QoS 目录 hostPath 被准入拒绝。 |
| 上海 ACS `agentcore`，Kangaroo 5.10.134-013.15.2 | `privileged: false`，`drop: [ALL]`，只加 `BPF`、`PERFMON` | 挂接并映射 ring buffer 后，发现进程将 effective 和 permitted capabilities 都降至零 | 实测锁定内存额度 64 KiB。冷加载同类 raw tracepoint 时，两项单独使用和全不加均返回 `EPERM`。Pod 声明 RuntimeDefault，实际进程显示 `Seccomp: 0`。 |
| 上海 ACS `agentcore`，Lifsea 5.10.134-18.0.13 | 同上，另加 `SYS_RESOURCE` 以提高加载进程的 `RLIMIT_MEMLOCK`。调好额度即可先放弃这一项，再用另两项加载 | 同上，零 capability 读取 | 实测 `Seccomp: 2`。同一诊断程序在 64 KiB、1 MiB、8 MiB 时失败，设置为 unlimited 成功。尚未测得最低可用额度。若运行时已提供合适的额度，加载器可省去提高额度这一步。 |
| 上海 ACS 特权保底 | 仅 osharness 配置 `privileged: true`，使用同一 v1 memory 身份来源 | 可以沿用上述发现路径 | 两种内核均用特权探针认对三个容器。即便特权开启，默认 cgroupfs 也只挂到自身容器。杭州测试集群分别拒绝了特权 Pod 和添加 `BPF`、`PERFMON` 的 Pod。 |

**上海已验证的主动发现。** 诊断程序以仅限具名 Pod 的 `pods/get` 读取状态，核对 Downward API 注入的 Pod UID，取得 agent 和 osharness 各自的完整 `containerID`。osharness 主动触发只读 BPF 探针。探针通过 BTF 找到 v1 memory 控制器，核对调用者的完整容器 ID 和父目录的 Pod UID，在该 Pod 的直接子组内采样容器目录名及 64 位 kernfs ID，再与目标的完整 ID 匹配。业务容器可以一直休眠，全程无需共享 PID、hostPID、hostPath、业务自报或授予服务 `pods/exec`。加载与读取均可放在既有 osharness 中。SecCore 产品的 watch、原生 sidecar 和持续对账结果见 §6.4。[Linux 5.10 cgroup 数据结构](https://github.com/torvalds/linux/blob/v5.10/include/linux/cgroup-defs.h)

**实施边界。** 两个 ACS 样本中，默认 helper 对三个容器均返回 1，v1 memory 层级的 ID 能区分它们。该路径无需挂载 QoS 目录，依赖运行时将两个容器置于可核验的 Pod 直接子组。早期诊断探针单轮最多查看 12 个条目。本次产品实现最多遍历 64 个直接子组，并分别返回目标暂不可见、超出容量和布局不支持。只有完整且唯一匹配时才提交身份。保留具体诊断及待发现意图，避免误撤安装或绑定其他容器。发现探针使用 raw tracepoint，文件防护所需的 BPF-LSM 状态及 hook 挂接另行验收。

## 3. 可拆分交付的工作项

### 3.1 组件改动和复用清单

SecCore 负责发现、持久化、下发和 Binding 状态。下表两项 AgentSight 工作描述联合交付需满足的接口和内核能力。SecCore 可先依 §6.1 通过独立验收。

| 组件 / 负责人 | 本次要改 | 直接复用的逻辑 |
| --- | --- | --- |
| osharness 镜像入口、K8s 编排 | 注入受信目标，按 §5 配置具名 Pod 的 `get`、`watch` 权限和防护侧专用凭据，按平台选择 cgroup 发现方式。镜像提供默认文件策略和发现程序，daemon 在恢复时幂等引导 Policy 与部署目标。 | 沿用三个服务的进程监督和既有 Policy 管理入口。动态更新继续走授权的 Policy API，容器发现由 daemon 承担。 |
| SecCore 类型和 PAP（`asc-policy-types`、`asc-pap`） | 增加有类型的选择器和具体实例；扩展自动 Scope 分组键、观测输入、目标授权与文件后端校验。 | 沿用 Policy ID/revision、Cedar 文件语句选择、自动 Scope 派生和 generation 校验。Scope、Binding 的公开查询接口继续使用。[自动 Scope](../../v2/crates/asc-pap/src/automatic.rs) |
| SecCore 发现（`asc-daemon`、`asc-daemon-core`） | 实现具名 GET、watch、断线恢复及无事件时的 cgroup 重试，按容器角色读取状态并区分已匹配、暂不可见、观测失败和确认终止。 | 沿用 Scope worker 的启动、停止、恢复和向 PAP 提交观测的入口。PID 分支继续使用既有 procfs 匹配。[worker](../../v2/apps/asc-daemon/src/scope_discovery.rs) · [进程发现](../../v2/crates/asc-daemon-core/src/scope_discovery.rs) |
| SecCore 持久化（`asc-policy-repository`、`asc-policy-repository-sqlite` 及 PAP 仓储边界） | 扩展实例输入、索引和读回校验，迁移 PID 专用唯一键；持久保存新旧实例的接管与撤销责任。 | 沿用 SQLite 事务、重复观测去重、Binding 状态和有版本的迁移。现有 PID 唯一键不能直接用于 cgroup。[表](../../v2/crates/asc-policy-repository-sqlite/src/table.rs) · [同步事务](../../v2/crates/asc-policy-repository-sqlite/src/pap.rs) |
| SecCore 翻译与客户端（`asc-policy-translator-agentsight`、`asc-agentsight-client`） | 扩展带版本的 plan、prepared apply 和重放解码；从已核验实例中取出 `cgroup_id` 填入执行目标，沿用同一文件策略翻译器，比对回执并处理实例替换。 | 复用结构化文件策略 v1、目标 UUID 派生、传输抽象、回执校验和错误分类。旧 PID 请求仍按原格式读写。[计划格式](../../v2/crates/asc-policy-translator-agentsight/src/plan.rs) · [客户端](../../v2/crates/asc-agentsight-client/src/client.rs) · [文件策略类型](../../v2/crates/asc-agentsight-protocol/src/lib.rs) |
| SecCore 对账（`asc-pcp`、`asc-policy-runtime`） | 按实例、期望策略版本和安装记录处理重试与撤销。A 确认终止后可清理 A，B 独立下发。身份未知时保留旧安装，同一存活实例的更新失败时保留上次确认的安装。 | 复用持久意图、工作队列、重试、状态版本和晚到结果检查。当前队列按 Binding 串行，须验证跨 Binding 的晚到结果。[PCP](../../v2/crates/asc-pcp/src/reconciler.rs) · [工作队列](../../v2/crates/asc-policy-runtime/src/reconciliation/mod.rs) |
| AgentSight server、coordinator、`enforcement-protocol` | Binding 请求及回执支持 PID 或 cgroup 两种互斥目标，按目标分派预检。查询、替换和撤销应能识别具体安装。 | 复用既有管理通道的鉴权、结构化文件规则、证据订阅和 `ReplacePolicy` 的预期旧状态比较。server 与 enforcer 同步扩展；管理面私有 UDS 的上线要求仍适用。[HTTP 入口](../../../agentsight/src/server/enforcement.rs) · [coordinator](../../../agentsight/src/enforcement/coordinator.rs) · [替换协议](../../../agentsight/crates/enforcement-protocol/src/replacement.rs) |
| AgentSight enforcer、`ebpf-ifc-engine` | 核验本机 cgroup 目标，增加 cgroup 子树到防护 domain 的映射；在目标业务挂载视图执行路径预检；支持退出保活与恢复，旧回执只能清理原安装。 | 复用精确文件/目录树规则、读写删分类、排除项和违规记录。当前 `te_policy_domain(pid)` 只查 PID 映射，且 enforcer 会拒绝第二个活动 Binding，二者均需显式处理。[内核匹配](../../../agentsight/crates/ebpf-ifc-engine/process.bpf.c) · [enforcer](../../../agentsight/crates/agentsight-enforcer/src/actplane.rs) |

Gateway、Sandbox 和凭据授权继续使用原有主体。若共享 Rust 枚举新增分支导致这些调用点需要适配，应明确返回“不支持此目标”，并回归原行为。

### 3.2 实施顺序

| 阶段 | 落点和交付 | 进入下一阶段的依据 |
| --- | --- | --- |
| 1. 身份与持久化 | 在 `asc-policy-types` 定义逻辑选择器和有类型的具体实例。保留旧进程 Binding 的 wire/数据库读取兼容。SQLite 目前把 PID 身份写入必填列、唯一键及读回校验；用版本化迁移区分身份类型，分别保证实例唯一，保留老 Binding ID、revision、待处理状态和撤销责任。 | 老库含 Ready、PendingApply、PendingDelete 记录能升级恢复。相同 Pod 名下的不同 UID、不同实例和两个身份类型不会碰撞。裸 `cgroup_id`、未知类型及 Host 路由测试通过。[表契约](../../v2/crates/asc-policy-repository-sqlite/src/table.rs) · [记录读写](../../v2/crates/asc-policy-repository-sqlite/src/records.rs) · [迁移入口](../../v2/crates/asc-policy-repository-sqlite/src/migration.rs) |
| 2. Kubernetes 发现与 PAP | 在 `ScopeDiscoveryRegistry` 按显式类型选择 §2 的 GET、watch 与 cgroup 解析流程，保留现有进程 worker。扩展 PAP 自动分组键、`ScopeDiscoverySeed`、`ScopeBindingSink` 和数据库事务的实例输入。用来源类型、逻辑目标和 Scope generation 隔离同名或已过期的观测。 | 用发现夹具验证通知去重、换代和错误恢复，再在目标 Pod 形态下验证存量发现、watch 和内核 ID 对照。多个 Policy 可复用观测，连续变更 revision 不会为相同目标和版本重复建 Binding。[PAP 发现契约](../../v2/crates/asc-pap/src/lib.rs) · [自动策略分组](../../v2/crates/asc-pap/src/automatic.rs) |
| 3. SecCore 契约验收 | 让同一文件策略分别绑定 PID 和 cgroup。用 §6.1 的 AgentSight 替身模拟正确、失败及晚到回执，包含业务换代时策略同时修改或撤销。 | SecCore 独立满足三条通过条件。旧 PID 请求兼容，旧服务明确拒绝新目标。真实文件读写删留到联合验收。[客户端](../../v2/crates/asc-agentsight-client/src/client.rs) · [替换契约](../../../agentsight/crates/enforcement-protocol/src/replacement.rs) |
| 4. 联合交付与上线 | 在 sidecar 入口集成目标与默认策略引导，核对具名 Pod 的 `get`、`watch` RBAC 及选定发现路径的权限。部署支持新契约的 AgentSight 后再启用新目标；回退前停止新增目标，核对并撤销已有安装。 | 通过 §6.3 真实文件拦截与隔离验收，按 §6.1 同一口径记录首次启动与重建窗口。 |

## 4. 现有 Binding 接口的 cgroup 执行目标

**同一份文件策略继续走现有 `POST /api/enforcement/bindings`。按容器防护时，只把请求中的 `root_pid` 和 `process_start_time` 换成 `cgroup_id`。** 文件路径、文件或目录树类型、排除项、读写删动作及策略版本沿用原定义。现有 `ApplyPolicy` 仍要求两个 PID 字段，以下是待实现的扩展。[现行协议](../../../agentsight/crates/enforcement-protocol/src/lib.rs) · [现有文件策略样例](../../v2/fixtures/clients/agentsight/file-protection-v1.json)

### 4.1 同一个 Binding 请求，两种执行目标

下面两个 JSON 片段各自只展示请求中的目标字段。原有进程树请求继续发送：

```json
{"root_pid": 4242, "process_start_time": 987654}
```

SecCore 确认业务容器实例后，向同一节点的 AgentSight 发送：

```json
{"cgroup_id": "69140"}
```

两种请求复用现有的 `binding_id`、`agent_id`、可选 `session_id`、`policy_id`、`policy_revision`、`policy_mode` 和策略载荷。对同一份结构化文件策略，`file_protection_policy` 应逐字段相等。Binding ID 仍按具体绑定和版本派生。目标只能选择一种；缺少目标、PID 对不完整、混传或无效 ID 须拒绝。新字段建议以十进制字符串无损传输非零 u64。[现有 PID 请求](../../v2/fixtures/clients/agentsight/file-deletion/apply.request.json)

- **SecCore 负责容器身份。** `kubernetes_container_cgroup` 只出现在 SecCore 的发现和持久化模型里。Pod UID、容器名、container ID、节点启动身份和层级用于核验本次绑定。节点重启、业务容器重建或请求待重放时，SecCore 重新核验实例后再发送。AgentSight 的请求无需携带 Kubernetes 元数据。
- **AgentSight 负责内核执行。** 在 v2 上，`cgroup_id` 指当前执行内核统一层级中的目标。在本次上海 ACS Lifsea 环境，SecCore 从 v1 memory 层级取 ID，enforcer 的文件 hook 也须按该层级匹配当前任务。层级是本机解释 ID 的依据。执行端不能处理该目标时，通过现有安装响应返回错误。两种实现均应约束其已有和新建子组中的任务，以及直接属于该组的任务。由 server 和 enforcer 按目标类型校验，cgroup 分支无需根 PID，PID 分支保留启动时间校验。受保护路径仍须按可信业务挂载视图解析；单凭 cgroup ID 无法确定挂载视图，视图无法核验时应报告原因。

### 4.2 回执与实例换代

Policy 创建成功表示 SecCore 已保存策略，可按 Policy ID 和 revision 查询。调用方判断某个容器实例的文件保护是否已生效时，查询该实例、该 Policy 及期望 revision 对应的 Binding，以其 `status.phase == READY` 为准。[Policy 创建](../../v2/crates/asc-pap/src/service.rs) · [Binding 状态](../../v2/crates/asc-policy-types/src/binding.rs)

AgentSight 回执中的 `request`、`state`、`domain_id` 供 SecCore 更新 Binding 状态。只有回显的 Binding ID、执行目标、策略及 revision 均匹配，且执行侧确认 `enforced` 和有效 domain，SecCore 才能将对应 Binding 置为 `READY`。相同请求重试应幂等；同一 Binding ID 携带不同目标或策略应报冲突。旧服务拒绝 cgroup 请求时，SecCore 显示不兼容，保留部署意图，禁止回退为 PID 或全局防护。[现有回执比较](../../v2/crates/asc-agentsight-client/src/client.rs)

业务容器由 A 重建为 B 时，沿用逻辑 Scope，为 B 和当前期望的策略版本生成 Binding。A 已确认终止时可清理其安装，无需等待 B 就绪。A 的状态未知时保留原安装和撤销责任；A 曾经的 `READY` 不能用于报告 B 已受保护。同一存活实例更新策略失败时，保留上次确认的安装，并展示期望版本的失败状态。晚到的 Apply 回执或撤销只作用于原安装。防护侧重启或请求结果未知时，按 Binding ID 核对实际安装，并重新确认当前实例与策略意图后再决定是否下发。

同一容器实例更新文件策略时，SecCore 的 cgroup 下发路径先确认新版本安装，再清理旧安装。失败与恢复的实测结果见 §6.4。AgentSight 联调仍需验证实际执行端的版本切换与清理。[客户端更新](../../v2/crates/asc-agentsight-client/src/client/reconciliation.rs) · [PCP 执行](../../v2/crates/asc-pcp/src/reconciler.rs) · [enforcer 替换](../../../agentsight/crates/enforcement-protocol/src/replacement.rs)

## 5. 运行与扩展边界

- **运行时和层级。** ECS 的只读目录路径受 cgroup 驱动和 QoS 布局影响。上海 ACS 的 v1 memory 主动快照从 osharness 自身向上核对 Pod，再匹配直接子组，无需指定 QoS 类别。已在 BestEffort、Burstable 和 Guaranteed 的三容器 Pod 中核对发现结果。64 项上限的探针在 Lifsea 5.10.134-18.0.13 的 Guaranteed Pod 中实际加载，目标、业务 sidecar、osharness 的 ID（5690、5766、5614）分别与各容器自查一致。目标排第 64 位和超过上限的用例在离线夹具中验证。PodSpec 没有强制两个容器处于这一层级的标准字段，运行时布局与完整容器 ID 的对应关系必须核验。v1 执行侧须使用相同的控制器层级，上游 Linux 5.10 的默认 helper 读取默认层级。以后若增加 Host cgroup 发现，使用独立的目标类型与来源校验。[PodSpec](https://kubernetes.io/docs/reference/kubernetes-api/core/pod-v1/#PodSpec) · [内核 helper 实现](https://github.com/torvalds/linux/blob/v5.10/kernel/bpf/helpers.c#L320-L341)
- **具名 Pod 授权。** 首版在本 namespace 给 osharness 使用的 ServiceAccount 授予 Pod 的 `get` 和 `watch`，用 `resourceNames` 限定实际 Pod 名，watch 请求带相同的名称过滤条件。凭据只投射给防护侧，轮换后重新读取。固定 Pod 名可预置 Role；若由 Deployment 生成名称，交付方须在实际 Pod 名确定后配置对应授权，并以运行时身份验权。共用 ServiceAccount 时，须核对授权合并后的实际范围。单凭 Downward API 注入名称不会生成 RBAC 授权。[Kubernetes 具名资源授权](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources)
- **实现边界。** Pod 查询返回经过校验的容器实例；cgroup 解析接收该实例并返回带层级的内核身份；PAP 只消费有类型的观测与代际。首版可用 Rust 枚举和普通函数实现。切换通知方式只替换查询触发源，适配新的目录布局只扩展 cgroup 解析；引入新授权主体时才增加身份类型并逐后端审核。
- **身份与执行权限。** 具名 Pod 查询及 ECS 的只读目录解析可用零 Linux capabilities。上海 ACS 的 BPF 路线须分别配置加载权限与常驻读取权限，见 §2.1。业务 Pod spec 与挂载准入须保护身份来源，防止业务访问管理 socket、篡改防护卷、修改内核规则，或移动进程到未受保护的 cgroup。执行 BPF-LSM 的权限、文件挂载视图以及保护连续性分别验收。新类型先限定于 ActPlane 文件后端，其他后端须独立声明支持并验收。

## 6. 验收标准与证据

### 6.1 SecCore 独立验收

用真实 Pod 和防护侧 ServiceAccount 验证监听、权限及内核身份发现。故障和乱序用例可用发现夹具。AgentSight 接口沿用可注入的 `AgentSightTransport` 和 `Wire`，用能记录当前安装的测试替身返回成功、失败或晚到回执。验收同时查询 Policy 和 Binding 的公开状态，核对实际发给替身的请求。替身只通过测试依赖注入，报告标明“SecCore 契约通过”。[测试传输](../../v2/crates/asc-agentsight-client/tests/common/mod.rs) · [现有策略夹具](../../v2/fixtures/clients/agentsight/file-protection-v1.json)

| 必测场景 | 通过判据 |
| --- | --- |
| 先创建 Policy，后启动 agent | agent 尚未运行时，Policy 已可按 ID 和 revision 查询。目标启动后，允许 Binding 尚未生成、处于 `PENDING_APPLY` 或 `APPLYING`。模拟执行失败，应同时查到已创建的 Policy 与 `APPLY_FAILED` 的 Binding。只有当前实例、期望策略版本的 Binding 达到 `READY` 才报告保护生效。 |
| 显式 K8s 目标、缺少配置、Host/PID、裸 cgroup ID | 只有有效的 K8s 类型查询 Pod；缺必填字段在建立发现任务前失败；其余类型对 K8s API 发出 0 次请求。 |
| 原生 sidecar 与具名授权 | 将 osharness 配为 `initContainers` 中 `restartPolicy: Always` 的容器，再启动普通 agent，另一个业务 sidecar 保持未 Ready。实际 ServiceAccount 能 GET、watch 本 Pod，不能读取或监听对照 Pod。agent 进入 Running 且取得完整 ID 后即可绑定。ACS 用例保持独立 PID，未挂载 QoS 目录。 |
| watch 与内核快照的到达顺序 | 初始 GET 能发现早已运行的 agent。模拟断线期间换代、资源版本过期和重复通知，恢复后只绑定当前实例。先给出 Pod Running 状态，再使 cgroup 可见，期间不发新 Pod 事件，最终仍能完成绑定。 |
| 同一文件策略分别绑定 PID、cgroup | 两份请求的 `file_protection_policy` 完全相等；旧 PID 请求保持兼容；cgroup 请求只带 `cgroup_id` 作为执行目标。双目标、缺目标、PID 对残缺和无效 ID 均被拒绝。 |
| 换代、冷启动和 ID 复用 | 仅 agent 重建时，B 使用新 Binding；仅 osharness 重启时，重新识别现有 B，同一安装经对账后不重复下发。分别模拟同名 Pod 换 UID、内核换 boot ID、新实例或不同层级返回相同数字 ID，旧 Binding 均不得直接重放或计为当前 `READY`。 |
| 不完整快照、错误与终止 | 将目标置于诊断探针前 12 项之外。支持该容量时须找到目标；超出声明容量或布局不支持时须报告具体原因。API 返回 403、超时或快照不完整均不得误撤原安装。发给整个 Pod、业务 sidecar、其他 Pod 的请求数均为零。确认旧实例终止后只清理旧安装。 |
| 旧版缺能力、回执错实例或错 revision、Degraded、应答丢失 | 旧服务拒绝新目标后无 PID 或全局重试。未经确认的实例或策略版本不能置为 `READY`。模拟“执行侧已安装但回执丢失”，重试通过查询确认，替身记录的安装次数仍为 1。 |
| A 换成 B，同时更新或撤销策略 | 让 B 的 revision 2 成功，再送达 A 的 revision 1 成功回执和旧撤销。最终仅 B 的 revision 2 可作为当前保护，旧操作不能清除 B。另一轮在换代中撤销 Policy 后重启 osharness，不得恢复已撤销策略。另测同一存活实例更新失败，上次确认的安装保留，期望版本不得误报 `READY`。 |
| 数据升级和进程分支回归 | 旧库内 Ready、PendingApply、PendingDelete 的 PID 记录均能读回并恢复；新类型序列化往返保留完整实例键。旧版 PID 请求、Gateway 凭据和原生 Host 不出现语义变化。 |

**防护窗口的计量。** 对已创建 Policy 的场景，以目标容器实例实际开始运行作为起点，以该实例和期望策略版本的 Binding 首次进入 `READY` 作为终点，包含 kubelet 上报和 SecCore 发现的延迟。首次启动和 agent 重建分开统计。各自报告启动实例总数、达到 `READY` 的样本数及其延迟 P95 和最大值、首次 `READY` 前已退出数、观察结束时仍待绑定或失败数。用独立于 watch 的测试记录核对实例总数，以覆盖未被状态流捕获的短命实例。持续失败须可见；依赖恢复、目标保持稳定时仍须最终收敛。目前没有约定固定秒数阈值。

### 6.2 已有身份发现证据

| 环境 | 已验证的行为与边界 |
| --- | --- |
| 已有远程 ECS 证据 | Alinux4 6.6、Kubernetes 1.35.11、containerd 1.7.34、systemd、cgroup v2、BestEffort。独立 PID 的三容器 Pod 中，防护侧 `CapEff=0`，使用具名 GET 和额外只读 QoS cgroupfs 挂载。目标 ID 首次为 69140，业务容器重建后为 69949，防护侧重启后再次得到 69949。三容器三轮共 9 个 `lsm/file_open` 观测吻合。该实验使用诊断程序，覆盖身份发现；产品策略链路、子组和生产挂载权限尚待验收。 |
| 上海 ACS 主动快照，2026-12-05 | Kangaroo 和 Lifsea 各用非特权三容器 Pod 验证休眠时发现与重建。agent ID 三轮分别为 3687 → 3918 → 3918 和 5690 → 5994 → 5994（初始、仅 agent 重建、仅 osharness 重启）。业务 sidecar 始终为 3764 / 5766。18 个生命周期样本均与各容器独立读取的 memory cgroup inode 吻合。另一组 Kangaroo 对照中，不同 Pod UID 和 boot ID 都出现过 3687。测试容器以 UID 0 运行，具名 GET 与挂接后的发现进程都已降至零 capability。三个容器均在 `spec.containers` 下，只授予具名 GET；原生 sidecar 和 watch 的产品验证见 §6.4。 |

### 6.3 真实 AgentSight 与内核的联合验收

| 场景 | 通过判据 |
| --- | --- |
| Kubernetes 主路径 | 仅显式 Kubernetes cgroup 类型启动查询。目标容器内既有、新建、独立启动及可创建的子 cgroup 进程都受控；未选中的业务 sidecar、osharness 和另一 Pod 访问同一测试对象符合各自策略。覆盖授权动态更新、明确撤销及已有策略保留。 |
| 生命周期和安全 | 分别测试仅业务实例重建、仅防护侧重启、同名 Pod 重建、内核重启和旧回执晚到。使用仅业务侧挂载的 PVC 和私有目录验证文件、目录树的读写删。验证业务 root 不能终止或操纵防护进程、调用 SecCore 或 AgentSight 管理接口、改写节点 BPF 或防护状态卷，受信方仍可动态修改策略。另行记录防护侧停机时既有规则是否持续有效，以及 Pod 删除后的旧安装清理结果。 |
| Host 与 ACS | 原生 Host 的 PID/进程、Gateway 凭据选择、已有 SQLite 恢复均通过回归，Host 路径不读 Pod API。ACS/Lifsea 5.10 先实测可信映射、默认层级区分度、子组匹配、BPF-LSM 激活与文件 hooks；逐项通过后才声明支持相应组合。 |

真机报告记录内核、cgroup 层级、容器运行时、capabilities、实际挂载、每轮 containerID/cgroupID、策略 revision、Binding 状态和执行回执。按 §6.1 单列首次启动与重建窗口内的样本。在当前 Binding 达到 `READY` 后，用精确文件和目录内文件分别验证读、追加写、删，同时采集排除路径、未选容器和策略撤销后的允许对照。期望拒绝的操作一旦成功，即判相应生效用例失败。防护侧停机期间已安装规则的连续性单列测试。只有替身或身份对照的结果仍标记为“真实文件防护待验”。

### 6.4 上海 ACS Lifsea 5.10 实测结果（2026-12-06）

两次在 `agentcore/default` 独立创建三容器 Pod，分别取得不同的 Pod UID 和 boot ID。两次核对的版本均为 `5.10.134-18.0.13.lifsea8.x86_64`。使用本工作树构建的 SecCore daemon 和 v1 memory cgroup 发现程序，对端用实现 AgentSight HTTP 契约的测试服务记录实际收到的请求和当前安装。以下 `READY` 表示该测试服务确认了当前实例和 revision。

| 场景 | 两次运行的结果 |
| --- | --- |
| 发现条件 | `shareProcessNamespace: false`，osharness 为原生 sidecar，以 UID 0、`privileged: false`、`drop: [ALL]` 加 `BPF`、`PERFMON`、`SYS_RESOURCE` 运行，未挂宿主 cgroupfs。核对三个容器各自在 `/sys/fs/cgroup/memory` 读出的 inode。具名 GET/watch 本 Pod 均返回 200，查询对照 Pod 均返回 403。 |
| 首次启动、两次重建 | 先查到 revision 1 的 Policy，此时 Binding 数为 0。每轮业务容器三代依次得到 cgroup 5842、5994、6070，各对应新的实例 Binding。另一业务 sidecar 的 ID 始终为 5918，防护容器起初为 5690。两次运行中，同一组数字出现在不同的内核启动实例，验证了持久身份还需包括 Pod UID、boot ID 与完整 container ID。 |
| 动态更新、失败与恢复 | 对端拒绝 revision 2 时，期望版本的 Binding 显示 `APPLY_FAILED`，对端保留 revision 1。恢复对端应答后，同一实例的 revision 2 进入 `READY`，旧安装被清理。每轮累计四次成功安装，对端记录的目标全部属于指定的业务容器。 |
| 仅重启 osharness、撤销 | osharness 的 cgroup 由 5690 变为 6146，SecCore 认回已运行的目标 6070 和原 Binding，核对安装后没有重复下发。显式撤销后，Binding 和对端安装均清空，再次重启 osharness 后仍为空。 |

从 kubelet 报告的 `state.running.startedAt` 到测试端首次查到该实例的 `READY`，首次启动 2/2 成功，观测值为 1.351、2.190 秒。业务重建 4/4 成功，观测值为 0.956、1.114、2.342、1.096 秒。按最近秩计算，首次启动和重建的 P95 与各自最大值相同，分别为 2.190 秒和 2.342 秒。六个受控实例均可由测试端独立核对，观察结束时均已就绪，首次就绪前退出数为零。起点只有秒级精度，终点包含轮询延时，样本用于记录本次测试的绑定窗口。

**内核文件拦截尚未通过验收。** 两个 Pod 各执行 30 次成功打开文件的操作。各自的 raw tracepoint 都统计到 30 次 `openat`，同一程序对象中的 `lsm/file_open` 均加载、挂接成功，但全局和测试进程的 LSM 回调计数均为 0。两次在容器内均读到空的 `lsm=` 启动参数，均无法读取 active LSM 列表。这些样本只确认了 raw tracepoint 发现链路可用。另一个同版本 Lifsea 实例的 `/proc/config.gz` 显示 `CONFIG_BPF_LSM=y`、`CONFIG_DEBUG_INFO_BTF=y`、`CONFIG_SECURITY_PATH=y`，其默认 `CONFIG_LSM="integrity,selinux,smack,tomoyo,apparmor"` 未包含 `bpf`，实读启动参数也是空的 `lsm=`。容器内的 `/sys/kernel/security` 位于 sysfs，无法从中读出 active LSM 列表。编译选项和加载成功均不能证明文件 hook 已执行。实际文件读、写、删，子 cgroup 的执行覆盖和防护侧退出时既有内核规则的连续性，仍需在 `file_open` 确实触发的 Lifsea 实例上使用真实 cgroup 执行端验收。

**复用现有下发接口的验证。** 在一个新的 Lifsea 5.10 Pod 中，AgentSight 测试替身使用原有健康响应格式。真实 SecCore 向 `POST /api/enforcement/bindings` 发送两次请求，执行目标均为 `cgroup_id="5842"`，与业务容器内核读数一致。第一次成功后 revision 1 的 Binding 为 `READY`。第二次下发 revision 2 时，对端返回 HTTP 422，Binding 显示 `APPLY_FAILED` 和 `AGENTSIGHT_HTTP_422`，对端保留 revision 1。两次均使用原有文件策略格式，请求中仅用 cgroup ID 指定执行目标。本轮验证覆盖 SecCore 下发与回执处理。

本地运行组件的 `make test-rust-v2`，2,563 项通过，36 项按套件标记忽略。另行针对最终修改运行的专项回归覆盖异常 v3 索引升级回滚，以及同一策略以 PID 和 cgroup 为目标时实际发出的文件策略内容逐字段一致。Rust 格式检查、工作区 Clippy、文档构建和原生发现程序构建均通过。
