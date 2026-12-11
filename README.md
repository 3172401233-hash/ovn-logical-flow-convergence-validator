# OVN 逻辑流代次收敛验证器

这是一个纯 Python 标准库实现的确定性 OVN logical-flow 收敛验证器和安全协议参考模型。它不连接真实 OVN/OVS、不打开套接字，而是把 `northd` 重启、逻辑端口迁移、ACL 换代、地址跨租户复用、控制面分区和迟到 flow 重放建模为可重复的离散事件时间线，并用独立审计器验证以下合同：

- 每个逻辑端口、ACL、chassis 和 flow 集只采用一个完整代次。
- 旧 ACL、旧端口地址、旧 bundle 和延迟单条 flow 不能覆盖新拓扑。
- 收敛后所有 chassis 安装同一 digest 的完整 flow 集。
- 不产生错误放行、错误拒绝、黑洞、转发环或跨租户投递。
- 确定性收敛时间不超过 `3000 ms`；正常东西向连接成功率不低于 `99.9%`。
- flow、端口绑定、ACL、chassis、等待更新和等待报文均有条目数与估算字节双上限。
- 未受影响租户的流量持续成功。

## 故障链与实现映射

| 题目中的故障 | 安全模型机制 | 自动验证 |
| --- | --- | --- |
| 多个 chassis 保留不同代次 logical flow | 不可变 `FlowBundle(epoch, northd_term, digest)`；chassis 原子替换整个 flow 表，只保留一个当前 bundle | `audit_cluster` 检查每 chassis epoch/digest 和 flow 代次集合 |
| 旧 chassis 放行已撤销 ACL | ACL 带单调 `revision`；撤销进入 tombstone；当前 bundle 默认拒绝；旧 epoch 更新被栅栏拒绝 | 剧本最终探针和混沌战役统计 `false_allow=0` |
| 新 chassis 拒绝合法新路径 | 编译完整 ACL + L2 + 默认流；更新完整后原子安装；未收敛入口报文进入有界等待表并在新一代安装后排空，而不是最终拒绝 | `false_deny=0`，等待报文全部 drain |
| 端口迁移到新 chassis | `PortBinding.binding_epoch` 单调递增；forward flow 的 target 绑定代次与当前权威绑定逐项核对 | 迁移探针正确到达 `ch-2` |
| 地址被另一租户复用后旧 flow 送错端点 | 端口 `incarnation`、租户、datapath、MAC、地址和绑定代次共同标识；旧端口进入 tombstone；新租户使用新 `port_id/incarnation` | A 租户到复用地址被拒，B 租户新端口正确到达 `ch-3`，`cross_tenant=0` |
| 分区恢复后延迟 flow 安装到新拓扑 | `UpdateRecord` 带 epoch/sequence；分区期间重试到愈合后；低代次 bundle 或单条旧 flow 一律拒绝；同代次重复幂等 | 剧本注入 9 次旧代次攻击，全量战役共拒绝 88 次危险更新 |
| 控制面恢复后不能复活撤销对象 | 当前 flow 不得引用 tombstone 中的端口/ACL；SB flow 表必须等于当前完整 bundle | `revocation_resurrection_violations=0` |
| 无界状态导致内存膨胀 | `BoundedTable` / `BoundedQueue` / `BoundedRing` 强制 item/byte 上限并记录 high-water；超限抛 `MemoryLimitError` 或 LRU 淘汰历史 | 审计检查所有容器峰值不超过限制；单测验证上限 |

## 一分钟运行

```bash
# 编译、运行 19 个 unittest，并执行单 seed 快速门禁
./run_checks.sh

# 快速确定性验收（1 个 seed，36 个混沌步骤）
python3 run_validator.py --quick --fail-on-failure

# 全量验收（4 个 seed，每 seed 100 个混沌步骤）
python3 run_validator.py --full --fail-on-failure

# 自定义 seed/步骤和报告目录
python3 run_validator.py acceptance --seeds 82594,82595 --steps 60 --output-dir artifacts

# 查看完整剧本摘要或完整 JSON
python3 -m ovn_flow_convergence narrative --seed 82594
python3 -m ovn_flow_convergence narrative --seed 82594 --output artifacts/narrative.json

# 运行混沌战役和旧实现负面对照
python3 -m ovn_flow_convergence chaos --seed 82594 --steps 100
python3 -m ovn_flow_convergence legacy --seed 82594

# 标准库测试；若环境安装 pytest，也可直接 pytest -q
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

验证环境为 Python `3.14.4`，代码要求 Python `>=3.10`，无第三方依赖。

## 当前全量结果

执行 `python3 run_validator.py --full --fail-on-failure` 后，4 个剧本和 4 个 100 步混沌战役全部通过，墙钟耗时约 `2.52 s`。

| 门禁 | 阈值 | 实测 |
| --- | ---: | ---: |
| 安全剧本 + 混沌战役 | 全部通过 | 8/8 |
| 旧实现负面对照复现 | 每个剧本至少 6 类病理 | 每个剧本 7 项观察/覆盖 |
| 合法东西向连接成功率 | `>= 0.999` | `55,865/55,865 = 1.000000` |
| 错误放行 | `0` | `0` |
| 错误拒绝 | `0` | `0` |
| 跨租户投递 | `0` | `0` |
| 转发环 / 黑洞 / 超时 | `0` | `0` |
| 代次归属或混合代次违规 | `0` | `0` |
| 撤销端口/ACL 复活 | `0` | `0` |
| 资源上限违规 | `0` | `0` |
| 最大确定性收敛时间 | `<= 3000 ms` | `1443 ms`（剧本最大 `750 ms`） |
| 被拒绝的危险旧更新/旧 flow | 聚合至少 12 | `88` |
| 未受影响 Tenant C 成功操作 | 聚合至少 1000 | `7004` |

每个脚本化旧基线均复现：3 次错误放行、2 次错误拒绝、2 次地址复用跨租户/错端点、1 次旧代次覆盖和 1 条 `ch-1 -> ch-2 -> ch-1` 路由环。安全实现执行同一故障序列时，这些尝试全部被栅栏拒绝、幂等吸收或在新一代安装后正确裁决。

### 资源峰值

下表是全量多 run 聚合后的单容器高水位；所有值均为模型内显式记账，不是 Python RSS。

| 容器 | 峰值条目 | 条目上限 | 峰值估算字节 | 字节上限 |
| --- | ---: | ---: | ---: | ---: |
| `port_bindings` | 7 | 256 | 10,496 | 96,000 |
| `acl_rules` | 13 | 256 | 24,474 | 128,000 |
| `chassis_states` | 4 | 32 | 5,289 | 32,000 |
| `logical_flows`（SB 当前集） | 22 | 2048 | 64,530 | 512,000 |
| 每个 chassis 的 flow 表 | 22 | 512 | 64,530 | 256,000 |
| `pending_update_records` | 14 | 128 | 25,974 | 512,000 |
| `waiting_packets` | 604 | 1024 | 1,450,815 | 4,194,304 |
| `revoked_objects` | 10 | 256 | 11,806 | 96,000 |
| `bundle_history`（LRU） | 32 | 32 | 1,851,496 | 2,000,000 |
| `events` ring | 566 | 20,000 | 仅计数 | — |
| `invariant_violations` ring | 0 | 1,024 | 仅计数 | — |

完整机器可读报告写入：

- `artifacts/ovn-flow-convergence-report.json`：完整剧本、探针、防御事件、混沌历史、审计、资源报告和门禁。
- `artifacts/result.json`：CI 友好的门禁摘要。
- `artifacts/run-checks.log`、`artifacts/full-acceptance.log`：最近检查输出。

## 代码结构

```text
ovn_flow_convergence/
  model.py        # 领域对象、ResourceLimits、错误和确定性大小/digest
  bounded.py      # BoundedTable/BoundedQueue/BoundedRing，item+byte 双上限
  topology.py     # NB 权威状态、完整 FlowCompiler、ACL/端口策略裁决
  chassis.py      # chassis 原子安装 bundle、旧代次拒绝和 flow 匹配
  metrics.py      # 连接成功率、误放行/误拒绝、跨租户和环计数
  cluster.py      # 离散事件队列、更新投递、分区重试、等待报文排空
  verifier.py     # 独立不变量审计和多 run gate_summary
  legacy.py       # 无栅栏旧实现负面对照和路由环静态检测
  scenario.py     # 题目故障链的确定性剧本
  campaign.py     # seeded 随机混沌战役
  acceptance.py   # 多 seed 门禁、JSON/result 报告
  cli.py          # acceptance/narrative/chaos/legacy 命令
tests/            # 19 个 unittest，也兼容 pytest
run_validator.py  # 根入口
run_checks.sh     # compileall + unittest + quick acceptance
docs/DESIGN.md    # 状态机、正确性论证和真实 OVN 移植映射
```

## 编程使用

```python
from ovn_flow_convergence import run_narrative, run_validation
from ovn_flow_convergence.scenario import build_scripted_cluster
from ovn_flow_convergence.verifier import audit_cluster

narrative = run_narrative(82594)
assert narrative["passed"]
assert narrative["audit"]["counts"]["false_allow"] == 0

cluster = build_scripted_cluster(82594)
cluster.publish(0, "initial topology")
assert cluster.settle_convergence(0)
report = audit_cluster(cluster)
assert report["ok"]

validation = run_validation(quick=True, output_dir="artifacts")
assert validation["gates"]["passed"]
```

## 模型边界

该仓库验证的是可移植的控制面/数据面状态机和验收方法，不声称已经修改真实 OVN 或完成真实 OVS 流表下发。模型中的毫秒时间、网络延迟、分区和丢包是确定性抽象；真实部署还需要处理 OVSDB 事务、`northd`/`ovn-controller` 进程重启、SB/NB 持久化、`Logical_Flow`/`Logical_DP_Group` 行更新顺序、OpenFlow cookie/flow removal、ARP/ND 缓存、conntrack、隧道连通性、真实 RSS/sk_buff 记账和端到端测量。`docs/DESIGN.md` 给出了每个安全机制到 OVN/OVS 生产组件的对应关系。
