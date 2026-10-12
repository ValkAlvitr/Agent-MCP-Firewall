# TCP 硬接入限制与真实 PostgreSQL 链路验收

前置 HAProxy 候选现在使用 tcp-request connection track-sc0 src 后紧接 tcp-request connection reject，以实际连接源 IP 的 conn_cur 在 TLS 握手前执行限制。生产代码、Compose 和归档未改动；配置注入仅发生在隔离验收副本。

## TCP 边界

测试设每源 2 条连接、全局 maxconn 16。两条同源连接占位后，额外 8 次 TLS 握手全部遭 ConnectionResetError。另用两条完全不发送 TLS 字节的 TCP 连接占位，第三条连接也被关闭。另一个源 IP 的请求仍返回 200，释放占位后原源 IP 恢复 200。

原有路由、Nginx 每源配额、慢速上传、鉴权、注入审计 checkout 故障及 TLS 错误主机名检查继续通过。TCP 超额关闭不返回 HTTP 503；客户端可能观察到 EOF、连接重置或 TLS 错误。全局 maxconn 的行为与每源 reject 不同：多余连接可能停留在 OS backlog，本轮没有证明全局超额立即关闭。

## 真实数据库验收

在既有验收工具的临时副本中加入 HAProxy TLS → 验证证书的 Nginx TLS，使用 PROXY v2 保留来源地址，其余网关、后端夹具与数据库测试沿用原工具。MCP 上传绝对等待期限为 10 秒，每源 TCP 限制 100，全局 maxconn 128，缓冲区 2 MiB。仅对精确 /mcp 路径的 POST 应用上传规则。

- 安全与数据库重启验收：36/36 通过。
- 真实 PostgreSQL 测试：15 项通过。
- 数据库重启前、后各 4,000 次计量请求，共 8,000 次，零错误。
- 重启前 P95 29.596 ms，重启后 29.676 ms。
- 数据库不可用期间后端执行增量为 0。
- 重启前后历史审计数量与指纹完全一致，恢复后可写入新审计。
- 服务已停止，临时私有目录已删除；生产网关和 Nginx 配置哈希与本轮验收记录一致。

这些性能数据来自原生 Linux 临时目录的单次重启验收，不是交错基线实验，不能证明前置代理没有性能开销，也不能替代挂载目录上的 P95 达标验证。真实数据库链路后端为执行实际文件读取的验收夹具，外发为模拟行为；不是生产外部 MCP 服务。TCP 饱和边界使用独立的 FakeBackend 夹具，不混称为数据库负载中的饱和测试。

## 尚待完成

候选已具备接入时限、请求缓冲、来源计数和数据库故障关闭的可复现证据。进入部署前还需测量 2 MiB 缓冲区在持续并发下的内存开销，以及同条件交错 P95；核对所有控制台路由、HTTP/2、Docker 网络防绕过与真实多客户端负载。每源限制不等于用户公平性，NAT 共享源 IP，分布式来源仍能耗尽全局预算。

[接入边界数据](absolute-upload-tcp-admission-20260921.json) · [数据库验收](absolute-upload-postgres-acceptance-20260921.json) · [TCP 复现](absolute-upload-diagnostic/tcp_admission.py) · [验收复现](absolute-upload-diagnostic/acceptance.py) · [临时工具补丁](absolute-upload-diagnostic/acceptance-runner.patch)
