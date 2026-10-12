# 绝对上传期限：隔离链路集成

已验证真实 TLS HAProxy 2.8.16 → 真实 TLS Nginx → 当前鉴权网关的链路。MCP 后端为测试替身；审计故障通过回调注入，不是实际数据库故障。生产配置、Compose 和 dist 未修改。

| 场景 | 结果 | 后端执行 |
| --- | --- | --- |
| 持续滴入未完成请求体 | 约 0.402 秒返回 408 | 0 |
| 完整 1 MiB JSON 请求体 | 200 | 正常执行 |
| 声明超过 1 MiB | 413 | 0 |
| Transfer-Encoding 请求 | 400 | 未进入正常请求流程 |
| 会话初始化后连续 3 次 tools/list | 全部 200 | 正常执行 |
| 无效凭据 | 401 | 0 |
| 注入审计 checkout 失败 | 502 | 0 |
| 上游 TLS 主机名不匹配 | 503 | 0 |

客户端信任临时证书；HAProxy 到 Nginx 使用 verify required、指定 CA 和静态 SNI。首个负向控制只修改 verifyhost，却保留 SNI=localhost，结果仍成功。核对版本配套手册后确认：有 SNI 时用 SNI 校验主机名，verifyhost 是无 SNI 时的默认值。将两者改为错误名称后，连接被拒绝且后端无调用。没有采用关闭证书校验的绕过方式。

HAProxy 使用 PROXY v2 向私有 Nginx 传递源地址；Nginx 只信任实验中的 127.0.0.1 代理来源，并以 proxy_protocol 恢复 remote_addr。源地址 127.0.0.2 被保留，伪造 X-Forwarded-For / X-Real-IP 没有替换它。该测试验证地址传递，不证明并发客户端配额公平性；生产必须限定可信代理网络，禁止直接绕过前置代理访问 Nginx。

本轮仅支持固定长度 HTTP/1.1 POST /mcp。实验规则不能直接用于 GET、DELETE、UI 或流式路由。正常会话连续请求通过不代表同一传输连接复用；测试没有断言套接字相同。请求体总等待期限不等于包含 TLS、头部、后端执行在内的总请求时限。

所有实验进程已退出，临时证书、凭据与运行目录已清理。尚未做真实 PostgreSQL 审计持久化/重启、并发源 IP 配额、内存峰值或 P95 评估，也未验证 Docker 网络隔离。下一步应先完善路由兼容性与可信源 IP 配额测试，再做真实数据库和性能集成，之后才能决定部署方案。

[结构化证据](absolute-upload-integration-20260921.json) · [复现脚本](absolute-upload-diagnostic/integration.py)
