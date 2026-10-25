# TraceGuard 产品部署手册

本文使用本地构建并经镜像 ID 识别的产品镜像。默认 Compose 栈不启动攻击流、CVE 调度、模型调用或 Qdrant；需要 Qdrant 时须显式启用 `qdrant` profile。当前只覆盖单机 Compose 部署。

## 环境检查

```bash
uname -a
docker version
docker compose version
docker buildx version
docker info >/dev/null
```

如果 `docker info` 报 daemon socket 权限错误，应让管理员配置受信任操作员的 Docker 访问权限，并重新登录。Docker 管理权限等同高权限主机访问。不要把 socket 权限改为全员可写。

发布构建需要 Bash、Python 3.11 及 uv 0.11.7。先从干净、已提交的产品 worktree 执行必需门禁：

```bash
RUN_DIR="reports/product-release-$(date -u +%Y%m%dT%H%M%SZ)"
bash scripts/product_ci.sh --output "$RUN_DIR"
```

脚本运行核心回归、镜像构建上下文凭据扫描、镜像构建和 CLI smoke，并写入 `product-ci.log` 与 `release-manifest.json`。产品集成测试默认显示 `not_run`。配置 PostgreSQL 和 Qdrant 测试端点后，可用 `--with-integration` 显式运行该 lane；脚本不会回显 DSN 或 URL。发布命令拒绝脏 Git 工作树，避免测试的源码与镜像来源提交不一致。

## 配置密钥和证书

在部署主机的受限目录准备 Compose 需要的凭据文件。Compose 文件引用这些路径，不把密钥放入镜像或仓库：

```bash
install -d -m 0700 "$HOME/.config/traceguard/secrets"
umask 077
install -m 0600 /dev/null "$HOME/.config/traceguard/secrets/postgres_password"
install -m 0600 /dev/null "$HOME/.config/traceguard/secrets/audit_postgres_password"
install -m 0600 /dev/null "$HOME/.config/traceguard/secrets/gateway_credentials.json"
```

使用组织批准的密钥管理流程向这些文件写入 PostgreSQL 密码和 gateway client/task-scope 凭据。控制台管理员初始账号由 `TRACEGUARD_AUTH_BOOTSTRAP_USERNAME` 与 `TRACEGUARD_AUTH_BOOTSTRAP_PASSWORD` 提供；通过受限 shell 环境注入，密码至少 12 个字符。不要将真实值写入 `.env`、命令历史、工单或报告。

Compose 的 `file:` secrets 在本地部署中以宿主机文件挂载，不会自动改写源文件属主或权限。应用只接受权限恰为 `0600` 的 PostgreSQL 密码文件，因此写入密钥后，须将这些文件及 gateway 凭据文件设为容器运行 UID/GID 10001 所有，并保持 `0600`：

```bash
sudo chown 10001:10001 \
  "$HOME/.config/traceguard/secrets/postgres_password" \
  "$HOME/.config/traceguard/secrets/audit_postgres_password" \
  "$HOME/.config/traceguard/secrets/gateway_credentials.json"
sudo chmod 0600 \
  "$HOME/.config/traceguard/secrets/postgres_password" \
  "$HOME/.config/traceguard/secrets/audit_postgres_password" \
  "$HOME/.config/traceguard/secrets/gateway_credentials.json"
```

上述宿主机 UID 数字适用于未启用 user namespace 重映射的 rootful Docker；rootless 或 userns-remap 环境须按实际映射设置宿主机属主，使容器内看到的属主为 10001。轮换密钥后也要重新检查权限并重建引用该文件的容器。

提供 TLS 文件 `deploy/tls/fullchain.pem` 与 `deploy/tls/privkey.pem`，验证私钥对运行用户可读且权限受限。示例的仓库 TLS 文件只供隔离测试，不应用于正式部署。

生成权限为 `0600` 的 Compose 环境文件，例如 `$HOME/.config/traceguard/product.env`：

```dotenv
TRACEGUARD_IMAGE_TAG=local-<release-commit-suffix>
TRACEGUARD_HTTP_PORT=8443
TRACEGUARD_MCP_BACKEND_ENDPOINT=http://mcp-backend.internal:8080/mcp
TRACEGUARD_POSTGRES_PASSWORD_FILE=/home/operator/.config/traceguard/secrets/postgres_password
TRACEGUARD_AUDIT_POSTGRES_PASSWORD_FILE=/home/operator/.config/traceguard/secrets/audit_postgres_password
TRACEGUARD_GATEWAY_CREDENTIALS_FILE=/home/operator/.config/traceguard/secrets/gateway_credentials.json
TRACEGUARD_AUTH_BOOTSTRAP_USERNAME=traceguard-admin
```

该文件仅示意非秘密配置键；管理员密码通过受限环境单独注入。启动前使用 `docker compose --env-file "$ENV_FILE" config --quiet` 校验配置。不要使用会把插值后配置打印到终端或日志的 `config` 命令。

## 启动和检查

从产品仓库根目录设置环境：

```bash
export ENV_FILE="$HOME/.config/traceguard/product.env"
set -a
source "$ENV_FILE"
set +a
read -r -s -p 'Bootstrap admin password: ' TRACEGUARD_AUTH_BOOTSTRAP_PASSWORD
export TRACEGUARD_AUTH_BOOTSTRAP_PASSWORD
printf '\n'
docker compose --env-file "$ENV_FILE" up -d --no-build
docker compose --env-file "$ENV_FILE" ps
docker compose --env-file "$ENV_FILE" logs --tail=100 reverse-proxy traceguard-control-plane traceguard-gateway-1
```

在 `https://<部署主机>:${TRACEGUARD_HTTP_PORT}` 验证控制台登录；从授权 MCP 客户端验证 `/mcp` 健康握手和一次受限工具调用。确认无误后清除当前 shell 中的管理员密码变量：

```bash
unset TRACEGUARD_AUTH_BOOTSTRAP_PASSWORD
```

仅在运维批准并配置了测试 Qdrant 时启用：

```bash
docker compose --env-file "$ENV_FILE" --profile qdrant up -d
```

## 停止与备份

```bash
docker compose --env-file "$ENV_FILE" stop
```

在具备数据库凭据注入的受限运维会话中执行 PostgreSQL 备份，避免密码出现在参数中：

```bash
docker compose --env-file "$ENV_FILE" exec -T postgres \
  pg_dump -U traceguard -d traceguard --format=custom > traceguard-$(date -u +%Y%m%dT%H%M%SZ).dump
```

策略卷备份应在服务停止后保存到访问受控、加密且纳入保留策略的位置：

```bash
docker run --rm \
  -v traceguard_policy:/source:ro \
  -v "$PWD:/backup" \
  alpine:3.20 tar -C /source -czf /backup/traceguard-policy-$(date -u +%Y%m%dT%H%M%SZ).tar.gz .
```

定期在隔离环境恢复数据库和策略备份，并核对 schema、策略摘要和代表性审计记录。Qdrant 启用时需另做 collection snapshot；不得把生产 collection 当作恢复目标。

## 升级和回滚

发布清单记录源码提交、Git tree、依赖锁摘要、基础镜像摘要、策略摘要、镜像 tag 和不可变 image ID。升级前保存当前 image ID、数据库备份和策略备份，并检查新版本 migration 与上一版本的兼容性。

构建新版本并更新受限 Compose 环境文件中的 `TRACEGUARD_IMAGE_TAG`，然后执行：

```bash
docker compose --env-file "$ENV_FILE" up -d --no-build
docker compose --env-file "$ENV_FILE" up -d --no-build --force-recreate reverse-proxy
```

Compose 会替换应用容器，但配置中的 Nginx 上游主机名在 Nginx 启动时解析。重建反向代理可刷新它缓存的容器地址，避免升级后继续连接已替换容器的旧 IP。随后验证 Compose 状态、健康端点、登录、MCP 初始化及受限工具调用。部署核对使用的镜像 ID：

```bash
docker image inspect "traceguard:${TRACEGUARD_IMAGE_TAG}" --format '{{.Id}}'
```

出现故障时，仅当 migration 明确支持旧应用版本时，才可把 `TRACEGUARD_IMAGE_TAG` 改回先前记录的不可变 tag 并执行：

```bash
docker compose --env-file "$ENV_FILE" up -d --no-build
docker compose --env-file "$ENV_FILE" up -d --no-build --force-recreate reverse-proxy
```

如果 migration 不兼容，停止回滚操作，在隔离环境恢复数据库备份并遵循经批准的恢复步骤；不要自动覆盖当前数据库。

## 故障诊断

收集 `docker version`、`docker compose version`、`docker compose ps`、相关服务末尾日志、发布清单和镜像 ID。日志提交前检查并删除用户内容、DSN、bearer token、私钥和环境变量值。配置渲染通过、开发机 smoke 或现有容器运行都不能代替干净 Linux 主机的安装、停止、备份恢复、升级和回滚验收。

## 可信 Agent Host 接入

固定任务的企业 Agent host 接入（数据面 Bearer 凭证、任务/范围改配、撤销、审批身份与隔离验收）见[可信 Agent Host 接入手册](trusted-agent-host-zh.md)。注意：数据面 Bearer token 是 host 传输层身份，**不是可传输的 TaskScope 凭据**；换进程/换 host 携带相同 session ID 不会获得授权。
