# 候选部署生成器复核

已补生成器的显式安全错误处理：新增公开端口、host 网络、非可信 upload_hop 成员或基础 TLS 监听配置漂移时拒绝生成；这些检查不受 Python -O 关闭 assert 的影响。配置和证书采用只读长格式 bind，create_host_path=false，避免缺失文件被隐式创建为目录。

使用私有目录中解包的真实 Compose 2.40.3 做离线解析，无 Docker daemon、无容器启动。输入全部为合成值，并禁用默认 .env 读取。验证仅 upload-guard 发布端口、项目构建路径正确、含空格挂载路径正确，以及五个候选必填变量逐项缺失时解析失败。测试中的零摘要镜像与 512m 内存值只是解析占位符，未选择生产配置。

首次带 `$` 路径测试发现 Compose 配置输出保留双美元符号，无法据此保证实际挂载路径，生成器因此明确拒绝 `$` 输出路径。内存值在 JSON 输出中为字符串，校验改为显式整数比较；没有改变候选的内存要求。

新增 6 项生成器测试与既有 14 项 Compose 测试共 20 项通过。HAProxy 与 Nginx 本机语法检查重跑通过；Nginx 检查仍替换了本机不存在的容器监听地址、DNS 与证书路径，不能当作容器绑定验证。

默认 docker-compose.yml、默认 Nginx 配置和 dist 未因本轮改动。下一步仍需要隔离容器运行环境，才能验证镜像用户/证书权限、只读文件系统、内存 cgroup 和网络防绕过。

[离线 Compose 证据](upload-guard-compose-offline-20260921.json) · [候选说明](../deploy/upload-guard/README.md)
