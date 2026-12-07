# 日志格式测试夹具

此目录中的访问日志均为自编测试数据，不复制生产日志或外部项目的日志内容。客户端地址使用文档专用 IPv4/IPv6 地址，主机名使用 `.test` 示例域名。

每个 `.log` 文件保存一种格式的原始行，配套 `.expected` 文件按行保存预期的标准化字段，字段顺序为：

`epoch|IP|status|method|host|URI|user-agent|referer`

样例时间固定在 2026-11-21 11:59 UTC。`combined.log` 中的 `/iso8601-path` 使用 ISO 8601 时区写法（`2026-11-21T19:59:10+08:00`），预期 epoch 与同一时刻的 CLSF 写法一致。`detection-candidates.expected` 和 `detection-watch.expected` 是混合格式样例的聚合检测契约，分别按 TSV 列出预期封禁候选及 WATCH 结果。新增或修改样例时，同时更新对应字段黄金结果和检测契约，并运行 `bash tests/test_log_fixtures.sh`。

检测契约字段：封禁候选为 `IP、原因、计数、阈值`；WATCH 为 `IP、规则、计数、阈值、窗口秒、接口`。安全负例中的伪造 IP 只出现在 URI、UA 或 Referer，预期客户端 IP 必须仍来自原始日志规定的来源地址字段。`combined.log` 中的 `/files/app.tar.gz` 是恶意路径排除负例：路径命中测试用 `EVIL_PATH` 但被 `EVIL_EXCLUDE` 豁免，不应出现在封禁候选中。不要把样例中的攻击路径、UA 或地址改成真实用户数据。
