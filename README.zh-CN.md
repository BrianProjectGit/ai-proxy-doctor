# sing-box-doctor 🩺

[![CI](https://github.com/BrianProjectGit/sing-box-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/BrianProjectGit/sing-box-doctor/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)](pyproject.toml)

**检查你的 [sing-box](https://sing-box.sagernet.org/) 配置有没有 DNS 泄漏、FakeIP 配置错误和危险的默认设置。**

`sing-box check` 只能告诉你配置能不能解析，不能告诉你明文 DNS 正在直连泄漏、FakeIP 网段和局域网冲突、或者 Clash API 绑在 `0.0.0.0` 上还没有密钥。sing-box-doctor 就是干这个的。

- 🔒 **零依赖**：纯 Python 3.10+ 标准库
- 🕵️ **离线只读**：不联网、不改你的配置
- 🧪 **适合 CI**：`--json` 输出 + 明确的退出码
- 📱 **懂移动端**：能查出 iOS 的 `enforceRoutes` 等平台坑
- 🧩 **新旧格式都认**：现代 `"type": "https"` 和旧版 `"address": "https://..."` DNS 写法都支持

[English README](README.md)

## 快速开始

```bash
pip install sing-box-doctor        # 或 pipx install sing-box-doctor
sing-box-doctor config.json
```

不想安装也可以直接从源码运行：

```bash
git clone https://github.com/BrianProjectGit/sing-box-doctor
cd sing-box-doctor
PYTHONPATH=src python3 -m sing_box_doctor config.json
```

## 检查内容

| 类别 | 检查项 |
| --- | --- |
| DNS 服务器 | 明文 UDP/TCP DNS、使用本地/系统解析器、加密 DNS 经 `direct` 出站、detour 指向不存在的 outbound |
| DNS 策略 | `dns.final` 缺失或指向不存在的服务器、HTTPS/SVCB 查询未拒绝、AAAA 与 FakeIP 的配合、DNS 规则引用不存在的服务器或规则集 |
| FakeIP | 有 TUN 却没开 FakeIP、FakeIP 定义了却没有规则路由过去、FakeIP 网段与局域网私有网段重叠、CIDR 不合法 |
| 路由 | `route.final` 缺失/不存在、`final: direct` 导致默认泄漏、引用不存在的 outbound/规则集、没有国内直连分流规则、`auto_detect_interface` 关闭 |
| 暴露面 | Clash API 绑 `0.0.0.0` 且无密钥（或有密钥仍警告）、`mixed`/`http`/`socks` 入站无认证监听所有接口 |
| 平台 | `enforceRoutes: true`、没开 `cache_file`（重启丢 FakeIP 映射和规则集缓存）、TUN 的 `auto_route`/`strict_route` 关闭 |
| 卫生 | tag 重复、`tls.insecure: true`（等于主动关闭证书验证） |

每条发现都有稳定的代码（如 `dns/plaintext`）、严重级别（`error` / `warn` / `info`）、JSON 路径和具体的修复建议。

## 用法

```text
usage: sing-box-doctor [-h] [--json] [--strict] [--quiet] [--version] config
```

退出码：`0` 无错误（警告默认不失败，`--strict` 时失败）、`1` 有错误、`2` 配置读不了或 JSON 不合法。

## 常见问题

**能替代 `sing-box check` 吗？**
不能，两个一起跑。`sing-box check` 查格式，sing-box-doctor 查意图。配置完全合法也照样可以泄漏 DNS。

**会把我的配置上传吗？**
不会。本地离线静态分析，UUID 和服务器地址不会离开你的机器。（但也不要把真实配置贴到公开 issue 里。）

**我就是故意用明文 DNS / `final: direct`，怎么让它闭嘴？**
发现只是建议：只有 `error` 才会让退出码失败（警告需要 `--strict`）。如果某条警告正是你的刻意设计，忽略即可，输出里的代码会告诉你你覆盖的是哪条假设。

## 贡献

欢迎提交新的检查项，尤其是你亲自踩过的泄漏坑。见 [CONTRIBUTING.md](CONTRIBUTING.md)。如果它帮你抓到过一次泄漏，点个 ⭐ 能帮更多人赶在运营商之前发现问题。

## 许可证

[MIT](LICENSE)
