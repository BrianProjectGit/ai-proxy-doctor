# 发布与版本固定

当前状态（2026-12-25）：

- PyPI 上 `ai-proxy-doctor` 已发布（v0.87.0，trusted
  publishing + attestation，publish.yml 由 tag 触发、
  pypi 环境人工批准）。裸名 `proxy-doctor` 是别人的包，
  永远不要从 PyPI 安装那个裸名。
- GitHub 已有 release/tag（v0.87.0），用户可固定版本。

维护者发布流程：

1. 里程碑版本打 tag `vX.Y.Z` 并建 GitHub release，附
   CHANGELOG 段落；publish 工作流停在 pypi 环境等批准。
2. 日常版本只进 GitHub main；安装文档以 PyPI 为主、
   git 安装为最新 main 备选。
3. About 描述的检查数随数量级更新（当前 3,000+）。
