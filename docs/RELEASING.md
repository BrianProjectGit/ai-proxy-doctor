# 发布与版本固定

当前状态（2026-12-15）：

- PyPI 上 `ai-proxy-doctor` 尚未发布（名字当时可用，存在被抢注
  风险；发布需要维护者的 PyPI 账号与 token）。裸名
  `proxy-doctor` 是别人的包，永远不要从 PyPI 安装那个裸名。
- GitHub 尚无 release/tag，用户只能从 `main` 安装，无法固定版本。
  这是已知供应链短板。

维护者发布流程（待执行）：

1. 注册 PyPI 账号，先发布占位版本锁定 `ai-proxy-doctor` 名字。
2. 每版打 tag `vX.Y.Z` 并建 GitHub release，附 CHANGELOG 段落；
   安装文档改给 tag 固定命令：
   `pip install git+https://github.com/BrianProjectGit/ai-proxy-doctor.git@vX.Y.Z`
3. About 描述的检查数随数量级更新（当前 3,000+）。
