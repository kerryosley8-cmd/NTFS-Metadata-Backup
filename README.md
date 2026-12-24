# NTFS Metadata Backup

Windows 上的 NTFS 元数据备份与恢复实验工具 · 桌面端 DiskCenter 0.13.0 · 命令行 0.11.0

趁盘还正常，先把文件目录、位置等信息存一份。如果哪天目录坏了，文件内容还留在原地，这份记录能不能帮上忙？

**我不知道它在你的故障盘上是否有用。** 我把源码、失败案例和假设放在这里，欢迎拿去改，也欢迎直接指出哪一步想错了。

[下载 Windows x64 实验版](https://github.com/kerryosley8-cmd/NTFS-Metadata-Backup/releases/tag/v0.13.0) · [如何编译和测试](docs/BUILD.md) · [实验记录](docs/EXPERIMENTS.md) · [我可以贡献什么](CONTRIBUTING.md) · [MIT](LICENSE)

下载 Release 中的 DiskCenter 压缩包，完整解压后打开 `DiskCenter.cmd`。需要 .NET 10 Desktop Runtime x64 和安装在标准位置的 PowerShell 7.4 或更高版本。先在测试数据上熟悉操作，保留重要文件的独立备份。请勿在故障原盘上试验。

![DiskCenter 演示界面，盘名和序列号为虚构数据](docs/backup.png)

## 先看自己手头有什么

| 当前情况 | 可以尝试 | 限制 |
| --- | --- | --- |
| 盘还正常 | 点联机 NTFS 卷 → 恢复信息与 ZIP → 在线备份恢复信息。保存到另一块物理盘，再点校验 ZIP | 需要快照权限。ZIP 不包含全部文件内容，不能替代文件备份 |
| 有故障前的 ZIP 和故障时的整盘 RAW | 备份包与镜像 → 恢复信息与 ZIP → 从 ZIP 故障提取。先试一个已知路径，输出到新目录 | 原位置可能被覆盖或复用，文件名相同也要单独核对内容 |
| 主文件表入口及镜像同时清零 | 备份包与镜像 → 磁盘镜像 → 重建 NTFS 镜像副本（实验） | 限定布局，生成新文件，需整盘大小的空间及额外工作空间。不会运行 CHKDSK |
| 只有 ZIP，硬盘和镜像都不在了 | 可以校验或查看保存的信息 | 没有足够的数据恢复完整文件 |
| 硬盘已经出事，之前没备份 | 先保护现有数据。请勿为了测试在原盘上制造故障 | 现在采集的信息无法补出故障前的状态 |

## 你可以从哪里开始

- 想复现小实验，可以从 [tests/ntfs_cli.py](tests/ntfs_cli.py) 中的合成文件系统开始。基本测试无需连接测试盘。
- 想检查一次重建为什么会被拒绝，读 [gui/ImageRebuild.cs](gui/ImageRebuild.cs) 中的 `Plan`。这里集中列出了许多仍需质疑的假设。
- 想改动底层解析、历史提取或快照封装，分别查看 [src](src)、[gui](gui) 和 [tools](tools)。不要在唯一的原始数据上试代码。

**别把元数据 ZIP、镜像、私人文件名、恢复密钥或原始日志贴到公开 issue。** 目录和数据位置也可能泄露隐私。请使用[脱敏反馈模板](.github/ISSUE_TEMPLATE/experiment.md)。
