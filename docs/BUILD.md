# 构建与自测

目标为 Windows x64。准备 Visual Studio 2022 C++ 桌面开发工具及 Windows SDK、CMake 3.24 以上、.NET 10 SDK、Python 3.10 以上。使用 x64 PowerShell。桌面端运行脚本需 PowerShell 7.4 以上，默认查找 Program Files 中的 PowerShell 7。请在仓库根目录执行。

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
dotnet publish gui/DiskCenter.csproj -c Release --no-self-contained -o build/release-gui
.\build\release-gui\DiskCenter.cmd
```

先构建命令行内核，桌面项目会从 build/Release 复制 ntfs-backup.exe。保留输出目录中的 DLL、脚本、tools 子目录及命令行程序。其他电脑运行桌面端需安装 .NET 10 Desktop Runtime x64。快照等操作还需要相应权限。

## 先跑一个不接盘的例子

```powershell
python tests/ntfs_cli.py build/Release/ntfs-backup.exe NtfsCliTest.test_fragmented_mft_with_resident_and_nonresident_lists
```

该测试使用临时文件模拟分段的主文件表，验证命令行解析。它没有启动桌面重建或模拟 CHKDSK。

CTest 应列出 layout-short-read、io-faults、layout-cli、ntfs-cli。只出现两项时，请检查 CMake 是否找到了 Python。Windows 创建符号链接的权限可能影响个别测试。

本仓库不含构建好的二进制、私人样例盘、故障盘日志和本机专用验收脚本。使用 Windows 系统库，包括 WinSQLite3、VSS 和 BCrypt。构建不需要上传镜像。
