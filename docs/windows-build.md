# Windows 构建和校验

在 Windows x64 上安装 [CPython 3.14](https://www.python.org/downloads/windows/)，在源码目录运行 `build_gui.bat`。构建会创建临时虚拟环境，按 SHA-256 校验依赖、运行离线单元测试，并生成 `dist/CF-IP-Windows-x64.zip` 与 `dist/SHA256SUMS.txt`。解压整个 ZIP 后打开 `CF-IP.exe`。

该压缩包包含 GUI、Python 运行库和图标。可在 GUI 的 XML 下拉框中选用同目录的 `offline-scan.xml` 练习离线导入。外部可执行文件、抓包驱动和目标配置由使用者自行管理。

在 PowerShell 中使用 `Get-FileHash .\CF-IP-Windows-x64.zip -Algorithm SHA256`，与同批构建的 `SHA256SUMS.txt` 比较。GitHub Actions 的版本标签构建还为 ZIP 记录来源，可使用 `gh attestation verify CF-IP-Windows-x64.zip --repo another-obfs/CF-IP` 核验。ZIP 的构建证明独立于 EXE 的 Windows Authenticode 签名。

发布者可在签名机器上直接运行构建脚本，并传入 Windows SDK SignTool 路径、当前用户证书存储中的代码签名证书指纹，以及证书服务商提供的 RFC 3161 时间戳地址。脚本会在压缩前使用 SHA-256 签名并验证 EXE。

~~~powershell
py -3.14 scripts/build_windows.py --signtool "$SignTool" --certificate-thumbprint "$Thumbprint" --timestamp-url "$TimestampUrl"
~~~

常规 CI 构建使用 ZIP 来源证明。生成签名版需要发布者的签名证书。 [Microsoft SignTool 文档](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool)
