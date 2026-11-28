NDAS 离线病毒库更新器 —— 360 误报申诉材料
===========================================
日期：2026-11-28
开发者：NDY-A
开源项目：https://github.com/NDY-A/ndas-security-center （MIT 许可证）
相关项目：NDAS 安全中心（自研杀毒软件，C#/.NET 8 + WinUI3 + C++ 原生组件）

一、用途
本程序用于给已安装 NDAS 安全中心的电脑“离线”安装最新病毒库（签名数据）。
适用场景：内网、虚拟机等无法访问 GitHub 在线更新的机器。
程序不联网、不驻留、不监听端口、不收集数据。

二、文件与哈希（本次提交）
1) NDAS-Update-2026.11.28.69.exe
   size   14,347,264
   MD5    E1BA1E4D925F84BB635AE1381F4EC3D8
   SHA256 E7E5C7DBC0E259CF726F0CB29722C2DD76E18F71FC564D43A07308308BD13811
2) NDAS-Signatures-2026.11.28.69.msi
   size   13,971,456
   MD5    F07DC783028417F606A8BDB61CA377BC
   SHA256 CF788E46BA3306C6456E8F0FFD885ECDC09E42D66D5EDE0A97CD05B67AEEAF2B
3) 历史版本（360 曾报 HEUR/QVM202.0.B4F9.Malware.Gen 并拦截）
   NDAS-Offline-Update-2026.11.28.69.exe
   size   19,241,984
   MD5    20C6F0CD01EC27A53FA7AB31EEF8AF64
   SHA256 C5F6E3123E5BCB1698253FF6F1273E4B4A552EB50D7C482D447D81206D0494B9
   （360 日志中记录的拦截 MD5 为 04e4787dc969bde7b440c31f37b553f0，请一并核查；
     新构建的 exe 已加入随机构建标记，哈希与上述均不同）

三、程序行为（全部公开源码，见 source/ 目录，可自行编译比对）
1. 双击后仅显示“是否安装 NDAS-<病毒库版本>？”确认窗口，用户确认后才继续。
2. 需要管理员权限，用于调用 NDAS 自身的组件：
   NdasGuard.exe --disarm / --arm（本机自研杀毒软件的自保护开关）、
   停止/启动 Windows 服务 NDASService、结束 NDAS.exe 界面进程。
   以上均为本机已安装的 NDAS 安全中心组件，不是第三方进程。
3. 将内嵌的 MSI 释放到 %TEMP%，再调用系统 msiexec.exe 安装
   （产品名“NDAS 病毒库 <版本>”，在“应用和功能”中留下标准 MSI 安装记录），
   安装目录为当前用户 %LOCALAPPDATA%\NDAS\signatures\current。
4. 安装前把旧病毒库备份为 current.bak-<时间戳>，失败自动回滚。
5. 日志仅写 %TEMP%\NDAS-OfflineUpdater.log。
6. 不联网、不写启动项或计划任务、不注册服务/驱动、不修改浏览器、不收集用户数据。

四、误报情况
360 实时防护先后报告：
- HEUR/QVM202.0.B4F9.Malware.Gen（旧版 exe）
- Trojan.Generic（内嵌 MSI 的 exe）
文件被阻止访问/删除。该工具为自研杀毒软件的病毒库安装器，源码全部公开可审计；
此前同类 QVM 误报也出现在 NDAS 自身编译产物上（见 NDAS 开源仓库提交记录）。
请复核并解除误报/加入白名单。如需进一步信息，可通过 NDAS 开源仓库联系作者。

五、源码
source/ 为完整 C++ 源码（Win32 对话框 + msiexec 调用）、build.ps1 构建脚本与图标，
可用 Visual Studio 2022（VC145）与 WiX 5 自行编译复现。
