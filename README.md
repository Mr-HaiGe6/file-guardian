# 文件哨兵 FileGuardian

一个只在你本机运行的 Windows 文件盘点、实时记录与清理决策工具。它**不替你删除任何东西**，只负责把这些事说清楚：

1. **磁盘里有什么** —— 每个盘、每一层目录占多少空间、包含多少文件、最早文件何时创建、最近何时改动。
2. **之后文件被谁动过** —— 后台用 `ReadDirectoryChangesW` 实时记录创建 / 修改 / 删除 / 重命名；结合 Sysmon（可选）、NTFS 下载标记和进程启动时间给出证据强度分档的归因。
3. **哪些文件重复** —— 按内容哈希（先比大小，再比前 128 KB 局部指纹，最后整文件 BLAKE2b）找出全盘内容完全相同的文件，列出每一份所在的所有路径；可回收空间已扣除 NTFS 硬链接（多个路径共享同一份数据的情况会单独标出）；支持按浪费空间、文件大小、文件名、份数排序。
4. **该不该删由你决定** —— 把「工具不认识的目录」「可再生缓存」分别列出来，你逐个标记「保留 / 可删 / 待定」并写备注；标记保存在本地数据库，可导出成你自己的待删清单。

只依赖 Python 3.10+ 标准库，无需安装任何第三方包，不联网（除面板监听 127.0.0.1），默认不装任何服务/驱动。想要进程级「确认」归因，可选装微软官方 Sysmon（见下文「精确归因」）。

---

## 快速开始

```powershell
cd file-guardian

python guardian.py scan             # 1) 单次扫描全部固定磁盘（同时生成 report.html 静态快照）
python guardian.py serve            # 2) （推荐）启动本地面板；实时记录默认随面板一起启动（可在文件动态中手动关闭实时监听）
python guardian.py dup              # 3) 单次分析全盘重复文件（同样会更新 report.html）

# 可选：
python guardian.py watch            #    只想后台记录、不开面板时用；面板在跑时不必运行（单实例锁会拒绝第二个）
python guardian.py install-task     #    不想开面板、但想登录后自动后台记录时，加入启动文件夹
```

> 所有读写数据库的命令（`scan` / `serve` / `watch` / `dup` / `status` …）启动时都会**自动建表并迁移**，新装环境下不需要先手动 `init`。
> 面板的「文件动态」页顶部有实时监听开关：默认开启，不需要记录新文件时可以关掉（只影响之后的记录，已记录的事件保留；开关选择会被记住，下次启动面板仍沿用）。
> 单实例保护：面板内嵌的监听和独立 `watch` 共用 `data/watch.lock` 独占句柄锁（`watch.pid` 仅用于诊断显示），同一份数据目录同时只会有一个记录器在工作。

> **`python` 敲了没反应？** Windows 自带一个微软商店占位别名 `%LOCALAPPDATA%\Microsoft\WindowsApps\python.exe`（0 字节，运行后无任何输出）。如果你的 PATH 里它是第一个，`python xxx.py` 会静默退回。用本机的 `py` 启动器即可（`py -0p` 可看已装版本），或直接用双击/命令行运行本目录的 `guardian.cmd`：`.\guardian.cmd serve` 等价于 `python guardian.py serve`。也可以到「设置 → 应用 → 高级应用设置 → 应用执行别名」关掉 python.exe / python3.exe 的商店别名。

> 如果 `install-task` 因权限或安全软件拦截无法写入启动文件夹，会提示手动方式：`Win+R` 输入 `shell:startup`，把指向 `pythonw.exe "…\guardian.py" watch --quiet` 的快捷方式放进去；或在「任务计划程序」里建一个“登录时触发”的任务运行同样命令。命令行里的 `watch` 需要保持窗口开着（可用 `pythonw` 无窗口运行）。

其他命令：

| 命令 | 作用 |
| --- | --- |
| `python guardian.py report` | 生成可离线打开的静态 `report.html`（只读快照；`scan` / `dup` 结束时默认也会自动生成，加 `--no-report` 可跳过） |
| `python guardian.py sysmon` | 查看 Sysmon 精确归因是否就绪；`--follow` 只靠 Sysmon 常驻记录创建/删除/改创建时间（不含普通内容修改） |
| `python guardian.py dup [--min-size 1] [--sort wasted\|size\|name\|count] [--order desc\|asc] [--q 关键词]` | 单次分析全盘重复文件（默认 ≥1 MB，结果入库并更新 `report.html`；也可在面板「重复文件」页操作） |
| `python guardian.py note <路径> keep\|delete\|review\|clear -m "备注"` | 命令行打标记 |
| `python guardian.py export` | 打印你标记为「可删」的路径清单（不会删） |
| `python guardian.py status` | 查看记录器是否在跑、上次扫描结果、磁盘占用、标记统计 |
| `python guardian.py scan --root D:\某目录` | 只扫描指定目录（可多次指定，快速试用；默认同时生成 `report.html`，`--no-report` 跳过） |
| `python guardian.py watch --root D:\某目录` | 独立后台记录器，只监控指定目录；`serve` 已自带记录，一般无需单独运行 |
| `python guardian.py uninstall-task` | 移除开机自启 |

---

## 面板里有什么

- **总览**：磁盘占用、入库文件/目录数、事件数（按证据强度分档）、你的标记统计、空间占用 Top 类别。
- **待你定夺**：体积 ≥ 20 MB 且知识库**不认识**的目录 —— 最可能是你忘了的个人项目/资料/绿色软件/解压物。只给事实（大小、文件数、最早创建、最近修改），不替你下结论。可筛选、标记、写备注。
- **清理候选**：知识库判定为「可再生缓存/临时文件/日志」的目录。只有明确的缓存子目录才会标为可再生（例如 `.m2\repository`、`.cargo\registry` / `.cargo\git`、`.gradle\caches`、`.npm\_cacache`、`.bun\install\cache`、pnpm `store`、浏览器缓存、崩溃转储、旧更新包、Playwright 内核等）；父目录含配置、凭据或已安装工具（如整个 `.m2`、`.cargo`、`.gradle`、`.npm`）默认按「谨慎」处理，不会进清理候选。每条都写明「它是啥」和「常见做法」。
- **空间地图**：从磁盘根逐层下钻的目录浏览器，每行有大小、文件数、所属说明、状态，可直接标记。
- **文件动态**：后台记录器记下的每一次创建 / 修改 / 删除 / 重命名（手动创建的文件也会记录），带归因证据（可展开看原始 JSON）。顶部有「实时监听」开关（默认随 `serve` 启动、默认开启；可关闭，开关状态持久保存），并显示当前生效的**归因引擎**（启发式 / Sysmon）；某个监控目录读不了、缓冲溢出丢事件或自动重连时，会显示逐目录健康告警与历史缺口次数（缺口持久化在 `watch_gaps` 表；重连或补扫只能恢复之后的状态，缺口期间的进程归因无法补回）。
- **重复文件**：按内容哈希分析全盘（可设最小文件 100 KB / 1 MB / 10 MB / 100 MB；默认沿用忽略规则跳过 WinSxS、node_modules、缓存等），按「重复组」列出文件名、单文件大小、份数、可回收空间、完整哈希和**每一份所在路径**（硬链接会标出，不重复计入可回收空间）；支持按浪费空间 / 文件大小 / 文件名 / 份数排序（再点一次切换升降序）、按文件名或路径筛选、展开全部路径；列表可切换「分页视图」（每页 50 组，带页码/上一页/下一页/首末页，路径默认折叠点开查看）和「分组视图」（卡片一次展开，可加载更多）。每次分析都会重新全盘扫描并整体覆盖上一次结果，不做跨次结果缓存。只列出，不删除。
- **应用**：微软商店（MSIX）应用清单及其数据目录大小（对应 `%LOCALAPPDATA%\Packages\<家族名>`）、桌面程序清单。
- **进程**：当前进程列表（PID、内存、启动时间、可执行文件路径），并标出程序本体位于 Temp / Downloads / AppData 等用户可写目录的进程。

面板按钮：右上角「重新扫描」会在后台重扫（不阻塞页面）；「导出『可删』清单」下载 `delete-list.txt`。

---

## 它是怎么知道「谁创建的」

| 证据 | 可信度标签 | 原理 |
| --- | --- | --- |
| Sysmon 的 FileCreate(11) 记录创建、FileDeleteDetected(26) 记录删除 | **确认** | 见下方「精确归因」（需管理员安装一次 Sysmon）；带进程映像、PID、命令行、父进程 |
| Sysmon 的 FileCreateTime(2) 记录某进程修改了文件创建时间 | **确认**（仅「改创建时间」事件） | 独立记为 `ctime_changed`；**不会**拿来确认创建者或普通内容修改 |
| 文件带 `Zone.Identifier` 备用数据流 | **高** | 浏览器下载时写入的 NTFS 流，含 `HostUrl` / `ReferrerUrl` |
| 事件前后有新进程启动 | **推测** | 创建时间落在事件前 6 秒~后 2 秒的进程列表 |
| 普通内容修改 / 删除没有精确证据 | **未知** | 只记录时间、路径与变化本身；没有证据就不贴「确认」 |

归因逻辑在 `core/watcher.py` 里通过 `Attributor` 接口解耦：`SysmonAttributor`、`HeuristicAttributor`，以及扩展点 `EXTRA_ATTRIBUTORS`（接入 Windows 审计、ETW 等新证据来源时继承 `Attributor` 并实现 `probe()` / `lookup()` 即可）。记录器每次启动（`serve` / `watch`）时探测一次可用后端：装了 Sysmon 且通道可读就自动切到 Sysmon；没装就用启发式兜底，**不需要改配置**。`SysmonAttributor` 排在前面、启发式作为兜底；Sysmon 事件类型严格一一对应，且 Sysmon 本身不记录普通文件内容写入——所以普通「修改」在仅装 Sysmon 时仍标为「未知」，若同时检测到改创建时间证据会另记一条 `ctime_changed` 事件（界面「T 改创建时间」）。重命名事件 Sysmon 不直接记录，仍只靠启发式推断。
**完整性边界**：这里的监听是「目录通知 + Sysmon 子集」，不是全量底层写入审计——忽略规则会跳过缓存/临时路径，`.log` / `.tmp` 等扩展名的修改不单独记录，短时间同文件修改会合并，缓冲区溢出可能丢失事件；若目标是「每一次底层写入及其进程」需要更底层的文件系统过滤驱动/ETW 方案。

**能力边界（不骗你）：**

- 扫描之前就存在的文件，Windows 本身不记录创建者，工具不瞎猜；旧文件若带 NTFS 下载标记仍能在事件里看到。
- `推测` 只是候选进程（比如你刚打开某个安装器），不是铁证；常驻程序（如某个后台 CLI/守护进程）创建文件夹，靠「新进程」窗口抓不到，会记为「未知」——这正是要装 Sysmon 的原因。
- 文件夹的整体创建者通常就是创建它的进程，但之后里面每个文件由谁写入，只有监听期间才能逐个记录。
- 系统服务（以 SYSTEM 运行）的回溯性归因有限；免管理员时拿不到「哪个 PID 写了这个文件」的系统接口（句柄枚举只能看到同用户进程，且对瞬时创建的文件夹无效）。
- 知识库里的「可再生 / 常见做法」是经验性说明，不是删除担保。正在运行的程序占用的文件删不掉；删 pnpm/yarn 缓存会影响已有项目（需重新安装依赖）；删 Conda 环境等于删对应 Python 环境。

---

## 精确归因：装一次 Sysmon（可选，管理员）

不管普通 `watch` 是否在跑，只要机器上装了微软 Sysinternals 的 Sysmon，工具在记录器**下次启动**（`serve` 或 `watch`）时会自动探测到并启用 `SysmonAttributor`，把每个文件事件和 Sysmon 的 FileCreate / FileDelete / FileCreateTime 记录按「路径 + ±8 秒」配对，命中时把归因从「推测」升级为「确认」，并显示进程名、PID、完整命令行、父进程。没装时不会调用 Sysmon，纯启发式照常监听；装好后重启服务即可自动切换，无需改代码或配置（`watch_status` / `cmd_status` 与面板会显示当前引擎）。

安装（只做一次，需要管理员 PowerShell）：

```powershell
cd file-guardian
powershell -ExecutionPolicy Bypass -File tools\install_sysmon.ps1
```

脚本会从 `download.sysinternals.com` 下载官方 Sysmon64，用 `tools\sysmon-config.xml`（只排除 `file-guardian\data\` 和 WinSxS 的噪音）注册为 `Sysmon64` 服务。删除事件使用 `FileDeleteDetected`（事件 26），只记录「谁删了哪个路径」，**不会归档保存被删文件的内容**；若配置里改回 `FileDelete`（事件 23），Sysmon 会在卷上的受保护 `Sysmon` 归档目录额外留存副本、占用空间并保留敏感内容。已安装旧配置时可再执行 `Sysmon64.exe -c tools\sysmon-config.xml` 重新应用。安装后：

```powershell
python guardian.py sysmon     # 应该显示「事件通道可读: 是」
# 重启正在运行的面板或 watch（或新开终端运行 watch），启动日志会显示「归因引擎: Sysmon 精确归因」
python guardian.py watch      # 照常运行；命中 Sysmon 的事件标为「确认」
```

- 若 `sysmon` 提示「无权限读取 Sysmon 通道」，说明该通道只允许管理员读取——用管理员终端运行 `watch` 即可。
- 只想靠 Sysmon 记录创建 / 删除 / 改创建时间（不跑 `watch`；不含普通内容修改）：`python guardian.py sysmon --follow`（同样需可读通道）。
- 卸载：管理员 PowerShell 执行 `& "$env:TEMP\fileguardian-sysmon\Sysmon64.exe" -u`，或 `sc delete Sysmon64`（先 `sc stop Sysmon64`）。
- 隐私提示：Sysmon 会把文件创建/删除/改创建时间/进程启动写进本机 Windows 事件日志，仅存本机；配置排除了本工具自己的数据目录，但没有排除其他路径；删除记录不保留文件内容副本。

---

## 数据与配置

全部在 `file-guardian/data/`：

- `guardian.db`（SQLite，WAL 模式）：`dirs` 目录清单、`files` 特殊目录文件与下载标记、`events` 事件流水、`decisions` 你的标记、`apps` 应用快照、`dup_runs` / `dup_groups` 重复文件分析结果（含 `paths_l` 搜索列，分页在 SQL 层完成）、`watch_gaps` 监听缺口记录、`scans` / `meta` 状态。

### 实时监听的可靠性

- 每个监控根目录有独立读取线程和健康状态（`meta.watch_roots_health`：`starting / ok / error / gap`）。读不了或读失败后不会静默退出，而是按 1s→2s→…→30s 退避自动重连，面板和 `status` 会显示具体是哪个目录、什么错误。
- `ReadDirectoryChangesW` 缓冲区溢出（包括「调用成功但返回 0 字节」的情况）会识别为丢事件缺口，重新挂载监听并把缺口起止时间写入 `watch_gaps`（`kind=overflow`，目录不可读则为 `disconnect`）。
- 局限：重连或重新补扫只能恢复之后的监听状态和现状，**缺口期间丢失的事件与其进程归因无法补回**。
- 重命名配对按监听根目录分别维护并带 3 秒超时：**先完整处理旧名/新名配对，再决定哪些路径可入库**（忽略目录里的中间通知不会拆散配对或造成错误拼接；只有一侧可见时分别记 `renamed_from` / `renamed_to`，两侧都可见才合并为 `renamed`）；不同根目录不会串线，过期或落单的一半保留为独立事件；缓冲区溢出/断线时会清空该根目录待配对状态，避免跨缺口关联。重复文件遍历会跳过目录联接点/符号链接（reparse point），避免循环或越界。
- 单实例与清理：`data/watch.lock` 以 Windows 独占共享模式（共享模式 0）打开作为跨进程原子锁，崩溃时由系统自动释放；`data/watch.pid` 仅用于显示诊断。监听主循环整体包在 `try/finally` 中，正常停止或中途异常都会关闭读取句柄、结束读取线程、写回缺口结束时间、清零心跳/健康状态、释放锁并关闭数据库连接；`serve` 每次请求不再重复建表。
- `config.json`：`scan_roots`（默认全部固定磁盘）、`watch_roots`（默认用户主目录 + 其他磁盘）、`ignore_patterns`（后台记录忽略的缓存噪声路径）、`min_unknown_mb`（默认 20）、`min_regen_mb`（默认 5）。

扫描结果只保留最新一次；`events` 与 `decisions` 长期保留（事件超过 25 万条时自动裁剪最旧的 5 万条）。

## 安全说明

- 面板只绑定 `127.0.0.1`，没有对外网络功能；前端无外部资源。
- 静态资源接口只提供 `web/` 目录内的文件：拒绝绝对路径/盘符路径（Windows 上 `os.path.join(root, "D:/…")` 会丢弃 root）、UNC、`..`、ADS 冒号及符号链接逃逸（对 URL 解码后再校验最终 `realpath` 必须位于 `web/` 内）。
- 工具没有任何删除 / 移动文件的代码路径；导出清单也是纯文本。
- `watch` 只读取目录变更通知、文件时间戳与下载标记，不读取文件内容（Zone.Identifier 流除外）。
- 重复文件分析只以只读方式打开文件计算哈希，不修改、不删除任何文件（结果只写入 `data/guardian.db`）。
- 单实例锁 `data/watch.lock`（独占句柄）+ `data/watch.pid`（诊断）：重复启动 `watch` / 内嵌面板会提示已在运行。
