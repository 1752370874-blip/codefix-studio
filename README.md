# CodeFix Studio · 离线代码审查工作台

一个**完全离线**的代码审查 + 修复工具：309 条规则库 + 污点分析 + Python AST 语义检查，
覆盖 44 种语言/文件类型，既能当 Windows 桌面应用双击打开，也能当命令行工具挂进 CI。
零第三方依赖，纯 Python 标准库。

不光能查出问题，还能**精确地修**：每条修复都是最小字符区间改动，写完自动做
「语法校验 + 复扫验证」，验证不过整文件回滚。

## 下载（Windows）

不想装 Python，直接下现成程序 —— 都在 [Releases](../../releases/latest) 里，附 SHA256 校验值：

| 文件 | 说明 |
|---|---|
| `CodeFix-Setup-1.0.0.exe` | 安装包：装完有开始菜单 / 桌面图标，可选右键菜单 |
| `CodeFix.exe` | 免安装单文件：双击即开，目标机器不需要装 Python |

两个 exe 只放了 Release 附件，不占仓库体积；从源码自己打包见 [打包与安装包](#打包与安装包)。

```bash
python app.py                 # 源码版：打开桌面应用（本地窗口，不联网）
python codefix.py scan .      # 命令行审查当前仓库
python codefix.py fix         # 预览修复方案（补丁 + 理由 + 验证结果）
python build.py --installer   # 从源码打安装包 -> dist/
```

## 打包与安装包

`dist/CodeFix.exe`（约 9.8 MB）是单文件可执行程序，**目标机器不需要装 Python**，
拷过去双击就能用，也可以直接发给同事：

```bash
python -m pip install pyinstaller   # 只有打包的机器需要装
python build.py                     # -> dist/CodeFix.exe
python build.py --onedir            # 目录版，启动快一些，但整个文件夹要一起发
python build.py --installer         # 顺带编译 -> dist/CodeFix-Setup-1.0.0.exe
```

打包后**仍然需要 Edge 或 Chrome**：窗口是用浏览器「应用模式」开的，不是自绘 GUI。
没有 Chromium 内核浏览器时会退回默认浏览器打开（有地址栏，功能一样）。

两个打包时容易踩的点，`build.py` 里已经处理好了：

- `ruledb/*.json` 和 `studio/ui/*` 是运行时才读的文件，PyInstaller 只跟 `import`，
  必须用 `--add-data` 显式带上；
- 打包后 `__file__` 指向临时解包目录，资源路径要走 `sys._MEIPASS`
  （`codefix/ruledb.py` 与 `studio/server.py` 里的 `_res_dir()`）。

用 `--windowed` 打出来的 exe 没有控制台，所以 `app.py` 把启动异常接到
原生 MessageBox —— 双击后什么都不发生是最难排查的故障。

### 图标

图标不是 PyInstaller 默认那个蓝色方块，是 `assets/codefix.ico`：靛蓝渐变圆角底板 +
白色放大镜环 + 青色 `</>`。七个尺寸各用一套版式，不是一张图缩七遍：

```bash
python tools/make_icon.py       # 重新生成 ico / 界面图标 / 安装向导侧边图
```

| 尺寸 | 版式 | 为什么 |
|---|---|---|
| 256 / 128 / 64 / 48 | 完整 `</>`，笔画 20 | 有地方放斜杠 |
| 32 / 24 | 只留 `<>`，笔画加粗到 28 | 斜杠会糊成一根竖线 |
| 16 | 连字形都去掉，只留放大镜 | 512 坐标系的 24px 间隙缩到 16px 只剩 0.75 像素 |

两个坑记一下：

- **不能按目标尺寸去渲染**。Edge 的 `--window-size` 有最小值，传 96×96 这类小尺寸
  时它会按最小窗口渲染、再裁到 96×96，拿到的是图标左上角的放大局部。现在统一渲染
  三张 1024 主图，再逐级折半降采样（等价 mipmap），小尺寸的笔画边缘明显更干净。
- **截图是异步落盘的**。进程 exit 0 时文件还没出现，大约 0.5 秒后才写到磁盘，
  按退出码判成功会全部误判成失败。现在轮询到文件大小连续两次不变才读。

`studio/ui/index.html` 里加了 `<link rel="icon">`：应用模式下窗口图标取自页面
favicon，不是 exe 的资源图标，少了这行任务栏上就是个空白方块。

### 安装包

`installer.iss` 用 Inno Setup 6.5+ 编译（`python build.py --installer` 会自动调
`ISCC.exe`）。几个刻意的选择：

- **`PrivilegesRequired=lowest`**：装到 `%LOCALAPPDATA%\Programs`，全程不弹 UAC。
  这类开发工具没必要进 `Program Files`，装不装也不该惊动管理员。
- **右键菜单写 `HKCU`**：同样免提权，卸载时 `uninsdeletekey` 自动清干净。
  文件夹和目录空白处各挂一条，分别传 `%1` 和 `%V`。
- **右键菜单默认不勾**：装个工具就往资源管理器里塞条目很讨厌，勾不勾让用户决定。
- **缺浏览器只提醒不拦截**：用户完全可能想先装工具、回头再补浏览器。

安装包自带了简体中文语言包（`installer/ChineseSimplified.isl`），不依赖用户机器上
装的是哪个版本的 Inno Setup。

## 两种用法

### 桌面应用

```bash
python app.py
```

启动后在 `127.0.0.1` 随机端口起一个本地服务，用系统自带的 Edge/Chrome 以
`--app` 模式开一个无地址栏的独立窗口 —— 看起来是桌面软件，实际上是本地页面，
**不依赖网络、不上传任何代码**。

窗口里能做的事：

- 选目录 → 扫描（带进度条），按文件/按规则两种分组
- **把文件夹直接拖进窗口** → 立刻扫描（详见下一节）
- 按严重级别（阻断/严重/重要/次要/提示）和置信度（确定/很可能/启发式）筛选
- 点任意问题看详情：CWE 编号、成因、修复建议、**上下文源码**
- 「修复格式问题」按钮：逐条列出补丁（改前 / 改后 / 为什么这样改），
  可切「安全修复」与「包含待确认」两档，每个文件带验证结果，确认后落盘并自动备份；
  底部列出「命中规则但这次没动」的条目和原因，修复完成页可一键「撤销这次修复」
- 侧栏「提交前拦截」：看当前仓库的 pre-commit 钩子状态，一键装/换模式/卸载
- 导出 HTML / Markdown 报告

```bash
python app.py --serve --port 8811   # 只起服务，用浏览器手动打开
python app.py --path ../svc-a       # 指定启动时的扫描目录
python app.py ../svc-a              # 同上；把文件夹拖到 exe / 快捷方式上就是这个效果
```

### 拖放：两条路，能力不一样

**把文件夹拖进窗口** —— 立刻扫描。但浏览器出于安全**不给拖入文件的绝对路径**
（Chromium 早就删了 `File.path`，那是 Electron 才有的），所以窗口内拖放只能把
文件内容读出来传给本地服务：

- 能查，**不能就地修复** —— 结果页会挂一条只读提示，「修复格式问题」按钮置灰。
  不这么标的话，用户点完修复什么都没发生，只会以为工具坏了。
- 只读支持的扩展名（白名单由 `/api/info` 下发，跟扫描器同一份），图片/二进制
  不会被读进来；单文件 2 MB、总量 40 MB、最多 4000 个文件、遍历 3 万个条目。
- **遍历时按服务端下发的排除目录跳过** `.venv` / `node_modules` / `edge-profile` 等。
  不跳的话，拖一个带虚拟环境的项目进来，几秒钟就把 40 MB 上限撞满，
  用户只会看到一句「拖进去就失败」。清单只在服务端维护一份，两边不各写一遍。
- 文件名模式（`*.min.js`、`package-lock.json`）在服务端二次过滤，保证
  「拖进来」和「扫磁盘」两条路的文件数一致。
- 扫描在内存里做，**不落盘**，也就不会在你磁盘上留下任何临时副本。

**把文件夹拖到桌面图标 / exe 上** —— Windows 把真实路径作为参数传给程序，所以这条
路径**能就地修复**，跟「选择目录」完全等价。

两个实现细节，改代码时容易踩：

- `dragover` 和 `drop` 都必须 `preventDefault()`，否则浏览器直接把文件当页面打开，
  整个界面会被替换掉；
- `webkitGetAsEntry()` 只能在 `drop` 事件里**同步**调用，`await` 一次之后就作废了；
  另外 `readEntries()` 一次最多返回 100 条，必须循环读到返回空数组为止。

### 命令行

```bash
python codefix.py scan                       # 全仓扫描，终端彩色报告
python codefix.py scan src tests             # 只扫指定目录
python codefix.py scan ../svc-a ../svc-b     # 一次审查多个仓库（代码群）
python codefix.py scan -f html -o r.html     # 单页可视化看板
python codefix.py scan --staged              # 只审查 git 暂存区
python codefix.py scan --diff origin/main    # 只审查分支新增行
python codefix.py fix                        # 预览修复方案（补丁 + 理由 + 验证）
python codefix.py fix --tier review --write  # 含改变行为的修复，落盘并备份
python codefix.py fix --check                # CI 用：有可修项退出码 1
python codefix.py fix --staged --check       # 只查暂存区（pre-commit 钩子就用它）
python codefix.py install-hook               # 装 git pre-commit 钩子，提交前拦一道
python codefix.py undo                       # 撤销最近一次修复
python codefix.py undo --list                # 列出所有备份批次
python codefix.py prompt -o task.md          # 生成 AI 修复任务书
```

退出码：`0` 通过 ｜ `1` 有达到阈值的问题 ｜ `2` 用法错误。

## 为什么"报得准"

准不准不能靠感觉，这个工具用四层手段压误报、三层手段保检出。

### 检出：三条互补的检测路径

| 层次 | 负责什么 | 为什么必须有 |
| --- | --- | --- |
| 规则库（309 条） | API 误用、危险写法、密钥格式、配置错误 | 覆盖广，加规则不用改代码 |
| 污点分析 | `request.args` → `cursor.execute` 这类跨行数据流 | 正则看不出"这个变量来自用户输入" |
| Python AST | 裸 `except`、可变默认参数、异常被吞、圈复杂度 | 正则数不清缩进层级和作用域 |

### 误报：五道闸门

1. **置信度分级** —— 每条问题标 `确定 / 很可能 / 启发式`。UI 和 CLI 都能按级别过滤，
   `--min-confidence confirmed` 只看铁证。
2. **整行注释默认跳过** —— "注释里提到 `eval()`" 不算问题。只有密钥类规则和
   TODO 规则反过来扫注释（密钥写在注释里照样是泄露）。
3. **跨行文本屏蔽** —— 逐行正则看不出 `"""..."""` 中间那几行是文档字符串，
   会把文档里的示例代码当问题报。引擎用一个状态机把跨行字符串/块注释内部的行圈出来，
   除了密钥类规则，其余一律跳过。文档写得越全的项目，这道闸门越值钱。
4. **字符串内容屏蔽** —— 单行字符串字面量的内容在匹配前被抹成空格，
   `MSG = "不要写 x == None"` 不会命中 `x == None` 规则。
5. **语义判定替代正则** —— 能看 AST 就不猜正则。典型例子：
   - `if (a == b)` 在 Java 里可能是 bug（String）也可能完全正确（int/enum）：先收集文件里
     `String` 类型的声明再判断，String 比较一定报、int/enum 一定不报、类型不明不报。
   - `finally:` 里有没有 `return` 必须看 `finalbody` 到底写了什么 ——
     早期版本是"看到 `finally:` 就报"，等于把每个正确的 finally 都误报一遍，已改成 AST 判定。

另外还有跨规则去重（同一行被 TAINT001 命中后，不再重复报弱规则）、
占位符过滤（`API_KEY = "your_key_here"` 不报）、密钥规则的格式锚定（`AKIA` + 16 位才算）。

## 实测精度

`eval/` 下的四个语料文件里放了 **98 个标注用例**（其中 47 个是"安全写法必须零报告"），
覆盖 Python / JS / TS / Java / Kotlin / Go / PHP / C# / C / C++ / Shell / SQL / Dockerfile / Kubernetes，
第五批的 Ruby / Rust / Swift / Dart / Scala / Lua / PS1 / Perl / Solidity / R / VB.NET / Elixir，
第六批的 Groovy / Julia / Haskell / Clojure / Erlang / F# / Zig / Pascal / OCaml，
以及 JSON / CSS / XML / Markdown —— 每种新语言/格式都是**一条正例配一条反例**。

```bash
python eval/evaluate.py
```

当前结果：

```
标注用例 98 个（其中安全用例 47 个）
检出力 recall    = 100.0%   （121/121，漏报 0 条）
准确率 precision = 100.0%   （121/121，误报 0 条）
F1              = 1.000
```

口径：按**规则**计而不是按行计（同一行报三次不算三次命中）；用例里声明的
`allow` 与提示级规则（复杂度、重复代码、超长行等）不计入误报。

**这个数字要打折看**：语料是我自己写的，规则和语料之间有共同演进，100% 说明的是
"改动没有破坏已有能力"，不等于在真实代码库上也是 100%。真实项目请用自己的代码跑一遍，
把确认是误报的行用 `codefix: ignore` 标掉，再把这些行加进语料 —— 那才是属于你的基线。

## 修复：精确到字符，改完自动验证

识别只是第一步。`fix` 会把问题变成**可以逐条审阅的补丁**，而不是整文件重写。

```bash
codefix fix                      # 预览：每条补丁的前后对比 + 修复理由 + 验证结果
codefix fix --tier review        # 额外包含"会改变行为"的修复（== → ===、MD5 → SHA256）
codefix fix --rule PY-BUG-004    # 只修指定规则
codefix fix --write              # 落盘，原文件备份到 .codefix-backup/<时间戳>/
codefix fix --check              # 只检查：有可修项就退出码 1（可挂 CI）
codefix undo                     # 撤销最近一次修复，按清单还原到原位
codefix undo --list              # 列出所有备份批次
codefix undo --stamp 20261210-002145   # 回滚指定批次
```

`fix` 覆盖 **61 类规则**，大致分六类：

| 类型 | 例子 |
| --- | --- |
| 语法/语义等价清理 | `x == None` → `is None`、`not x in y` → `x not in y`、`type(x)==T` → `isinstance`、`parseInt(x)` → `parseInt(x, 10)`、`var` → `let`、`Buffer.allocUnsafe` → `alloc` |
| 危险开关翻回安全值 | `verify=False` → `True`、`debug: true` → `false`、`privileged: true` → `false`、`encrypted = false` → `true`、`rejectUnauthorized: false` → `true`、`autoindex on` → `off`、`-SkipCertificateCheck` 删除、`@setRuntimeSafety(false)` 整行删除 |
| 弱算法/宽权限收紧 | MD5/SHA1 → SHA-256（Python/JS/Java/Kotlin/Scala/C#/Ruby）、`chmod 777` → `755`、`0.0.0.0` → `127.0.0.1`、`"public-read"` → `"private"`、`http://` → `https://` |
| 缺的防护补上 | `target="_blank"` 补 `rel="noopener"`、`gets(buf)` → `fgets(buf, sizeof(buf), stdin)`、`throw ex;` → `throw;`、`Throw ex` → `Throw`、`catch (Throwable)` → `Exception`、哈希比较 `==` → `===` |
| 删掉不该上线的调试残留 | `breakpoint()`、`debugger`、`console.log`、`fmt.Println`、`Console.WriteLine`、`dbg!`、`var_dump`、`phpinfo` |
| 反序列化收紧 | `yaml.load` / `YAML.load` → `safe_load`、`binary_to_term(Bin)` → `binary_to_term(Bin, [safe])` |

### 三条原则

**1. 只做能证明是对的改动**

| 规则 | 改动 | 为什么是对的 |
| --- | --- | --- |
| `PY-BUG-004` | `x == None` → `x is None` | None 是单例，`is` 与 `==` 结果一致，且不会被重载的 `__eq__` 骗到 |
| `PY-BUG-013` | `not x in y` → `x not in y` | 语义完全相同 |
| `GEN-BUG-002` | 删除 `breakpoint()` | 块内唯一语句时替换成 `pass`，不会把代码块删空 |
| `SH-SEC-003` | `chmod 777` → `chmod 755` | 去掉其他用户的可写位，保留可执行 |
| `SH-BUG-004` | 补 `set -euo pipefail` | 只增不减，失败即退出 |
| `JS-SEC-025` | `Buffer.allocUnsafe(n)` → `alloc(n)` | 容量与 API 不变，只是先清零 |
| `CS-BUG-002` | `throw ex;` → `throw;` | 异常对象不变，只保留原始堆栈 |
| `JS-SEC-021` | 补 `rel="noopener"` | 只切断 `window.opener`，不动 `noreferrer`（那会顺手抹掉 Referer） |
| `GEN-QLT-001` | 行尾空白 / BOM / CRLF | 语义绝对等价 |

需要判断的放进 `review` 档，不默认执行：`==` → `===`（跳过 `x == null` 这种惯用法）、
`open()` 补 `encoding`、MD5/SHA1 → SHA-256、`x == True` → `x is True`、`type()` → `isinstance`、
`0.0.0.0` → `127.0.0.1`、空 `catch` 补 `console.error`、`yaml.load` → `safe_load`、
各类 `debug/privileged/encrypted` 开关、`gets` → `fgets`、`catch (Throwable)` → `Exception`、
`http://` → `https://`、哈希比较 `==` → `===`。

"开关翻转"那一类共用一套表驱动逻辑：每条规则只匹配**危险值**（`privileged: true` 而不是
`privileged: (true|false)`），所以本来写对的配置永远不会被翻成错的。`_negate()` 认
`true/false`、`on/off`、`1/0`、`yes/no`、`enable/disable` 五种写法并保留原大小写，
认不出来就返回 `None` —— 不动，而不是猜。
每条补丁都带一句"为什么这样改"，diff 里只出现真正变化的那几个字符。

**2. 修不了就不动，但要说清为什么**

修复器拿不准时返回空，而不是猜：`breakpoint()` 嵌在表达式里（`x = breakpoint() or y`）
就不删；`open(` 跨行就不补参数；`== null` 就保持松散比较；`type(a) == type(b)`
改了会变语义；`ssl.CERT_NONE` 的改法取决于上下文。这些"刻意不改"的条目会在报告里
逐条列出原因，而不是悄悄跳过：

```
另有 2 处命中可修复规则，但这次没动：
  · PY-BUG-011（1 处）、PY-SEC-012（1 处）
    原因：这一行的写法不在可安全改写的范围内（调用跨行、语句嵌在表达式里、或改了会变语义）
  · JS-SEC-021（1 处）
    原因：rel 写在 target 前面，得人工把属性顺序调过来再补 noopener
```

同一个原因分两类：**这一行改不了**（写法不支持），和**这一档不给改**（`safe` 档遇到
需要人工确认的修复，会提示加 `--tier review`）。修复器能自己说清原因时会返回具体理由
（`NoFix`），套不上具体理由的才退回那句通用话术 —— "属性顺序反了"和"调用跨行"
对用户来说完全是两件事。

**3. 改完必须验证，不过就回滚**

每写一个文件之前跑三道检查：

```
① 语法校验   Python 用 compile()，Shell 用 bash -n，JS 用 node --check
② 目标消失   命中的规则必须真的不再报
③ 无新问题   不能引入 major 及以上级别的新问题（提示级只记录不阻塞）
```

任何一道不过，**整个文件一个字都不写**，并在报告里说明原因。

补丁落盘前还会做一次**区间冲突检测**：同一行上两处改动如果字符区间重叠，
后者自动让位并记入"没动"清单 —— 宁少改一处，也不拼出一行坏代码。

### 改错了能退回去

每次 `--write` 都会把原文件复制到 `.codefix-backup/<时间戳>/`，并写一份
`.manifest.json` 记下"备份文件 → 原始绝对路径"。`codefix undo` 读这份清单还原到原位
（不是按目录结构猜），桌面端修复完成页也有「撤销这次修复」按钮。

```bash
codefix undo                          # 回滚最近一批
codefix undo --list                   # 看看历史上有哪些批次
codefix undo --stamp 20261210-002145  # 回滚指定批次
```

同一秒内连跑两次会自动加序号（`-2`、`-3`），不会把两次备份混进一个目录 ——
否则 undo 只能整批回滚，分不清哪次是哪次。

回滚**非最近**批次时会先警告：备份是整文件快照，回滚旧批次会把这些文件
连同之后的改动一起覆盖掉。

### 修复实测

`eval/fix_corpus.py` 里 80 个用例，同时量"该修的修了"和"不该修的不动"：

```bash
python eval/fix_eval.py
```

```
修复率 recall     = 100.0%   （66/66）
该留的留住了     = 12/12    （规则命中但刻意不改）
修复准确率 precision = 100.0%   （66/66，漏修 0 / 误修 0）
验证回滚         = 0 个文件
引入新问题       = 0 个用例
幂等             = 全部通过
```

## 规则库

**309 条数据规则**（`ruledb/*.json`）+ **24 条内置检查**（需要上下文的，写在代码里）= 共 333 条，
83 个 CWE 编号，覆盖 **44 种语言/文件类型**（另有 `generic` 桶装"不分语言"的规则，不计入）。

| 维度 | 分布 |
| --- | --- |
| 类别 | 安全 223 ｜ 缺陷 64 ｜ 可维护性 19 ｜ 规范 18 ｜ 性能 9 |
| 严重级别 | 阻断 17 ｜ 严重 67 ｜ 重要 150 ｜ 次要 55 ｜ 提示 44 |
| 置信度 | 确定 231 ｜ 很可能 64 ｜ 启发式 38 |
| 主力语言 | Python 48 ｜ JS/TS 42+43 ｜ Java/Kotlin 25+26 ｜ PHP 22 ｜ Go 19 ｜ C/C++ 16+18 ｜ C# 17 ｜ Shell 10 ｜ SQL 10 ｜ IaC 11 ｜ 通用 16 |
| 第五批 | Ruby 6 ｜ Rust 5 ｜ Scala 4 ｜ PowerShell 4 ｜ Dart 3 ｜ Lua 3 ｜ Perl 3 ｜ Solidity 3 ｜ Elixir 3 ｜ Swift 2 ｜ R 2 ｜ VB.NET 2 |
| 第六批 | Clojure 4 ｜ Groovy 3 ｜ Haskell 3 ｜ Erlang 3 ｜ Zig 3 ｜ Julia 2 ｜ Pascal 2 ｜ OCaml 2 ｜ F# 1 |
| 数据/文档 | CSS 3 ｜ Markdown 2 ｜ JSON 1（+ 2 条内置） ｜ XML 1 |

新语言只挑「懂这门语言的人不会来争」的规则：语言层面的代码执行/反序列化入口
（`eval`、`loadstring`、`Marshal.load`、`Code.eval_string`）、明确的弱算法/弱随机、
吞异常丢堆栈。第六批更收紧成两类：**名字里就写着不安全的逃生口**
（`Obj.magic`、`unsafeCoerce`、`unsafePerformIO`、`Unchecked.defaultof`、`@ptrFromInt`、
`unreachable`、`@setRuntimeSafety(false)`）和**命令/代码执行入口**
（`evaluate()`、`GroovyShell`、`include_string`、`load-string`、`os:cmd`、`Sys.command`、
`binary_to_term` 不加 `[safe]`）。

**刻意不报的**：`List.hd`、`Seq.head`、`fromJust`、`Option.get` 这类 partial function ——
它们确实会抛异常，但在 Haskell/OCaml/F# 里是日常写法，报出来会淹掉真问题。
`System.Process.callCommand` 也不报：它按空格切参数、不过 shell，没有注入面。

**每条规则都配一条反例**（`eval { }` 不算字符串 eval、`System.cmd` 不走 shell、
`system.time()` 是计时函数、三参数 `open` 是安全写法、`proc` 传参数数组、
`clojure.edn/read-string` 只读纯数据、`binary_to_term(Bin, [safe])` 已经安全、
`return error.X` 不是 `unreachable`、参数化查询不是拼接），
正例证明查得出来，反例证明不冤枉人。

### JSON / CSS / XML / Markdown 为什么单独一档

这四种格式没有"代码语义"，把给代码写的通用规则套上去几乎全是误报：
`"url": "http://10.0.0.5/api"` 是正常的内网配置，不是"明文传输漏洞"；
`AKIAIOSFODNN7EXAMPLE` 是 AWS 官方文档的示例 key，不是泄露。

所以它们默认**不加载通配规则**（`codefix/ruledb.py` 里的 `DATA_EXTS`），只跑自己声明的规则；
确实也适用的通配规则要显式标 `dataOk`。同理，`ST001/ST002`（文件/单行过长）和 `GEN010`
（末尾缺换行）对它们也不报 —— README 的表格行天然超长，`package-lock.json` 由工具生成、
末尾换行不受作者控制。

JSON 的两条核心检查不靠正则猜，直接交给 `json` 模块：

- **语法错误**：先严格解析；失败后剥掉注释和尾随逗号再试 —— 能过就说明是 JSONC
  （`tsconfig.json`、`.vscode/settings.json` 合法使用注释），放过；还失败才报。
- **重复键**：用 `object_pairs_hook` 逐对象查重，不同对象里的同名键不算重复。

XML 只报 `<!ENTITY ... SYSTEM|PUBLIC>`（XXE 的根），不报 `<!DOCTYPE>` ——
SVG / XHTML 的 DOCTYPE 带 PUBLIC 外部 DTD，是 W3C 官方写法，报它等于把每个 SVG 都标成漏洞。

### 顺手修掉的四个真实误报

这四个都是**工具审自己的时候抓出来的**，不是设计时想到的：

| 误报 | 原因 | 改法 |
| --- | --- | --- |
| `AKIAIOSFODNN7EXAMPLE` 报"密钥泄露" | AWS 官方文档固定示例 key，教程里到处都是 | 加白名单（gitleaks / trufflehog 也这么做） |
| 文档里的 `-----BEGIN RSA PRIVATE KEY-----` 报"私钥泄露" | 规则只看这一行，不看后面有没有正文 | 改成必须跟一段 base64（`scope=file` 跨行匹配） |
| 注释里的 `http://example.com` 报"明文传输" | 注释被当成代码扫 | 注释 / docstring 里的 011、012 不再报（凭据类仍然照报） |
| 脚本入口的 `sys.exit(main())` 报"库代码中调用 sys.exit" | 规则不分库函数和入口脚本 | 只报缩进行，带 `__main__` 守卫的文件整体放过 |

规则是**数据不是代码**，放在 `ruledb/*.json`：

```json
{
  "id": "PY-SEC-005",
  "sev": "critical",
  "cat": "security",
  "conf": "confirmed",
  "cwe": "CWE-502",
  "langs": ["py"],
  "title": "pickle 反序列化",
  "pat": "\\bpickle\\.loads?\\s*\\(",
  "skipString": true,
  "msg": "pickle 反序列化可执行任意代码。",
  "fix": "改用 json / msgpack 等纯数据格式。"
}
```

加规则改 `tools/rules_*.py` 再重新编译，编译期会校验正则可编译、ID 不重复、字段齐全，
写错会直接失败而不是静默失效：

```bash
python tools/build_ruledb.py
python codefix.py rules              # 看全部规则
```

常用字段：`scope`（`line`/`file`）、`skipString`、`skipComment`、`neg`（排除正则）、
`paths`（限定路径）、`fixable`（能否自动修）、`refs`（参考链接）。

## 忽略误报

```python
API_KEY = os.environ["API_KEY"]   # codefix: ignore
print("CLI 输出")                  # codefix: ignore=PY-QLT-001
```

```javascript
if (a == b) { /* 故意宽松比较 */ }  // codefix: ignore=JS-BUG-001
```

```python
# codefix: ignore-file
```

也兼容 `# noqa` / `# noqa: PY-QLT-001`。规则级忽略可写进 `.codefix.json` 的 `ignoreRules`。

## 配置 `.codefix.json`

```json
{
  "exts": [".py", ".js", ".ts", ".go"],
  "exclude": ["migrations/*", "tests/fixtures/*"],
  "ignoreRules": ["PY107"],
  "maxLineLength": 120,
  "minSeverity": "minor",
  "minConfidence": "likely",
  "failOn": "critical",
  "duplication": true,
  "jobs": 8,
  "baseline": ".codefix-baseline.json"
}
```

历史包袱重的仓库先建基线，之后只对新增问题报警：

```bash
codefix scan --baseline .codefix-baseline.json --update-baseline   # 第一次
codefix scan --baseline .codefix-baseline.json                     # 之后
```

## 健康分怎么算

```
penalty  = Σ 级别权重 × (1 + log2(同类问题数))     # 同类问题做对数衰减
density  = penalty / (千行数 + 1)                  # +1 做平滑，小项目不被单条问题打死
score    = 100 / (1 + density / 40)                # 0-100
等级     = A ≥90 ｜ B ≥80 ｜ C ≥70 ｜ D ≥60 ｜ F <60
```

权重：阻断 40 ｜ 严重 20 ｜ 重要 8 ｜ 次要 2 ｜ 提示 0.5。

## 提交前拦一道：pre-commit

`fix --staged --check` 只看暂存区的新增行，天生适合当钩子。一条命令装好：

```bash
codefix install-hook              # 只检查、拦下（默认）
codefix install-hook --autofix    # 直接修好并重新暂存
codefix install-hook --gate critical   # 再叠一道：暂存区有「严重」及以上就拦
codefix install-hook --status     # 看现在装的是什么
codefix install-hook --uninstall  # 卸载，原来有别人的钩子会还原回去
```

装出来的 `pre-commit` 是个 20 行的 sh 脚本，里面记着装它时的 Python 解释器和
`codefix.py` 绝对路径 —— 所以它跟着当前环境走，换了虚拟环境重装一次即可。

**设计上刻意收窄**，否则钩子会变成团队的敌人：

| 只查暂存区 | 只拦能自动修的 | 出问题不阻塞 |
| --- | --- | --- |
| `--staged`，别人的历史债不拦你的提交 | 需要人判断的问题留给 review，不在这里吵 | 找不到 `codefix.py`、解释器没装好，一律放行并提示 |

拦下来时给的是**能直接粘的命令**，不是一句"有问题自己查"：

```
提交被拦下：暂存区里有可以自动修复的问题（只查暂存的新增行）。
  看逐条方案："…/python.exe" "…/codefix.py" fix --staged
  直接修好并重新暂存："…/python.exe" "…/codefix.py" fix --staged --write --restage
  确实要跳过：git commit --no-verify
```

`--autofix` 模式下钩子会跑 `fix --staged --write --restage`：修好 → 只 `git add`
改过的那几个文件 → 提交带着修好的内容进历史。**绝不用 `git add -u`**，那会把你
其他没暂存的改动一起卷进这次提交。

两个容易踩的坑，都已经处理掉了：

- **`.codefix-backup/` 会被一起提交**。装钩子时会把这一行写进 `.git/info/exclude`
  （本机生效，不动你的 `.gitignore`，也不打扰团队），卸载时再摘掉。
- **仓库里已经有别人的钩子**。不覆盖、不丢弃：挪到 `pre-commit.codefix-legacy`，
  新钩子先跑它、它失败就直接退出，再跑 codefix。卸载时自动还原回原位。

## CI 接入

```yaml
- name: Code review
  run: |
    python codefix.py scan --diff origin/${{ github.base_ref }} --fail-on critical -f md -o codefix.md
- uses: actions/upload-artifact@v4
  with:
    name: codefix-report
    path: codefix.md
```

## 项目结构

```
app.py                    桌面应用启动器（找浏览器 → 起服务 → 开窗口）
build.py                  打包成 exe（PyInstaller 参数 + 资源路径说明）
installer.iss             Inno Setup 安装包脚本（含中文语言包与右键菜单）
assets/codefix.ico        应用图标（7 个尺寸，逐尺寸渲染）
tools/make_icon.py        生成图标 / 界面 favicon / 安装向导侧边图
CodeFix.bat               双击启动器（优先用 dist\CodeFix.exe，没有则退回源码模式）
codefix.py                命令行入口
codefix/
  ruledb.py               规则库加载/校验/编译（JSON → 规则对象）
  rules.py                规则执行 + 上下文检查（密钥占位符、请求超时、Java 字符串比较）
  autofix.py              精确修复：补丁生成 + 语法校验 + 复扫验证
  taint.py                污点分析（source → sanitizer → sink，三轮传播）
  python_rules.py         Python AST 语义检查
  scanner.py              遍历、读取、结构检查、重复代码、git diff、抑制解析
  fixer.py                安全自动修复 + 备份 + diff
  hooks.py                git pre-commit 钩子的生成 / 安装 / 卸载 / 状态
  report.py               终端 / Markdown / JSON / HTML / AI 任务书渲染
  model.py                问题、文件、评分模型（含 CWE、置信度、指纹）
ruledb/                   规则数据（python / javascript / jvm_go_php_cs / systems / modern / polyglot / data）
tools/                    规则源文件（rules_python/js/other/systems/more/wave6/data）+ 编译校验脚本
studio/
  server.py               本地 HTTP 服务（扫描任务、修复、源码片段、导出）
  ui/index.html           单文件界面（深浅色、无外部依赖）
eval/
  corpus.py               98 个标注用例（识别，分批在 corpus_more / corpus_wave6 / corpus_data）
  evaluate.py             识别：recall / precision / F1
  fix_corpus.py           80 个修复用例（该修 + 不该动）
  corpus_more.py          第五批语言的识别语料（正例 + 反例成对）
  corpus_wave6.py         第六批语言的识别语料（同上）
  corpus_data.py          JSON / CSS / XML / Markdown 的识别语料（反例为主）
  fix_eval.py             修复：修复率 / 准确率 / 回滚 / 幂等
tests/test_codefix.py     245 个单元测试
dist/CodeFix.exe          打包产物（单文件，约 9.8 MB，不依赖 Python）
dist/CodeFix-Setup-1.0.0.exe  安装包（约 12 MB，带开始菜单 / 可选右键菜单）
demo_project/             故意埋了典型问题的演示仓库
.codefix.json             本仓库自己的扫描配置（排除 fixtures，避免自己审自己时误报）
```

## 自测

```bash
python -m unittest discover -s tests -v      # 245 个用例
python eval/evaluate.py                      # 识别精度评测
python eval/fix_eval.py                      # 修复精度评测
python codefix.py scan codefix               # 只扫引擎：99 分 A
python codefix.py scan .                     # 扫整个仓库（含 .codefix.json 排除）：99 分 A
```

## 已知边界

- **不做跨文件数据流**。污点分析只看单个文件内部，跨模块传递的参数追不到。
- **不解析编译产物/依赖**。不检查第三方库漏洞（那是 SCA 的活）。
- **不扫压缩/生成代码**。单行超过 5000 字符的文件直接跳过（`*.min.js` 之类本来就在
  排除列表里，但扩展包里的 `edge_driver.js` 这种名字上看不出来）—— 它们没法按行定位
  问题，单行几百万字符还会把修复预览的响应体撑到几十 MB。默认也排除浏览器用户数据
  目录（`edge-profile`、`User Data` 等），那里的 js/json 是扩展的缓存，不是你的代码。
- **正则规则天生有边界**。所以每条都带置信度，且都能 `codefix: ignore` 精确抑制。
- **Java/Kotlin 的 `==` 判断依赖同文件内的类型声明**。如果 `String` 类型来自其他文件，会退化为不报（宁漏不误）。
- 自动修复覆盖 61 类规则，**不做跨行改写**：`open(` 跨行就不补参数，SQL 拼接改参数化、
  `eval` 换 `literal_eval` 这类需要理解业务语义的，只给建议不动手。
- **JSON / CSS / XML / Markdown 只检测、不自动改**。它们的问题是结构性的 ——
  语法错不知道该补哪个逗号、重复键不知道该留哪个、外部实体不知道是不是业务需要、
  文档里的 `javascript:` 链接删了就丢了内容。改法不唯一就不动手，只报位置和改法建议。
- 修复的"验证"是语法 + 复扫，不是跑测试。改动涉及行为时（`review` 档）请自己跑一遍测试。
- `bash -n` / `node --check` 不可用时视为通过（不阻塞修复）；工具报错但没有任何输出时
  也按"工具问题"处理，不会拿它当理由去回滚用户的文件。
- 定位是"日常 review 的第一道过滤网"，不替代专业 SAST 与人工评审。
