"""第六批规则：Groovy / Julia / Haskell / Clojure / Erlang / F# / Zig / Pascal / OCaml。

挑选标准比前几批更严 —— 只收两类：

1. **名字里就写着不安全的逃生口**：`Obj.magic`、`unsafeCoerce`、`unsafePerformIO`、
   `Unchecked.defaultof`、`@ptrFromInt`、`unreachable`、`@setRuntimeSafety(false)`。
   这类 API 存在的唯一目的就是绕过类型系统或关掉运行时检查，报了没人会反驳。
2. **语言层面的代码执行/反序列化/命令执行入口**：`evaluate()`、`GroovyShell`、
   `String.execute()`、`include_string`、`load-string`、`read-string`、`os:cmd`、
   `Sys.command`、`binary_to_term` 不加 `[safe]`。

**刻意不写的**：`List.hd`、`Seq.head`、`fromJust`、`Option.get` 这类"partial function"。
它们确实会抛异常，但在这几门语言里是日常写法，报出来会淹掉真问题 —— 一条规则的可信度
是靠"报了就一定对"攒起来的，攒不住就别报。

同理 `System.Process.callCommand` 也不报：它按空格切参数、不经过 shell，
虽然处理不了带引号的参数，但没有注入面，不算漏洞。

修复器只给改法唯一的两条（Erlang 补 `[safe]`、Zig 删运行时安全检查关闭），
其余的在 fix 字段写清人该怎么改。
"""
from __future__ import annotations

RULES: list[dict] = [
    # ---------------------------------------------------------------- Groovy
    dict(id="GRV-SEC-001", sev="critical", cat="security", conf="confirmed", cwe="CWE-95",
         langs=["groovy"], title="evaluate 动态执行",
         # Groovy 标准库里 evaluate(String) 只有 Script/GroovyShell 这一种语义，
         # 写成 shell.evaluate(x) 才是最常见的用法，所以不能排除前面的点号。
         pat=r"\bevaluate\s*\(",
         msg="evaluate 把字符串当 Groovy 代码编译执行，等于把脚本能力交给数据。",
         fix="用 switch/Map 把命令名映射到闭包，或写显式分支。"),
    dict(id="GRV-SEC-002", sev="critical", cat="security", conf="confirmed", cwe="CWE-78",
         langs=["groovy"], title="String.execute 走 shell 执行命令",
         # 只认字符串字面量/GString 直接调 .execute()。写成 task.execute() 是 Gradle
         # 自己的方法，跟 shell 无关，不能一起报。
         pat=r"\"[^\"\n]*\"\s*\.execute\s*\(|'[^'\n]*'\s*\.execute\s*\(",
         msg="Groovy 的 String.execute() 把整条字符串交给 /bin/sh，参数里的 ; | $() 直接生效。",
         fix="改用 ProcessBuilder(命令, 参数...)，参数逐个传，不经过 shell。"),
    dict(id="GRV-SEC-003", sev="critical", cat="security", conf="confirmed", cwe="CWE-95",
         langs=["groovy"], title="GroovyShell 执行外部脚本",
         pat=r"\bGroovyShell\s*\(",
         msg="GroovyShell 会编译并执行传入的脚本源码，脚本内容可控就是任意代码执行。",
         fix="把脚本换成受控的 DSL/配置；确需动态执行时加白名单并隔离类加载器。"),

    # ---------------------------------------------------------------- Julia
    dict(id="JL-SEC-001", sev="critical", cat="security", conf="confirmed", cwe="CWE-95",
         langs=["jl"], title="eval / @eval 动态执行",
         pat=r"(?<![\w.])eval\s*\(|@eval\b",
         msg="eval 在当前模块里执行任意 Julia 表达式。",
         fix="用函数分派（Dict{String,Function}）代替字符串拼接求值。"),
    dict(id="JL-SEC-002", sev="critical", cat="security", conf="confirmed", cwe="CWE-95",
         langs=["jl"], title="include_string 执行字符串源码",
         pat=r"\binclude_string\s*\(",
         msg="include_string 把字符串当源文件编译执行。",
         fix="改用 JSON/TOML 解析配置；确需插件机制时限定可信目录并校验签名。"),

    # ---------------------------------------------------------------- Haskell
    dict(id="HS-SEC-001", sev="major", cat="security", conf="confirmed", cwe="CWE-758",
         langs=["hs"], title="unsafePerformIO 破坏纯函数约定",
         pat=r"\bunsafePerformIO\b",
         msg="unsafePerformIO 让 IO 副作用藏在纯函数签名后面，编译器可以重排、缓存、丢弃它，"
             "行为和调用顺序都失去保证。",
         fix="把返回类型改成 IO，让副作用显式化；只在 FFI 边界用，并用 NOINLINE 固定求值点。"),
    dict(id="HS-SEC-002", sev="critical", cat="security", conf="confirmed", cwe="CWE-704",
         langs=["hs"], title="unsafeCoerce 绕过类型系统",
         pat=r"\bunsafeCoerce\b",
         msg="unsafeCoerce 不做任何检查地改类型，类型对不上就是段错误或内存破坏。",
         fix="用 fromIntegral / realToFrac / Coercible（coerce）这类有约束的转换。"),
    dict(id="HS-SEC-003", sev="critical", cat="security", conf="confirmed", cwe="CWE-78",
         langs=["hs"], title="System.Process.shell 走 shell 执行命令",
         # shell "cmd" 和 shell ("cmd") 两种写法都过 /bin/sh，都要认出来。
         pat=r"\bshell\s*\(?\s*\"",
         msg="shell 会把整条字符串交给 /bin/sh，拼进去的参数里的 ; | $() 直接生效。",
         fix="改用 proc 程序名 参数列表，或 callProcess/callCommand 传参数数组。"),

    # ---------------------------------------------------------------- Clojure
    dict(id="CLJ-SEC-001", sev="critical", cat="security", conf="confirmed", cwe="CWE-95",
         langs=["clj"], title="eval 动态执行",
         pat=r"\(\s*eval\s+",
         msg="eval 在当前命名空间里执行任意 Clojure 表单。",
         fix="用 case/多方法按关键字分派，不要拼表单求值。"),
    dict(id="CLJ-SEC-002", sev="major", cat="security", conf="confirmed", cwe="CWE-502",
         langs=["clj"], title="read-string 反序列化",
         # clojure.edn/read-string 是安全的纯数据读取，必须放过。
         pat=r"[\(/]read-string\b",
         neg=r"edn/read-string",
         msg="clojure.core/read-string 会解析 #= 求值标签，读外部数据等于给执行权。",
         fix="改用 clojure.edn/read-string，只读纯数据。"),
    dict(id="CLJ-SEC-003", sev="critical", cat="security", conf="confirmed", cwe="CWE-95",
         langs=["clj"], title="load-string 执行字符串源码",
         pat=r"[\(/]load-string\b",
         msg="load-string 编译并执行字符串里的 Clojure 代码。",
         fix="把逻辑编译进代码，用配置驱动分支，不要运行时拼源码。"),
    dict(id="CLJ-SEC-004", sev="critical", cat="security", conf="likely", cwe="CWE-78",
         langs=["clj"], title="clojure.java.shell/sh 执行外部命令",
         # 覆盖 (sh ...)、(shell/sh ...)、(clojure.java.shell/sh ...) 三种写法：
         # 前一个字符是 ( 或 /，后面紧跟 sh 和字符串参数。
         pat=r"[\(/]sh\s+[\"']",
         msg="sh 会起子进程执行命令；参数用字符串拼进第一个参数时，shell 元字符直接生效。",
         fix="参数逐个传（sh \"ls\" \"-l\" dir）；从输入来的参数一律先校验。"),

    # ---------------------------------------------------------------- Erlang
    dict(id="ERL-SEC-001", sev="critical", cat="security", conf="confirmed", cwe="CWE-78",
         langs=["erl"], title="os:cmd 走 shell 执行命令",
         pat=r"\bos:cmd\s*\(",
         msg="os:cmd 把字符串交给系统 shell，拼进来的参数里的 ; | $() 直接生效。",
         fix="改用 open_port({spawn_executable, Path}, [{args, Args}])，参数逐个传。"),
    dict(id="ERL-SEC-002", sev="major", cat="security", conf="confirmed", cwe="CWE-502",
         langs=["erl"], title="binary_to_term 未加 safe 选项",
         # 加了 [safe] 就只还原已有原子，不会因为外部数据把原子表撑爆。
         pat=r"\bbinary_to_term\s*\(",
         neg=r"\[\s*safe\s*\]",
         msg="binary_to_term 不带 [safe] 时会按数据创建新原子，外部可控的二进制可以打爆原子表，"
             "也能还原出意外结构。",
         fix="改成 binary_to_term(Bin, [safe])，只还原已存在的原子。"),
    dict(id="ERL-SEC-003", sev="major", cat="security", conf="confirmed", cwe="CWE-400",
         langs=["erl"], title="list_to_atom 动态造原子",
         pat=r"\blist_to_atom\s*\(",
         msg="原子不参与 GC，list_to_atom 处理外部输入会让原子表只增不减，最终节点内存耗尽。",
         fix="改用 list_to_existing_atom，或干脆用 binary/整数当键。"),

    # ---------------------------------------------------------------- F#
    dict(id="FS-SEC-001", sev="minor", cat="bug", conf="likely", cwe="CWE-476",
         langs=["fs"], title="Unchecked.defaultof 可能得到 null",
         pat=r"\bUnchecked\.defaultof\b",
         msg="引用类型的 Unchecked.defaultof 是 null，F# 里默认不认为引用类型可为 null，"
             "一旦传出去就是空引用异常。",
         fix="用 Option<'T>（None）表示缺省；必须给 null 时用 [<AllowNullLiteral>] 显式标注并判空。"),

    # ---------------------------------------------------------------- Zig
    dict(id="ZIG-SEC-001", sev="major", cat="security", conf="confirmed", cwe="CWE-704",
         langs=["zig"], title="整数/指针互转绕过类型检查",
         pat=r"@(?:intToPtr|ptrFromInt|ptrToInt)\s*\(",
         msg="整数和指针互转不校验对齐与有效性，地址算错就是非法访问。",
         fix="改用 @ptrCast/@alignCast 并配合显式对齐断言，或直接用切片 + 边界检查。"),
    dict(id="ZIG-SEC-002", sev="major", cat="security", conf="confirmed", cwe="CWE-758",
         langs=["zig"], title="关闭运行时安全检查",
         pat=r"@setRuntimeSafety\s*\(\s*false\s*\)",
         msg="关掉运行时安全检查后，越界、溢出、空指针都从「立即 panic」变成未定义行为。",
         fix="删掉这行，让检查留在原位；性能热点用 @setEvalBranchQuota 或改写算法解决。"),
    dict(id="ZIG-BUG-001", sev="minor", cat="bug", conf="likely", cwe="CWE-617",
         langs=["zig"], title="unreachable 被触发就是 UB",
         pat=r"(?<![\w.])unreachable\b",
         msg="Debug/ReleaseSafe 下 unreachable 会 panic，ReleaseFast 下是未定义行为；"
             "它断言的是「这里绝不可能到」，一旦漏判就会静默跑飞。",
         fix="能到的地方改成返回错误（error.Unexpected），真不可达就补断言说明前提。"),

    # ---------------------------------------------------------------- Pascal / Delphi
    dict(id="PAS-SEC-001", sev="major", cat="security", conf="confirmed", cwe="CWE-120",
         langs=["pas"], title="StrCopy 系列不校验目标长度",
         pat=r"\b(?:StrCopy|StrPCopy|StrCat|lstrcpy[AW]?)\s*\(",
         msg="这几个函数按源串长度直接写目标缓冲区，源串超长就溢出。",
         fix="改用 StrLCopy(dest, src, SizeOf(dest) - 1)，或换成 string 类型交给编译器管。"),
    dict(id="PAS-SEC-002", sev="major", cat="security", conf="likely", cwe="CWE-89",
         langs=["pas"], title="SQL 语句拼接输入",
         pat=r"\.SQL\.Add\s*\([^)\n]*\+",
         msg="把变量拼进 SQL 文本，输入里的引号能改写语句结构。",
         fix="改用参数化查询：SQL.Add('... WHERE id = :id') 再 ParamByName('id').AsInteger := ...。"),

    # ---------------------------------------------------------------- OCaml
    dict(id="ML-SEC-001", sev="critical", cat="security", conf="confirmed", cwe="CWE-704",
         langs=["ml"], title="Obj.magic 绕过类型系统",
         pat=r"\bObj\.magic\b",
         msg="Obj.magic 不做任何检查地改类型，类型对不上就是段错误或内存破坏。",
         fix="用显式转换函数，或把类型设计成能表达两种形态的变体类型。"),
    dict(id="ML-SEC-002", sev="major", cat="security", conf="confirmed", cwe="CWE-78",
         langs=["ml"], title="Sys.command 走 shell 执行命令",
         pat=r"\bSys\.command\b",
         msg="Sys.command 把字符串交给 /bin/sh，拼进来的参数里的 ; | $() 直接生效。",
         fix="改用 Unix.create_process 传参数数组，不经过 shell。"),
]
