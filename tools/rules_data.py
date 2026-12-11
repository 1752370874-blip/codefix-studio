"""第四类规则：数据 / 文档 / 样式格式 —— JSON、CSS、XML、Markdown。

这批规则的要求和前面几批不一样：**必须零误判**。
这些格式没有"代码语义"，任何需要"看作者意图"的判断都会变成噪音：

- JSON 里 `"url": "http://10.0.0.5/api"` 是正常配置，不是"明文传输漏洞"；
- Markdown 里 `AKIAIOSFODNN7EXAMPLE` 是 AWS 官方文档的示例 key，不是泄露；
- CSS 里 `@import` 相对路径满天飞，只有跨协议加载才是问题。

所以这里只收三类**由格式规范本身决定**的问题：

1. **格式合法性**：JSON 能不能解析、同一对象里有没有重复键 —— 交给 `json` 模块判定，
   不是正则猜的（实现在 `codefix/scanner.py` 的 `_json_checks`）；
2. **历史上确定的攻击面**：CSS 的 `javascript:` URL / `-moz-binding` / `behavior`、
   XML 的外部实体（XXE）、Markdown 里的 `javascript:` 链接和真私钥；
3. **供应链里的确定模式**：package.json 生命周期脚本里的 `curl ... | sh`。

**刻意不写的**：
- JSON 的注释和尾随逗号 —— tsconfig.json、.vscode/settings.json 合法使用 JSONC，
  报它们等于把每个 VS Code 项目都误报一遍（`_json_checks` 会先剥注释再判断）；
- XML 的 `<!DOCTYPE ... SYSTEM "http://...">` —— XHTML / SVG 的 DOCTYPE 就长这样，是合法的，
  只有 `<!ENTITY ... SYSTEM|PUBLIC>` 才是 XXE；
- Markdown 的 `<script>`、外链图片 —— 文档站本来就允许，判断不了意图；
- 文档里的密钥示例 —— 占位符与真 key 分不开，交给通用密钥规则按格式锚定去判（它也不跑 .md）。
"""
from __future__ import annotations

RULES: list[dict] = [
    # ---------------------------------------------------------------- JSON
    dict(id="JSON-SEC-001", sev="major", cat="security", conf="likely", cwe="CWE-494",
         langs=["json"], title="安装脚本里下载即执行",
         # 只认生命周期钩子（preinstall / install / postinstall）。
         # 写在 "build" / "test" 里的同名命令不算 —— 那要人手敲，不是装包时自动跑。
         pat=r"\"(?:pre|post)?install\"\s*:\s*\"[^\"]*\b(?:curl|wget)\b[^\"]*\|\s*(?:ba|z)?sh\b",
         msg="装包时自动执行的钩子里用 curl/wget 拉脚本直接喂给 shell，"
             "下载内容可被中间人或上游篡改，等于把执行权交出去。",
         fix="改成从 npm 依赖或固定版本的 release 包安装，并校验 sha256；"
             "确需下载时先落盘、校验签名再执行。"),

    # ---------------------------------------------------------------- CSS
    dict(id="CSS-SEC-001", sev="major", cat="security", conf="confirmed", cwe="CWE-79",
         langs=["css"], title="url() 里使用 javascript: 协议",
         pat=r"url\(\s*['\"]?\s*javascript:",
         msg="`url(javascript:...)` 会在部分渲染引擎里执行脚本，是 CSS 注入转 XSS 的老路子。",
         fix="去掉这段声明；图片来源用 https 地址或 data URI。"),
    dict(id="CSS-SEC-002", sev="major", cat="security", conf="confirmed", cwe="CWE-79",
         langs=["css"], title="-moz-binding / behavior 可执行脚本",
         # `$behavior:` 是 SCSS 变量，不是 CSS 属性，必须排除掉。
         pat=r"-moz-binding\s*:|(?<![\w$.-])behavior\s*:",
         msg="`-moz-binding` 和 IE 的 `behavior:` 能加载外部脚本并执行，是历史遗留的 XSS 通道。",
         fix="整条声明删掉。需要交互效果用 JS 或 CSS 动画实现。"),
    dict(id="CSS-SEC-003", sev="minor", cat="security", conf="confirmed", cwe="CWE-319",
         langs=["css"], title="@import 用明文 HTTP 加载样式",
         pat=r"@import\s+(?:url\(\s*)?['\"]?http://",
         msg="样式表走明文 HTTP，中间人可以注入任意 CSS —— CSS 能改页面结构，"
             "配合属性选择器还能把表单值外带。",
         fix="改成 https；同源样式表用相对路径。"),

    # ---------------------------------------------------------------- XML
    dict(id="XML-SEC-001", sev="critical", cat="security", conf="confirmed", cwe="CWE-611",
         langs=["xml"], title="外部实体声明（XXE）",
         # 只认 ENTITY 带 SYSTEM/PUBLIC 的写法。裸 `<!DOCTYPE html>` 和
         # SVG/XHTML 的 DOCTYPE 都是合法的，不能报。
         pat=r"<!ENTITY\s+\S+\s+(?:SYSTEM|PUBLIC)\s+",
         msg="声明外部实体后，解析器会去读该 URI 指向的内容并展开 —— "
             "可以读本地文件（file:///etc/passwd）、探测内网（http://169.254.169.254/），"
             "也能把结果回显到报错里。",
         fix="删掉外部实体声明；解析时显式关掉 DTD 与外部实体"
             "（Python 用 defusedxml，Java 设 disallow-doctype-decl=true）。"),

    # ---------------------------------------------------------------- Markdown
    dict(id="MD-SEC-001", sev="critical", cat="security", conf="confirmed", cwe="CWE-798",
         langs=["md"], title="文档里贴了真实私钥",
         # scope=file 跨行匹配，并且要求 BEGIN 之后真的跟着一行 base64。
         # 只写 `-----BEGIN RSA PRIVATE KEY-----` 的格式说明（后面是 ... 或空行）不会命中。
         scope="file",
         pat=r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----[\r\n]+"
             r"[A-Za-z0-9+/=]{32,}",
         msg="私钥正文出现在文档里，随仓库一起分发就等于公开。",
         fix="立刻吊销该密钥对并重新生成；文档里只保留 `-----BEGIN ... PRIVATE KEY-----` 这种格式说明。"),
    dict(id="MD-SEC-002", sev="major", cat="security", conf="confirmed", cwe="CWE-79",
         langs=["md"], title="链接里使用 javascript: 协议",
         # `javascript:void(0)` / `javascript:;` 是占位写法，不执行任何东西，放过。
         pat=r"\]\(\s*javascript:(?!void\(0\)|;)",
         msg="Markdown 渲染成 HTML 后这是可点击的 `javascript:` 链接，点一下就执行脚本。",
         fix="换成真实链接；只是要个占位就用 `javascript:void(0)` 或 `#`。"),
]
