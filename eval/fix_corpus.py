"""修复语料：每个用例声明"必须修哪些"和"必须不动哪些"。

两条都要量，才能说明"修得准"：
- 漏修（该修没修）和误修（不该修却动了）都是错误。
- `unchanged` 专门放"看起来像问题但其实不能动"的写法，
  比如 `a == null`（JS 里这是同时判 null 和 undefined 的惯用法）、
  已经写了 encoding 的 open。
"""
from __future__ import annotations

CASES: list[dict] = [
    # ---------------------------------------------------------------- Python
    {
        "name": "none_eq.py",
        "note": "`== None` 改 `is None`",
        "code": '''def check(x):
    if x == None:
        return False
    return True
''',
        "fixed": ["PY-BUG-004"],
    },
    {
        "name": "none_ne.py",
        "note": "`!= None` 改 `is not None`",
        "code": '''def check(x):
    if x != None:
        return True
    return False
''',
        "fixed": ["PY-BUG-004"],
    },
    {
        "name": "not_in.py",
        "note": "`not x in y` 改 `x not in y`",
        "code": '''def check(x, items):
    if not x in items:
        return True
    return False
''',
        "fixed": ["PY-BUG-013"],
    },
    {
        "name": "same_line.py",
        "note": "同一行两条规则，偏移不能互相踩",
        "code": '''def check(a, b, c):
    if a == None and not b in c:
        return True
    return False
''',
        "fixed": ["PY-BUG-004", "PY-BUG-013"],
    },
    {
        "name": "open_enc.py",
        "note": "open 补 encoding",
        "code": '''def write(path, text):
    with open(path, "w") as fh:
        fh.write(text)
''',
        "fixed": ["PY-BUG-006"],
    },
    {
        "name": "open_ok.py",
        "note": "已经写了 encoding 不能动",
        "code": '''def write(path, text):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
''',
        "unchanged": ["PY-BUG-006"],
    },
    {
        "name": "md5.py",
        "note": "MD5 换 SHA-256",
        "code": '''import hashlib


def digest(data):
    return hashlib.md5(data).hexdigest()
''',
        "fixed": ["PY-SEC-014"],
    },
    {
        "name": "bool_eq.py",
        "note": "`== True` 改 `is True`",
        "code": '''def check(flag):
    if flag == True:
        return 1
    return 0
''',
        "fixed": ["PY-BUG-005"],
    },
    {
        "name": "breakpoint_sibling.py",
        "note": "块内还有别的语句，整行删",
        "code": '''def run(x):
    a = 1
    breakpoint()
    return a + x
''',
        "fixed": ["GEN-BUG-002"],
    },
    {
        "name": "breakpoint_only.py",
        "note": "块内唯一语句，删了会语法错误，要换 pass",
        "code": '''def run(x):
    if x:
        breakpoint()
''',
        "fixed": ["GEN-BUG-002"],
    },
    {
        "name": "breakpoint_assign.py",
        "note": "断点嵌在表达式里，整行删会丢逻辑，必须不动",
        "code": '''def run(x):
    value = breakpoint() or x
    return value
''',
        "unchanged": ["GEN-BUG-002"],
    },
    {
        "name": "trailing.py",
        "note": "行尾空白",
        "code": '''x = 1   
y = 2
''',
        "fixed": ["GEN-QLT-001"],
    },

    # ---------------------------------------------------------------- JavaScript
    {
        "name": "js_eq.js",
        "note": "`==` 改 `===`",
        "code": '''function same(a, b) {
  if (a == b) {
    return true;
  }
  return false;
}
''',
        "fixed": ["JS-BUG-001"],
    },
    {
        "name": "js_null.js",
        "note": "`== null` 是惯用法，不能动",
        "code": '''function empty(a) {
  if (a == null) {
    return true;
  }
  return false;
}
''',
        "unchanged": ["JS-BUG-001"],
    },
    {
        "name": "js_debugger.js",
        "note": "删 debugger",
        "code": '''function run(a) {
  debugger;
  return a;
}
''',
        "fixed": ["JS-BUG-004"],
    },
    {
        "name": "js_tabs.js",
        "note": "Tab 缩进转空格",
        "code": "function run(a) {\n\treturn a;\n}\n",
        "fixed": ["GEN-QLT-002"],
    },

    # ---------------------------------------------------------------- Shell
    {
        "name": "chmod.sh",
        "note": "chmod 777 改 755",
        "code": '''#!/bin/bash
set -euo pipefail

chmod 777 /srv/app
''',
        "fixed": ["SH-SEC-003"],
    },
    {
        "name": "strict.sh",
        "note": "补 set -euo pipefail",
        "code": '''#!/bin/bash

cp app.conf /etc/app/
''',
        "fixed": ["SH-BUG-004"],
    },
    {
        "name": "strict_ok.sh",
        "note": "已有严格模式不能重复插入",
        "code": '''#!/bin/bash
set -euo pipefail

cp app.conf /etc/app/
''',
        "unchanged": ["SH-BUG-004"],
    },

    # ------------------------------------------------- 第二轮扩展的修复器
    {
        "name": "type_check.py",
        "note": "`type(x) == int` 改 isinstance",
        "code": '''def check(x):
    if type(x) == int:
        return 1
    return 0
''',
        "fixed": ["PY-BUG-011"],
    },
    {
        "name": "type_check_neg.py",
        "note": "`type(x) != str` 改 not isinstance",
        "code": '''def check(x):
    if type(x) != str:
        return 1
    return 0
''',
        "fixed": ["PY-BUG-011"],
    },
    {
        "name": "type_of_type.py",
        "note": "`type(a) == type(b)` 改了会变语义，必须不动",
        "code": '''def same_kind(a, b):
    return type(a) == type(b)
''',
        "unchanged": ["PY-BUG-011"],
    },
    {
        "name": "verify_false.py",
        "note": "verify=False 翻成 True",
        "code": '''import requests


def fetch(url):
    return requests.get(url, verify=False)
''',
        "fixed": ["PY-SEC-011"],
    },
    {
        "name": "unverified_ssl.py",
        "note": "换掉 _create_unverified_context",
        "code": '''import ssl


def context():
    return ssl._create_unverified_context()
''',
        "fixed": ["PY-SEC-012"],
    },
    {
        "name": "cert_none.py",
        "note": "CERT_NONE 只报不改（改法依赖上下文）",
        "code": '''import ssl


def context():
    ctx = ssl.create_default_context()
    ctx.verify_mode = ssl.CERT_NONE
    return ctx
''',
        "unchanged": ["PY-SEC-012"],
    },
    {
        "name": "chmod_mode.py",
        "note": "`os.chmod(p, 0o777)` 改 0o755",
        "code": '''import os


def make(path):
    os.chmod(path, 0o777)
''',
        "fixed": ["PY-SEC-020"],
    },
    {
        "name": "go_insecure.go",
        "note": "InsecureSkipVerify 翻成 false",
        "code": '''package main

import "crypto/tls"

func cfg() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}
''',
        "fixed": ["GO-SEC-002"],
    },
    {
        "name": "php_suppress.php",
        "note": "去掉 @ 抑制符",
        "code": '''<?php
function load($path) {
    return @file_get_contents($path);
}
''',
        "fixed": ["PHP-SEC-016"],
    },
    {
        "name": "php_var_dump.php",
        "note": "整行删调试输出",
        "code": '''<?php
function dump($data) {
    var_dump($data);
    return true;
}
''',
        "fixed": ["PHP-BUG-002"],
    },
    {
        "name": "php_var_dump_inline.php",
        "note": "嵌在表达式里的 var_dump 不能整行删",
        "code": '''<?php
$value = var_dump($raw) ? 1 : 2;
''',
        "unchanged": ["PHP-BUG-002"],
    },
    {
        "name": "js_empty_catch.js",
        "note": "空 catch 补日志",
        "code": '''function run(fn) {
  try {
    return fn();
  } catch (e) {}
}
''',
        "fixed": ["JS-BUG-002"],
    },
    {
        "name": "listen_all.js",
        "note": "0.0.0.0 收回本机地址",
        "code": '''const http = require("http");
const server = http.createServer((req, res) => res.end("ok"));

server.listen(3000, "0.0.0.0");
''',
        "fixed": ["GEN-SEC-012"],
    },

    # ------------------------------------- 第三轮扩展：开关翻转 / 摘要替换 / 调试输出
    {
        "name": "py_debug.py",
        "note": "DEBUG = True 翻成 False",
        "code": '''DEBUG = True


def run():
    return 1
''',
        "fixed": ["PY-SEC-021"],
    },
    {
        "name": "yml_debug.yml",
        "note": "配置里 debug: true 翻成 false",
        "code": '''app:
  debug: true
  name: demo
''',
        "fixed": ["IAC-BUG-002"],
    },
    {
        "name": "pod_privileged.yml",
        "note": "privileged: true 关掉",
        "code": '''spec:
  containers:
    - name: api
      securityContext:
        privileged: true
''',
        "fixed": ["IAC-SEC-005"],
    },
    {
        "name": "host_network.yml",
        "note": "hostNetwork: true 关掉",
        "code": '''spec:
  hostNetwork: true
''',
        "fixed": ["IAC-SEC-006"],
    },
    {
        "name": "tf_encrypted.tf",
        "note": "encrypted = false 打开",
        "code": '''resource "aws_db_instance" "main" {
  encrypted = false
}
''',
        "fixed": ["IAC-SEC-014"],
    },
    {
        "name": "tf_public.tf",
        "note": "publicly_accessible = true 关掉",
        "code": '''resource "aws_db_instance" "main" {
  publicly_accessible = true
}
''',
        "fixed": ["IAC-SEC-015"],
    },
    {
        "name": "tf_acl.tf",
        "note": "对象存储 ACL 收回 private",
        "code": '''resource "aws_s3_bucket" "logs" {
  acl = "public-read"
}
''',
        "fixed": ["IAC-SEC-012"],
    },
    {
        "name": "nginx_autoindex.conf",
        "note": "目录列表关掉",
        "code": '''server {
    listen 80;
    autoindex on;
}
''',
        "fixed": ["IAC-SEC-010"],
    },
    {
        "name": "nginx_tokens.conf",
        "note": "隐藏版本号",
        "code": '''server {
    listen 80;
    server_tokens on;
}
''',
        "fixed": ["IAC-SEC-011"],
    },
    {
        "name": "node_tls.js",
        "note": "rejectUnauthorized 翻回 true",
        "code": '''const https = require("https");

const agent = new https.Agent({ rejectUnauthorized: false });
''',
        "fixed": ["JS-SEC-015"],
    },
    {
        "name": "php_curl.php",
        "note": "打开 cURL 证书校验",
        "code": '''<?php
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
''',
        "fixed": ["PHP-SEC-013"],
    },
    {
        "name": "js_md5.js",
        "note": "createHash('md5') 换 sha256",
        "code": '''const crypto = require("crypto");

const digest = crypto.createHash("md5").update(data).digest("hex");
''',
        "fixed": ["JS-SEC-018"],
    },
    {
        "name": "java_md5.java",
        "note": "MessageDigest MD5 换 SHA-256",
        "code": '''class Digest {
    void run() throws Exception {
        MessageDigest.getInstance("MD5");
    }
}
''',
        "fixed": ["JV-SEC-006"],
    },
    {
        "name": "cs_md5.cs",
        "note": "MD5.Create() 换 SHA256",
        "code": '''class Digest {
    void Run() {
        var h = MD5.Create();
    }
}
''',
        "fixed": ["CS-SEC-005"],
    },
    {
        "name": "js_console.js",
        "note": "整行删 console.log",
        "code": '''function run(a) {
  console.log(a);
  return a;
}
''',
        "fixed": ["JS-BUG-009"],
    },
    {
        "name": "js_console_inline.js",
        "note": "console.log 嵌在表达式里，删了会丢逻辑，不能动",
        "code": '''function run(a) {
  const v = console.log(a) || a;
  return v;
}
''',
        "unchanged": ["JS-BUG-009"],
    },
    {
        "name": "go_print.go",
        "note": "整行删 fmt.Println",
        "code": '''package main

func main() {
	fmt.Println("debug")
}
''',
        "fixed": ["GO-BUG-003"],
    },
    {
        "name": "cs_writeline.cs",
        "note": "整行删 Console.WriteLine",
        "code": '''class Log {
    void Run() {
        Console.WriteLine(value);
    }
}
''',
        "fixed": ["CS-BUG-003"],
    },
    {
        "name": "php_info.php",
        "note": "整行删 phpinfo",
        "code": '''<?php
phpinfo();
''',
        "fixed": ["PHP-BUG-003"],
    },
    {
        "name": "js_parseint.js",
        "note": "parseInt 补十进制",
        "code": '''const n = parseInt(input);
''',
        "fixed": ["JS-BUG-005"],
    },
    {
        "name": "js_var.js",
        "note": "var 改 let",
        "code": '''var total = 0;
''',
        "fixed": ["JS-BUG-008"],
    },
    {
        "name": "go_chmod.go",
        "note": "os.Chmod 0777 改 0755",
        "code": '''package main

func make(path string) {
	os.Chmod(path, 0777)
}
''',
        "fixed": ["GO-SEC-010"],
    },
    {
        "name": "go_gin.go",
        "note": "gin 切到 ReleaseMode",
        "code": '''package main

func setup() {
	gin.SetMode(gin.DebugMode)
}
''',
        "fixed": ["GO-SEC-008"],
    },
    {
        "name": "py_yaml.py",
        "note": "yaml.load 换 safe_load",
        "code": '''import yaml


def load(text):
    return yaml.load(text)
''',
        "fixed": ["PY-SEC-007"],
    },
    {
        "name": "sh_cert.sh",
        "note": "去掉 --no-check-certificate",
        "code": '''#!/bin/bash
set -euo pipefail

curl --no-check-certificate -O https://example.com/app.tar.gz
''',
        "fixed": ["SH-SEC-004"],
    },
    # ---------------------------------------------------------------- 第四批
    {
        "name": "link_blank.html",
        "note": "target=_blank 补 rel=noopener",
        "code": '''<a href="/report" target="_blank">打开报表</a>
''',
        "fixed": ["JS-SEC-021"],
    },
    {
        "name": "link_blank_rel.html",
        "note": "已有 rel 时往里追加，不产生第二个 rel 属性",
        "code": '''<a href="/report" target="_blank" rel="nofollow">打开报表</a>
''',
        "fixed": ["JS-SEC-021"],
    },
    {
        "name": "link_blank_rel_before.html",
        "note": "rel 写在 target 前面：追加也改不干净，宁可不修",
        "code": '''<a href="/report" rel="nofollow" target="_blank">打开报表</a>
''',
        "unchanged": ["JS-SEC-021"],
    },
    {
        "name": "link_blank_ok.html",
        "note": "已经写了 noopener，不动",
        "code": '''<a href="/report" target="_blank" rel="noopener noreferrer">打开报表</a>
''',
        "unchanged": ["JS-SEC-021"],
    },
    {
        "name": "buffer_unsafe.js",
        "note": "Buffer.allocUnsafe 换 alloc",
        "code": '''const buf = Buffer.allocUnsafe(16);
''',
        "fixed": ["JS-SEC-025"],
    },
    {
        "name": "buffer_unsafe_slow.js",
        "note": "allocUnsafeSlow 是另一个 API，不动",
        "code": '''const buf = Buffer.allocUnsafeSlow(16);
''',
        "unchanged": ["JS-SEC-025"],
    },
    {
        "name": "throw_ex.cs",
        "note": "throw ex 换 throw（异常在下一行，要往下找）",
        "code": '''try
{
    Run();
}
catch (Exception ex)
{
    throw ex;
}
''',
        "fixed": ["CS-BUG-002"],
    },
    {
        "name": "throw_new.cs",
        "note": "包装成新异常并带 InnerException，不能动",
        "code": '''try
{
    Run();
}
catch (Exception ex)
{
    throw new InvalidOperationException("failed", ex);
}
''',
        "unchanged": ["CS-BUG-002"],
    },
    {
        "name": "catch_throwable.java",
        "note": "catch Throwable 换 Exception",
        "code": '''class A {
    void run() {
        try {
            work();
        } catch (Throwable t) {
            log.error("boom", t);
        }
    }
}
''',
        "fixed": ["JV-BUG-008"],
    },
    {
        "name": "gets.c",
        "note": "gets 换 fgets 带长度",
        "code": '''#include <stdio.h>

int main(void) {
    char buf[64];
    gets(buf);
    return 0;
}
''',
        "fixed": ["CC-SEC-002"],
    },
    {
        "name": "gets_call.c",
        "note": "gets 的参数是函数调用，判断不出缓冲区，不动",
        "code": '''#include <stdio.h>

int main(void) {
    gets(next_buffer());
    return 0;
}
''',
        "unchanged": ["CC-SEC-002"],
    },
    {
        "name": "php_hash.php",
        "note": "哈希比较从 == 收紧到 ===",
        "code": '''<?php
if ($hash == "0e123456") {
    echo "ok";
}
''',
        "fixed": ["PHP-BUG-001"],
    },
    {
        "name": "php_hash_multi.php",
        "note": "一行里有多处比较，分不清哪个是哈希比较，不动",
        "code": '''<?php
if ($count == 0 && $hash == "0e123456") {
    echo "ok";
}
''',
        "unchanged": ["PHP-BUG-001"],
    },
    {
        "name": "http_url.js",
        "note": "明文 HTTP 接口换 https",
        "code": '''const endpoint = "http://api.example.com/v1/items";
''',
        "fixed": ["JS-SEC-023"],
    },
    # ---------------------------------------------------------------- 第五批语言
    {
        "name": "rb_yaml.rb",
        "note": "Ruby YAML.load 换 safe_load",
        "code": '''require "yaml"

def restore(raw)
  YAML.load(raw)
end
''',
        "fixed": ["RB-SEC-001"],
    },
    {
        "name": "rb_digest.rb",
        "note": "Ruby Digest::MD5 换 SHA256",
        "code": '''require "digest"

def digest(text)
  Digest::MD5.hexdigest(text)
end
''',
        "fixed": ["RB-BUG-001"],
    },
    {
        "name": "rs_dbg.rs",
        "note": "整行的 dbg! 删掉",
        "code": '''fn main() {
    let value = compute();
    dbg!(value);
    println!("{}", value);
}
''',
        "fixed": ["RS-BUG-001"],
    },
    {
        "name": "rs_dbg_inline.rs",
        "note": "dbg! 嵌在表达式里，删整行会破坏语法，不动",
        "code": '''fn main() {
    let value = dbg!(compute());
    println!("{}", value);
}
''',
        "unchanged": ["RS-BUG-001"],
    },
    {
        "name": "dart_random.dart",
        "note": "Random() 换 Random.secure()",
        "code": '''import 'dart:math';

String token() {
  final r = Random();
  return r.nextInt(1 << 32).toString();
}
''',
        "fixed": ["DART-SEC-002"],
    },
    {
        "name": "ps_skipcert.ps1",
        "note": "去掉 -SkipCertificateCheck",
        "code": '''param($Url)

$resp = Invoke-WebRequest -Uri $Url -SkipCertificateCheck
Write-Output $resp.StatusCode
''',
        "fixed": ["PS-SEC-002"],
    },
    {
        "name": "vb_throw.vb",
        "note": "Throw ex 换 Throw",
        "code": '''Public Sub Run()
    Try
        Work()
    Catch ex As Exception
        Throw ex
    End Try
End Sub
''',
        "fixed": ["VB-BUG-001"],
    },
    # ---------------------------------------------------------------- 第六批
    {
        "name": "erl_term.erl",
        "note": "binary_to_term 补 [safe]",
        "code": '''-module(worker).
-export([load/1]).

load(Bin) ->
    binary_to_term(Bin).
''',
        "fixed": ["ERL-SEC-002"],
    },
    {
        "name": "erl_term_nested.erl",
        "note": "binary_to_term 参数是嵌套调用，硬插会落错括号，不动",
        "code": '''-module(worker).
-export([load/1]).

load(Bin) ->
    binary_to_term(decrypt(Bin)).
''',
        "unchanged": ["ERL-SEC-002"],
    },
    {
        "name": "zig_safety.zig",
        "note": "整行的 @setRuntimeSafety(false) 删掉",
        "code": '''const std = @import("std");

pub fn scale(x: i32) i32 {
    @setRuntimeSafety(false);
    return x *% 3;
}
''',
        "fixed": ["ZIG-SEC-002"],
    },
    {
        "name": "zig_safety_inline.zig",
        "note": "@setRuntimeSafety 和别的语句挤在一行，删整行会丢逻辑，不动",
        "code": '''const std = @import("std");

pub fn scale(x: i32) i32 {
    @setRuntimeSafety(false); return x *% 3;
}
''',
        "unchanged": ["ZIG-SEC-002"],
    },
]
