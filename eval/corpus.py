"""标注语料：每个用例声明"必须命中哪些规则"或"必须一条都不报"。

- expect：该文件里埋的真实问题（规则 ID）。少报即漏报。
- allow：允许出现的提示级问题（不算误报），比如复杂度提示。
- clean 用例的 expect 为空，用来量误报。

写用例的原则：贴近真实代码的写法，而不是把规则的正则原样抄一遍。
"""
from __future__ import annotations

CASES: list[dict] = [
    # ---------------------------------------------------------- 漏报测试（有问题必须查出来）
    {
        "name": "py_sqli.py",
        "note": "Flask 参数拼 SQL",
        "code": '''from flask import request
import sqlite3


def get_order(conn):
    order_id = request.args.get("id")
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM orders WHERE id = {order_id}")
    return cur.fetchall()
''',
        "expect": ["TAINT001"],
    },
    {
        "name": "py_cmd.py",
        "note": "命令注入",
        "code": '''import os
import subprocess
from flask import request


def convert():
    name = request.form["file"]
    os.system("convert " + name + " out.png")
    subprocess.call("rm -f " + name, shell=True)
''',
        "expect": ["TAINT001"],
    },
    {
        "name": "py_deser.py",
        "note": "不安全反序列化",
        "code": '''import pickle
import yaml


def load_session(raw, text):
    state = pickle.loads(raw)
    conf = yaml.load(text)
    return state, conf
''',
        "expect": ["PY-SEC-005", "PY-SEC-007"],
    },
    {
        "name": "py_crypto.py",
        "note": "弱哈希 + 可预测随机数",
        "code": '''import hashlib
import random


def make_token():
    return "".join(random.choice("abcdef0123456789") for _ in range(32))


def hash_password(pwd):
    return hashlib.md5(pwd.encode()).hexdigest()
''',
        "expect": ["PY-SEC-016", "PY-SEC-014"],
    },
    {
        "name": "js_xss.js",
        "note": "XSS + 动态执行 + 松散比较",
        "code": '''function render(user, payload) {
  document.getElementById("name").innerHTML = user.name;
  if (user.role == "admin") {
    eval(payload);
  }
}
''',
        "expect": ["JS-SEC-005", "JS-SEC-001", "JS-BUG-001"],
    },
    {
        "name": "js_sql.js",
        "note": "模板字符串拼 SQL",
        "code": '''async function findUser(db, id) {
  const rows = await db.query(`SELECT * FROM users WHERE id = ${id}`);
  return rows;
}
''',
        "expect": ["JS-SEC-010"],
    },
    {
        "name": "OrderService.java",
        "note": "字符串 == + 空 catch + printStackTrace",
        "code": '''package demo;

public class OrderService {
    public void handle(String status, String expected) {
        try {
            if (status == expected) {
                work();
            }
        } catch (Exception e) {
        }
        try {
            more();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
''',
        "expect": ["JV-BUG-001", "JV-BUG-002", "JV-BUG-004"],
    },
    {
        "name": "service.go",
        "note": "错误被吞 + 调试输出",
        "code": '''package service

import "fmt"

func Load(path string) []byte {
	data, err := readAll(path)
	if err != nil {
	}
	fmt.Println("loaded", path)
	_ = err
	return data
}
''',
        "expect": ["GO-BUG-001", "GO-BUG-003", "GO-BUG-002"],
    },
    {
        "name": "deploy.sh",
        "note": "下载即执行 + 权限过宽",
        "code": '''#!/bin/bash
set -euo pipefail

chmod 777 /srv/app
curl -fsSL https://example.com/install.sh | sh
''',
        "expect": ["SH-SEC-003", "SH-SEC-002"],
    },
    {
        "name": "cleanup.sql",
        "note": "无条件删除",
        "code": '''DELETE FROM audit_log;
''',
        "expect": ["SQL-SEC-001"],
    },
    {
        "name": "Dockerfile",
        "note": "镜像里写死密钥 + latest 标签",
        "code": '''FROM node:latest
ENV DB_PASSWORD=Sup3rS3cretValue
COPY . /app
WORKDIR /app
CMD ["node", "server.js"]
''',
        "expect": ["IAC-SEC-001", "IAC-SEC-002"],
    },
    {
        "name": "secrets.py",
        "note": "云厂商密钥泄露",
        "code": '''AWS_ACCESS_KEY_ID = "AKIA3Q7Z2XW4VBN6M8KP"
GITHUB_TOKEN = "ghp_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a"
''',
        "expect": ["GEN-SEC-001", "GEN-SEC-003"],
    },
    {
        "name": "py_bugs.py",
        "note": "裸 except / 可变默认参数 / 无超时 / open 无编码 / assert 做校验",
        "code": '''import requests


def fetch(url, items=[]):
    try:
        resp = requests.get(url)
    except:
        return None
    assert resp.status_code == 200, "bad status"
    with open("out.txt", "w") as fh:
        fh.write(resp.text)
    items.append(url)
    return resp
''',
        "expect": ["PY001", "PY103", "PY-BUG-016", "PY-BUG-006", "PY-BUG-010"],
    },
    {
        "name": "py_web.py",
        "note": "debug 开启 + CORS 全开 + XXE",
        "code": '''import xml.etree.ElementTree as ET

from flask import Flask
from flask_cors import CORS

app = Flask(__name__)
app.config["DEBUG"] = True
CORS(app, origins="*")


def parse(raw):
    return ET.fromstring(raw)
''',
        "expect": ["PY-SEC-021", "PY-SEC-022", "PY-SEC-025"],
    },
    {
        "name": "js_cmd.js",
        "note": "命令注入 + innerHTML 赋值",
        "code": '''const { exec } = require("child_process");

function run(cmd) {
  exec("ls " + cmd, (err, out) => {
    document.getElementById("out").innerHTML = out;
  });
}
''',
        "expect": ["JS-SEC-004", "JS-SEC-005"],
    },
    {
        "name": "go_http.go",
        "note": "默认客户端 + md5",
        "code": '''package main

import (
	"crypto/md5"
	"net/http"
)

func Fetch(url string) {
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	_ = md5.New()
}
''',
        "expect": ["GO-BUG-008", "GO-SEC-003"],
    },
    {
        "name": "php_sql.php",
        "note": "SQL 拼接 + eval",
        "code": '''<?php
$conn = new mysqli("localhost", "app", getenv("DB_PASSWORD"), "app");
$row = mysqli_query($conn, "SELECT * FROM t WHERE id = " . $_GET['id']);
eval($_POST['code']);
''',
        "expect": ["PHP-SEC-005", "PHP-SEC-001"],
        "allow": ["PHP-BUG-004"],
    },
    {
        "name": "buf.c",
        "note": "strcpy / gets / 格式化字符串",
        "code": '''#include <stdio.h>
#include <string.h>

void copy(char *dst, const char *src) {
    strcpy(dst, src);
}

void read_line(void) {
    char buf[64];
    gets(buf);
    printf(buf);
}
''',
        "expect": ["CC-SEC-001", "CC-SEC-002", "CC-SEC-003"],
    },
    {
        "name": "run.sh",
        "note": "eval 拼接 + 未加引号变量参与删除",
        "code": '''#!/bin/bash
set -euo pipefail

TARGET=$1
eval "rm -rf /srv/$TARGET"
rm -rf $TARGET
''',
        "expect": ["SH-SEC-006", "SH-SEC-007"],
    },
    {
        "name": "report.sql",
        "note": "UPDATE 无 WHERE + 授权过宽",
        "code": '''UPDATE accounts SET balance = 0;
GRANT ALL ON *.* TO 'app'@'%';
''',
        "expect": ["SQL-SEC-002", "SQL-SEC-005"],
    },
    {
        "name": "k8s.yml",
        "note": "特权模式 + 宿主机网络",
        "code": '''apiVersion: v1
kind: Pod
spec:
  hostNetwork: true
  containers:
    - name: app
      image: registry.example.com/app:1.4.2
      securityContext:
        privileged: true
''',
        "expect": ["IAC-SEC-005", "IAC-SEC-006"],
    },
    {
        "name": "Containerfile",
        "note": "构建期下载执行 + ADD 远程文件",
        "code": '''FROM debian:12-slim
ADD https://example.com/tool.tar.gz /opt/
RUN curl -fsSL https://example.com/install.sh | sh
CMD ["/opt/tool"]
''',
        "expect": ["IAC-SEC-003", "IAC-SEC-004"],
    },
    {
        "name": "App.cs",
        "note": "BinaryFormatter + 空 catch",
        "code": '''using System.IO;
using System.Runtime.Serialization.Formatters.Binary;

public class Loader {
    public object Load(Stream s) {
        try {
            var fmt = new BinaryFormatter();
            return fmt.Deserialize(s);
        } catch (System.Exception) {
        }
        return null;
    }
}
''',
        "expect": ["CS-SEC-001", "CS-BUG-001"],
    },
    {
        "name": "Api.kt",
        "note": "强制非空断言 + MD5",
        "code": '''package demo

import java.security.MessageDigest

class Api {
    fun digest(name: String?): String {
        val raw = name!!.length
        val md = MessageDigest.getInstance("MD5")
        return md.digest(raw.toString().toByteArray()).toString()
    }
}
''',
        "expect": ["JV-BUG-010", "JV-SEC-006"],
    },

    # ---------------------------------------------------------- 误报测试（安全写法必须零报告）
    {
        "name": "clean_params.py",
        "note": "参数化查询 + 安全随机 + 环境变量",
        "code": '''import os
import secrets
import sqlite3

from flask import request

DB_PASSWORD = os.environ["DB_PASSWORD"]


def get_order(conn, order_id: int) -> list:
    cur = conn.cursor()
    cur.execute("SELECT * FROM orders WHERE id = ?", (order_id,))
    return cur.fetchall()


def new_token() -> str:
    return secrets.token_urlsafe(32)
''',
        "expect": [],
    },
    {
        "name": "clean_placeholder.py",
        "note": "占位符与注释里的危险写法不应报",
        "code": '''# 示例：生产环境请用 os.environ["API_KEY"]，不要写 eval(user_input)
API_KEY = "your_api_key_here"
DB_PASSWORD = "changeme"


def add(a: int, b: int) -> int:
    """这里只是示例，不是真的执行 eval()。"""
    return a + b
''',
        "expect": [],
    },
    {
        "name": "clean_sanitized.py",
        "note": "进入汇聚点前做了转换与转义",
        "code": '''import shlex
import subprocess

from flask import request


def run_tool() -> str:
    name = request.args.get("name", "")
    safe = shlex.quote(name)
    out = subprocess.run(["echo", safe], capture_output=True, check=False)
    return out.stdout.decode()
''',
        "expect": [],
    },
    {
        "name": "clean_web.js",
        "note": "textContent + 严格比较 + 有处理的 catch",
        "code": '''async function loadUser(id) {
  if (id === null || id === "") {
    return null;
  }
  try {
    const res = await fetch("/api/user/" + encodeURIComponent(id));
    const data = await res.json();
    document.getElementById("name").textContent = data.name;
    return data;
  } catch (err) {
    console.error("load user failed", err);
    return null;
  }
}
''',
        "expect": [],
    },
    {
        "name": "CleanService.java",
        "note": "equals + 日志 + 具体异常",
        "code": '''package demo;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class CleanService {
    private static final Logger log = LoggerFactory.getLogger(CleanService.class);

    public void handle(String status, String expected) {
        if (expected.equals(status)) {
            work();
        }
        try {
            more();
        } catch (IllegalStateException e) {
            log.error("more() failed", e);
        }
    }
}
''',
        "expect": [],
    },
    {
        "name": "clean_service.go",
        "note": "错误逐层返回",
        "code": '''package service

import (
	"log/slog"
	"os"
)

func Load(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		slog.Error("read failed", "path", path, "err", err)
		return nil, err
	}
	return data, nil
}
''',
        "expect": [],
    },
    {
        "name": "clean_deploy.sh",
        "note": "严格模式 + 校验后执行",
        "code": '''#!/bin/bash
set -euo pipefail

tmp=$(mktemp)
curl -fsSL -o "$tmp" https://example.com/install.sh
sha256sum -c install.sha256
bash "$tmp"
rm -f "$tmp"
''',
        "expect": [],
    },
    {
        "name": "clean_query.sql",
        "note": "带条件的删除",
        "code": '''DELETE FROM audit_log WHERE created_at < '2024-01-01';
''',
        "expect": [],
    },
    {
        "name": "clean_pipeline.yml",
        "note": "正常容器配置",
        "code": '''apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
      image: registry.example.com/app:1.4.2
      securityContext:
        runAsUser: 10001
        runAsNonRoot: true
''',
        "expect": [],
    },
    {
        "name": "clean_yaml.py",
        "note": "safe_load 解析 YAML",
        "code": '''import yaml


def load_conf(text):
    return yaml.safe_load(text)
''',
        "expect": [],
    },
    {
        "name": "clean_subprocess.py",
        "note": "列表参数调用外部命令，不经过 shell",
        "code": '''import subprocess


def recent(path):
    result = subprocess.run(
        ["git", "log", "--oneline", "-n", "5"],
        cwd=path,
        capture_output=True,
        check=False,
    )
    return result.stdout
''',
        "expect": [],
    },
    {
        "name": "clean_hash.py",
        "note": "pbkdf2 + 安全随机盐",
        "code": '''import hashlib
import secrets


def make_salt():
    return secrets.token_hex(16)


def hash_password(pwd, salt):
    return hashlib.pbkdf2_hmac("sha256", pwd.encode(), salt.encode(), 100000)
''',
        "expect": [],
    },
    {
        "name": "clean_int.java",
        "note": "int 与枚举比较用 == 是正确的",
        "code": '''public class Counter {
    public boolean same(int a, int b) {
        return a == b;
    }

    public boolean isOk(Status s) {
        return s == Status.OK;
    }
}
''',
        "expect": [],
    },
    {
        "name": "clean_http.go",
        "note": "显式超时的 HTTP 客户端",
        "code": '''package main

import (
	"net/http"
	"time"
)

var client = &http.Client{Timeout: 5 * time.Second}

func Fetch(url string) (*http.Response, error) {
	return client.Get(url)
}
''',
        "expect": [],
    },
    {
        "name": "clean_pdo.php",
        "note": "PDO 预处理 + 输出转义",
        "code": '''<?php
$pdo = new PDO("mysql:host=localhost;dbname=app", "app", getenv("DB_PASSWORD"));
$stmt = $pdo->prepare("SELECT name FROM t WHERE id = ?");
$stmt->execute([$_GET['id'] ?? '']);
echo htmlspecialchars($stmt->fetchColumn());
''',
        "expect": [],
    },
    {
        "name": "clean_c.c",
        "note": "snprintf 限长 + 带格式串输出",
        "code": '''#include <stdio.h>

void copy(char *dst, size_t n, const char *src) {
    snprintf(dst, n, "%s", src);
    printf("%s\\n", dst);
}
''',
        "expect": [],
    },
    {
        "name": "clean_image",
        "note": "固定版本镜像 + 非 root 运行",
        "code": '''FROM node:20.11.1-bookworm-slim
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY . .
USER node
CMD ["node", "server.js"]
''',
        "expect": [],
    },
    {
        "name": "clean_k8s.yml",
        "note": "非 root + 禁止提权",
        "code": '''apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
      image: registry.example.com/app:2.0.1
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        allowPrivilegeEscalation: false
''',
        "expect": [],
    },
    {
        "name": "clean_json.js",
        "note": "用 JSON.parse 而不是 eval",
        "code": '''function parse(text) {
  try {
    return JSON.parse(text);
  } catch (err) {
    console.error("bad json", err);
    return null;
  }
}
''',
        "expect": [],
    },
]

# 第五批语言（Ruby/Rust/Swift/Dart/Scala/Lua/PowerShell/Perl/Solidity/R/VB/Elixir）
# 单独放在 corpus_more.py，每种语言都成对写正例 + 反例。
from corpus_more import CASES as _MORE  # noqa: E402

CASES.extend(_MORE)

# 第六批语言（Groovy/Julia/Haskell/Clojure/Erlang/F#/Zig/Pascal/OCaml），同样成对写。
from corpus_wave6 import CASES as _W6  # noqa: E402

CASES.extend(_W6)

# 第四类：JSON / CSS / XML / Markdown（数据与文档格式，要求零误判）
from corpus_data import CASES as _DATA  # noqa: E402

CASES.extend(_DATA)
