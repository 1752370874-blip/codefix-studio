"""第五批识别语料：Ruby / Rust / Swift / Dart / Scala / Lua / PowerShell / Perl / Solidity / R / VB.NET / Elixir。

单独放一个文件，是因为每种语言都要成对写：**一条正例**证明查得出来，
**一条反例**证明正常写法不会被冤枉。只有正例没有反例的规则，等于没验过精度。
"""
from __future__ import annotations

CASES: list[dict] = [
    # ---------------------------------------------------------------- Ruby
    {
        "name": "rb_session.rb",
        "note": "Ruby：YAML/Marshal 反序列化 + eval + 命令插值 + MD5",
        "code": '''require "yaml"
require "digest"

class SessionStore
  def restore(raw)
    YAML.load(raw)
  end

  def restore_bin(blob)
    Marshal.load(blob)
  end

  def run(params)
    eval(params[:code])
    system("convert #{params[:file]} out.png")
  end

  def digest(text)
    Digest::MD5.hexdigest(text)
  end
end
''',
        "expect": ["RB-SEC-001", "RB-SEC-002", "RB-SEC-003", "RB-SEC-004", "RB-BUG-001"],
    },
    {
        "name": "rb_safe.rb",
        "note": "Ruby 的安全写法：safe_load、SHA256、参数列表 system",
        "code": '''require "yaml"
require "digest"

class SessionStore
  def restore(raw)
    YAML.safe_load(raw, permitted_classes: [Date])
  end

  def digest(text)
    Digest::SHA256.hexdigest(text)
  end

  def list(dir)
    system("ls", "-l", dir)
  end
end
''',
        "expect": [],
    },

    # ---------------------------------------------------------------- Rust
    {
        "name": "rs_cmd.rs",
        "note": "Rust：Command 走 shell + md5 + dbg! + transmute + unsafe",
        "code": '''use std::process::Command;

fn run(cmd: &str, data: &[u8], ptr: *const u8) -> u32 {
    Command::new("sh").arg("-c").arg(cmd).status().unwrap();
    let digest = md5::compute(data);
    dbg!(digest);
    let x = unsafe { ptr.read() };
    let y: f32 = std::mem::transmute(x);
    y as u32
}
''',
        "expect": ["RS-SEC-001", "RS-SEC-002", "RS-BUG-001", "RS-SEC-003", "RS-SEC-004"],
    },
    {
        "name": "rs_safe.rs",
        "note": "Rust 的安全写法：参数列表 Command、Sha256",
        "code": '''use std::process::Command;

fn run(dir: &str) -> String {
    let out = Command::new("ls").arg("-l").arg(dir).output().unwrap();
    let digest = Sha256::digest(&out.stdout);
    format!("{:x}", digest)
}
''',
        "expect": [],
    },

    # ---------------------------------------------------------------- Swift
    {
        "name": "swift_decode.swift",
        "note": "Swift：try! 与 CC_MD5",
        "code": '''import Foundation
import CommonCrypto

func loadConfig(_ data: Data) -> Config {
    let cfg = try! JSONDecoder().decode(Config.self, from: data)
    return cfg
}

func legacyDigest(_ bytes: [UInt8]) -> [UInt8] {
    var digest = [UInt8](repeating: 0, count: Int(CC_MD5_DIGEST_LENGTH))
    CC_MD5(bytes, CC_LONG(bytes.count), &digest)
    return digest
}
''',
        "expect": ["SWIFT-SEC-001", "SWIFT-SEC-002"],
    },
    {
        "name": "swift_safe.swift",
        "note": "Swift 的安全写法：do/catch",
        "code": '''import Foundation

func loadConfig(_ data: Data) -> Config? {
    do {
        return try JSONDecoder().decode(Config.self, from: data)
    } catch {
        return nil
    }
}
''',
        "expect": [],
    },

    # ---------------------------------------------------------------- Dart
    {
        "name": "dart_token.dart",
        "note": "Dart：Random() 当令牌 + md5 + runInShell",
        "code": """import 'dart:math';
import 'package:crypto/crypto.dart';

String token() {
  final r = Random();
  return r.nextInt(1 << 32).toString();
}

String digest(List<int> bytes) => md5.convert(bytes).toString();

Future<void> run(String cmd) => Process.run(cmd, runInShell: true);
""",
        "expect": ["DART-SEC-001", "DART-SEC-002", "DART-SEC-003"],
    },
    {
        "name": "dart_safe.dart",
        "note": "Dart 的安全写法：Random.secure()、sha256",
        "code": """import 'dart:math';
import 'package:crypto/crypto.dart';

String token() {
  final r = Random.secure();
  return r.nextInt(1 << 32).toString();
}

String digest(List<int> bytes) => sha256.convert(bytes).toString();
""",
        "expect": [],
    },

    # ---------------------------------------------------------------- Scala
    {
        "name": "scala_deploy.scala",
        "note": "Scala：字符串命令执行 + MessageDigest MD5（JVM 规则扩到 scala）",
        "code": '''import java.security.MessageDigest

object Deploy {
  def run(dir: String): String = {
    val out = s"ls $dir".!!
    out
  }

  def digest(text: String): Array[Byte] =
    MessageDigest.getInstance("MD5").digest(text.getBytes)
}
''',
        "expect": ["SCALA-SEC-001", "JV-SEC-006"],
    },
    {
        "name": "scala_safe.scala",
        "note": "Scala 的安全写法：Process 传参数数组",
        "code": '''object Deploy {
  def run(dir: String): String =
    Process(Seq("ls", dir)).!!
}
''',
        "expect": [],
    },

    # ---------------------------------------------------------------- Lua
    {
        "name": "lua_handler.lua",
        "note": "Lua：loadstring + os.execute + os.tmpname",
        "code": '''local function handle(payload, path)
  local fn = loadstring(payload)
  fn()
  os.execute("rm -rf " .. path)
  local tmp = os.tmpname()
  return tmp
end
''',
        "expect": ["LUA-SEC-001", "LUA-SEC-002", "LUA-SEC-003"],
    },
    {
        "name": "lua_safe.lua",
        "note": "Lua 的安全写法：没有动态执行、没有 shell",
        "code": '''local function now()
  return os.time()
end

local M = { load = function(x) return x end }
return M
''',
        "expect": [],
    },

    # ---------------------------------------------------------------- PowerShell
    {
        "name": "ps_deploy.ps1",
        "note": "PowerShell：iex + 跳过证书 + 明文密码 + DownloadString",
        "code": '''param($Url, $Payload)

Invoke-Expression $Payload
$resp = Invoke-WebRequest -Uri $Url -SkipCertificateCheck
$pwd = ConvertTo-SecureString "Pr0d_P@ss" -AsPlainText -Force
$code = (New-Object Net.WebClient).DownloadString($Url)
Invoke-Expression $code
''',
        "expect": ["PS-SEC-001", "PS-SEC-002", "PS-SEC-003", "PS-SEC-004"],
    },
    {
        "name": "ps_safe.ps1",
        "note": "PowerShell 的安全写法：正常请求 + 解析 JSON",
        "code": '''param($Url)

$resp = Invoke-WebRequest -Uri $Url
$json = $resp.Content | ConvertFrom-Json
Write-Output $json.name
''',
        "expect": [],
    },

    # ---------------------------------------------------------------- Perl
    {
        "name": "pl_runner.pl",
        "note": "Perl：system 插值 + 字符串 eval + 二参数 open",
        "code": '''my ($dir, $code, $file) = @ARGV;

system("ls $dir");
eval $code;
open(FH, $file);
''',
        "expect": ["PL-SEC-001", "PL-SEC-002", "PL-SEC-003"],
    },
    {
        "name": "pl_safe.pl",
        "note": "Perl 的安全写法：列表 system、eval 块、三参数 open",
        "code": '''my ($dir, $file) = @ARGV;

system("ls", "-l", $dir);
eval { die "boom" };
open(my $fh, "<", $file) or die "cannot open: $!";
''',
        "expect": [],
    },

    # ---------------------------------------------------------------- Solidity
    {
        "name": "sol_wallet.sol",
        "note": "Solidity：tx.origin 鉴权 + delegatecall + 区块时间当随机",
        "code": '''pragma solidity ^0.8.0;

contract Wallet {
    address public owner;

    function withdraw(bytes calldata data) external {
        require(tx.origin == owner, "not owner");
        (bool ok, ) = msg.sender.delegatecall(data);
        require(ok);
    }

    function rand() external view returns (uint256) {
        return uint256(keccak256(abi.encodePacked(block.timestamp)));
    }
}
''',
        "expect": ["SOL-SEC-001", "SOL-SEC-002", "SOL-SEC-003"],
    },
    {
        "name": "sol_safe.sol",
        "note": "Solidity 的安全写法：msg.sender 鉴权",
        "code": '''pragma solidity ^0.8.0;

contract Wallet {
    address public owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }
}
''',
        "expect": [],
    },

    # ---------------------------------------------------------------- R
    {
        "name": "r_job.r",
        "note": "R：eval(parse(...)) + system",
        "code": '''run_job <- function(input, dir) {
  eval(parse(text = input))
  system(paste("ls", dir))
}
''',
        "expect": ["R-SEC-001", "R-SEC-002"],
    },
    {
        "name": "r_safe.r",
        "note": "R 的安全写法：普通统计函数",
        "code": '''summarize <- function(df) {
  n <- nrow(df)
  list(rows = n, mean = mean(df$value, na.rm = TRUE))
}
''',
        "expect": [],
    },

    # ---------------------------------------------------------------- VB.NET
    {
        "name": "vb_runner.vb",
        "note": "VB.NET：On Error Resume Next + Throw ex",
        "code": '''Public Sub Run()
    On Error Resume Next
    Try
        Work()
    Catch ex As Exception
        Throw ex
    End Try
End Sub
''',
        "expect": ["VB-SEC-001", "VB-BUG-001"],
    },
    {
        "name": "vb_safe.vb",
        "note": "VB.NET 的安全写法：Try/Catch + 包装异常保留 InnerException",
        "code": '''Public Sub Run()
    Try
        Work()
    Catch ex As Exception
        Throw New InvalidOperationException("failed", ex)
    End Try
End Sub
''',
        "expect": [],
    },

    # ---------------------------------------------------------------- Elixir
    {
        "name": "ex_job.ex",
        "note": "Elixir：to_atom + :os.cmd + eval_string",
        "code": '''defmodule Job do
  def run(param, dir) do
    key = String.to_atom(param)
    :os.cmd('rm -rf #{dir}')
    Code.eval_string(param)
    key
  end
end
''',
        "expect": ["EX-SEC-001", "EX-SEC-002", "EX-SEC-003"],
    },
    {
        "name": "ex_safe.ex",
        "note": "Elixir 的安全写法：to_existing_atom + System.cmd 参数列表（不走 shell）",
        "code": '''defmodule Job do
  def run(param, dir) do
    key = String.to_existing_atom(param)
    {out, 0} = System.cmd("ls", ["-l", dir])
    {key, out}
  end
end
''',
        "expect": [],
    },
]
