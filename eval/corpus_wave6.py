"""第六批语言（Groovy / Julia / Haskell / Clojure / Erlang / F# / Zig / Pascal / OCaml）的标注语料。

每种语言两段代码，成对出现：
- 正例：该语言里"名字写着不安全"的写法，必须全部查出来；
- 反例：同一件事的安全做法，必须**零报告**。

反例是这批语料的重点。挑的都是最容易误伤的写法：
- Groovy 的 `map[name]` 分派、`ProcessBuilder` 传参数；
- Haskell 的 `proc`/`callProcess` 传参数数组（不走 shell）；
- Clojure 的 `clojure.edn/read-string`（纯数据读取）、`ProcessBuilder`；
- Erlang 的 `binary_to_term(Bin, [safe])`、`list_to_existing_atom`、`spawn_executable`；
- Zig 的 `return error.X`（而不是 `unreachable`）；
- OCaml 的 `int_of_float`（而不是 `Obj.magic`）；
- Pascal 的参数化查询（而不是拼字符串）；
- F# 的 `option` + `match`（而不是 `Unchecked.defaultof`）。
"""
from __future__ import annotations

CASES: list[dict] = [
    # ---------------------------------------------------------------- Groovy
    dict(
        name="groovy_deploy.groovy",
        note="Groovy：GroovyShell + evaluate + 字符串 .execute()",
        expect=["GRV-SEC-001", "GRV-SEC-002", "GRV-SEC-003"],
        code="""\
// 从参数里读脚本名，直接编译执行
def loadStep(String name) {
    def shell = new GroovyShell()
    return shell.evaluate(name)
}

def runRaw() {
    return "tar -czf /tmp/app.tgz .".execute()
}

def runShell(String cmd) {
    return cmd.execute()
}
""",
    ),
    dict(
        name="groovy_safe.groovy",
        note="Groovy 的安全写法：map 分派 + ProcessBuilder 传参数",
        expect=[],
        code="""\
// 用 map 分派，不执行任何字符串
def steps = [
    build: { -> println "build" },
    test:  { -> println "test" },
]

def runStep(String name) {
    def step = steps[name]
    if (step == null) {
        throw new IllegalArgumentException("unknown step: " + name)
    }
    step()
}

def runProcess(String dir) {
    def pb = new ProcessBuilder("ls", "-l", dir)
    pb.redirectErrorStream(true)
    return pb.start().text
}
""",
    ),

    # ---------------------------------------------------------------- Julia
    dict(
        name="julia_job.jl",
        note="Julia：eval(Meta.parse(...)) + @eval + include_string",
        expect=["JL-SEC-001", "JL-SEC-002"],
        code="""\
# 把配置里的表达式直接求值
function run_expr(expr::String)
    return eval(Meta.parse(expr))
end

@eval begin
    const BUILD_TAG = "dev"
end

function run_plugin(path::String, src::String)
    return include_string(Main, src, path)
end
""",
    ),
    dict(
        name="julia_safe.jl",
        note="Julia 的安全写法：函数表分派，不解析不求值",
        expect=[],
        code="""\
# 用函数表分派，不解析也不求值
const OPS = Dict{String,Function}(
    "sum" => sum,
    "max" => maximum,
)

function apply_op(name::String, xs::Vector{Int})
    op = get(OPS, name, nothing)
    op === nothing && throw(ArgumentError("unknown op: " * name))
    return op(xs)
end

function read_config(path::String)
    return open(path) do io
        read(io, String)
    end
end
""",
    ),

    # ---------------------------------------------------------------- Haskell
    dict(
        name="haskell_deploy.hs",
        note="Haskell：unsafePerformIO + unsafeCoerce + shell 拼字符串",
        expect=["HS-SEC-001", "HS-SEC-002", "HS-SEC-003"],
        code="""\
module Deploy where

import System.Process (shell, createProcess, waitForProcess)
import System.IO.Unsafe (unsafePerformIO)
import Unsafe.Coerce (unsafeCoerce)

settings :: String
settings = unsafePerformIO (readFile "/etc/deploy.conf")

toInt :: String -> Int
toInt = unsafeCoerce

runRemote :: String -> IO ()
runRemote host = do
    (_, _, _, ph) <- createProcess (shell ("ssh " ++ host ++ " deploy.sh"))
    _ <- waitForProcess ph
    pure ()
""",
    ),
    dict(
        name="haskell_safe.hs",
        note="Haskell 的安全写法：proc 传参数数组，副作用留在 IO",
        expect=[],
        code="""\
module DeploySafe where

import System.Process (proc, createProcess, waitForProcess)

runRemote :: String -> IO ()
runRemote host = do
    (_, _, _, ph) <- createProcess (proc "ssh" [host, "deploy.sh"])
    _ <- waitForProcess ph
    pure ()

readSettings :: FilePath -> IO String
readSettings path = readFile path
""",
    ),

    # ---------------------------------------------------------------- Clojure
    dict(
        name="clojure_job.clj",
        note="Clojure：eval + read-string + load-string + sh",
        expect=["CLJ-SEC-001", "CLJ-SEC-002", "CLJ-SEC-003", "CLJ-SEC-004"],
        code="""\
(ns job.runner
  (:require [clojure.java.shell :refer [sh]]
            [clojure.string :as str]))

(defn run-expr [s]
  (eval (read-string s)))

(defn run-payload [s]
  (read-string s))

(defn run-code [s]
  (load-string s))

(defn run-cmd [dir]
  (sh "ls" "-l" dir))
""",
    ),
    dict(
        name="clojure_safe.clj",
        note="Clojure 的安全写法：edn 纯数据读取 + ProcessBuilder",
        expect=[],
        code="""\
(ns job.safe
  (:require [clojure.edn :as edn]))

(defn parse-payload [s]
  (edn/read-string s))

(defn run-cmd [dir]
  (let [pb (doto (ProcessBuilder. ["ls" "-l" dir])
             (.redirectErrorStream true))]
    (slurp (.getInputStream (.start pb)))))
""",
    ),

    # ---------------------------------------------------------------- Erlang
    dict(
        name="erlang_worker.erl",
        note="Erlang：os:cmd + binary_to_term 无 safe + list_to_atom",
        expect=["ERL-SEC-001", "ERL-SEC-002", "ERL-SEC-003"],
        code="""\
-module(worker).
-export([run/1, load/1, key/1]).

run(Cmd) ->
    os:cmd("ls -l " ++ Cmd).

load(Bin) ->
    binary_to_term(Bin).

key(Name) ->
    list_to_atom(Name).
""",
    ),
    dict(
        name="erlang_safe.erl",
        note="Erlang 的安全写法：spawn_executable 传参数 + [safe] + existing_atom",
        expect=[],
        code="""\
-module(worker_safe).
-export([run/1, load/1, key/1]).

run(Args) ->
    Port = open_port({spawn_executable, "/bin/ls"}, [{args, Args}]),
    port_close(Port),
    ok.

load(Bin) ->
    binary_to_term(Bin, [safe]).

key(Name) ->
    list_to_existing_atom(Name).
""",
    ),

    # ---------------------------------------------------------------- F#
    dict(
        name="fsharp_job.fs",
        note="F#：Unchecked.defaultof 造出 null",
        expect=["FS-SEC-001"],
        code="""\
module Job.Config

type Settings = { Host: string; Port: int }

let empty () : Settings =
    Unchecked.defaultof<Settings>

let describe (s: Settings) =
    s.Host + ":" + string s.Port
""",
    ),
    dict(
        name="fsharp_safe.fs",
        note="F# 的安全写法：option + match 表达缺省",
        expect=[],
        code="""\
module Job.ConfigSafe

type Settings = { Host: string; Port: int }

let defaults = { Host = "127.0.0.1"; Port = 8080 }

let describe (s: Settings option) =
    match s with
    | Some v -> v.Host + ":" + string v.Port
    | None -> "(unset)"
""",
    ),

    # ---------------------------------------------------------------- Zig
    dict(
        name="zig_buf.zig",
        note="Zig：@ptrFromInt + 关闭运行时安全检查 + unreachable",
        expect=["ZIG-SEC-001", "ZIG-SEC-002", "ZIG-BUG-001"],
        code="""\
const std = @import("std");

pub fn fromAddr(addr: usize) *u8 {
    return @ptrFromInt(addr);
}

pub fn unchecked(x: i32) i32 {
    @setRuntimeSafety(false);
    return x *% 2;
}

pub fn mustBePositive(n: i32) i32 {
    if (n <= 0) unreachable;
    return n;
}
""",
    ),
    dict(
        name="zig_safe.zig",
        note="Zig 的安全写法：返回 error 而不是 unreachable",
        expect=[],
        code="""\
const std = @import("std");

pub fn double(x: i32) i32 {
    return x * 2;
}

pub fn check(n: i32) !i32 {
    if (n <= 0) return error.NotPositive;
    return n;
}
""",
    ),

    # ---------------------------------------------------------------- Pascal
    dict(
        name="pascal_legacy.pas",
        note="Pascal：StrCopy 不校验长度 + SQL 拼接",
        expect=["PAS-SEC-001", "PAS-SEC-002"],
        code="""\
unit Legacy;

interface

procedure CopyName(Src: PChar; Dest: PChar);
procedure LoadUser(Query: TQuery; Id: Integer);

implementation

procedure CopyName(Src: PChar; Dest: PChar);
begin
  StrCopy(Dest, Src);
end;

procedure LoadUser(Query: TQuery; Id: Integer);
begin
  Query.SQL.Clear;
  Query.SQL.Add('SELECT * FROM users WHERE id = ' + IntToStr(Id));
  Query.Open;
end;

end.
""",
    ),
    dict(
        name="pascal_safe.pas",
        note="Pascal 的安全写法：字符串赋值 + 参数化查询",
        expect=[],
        code="""\
unit LegacySafe;

interface

procedure CopyName(const Src: string; var Dest: string);
procedure LoadUser(Query: TQuery; Id: Integer);

implementation

procedure CopyName(const Src: string; var Dest: string);
begin
  Dest := Src;
end;

procedure LoadUser(Query: TQuery; Id: Integer);
begin
  Query.SQL.Clear;
  Query.SQL.Add('SELECT * FROM users WHERE id = :id');
  Query.ParamByName('id').AsInteger := Id;
  Query.Open;
end;

end.
""",
    ),

    # ---------------------------------------------------------------- OCaml
    dict(
        name="ocaml_job.ml",
        note="OCaml：Sys.command 走 shell + Obj.magic 改类型",
        expect=["ML-SEC-001", "ML-SEC-002"],
        code="""\
let run_command user_input =
  Sys.command ("ls -l " ^ user_input)

let to_int (x : float) : int =
  Obj.magic x
""",
    ),
    dict(
        name="ocaml_safe.ml",
        note="OCaml 的安全写法：create_process 传参数数组 + 显式转换",
        expect=[],
        code="""\
let run_command args =
  let argv = Array.of_list ("ls" :: args) in
  let pid = Unix.create_process "/bin/ls" argv Unix.stdin Unix.stdout Unix.stderr in
  ignore (Unix.waitpid [] pid)

let to_int (x : float) : int =
  int_of_float x
""",
    ),
]
