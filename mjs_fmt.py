#!/usr/bin/env python3
"""
mjs_fmt.py
用本地安装的 Prettier 格式化压缩过的 JS / MJS 文件，可选做 node 语法检查。

纯 API 模块，不含命令行逻辑。命令行入口见 format_mjs.py。

=== 格式化文件 ===
    from mjs_fmt import format_file

    r = format_file(r"D:\\full\\dist\\main\\index.mjs")
    r["output"]        # -> <源目录>\\index.formatted.mjs
    r["bytes"], r["lines"]

=== 只格式化内存中的文本 ===
    from mjs_fmt import format_text

    pretty = format_text(minified, parser="babel", print_width=120)

=== 语法检查 ===
    from mjs_fmt import check_syntax

    check_syntax(r"D:\\out\\index.formatted.mjs")     # 不合法时抛 ValueError

Prettier 定位顺序: prettier 参数 -> 环境变量 PRETTIER -> 从 start 向上找
node_modules/prettier/bin -> PATH 中的 prettier 命令。
依赖: Node.js 在 PATH 中，且 npm install prettier。
输出一律按 UTF-8 写入，换行符保持 Prettier 输出的 LF。
"""
import os
import shutil
import subprocess
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent

PRETTIER_BINS = ("prettier.cjs", "bin-prettier.js")

DEFAULT_PARSER = "babel"
DEFAULT_PRINT_WIDTH = 120
DEFAULT_TAB_WIDTH = 2


# ---------------------------------------------------------------- 环境

def _expand(arg):
    """展开环境变量与 ~，返回绝对路径。"""
    if arg is None or str(arg).strip() == "":
        raise ValueError("路径为空")
    return Path(os.path.expandvars(os.path.expanduser(str(arg)))).resolve()


def _node():
    """返回 node 可执行文件路径。

    Raises:
        ValueError: PATH 中找不到 node
    """
    exe = shutil.which("node")
    if not exe:
        raise ValueError("找不到 node，请确认 Node.js 已安装且在 PATH 中")
    return exe


def find_prettier(start=None):
    """定位 prettier 入口脚本。

    Args:
        start: 起始目录，缺省为本模块所在目录；会向上逐级查找

    Returns:
        Path | None
    """
    base = _expand(start or SCRIPT_DIR)
    for d in (base, *base.parents):
        for name in PRETTIER_BINS:
            p = d / "node_modules" / "prettier" / "bin" / name
            if p.is_file():
                return p

    env = os.environ.get("PRETTIER")
    if env:
        p = _expand(env)
        if p.is_file():
            return p

    exe = shutil.which("prettier")
    return Path(exe) if exe else None


def require_prettier(start=None):
    """同 find_prettier，找不到时抛错。

    Raises:
        ValueError: 未找到 prettier
    """
    p = find_prettier(start)
    if p is None:
        raise ValueError("找不到 Prettier，请在本目录安装:\n    npm install prettier")
    return p


def _run(cmd, input_bytes=None):
    """执行外部命令，返回 (returncode, stdout, stderr)。"""
    r = subprocess.run(cmd, input=input_bytes,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return r.returncode, r.stdout, r.stderr


def _error_text(stderr, what):
    """把子进程 stderr 转成报错文本。"""
    return stderr.decode("utf-8", "replace").strip() or f"{what}失败"


def _format(src, parser, print_width, tab_width, prettier):
    """格式化字节串，返回 (text, stderr_text)。

    Raises:
        ValueError: 找不到 prettier / 格式化失败
    """
    exe = _expand(prettier) if prettier else require_prettier()

    cmd = [_node(), str(exe),
           "--parser", str(parser),
           "--print-width", str(int(print_width)),
           "--tab-width", str(int(tab_width))]

    code, out, err = _run(cmd, input_bytes=src)
    if code != 0:
        raise ValueError(_error_text(err, "格式化"))
    return out.decode("utf-8"), err.decode("utf-8", "replace").strip() or None


# ---------------------------------------------------------------- 格式化

def format_text(text, parser=DEFAULT_PARSER, print_width=DEFAULT_PRINT_WIDTH,
                tab_width=DEFAULT_TAB_WIDTH, prettier=None):
    """格式化内存中的 JS/MJS 文本。

    Args:
        text       : 源码，str 或 bytes
        parser     : prettier parser，缺省 babel
        print_width: 行宽，缺省 120
        tab_width  : 缩进宽度，缺省 2
        prettier   : prettier 入口脚本路径，缺省自动查找

    Returns:
        str: 格式化后的源码（LF 换行）

    Raises:
        ValueError: 找不到 prettier / 格式化失败
    """
    src = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    return _format(src, parser, print_width, tab_width, prettier)[0]


def check_syntax(path):
    """用 node --check 校验文件语法。

    Returns:
        True

    Raises:
        ValueError: 文件不存在或语法不通过
    """
    p = _expand(path)
    if not p.is_file():
        raise ValueError(f"文件不存在: {p}")

    code, _, err = _run([_node(), "--check", str(p)])
    if code != 0:
        raise _fail(err, "语法检查")
    return True


def format_file(source, output=None, parser=DEFAULT_PARSER,
                print_width=DEFAULT_PRINT_WIDTH, tab_width=DEFAULT_TAB_WIDTH,
                check=False, prettier=None):
    """格式化文件并写出。

    Args:
        source     : 源文件
        output     : 输出文件，缺省 <源目录>/<源文件名>.formatted.<原扩展名>
        parser     : prettier parser，缺省 babel
        print_width: 行宽，缺省 120
        tab_width  : 缩进宽度，缺省 2
        check      : 写完后用 node --check 校验
        prettier   : prettier 入口脚本路径，缺省自动查找

    Returns:
        dict: input / output / parser / print_width / tab_width /
              bytes / lines / checked / stderr

    Raises:
        ValueError: 源文件不存在 / 找不到 prettier / 格式化或语法检查失败
    """
    src = _expand(source)
    if not src.is_file():
        raise ValueError(f"源文件不存在: {src}")

    out = (_expand(output) if output is not None
           else src.with_name(f"{src.stem}.formatted{src.suffix}"))

    exe = _expand(prettier) if prettier else require_prettier(src.parent)
    formatted, stderr = _format(src.read_bytes(), parser, print_width,
                                tab_width, exe)

    out.parent.mkdir(parents=True, exist_ok=True)
    data = formatted.encode("utf-8")
    out.write_bytes(data)

    if check:
        check_syntax(out)

    return {
        "input": str(src),
        "output": str(out),
        "parser": parser,
        "print_width": int(print_width),
        "tab_width": int(tab_width),
        "bytes": len(data),
        "lines": data.count(b"\n") + 1,
        "checked": bool(check),
        "stderr": stderr,
    }
