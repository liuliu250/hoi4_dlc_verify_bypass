#!/usr/bin/env python3
"""
pekit.py
memcmp_refs_lite / insn_patch_lite 的参数封装层：地址、范围、机器码都可用字符串书写。

纯 API 模块，不含命令行逻辑。返回结构与两个底层模块一致。

=== 地址 addr / 起始地址 start ===
    0x140001000        十六进制（0X 亦可）
    "0x140001000"      同上，字符串形式
    "140001000h"       h 后缀
    "$140001000"       $ 前缀
    140737488355328    整数

=== 搜索范围 span ===
    0x400              整数，字节数
    "0x400" / "400h"   十六进制字节数
    "1K" / "4KB" / "1M" 带单位（K = 1024）
    start 写成绝对范围时，span 由两端算出，不必再传：
    "0x140001000..0x140002000"
    "0x140001000-0x140002000"

=== 汇编 asm ===
    "test al, al" / "je 0x140001216" / "nop; nop"      原样交给汇编器

=== 机器码 code ===
    b"\\x74\\x13" / "74 13" / "7413" / "0x74,0x13" / "\\x74\\x13"

=== 字符串 needle ===
    "UnexpectedDLLFile"     按 enc 编码，缺省 utf-8
    b"\\x55\\x00"            直接给字节
    enc="utf-16-le"         宽字符串

=== 用法 ===
    import pekit

    addrs = pekit.refs(r"D:\\app\\foo.exe", "UnexpectedDLLFile")
    va    = pekit.find(r"D:\\app\\foo.exe", "0x140012345..0x140012400", "test al, al")
    print(pekit.dump(r"D:\\app\\foo.exe", va, 6))

    r = pekit.code(r"D:\\app\\foo.exe", va, "je 0x1400123C0")
    r = pekit.patch(r"D:\\app\\foo.exe", va, "je 0x1400123C0")     # 按汇编
    r = pekit.patch(r"D:\\app\\foo.exe", va, "74 13")              # 按机器码

依赖: pip install pefile capstone keystone-engine
patch 只写新文件，缺省输出到脚本目录 <原名>_patched.exe。
"""
import re
import struct

import pefile

import memcmp_refs_lite as _refs
import insn_patch_lite as _insn

DEFAULT_SPAN = 0x400

_UNIT = {"b": 1, "k": 1024, "kb": 1024, "m": 1024 ** 2, "mb": 1024 ** 2}

_RANGE_SEPS = ("..", "~", "-")


# ---------------------------------------------------------------- 参数解析

def parse_addr(v):
    """地址 -> int。

    接受 int、"0x…"、"…h"、"$…"、十进制字符串。

    Raises:
        ValueError: 无法识别或为负数
    """
    if isinstance(v, bool):
        raise ValueError(f"地址不能是 bool: {v!r}")
    if isinstance(v, int):
        if v < 0:
            raise ValueError(f"地址不能为负: {v}")
        return v
    if isinstance(v, str):
        s = v.strip().replace("_", "")
        if not s:
            raise ValueError("地址为空")
        if s.startswith("-"):
            raise ValueError(f"地址不能为负: {v!r}")
        if s[:2].lower() == "0x":
            return int(s, 16)
        if s[0] == "$":
            return int(s[1:], 16)
        if s[-1:].lower() == "h":
            return int(s[:-1], 16)
        if re.fullmatch(r"\d+", s):
            return int(s, 10)
    raise ValueError(f"地址无法识别: {v!r}")


def parse_size(v):
    """范围大小 -> int 字节数。

    接受 int、"0x400"、"400h"、"1K"、"4KB"、"1M"。

    Raises:
        ValueError: 无法识别或不为正
    """
    if isinstance(v, bool):
        raise ValueError(f"范围不能是 bool: {v!r}")
    if isinstance(v, int):
        if v <= 0:
            raise ValueError(f"范围必须为正: {v}")
        return v
    if isinstance(v, str):
        s = v.strip().lower().replace("_", "").replace(" ", "")
        try:
            n = parse_addr(s)
        except ValueError:
            m = re.fullmatch(r"(\d+)(b|k|kb|m|mb)", s)
            if not m:
                raise ValueError(f"范围无法识别: {v!r}") from None
            return int(m.group(1)) * _UNIT[m.group(2)]
        if n <= 0:
            raise ValueError(f"范围必须为正: {v}")
        return n
    raise ValueError(f"范围无法识别: {v!r}")


def _split_range(v):
    """把 "lo..hi" / "lo-hi" / "lo~hi" 拆成两端；不是范围则返回 None。"""
    if not isinstance(v, str):
        return None
    for sep in _RANGE_SEPS:
        if sep in v:
            lo, _, hi = v.partition(sep)
            return lo.strip(), hi.strip()
    return None


def _scan_bounds(start, span, direction):
    """(start, span, direction) -> (lo, hi) 扫描区间。

    start 为绝对范围时 span 必须为 None，区间由两端算出；
    否则 down 取 [start, start+span)，up 取 [start-span, start]。

    Raises:
        ValueError: 参数非法或区间为空
    """
    if direction not in ("down", "up"):
        raise ValueError(f'direction 只能是 "down" 或 "up": {direction!r}')

    r = _split_range(start)
    if r:
        if span is not None:
            raise ValueError("start 已是绝对范围，不要再传 span")
        lo, hi = parse_addr(r[0]), parse_addr(r[1])
        if hi <= lo:
            raise ValueError(f"范围终点需大于起点: {start!r}")
        return lo, hi

    lo = parse_addr(start)
    size = DEFAULT_SPAN if span is None else parse_size(span)
    if direction == "up":
        return lo - size, lo
    return lo, lo + size


def looks_like_code(v):
    """判断替换内容是否应看作机器码而不是汇编。

    全十六进制（含 \\x 或 0x 前缀）视为机器码，其余视为汇编。
    """
    if isinstance(v, (bytes, bytearray, memoryview)):
        return True
    if not isinstance(v, str):
        raise ValueError(f"替换内容类型不支持: {type(v).__name__}")
    s = v.strip()
    if not s:
        raise ValueError("替换内容为空")
    if "\\x" in s.lower() or s[:2].lower() == "0x":
        return True
    body = re.sub(r"[\s,;:_-]", "", s)
    return bool(re.fullmatch(r"[0-9a-fA-F]+", body)) and len(body) % 2 == 0


# ---------------------------------------------------------------- 定位

def refs(exe, needle, enc=None):
    """查找引用给定字符串的 LEA 指令地址。

    Args:
        needle: 字符串 / bytes，或它们的列表，或 dict {字符串: 标签}
        enc   : 字符串编码，缺省 utf-8；宽字符串用 "utf-16-le"

    Returns:
        list[int]: 引用指令的 VA，升序去重

    Raises:
        ValueError: 路径无效 / 目标字节串在文件中均不存在
    """
    if isinstance(needle, dict):
        table = {}
        for k, label in needle.items():
            key = k.encode(enc or "utf-8") if isinstance(k, str) else k
            table[key] = label
        return _refs.find_ref_addresses(exe, table)

    items = needle if isinstance(needle, (list, tuple, set)) else [needle]
    nd = []
    for n in items:
        if isinstance(n, bytes):
            nd.append(n)
        elif isinstance(n, str):
            nd.append(n.encode(enc or "utf-8"))
        else:
            raise ValueError(f"needle 类型不支持: {type(n).__name__}")
    if not nd:
        raise ValueError("needle 为空")
    return _refs.find_ref_addresses(exe, nd)


def read(exe, addr):
    """读取单条指令。

    Returns:
        dict: va / offset / size / bytes / hex / asm
    """
    return _insn.read_insn(exe, parse_addr(addr))


def dump(exe, start, count=8):
    """从 start 起解码 count 条指令，返回可直接打印的多行文本。"""
    rows = _insn.read_insns(exe, parse_addr(start), int(count))
    return "\n".join(f"0x{i['va']:X}  {i['hex']:<30} {i['asm']}" for i in rows)


def disasm(exe, start, span=None):
    """从 start 起在 span 字节范围内顺序解码，返回指令列表。

    start 需落在指令边界上，否则整段错位。

    Returns:
        list[dict]: 每项含 va / offset / size / bytes / hex / asm
    """
    size = DEFAULT_SPAN if span is None else parse_size(span)
    return _insn.disasm_range(exe, parse_addr(start), size)


def find(exe, start, asm, span=None, direction="down"):
    """在范围内搜索一条汇编指令，返回第一个命中的 VA。

    Args:
        start    : 起始地址，或 "lo..hi" 形式的绝对范围
        asm      : 汇编文本，如 "test al, al"
        span     : 范围字节数，缺省 0x400
        direction: "down" 向高地址（默认）/ "up" 向低地址

    Returns:
        int | None
    """
    lo, hi = _scan_bounds(start, span, direction)
    if direction == "down":
        return _insn.find_insn(exe, lo, asm, span=hi - lo, direction="down")
    return _insn.find_insn(exe, hi, asm, span=hi - lo, direction="up")


def find_all(exe, start, asm, span=None, direction="down"):
    """同 find，返回全部命中地址（down 升序，up 降序）。"""
    lo, hi = _scan_bounds(start, span, direction)
    if direction == "down":
        return _insn.find_insns(exe, lo, asm, span=hi - lo, direction="down")
    return _insn.find_insns(exe, hi, asm, span=hi - lo, direction="up")


# ---------------------------------------------------------------- PE 结构查询

def _pe_load(exe):
    """读入 exe，返回 (路径, 原始字节, PE 对象)。"""
    p = _refs.resolve_exe(exe)
    data = p.read_bytes()
    return p, data, pefile.PE(data=data, fast_load=True)


def functions(exe):
    """返回 .pdata 记录的函数区间，按地址升序。

    x64 PE 的异常目录列出每个函数的起止地址，可直接用来划定函数边界。

    Returns:
        list[(起始VA, 结束VA)]
    """
    _, _, pe = _pe_load(exe)
    base = pe.OPTIONAL_HEADER.ImageBase
    pe.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]])
    segs = [(base + e.struct.BeginAddress, base + e.struct.EndAddress)
            for e in getattr(pe, "DIRECTORY_ENTRY_EXCEPTION", [])]
    segs.sort()
    return segs


def func_of(exe, va):
    """返回包含 va 的函数区间。

    Returns:
        (起始VA, 结束VA) | None: 不在任何函数内时为 None
    """
    va = parse_addr(va)
    for lo, hi in functions(exe):
        if lo <= va < hi:
            return lo, hi
        if lo > va:
            break
    return None


def callers(exe, va):
    """返回所有 call 到 va 的指令地址（只认 .text 里的 E8 rel32 直接调用）。

    间接调用（call [rax+0x10]）与跳转表调用查不到。

    Returns:
        list[int]: call 指令自身的 VA，升序
    """
    va = parse_addr(va)
    _, data, pe = _pe_load(exe)
    base = pe.OPTIONAL_HEADER.ImageBase
    text = next((s for s in pe.sections
                 if s.Name.rstrip(b"\x00") == b".text"), None)
    if not text:
        return []

    tb = data[text.PointerToRawData:text.PointerToRawData + text.SizeOfRawData]
    tva = base + text.VirtualAddress
    out = []
    for m in re.finditer(rb"\xE8....", tb, re.S):
        rel = struct.unpack_from("<i", tb, m.start() + 1)[0]
        if tva + m.start() + 5 + rel == va:
            out.append(tva + m.start())
    return out


# ---------------------------------------------------------------- 生成与写入

def code(exe, addr, asm, pad=False):
    """算出把该处指令换成等长另一条指令的机器码。

    Returns:
        dict: exe / va / offset / old_asm / old_bytes / old_hex / old_size /
              asm / code / hex / size / padded / changed

    Raises:
        ValueError: 汇编失败 / 长度不符且未开启 pad
    """
    return _insn.build_replacement_code(exe, parse_addr(addr), asm, pad=pad)


def patch(exe, addr, new, out=None, kind="auto", pad=True, expect=None,
          allow_overflow=False, checksum=False):
    """把该处指令替换为给定汇编或机器码，并写出新 exe。

    Args:
        addr   : 指令地址
        new    : 汇编文本或机器码，见模块头的写法
        out    : 输出路径，缺省 <脚本目录>/<原名>_patched.exe
        kind   : "auto" 自动判别 / "asm" 按汇编 / "code" 按机器码
        pad    : 机器码短于原指令时用 NOP 补齐
        expect : 期望的原字节，写前校验
        allow_overflow: 允许机器码长于原指令（会覆盖后续指令）
        checksum: 重算 PE 校验和

    Returns:
        dict: exe / out / va / offset / old_asm / old_bytes / old_hex / old_size /
              code / hex / size / pad_n / overflow / changed / checksum

    Raises:
        ValueError: 参数非法 / 汇编失败 / 长度不符 / 原字节与 expect 不符
    """
    if kind not in ("auto", "asm", "code"):
        raise ValueError(f'kind 只能是 "auto" / "asm" / "code": {kind!r}')

    va = parse_addr(addr)
    as_code = kind == "code" or (kind == "auto" and looks_like_code(new))

    if as_code:
        return _insn.patch_insn(exe, va, new, out, pad=pad, expect=expect,
                                allow_overflow=allow_overflow,
                                update_checksum=checksum)
    return _insn.patch_asm(exe, va, new, out, pad=pad, expect=expect,
                           allow_overflow=allow_overflow,
                           update_checksum=checksum)
