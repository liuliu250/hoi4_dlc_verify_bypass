#!/usr/bin/env python3
"""
insn_patch_lite.py
在指定的 PE 可执行文件中按虚拟地址定位、生成、写入单条 x86 指令补丁。

纯 API 模块，不含命令行逻辑。与 memcmp_refs_lite.py 配套：
用它拿到引用指令的地址，再用本模块在该地址附近定位并改写指令。

地址一律是虚拟地址（VA = ImageBase + RVA），与 memcmp_refs_lite 的返回一致。
只处理 x86 / x64 PE（PE32 / PE32+）。

=== 1) 在地址附近搜索一条指令 ===
    from insn_patch_lite import find_insn

    va = find_insn(r"D:\\app\\foo.exe", 0x140012345, "test al, al", span=0x400)
    # -> 0x1400123AB；未找到返回 None
    # 搜索范围：direction="down" 为 [start, start+span)，"up" 为 [start-span, start]

=== 2) 生成等长的替换机器码 ===
    from insn_patch_lite import build_replacement_code

    r = build_replacement_code(r"D:\\app\\foo.exe", 0x1400123AB, "je 0x1400123C0")
    r["code"]   # -> b'\\x74\\x13'
    r["hex"]    # -> '74 13'

=== 3) 写入新 exe（默认输出到脚本目录） ===
    from insn_patch_lite import patch_insn

    r = patch_insn(r"D:\\app\\foo.exe", 0x1400123AB, "74 13")
    r["out"]    # -> <脚本目录>\\foo_patched.exe

=== 2 + 3 一步完成 ===
    from insn_patch_lite import patch_asm

    patch_asm(r"D:\\app\\foo.exe", 0x1400123AB, "je 0x1400123C0")

依赖: pip install pefile capstone keystone-engine
patch_insn / patch_asm 只写新文件，不改动原 exe。
"""
import re
import sys
import struct
import array
from pathlib import Path

try:
    import pefile
except ImportError as e:
    raise ImportError(f"缺少依赖: {e}\n    pip install pefile") from e

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32
except ImportError as e:
    raise ImportError(f"缺少依赖: {e}\n    pip install capstone") from e

try:
    from keystone import (Ks, KS_ARCH_X86, KsError,
                          KS_MODE_64, KS_MODE_32)
except ImportError as e:
    raise ImportError(f"缺少依赖: {e}\n    pip install keystone-engine") from e

SCRIPT_DIR = Path(__file__).resolve().parent

MAX_INSN_LEN = 15          # x86 单条指令最大长度
NOP = 0x90

_MD_CACHE = {}
_KS_CACHE = {}


# ---------------------------------------------------------------- 基础工具

def resolve_exe(arg):
    """校验并返回 exe 的绝对路径。只接受 .exe 文件。

    Raises:
        ValueError: 不是文件或不是 .exe
    """
    p = Path(arg).expanduser().resolve()
    if not p.is_file():
        raise ValueError(f"不是文件: {arg}")
    if p.suffix.lower() != ".exe":
        raise ValueError(f"需要 .exe 文件: {arg}")
    return p


def parse_code(code):
    """把机器码统一成 bytes。

    接受 bytes / bytearray / "74 13" / "0x74,0x13" / "\\x74\\x13" / "7413"。

    Raises:
        ValueError: 类型不支持或十六进制格式非法
    """
    if isinstance(code, (bytes, bytearray, memoryview)):
        return bytes(code)
    if not isinstance(code, str):
        raise ValueError(f"机器码类型不支持: {type(code).__name__}")

    s = code.strip()
    for junk in ("0x", "0X", "\\x", "\\X"):
        s = s.replace(junk, "")
    s = re.sub(r"[\s,;:_-]", "", s)

    if not s:
        raise ValueError("机器码为空")
    if len(s) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", s):
        raise ValueError(f"机器码格式无法识别: {code!r}")
    return bytes.fromhex(s)


def fmt_bytes(code):
    """bytes -> "74 13"。"""
    return " ".join(f"{b:02X}" for b in code)


def _load(exe_path):
    """读入 exe，返回 (路径, 原始字节, PE 对象)。

    PE 由内存字节构造，不打开文件映射，调用方用完后可直接改写该 exe。
    """
    exe = resolve_exe(exe_path)
    data = exe.read_bytes()
    pe = pefile.PE(data=data, fast_load=True)
    return exe, data, pe


def _bits(pe):
    """按 Machine 字段返回 32 / 64。

    Raises:
        ValueError: 非 x86 平台
    """
    machine = pe.FILE_HEADER.Machine
    if machine == 0x8664:
        return 64
    if machine == 0x14C:
        return 32
    raise ValueError(f"不支持的 Machine: 0x{machine:04X}（只处理 x86 / x64）")


def _md(bits):
    """取（并缓存）指定位数对应的反汇编器。"""
    if bits not in _MD_CACHE:
        _MD_CACHE[bits] = Cs(CS_ARCH_X86, CS_MODE_64 if bits == 64 else CS_MODE_32)
    return _MD_CACHE[bits]


def _ks(bits):
    """取（并缓存）指定位数对应的汇编器。"""
    if bits not in _KS_CACHE:
        _KS_CACHE[bits] = Ks(KS_ARCH_X86, KS_MODE_64 if bits == 64 else KS_MODE_32)
    return _KS_CACHE[bits]


# ---------------------------------------------------------------- 地址换算

def _va_to_offset(pe, data, va):
    """VA -> 文件偏移。

    Raises:
        ValueError: VA 不属于任何节，或落在无文件数据的区（.bss）
    """
    base = pe.OPTIONAL_HEADER.ImageBase
    rva = va - base
    if rva < 0:
        raise ValueError(f"VA 0x{va:X} 小于 ImageBase 0x{base:X}")

    if rva < pe.OPTIONAL_HEADER.SizeOfHeaders:
        return rva

    for sec in pe.sections:
        start = sec.VirtualAddress
        span = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
        if not (start <= rva < start + span):
            continue
        delta = rva - start
        if delta >= sec.SizeOfRawData:
            name = sec.Name.rstrip(b"\x00").decode("ascii", "replace")
            raise ValueError(f"VA 0x{va:X} 落在 {name} 节的无文件数据区")
        off = sec.PointerToRawData + delta
        if off >= len(data):
            raise ValueError(f"VA 0x{va:X} 换算出的文件偏移超出文件末尾")
        return off

    raise ValueError(f"VA 0x{va:X} 不在任何节内")


def _offset_to_va(pe, data, off):
    """文件偏移 -> VA。

    Raises:
        ValueError: 偏移越界或不属于任何节
    """
    if off < 0 or off >= len(data):
        raise ValueError(f"文件偏移越界: 0x{off:X}")

    base = pe.OPTIONAL_HEADER.ImageBase
    for sec in pe.sections:
        start = sec.PointerToRawData
        if start <= off < start + sec.SizeOfRawData:
            return base + sec.VirtualAddress + (off - start)

    if off < pe.OPTIONAL_HEADER.SizeOfHeaders:
        return base + off
    raise ValueError(f"偏移 0x{off:X} 不属于任何节")


def va_to_offset(exe_path, va):
    """VA -> 文件偏移（便捷入口）。"""
    _, data, pe = _load(exe_path)
    return _va_to_offset(pe, data, va)


def offset_to_va(exe_path, off):
    """文件偏移 -> VA（便捷入口）。"""
    _, data, pe = _load(exe_path)
    return _offset_to_va(pe, data, off)


# ---------------------------------------------------------------- 指令读写

def _read_insn(pe, data, va):
    """解码 va 处的单条指令。

    Returns:
        dict: va / offset / size / bytes / hex / asm

    Raises:
        ValueError: 地址不可映射，或字节无法解码为指令
    """
    off = _va_to_offset(pe, data, va)
    chunk = data[off:off + MAX_INSN_LEN]
    insn = next(iter(_md(_bits(pe)).disasm(chunk, va, count=1)), None)
    if insn is None:
        raise ValueError(f"VA 0x{va:X} 处的字节无法解码为 x86 指令")

    code = bytes(insn.bytes)
    return {
        "va": va,
        "offset": off,
        "size": insn.size,
        "bytes": code,
        "hex": fmt_bytes(code),
        "asm": f"{insn.mnemonic} {insn.op_str}".strip(),
    }


def read_insn(exe_path, va):
    """读取 va 处的单条指令。

    Returns:
        dict: va / offset / size / bytes / hex / asm

    Raises:
        ValueError: 地址不可映射，或字节无法解码为指令
    """
    _, data, pe = _load(exe_path)
    return _read_insn(pe, data, va)


def read_insns(exe_path, va, count=8):
    """从 va 起顺序解码 count 条指令，只读一次文件。

    Returns:
        list[dict]: 每项字段同 read_insn

    Raises:
        ValueError: 地址不可映射，或字节无法解码为指令
    """
    _, data, pe = _load(exe_path)
    out, cur = [], va
    for _ in range(int(count)):
        insn = _read_insn(pe, data, cur)
        out.append(insn)
        cur += insn["size"]
    return out


def disasm_range(exe_path, start_va, span=0x100):
    """从 start_va 起在 [start_va, start_va+span) 内顺序解码，只读一次文件。

    start_va 需落在指令边界上（通常是已知的指令地址），否则整段都会错位。
    遇到无法解码的字节即停止。

    Returns:
        list[dict]: 每项字段同 read_insn
    """
    _, data, pe = _load(exe_path)
    out, cur, hi = [], start_va, start_va + int(span)
    while cur < hi:
        try:
            insn = _read_insn(pe, data, cur)
        except ValueError:
            break
        out.append(insn)
        cur += insn["size"]
    return out


def _assemble(asm, va, bits):
    """在地址 va 处汇编 asm，返回机器码。

    va 参与相对跳转的位移计算，必须传指令的真实地址。

    Raises:
        ValueError: 汇编失败
    """
    try:
        code, count = _ks(bits).asm(asm, va)
    except KsError as e:
        raise ValueError(f"汇编失败: {asm!r} ({e})") from e
    if not code or not count:
        raise ValueError(f"汇编失败: {asm!r}")
    return bytes(code)


def assemble_insn(exe_path, va, asm):
    """在 va 处汇编一条（或一串）指令，返回机器码。

    Returns:
        bytes

    Raises:
        ValueError: 汇编失败
    """
    _, _, pe = _load(exe_path)
    return _assemble(asm, va, _bits(pe))


def _sweep(pe, data, bits, asm, lo, hi):
    """从 lo 起按指令边界顺序解码到 hi（不含），返回命中地址列表。

    遇到无法解码的字节即停止。
    """
    hits, va = [], lo
    while va < hi:
        try:
            insn = _read_insn(pe, data, va)
        except ValueError:
            break
        try:
            code = _assemble(asm, va, bits)
        except ValueError:
            code = None
        if code and data[insn["offset"]:insn["offset"] + len(code)] == code:
            hits.append(va)
        va += insn["size"]
    return hits


# ---------------------------------------------------------------- 搜索指令

def find_insns(exe_path, start_va, asm, span=0x400, direction="down"):
    """在给定字节范围内按指令边界搜索指定汇编指令。

    从扫描起点逐条解码，每解到一条就在该地址上汇编 asm 并逐字节比对，
    因此相对跳转（jmp / jcc / call）的位移按各自地址计算，能精确命中。
    遇到无法解码的字节即停止扫描。

    Args:
        start_va : 起始 VA，需落在指令边界上
        asm      : 目标汇编文本，可含多条（按字节序列匹配）
        span     : 搜索字节范围，正数
        direction: "down" 向高地址（顺着代码往下，默认），扫 [start, start+span)
                   "up"   向低地址，扫 [start-span, start]；
                   该方向的扫描起点是 start-span，它同样需落在指令边界上，
                   否则会错位，通常只用于 span 恰好卡在已知边界上的场合。

    Returns:
        list[int]: 命中指令的 VA；down 升序，up 降序

    Raises:
        ValueError: 路径无效 / 汇编文本本身不可用 / 参数非法
    """
    if span <= 0:
        raise ValueError(f"span 必须为正数: {span}")
    if direction not in ("down", "up"):
        raise ValueError(f'direction 只能是 "down" 或 "up": {direction!r}')

    _, data, pe = _load(exe_path)
    bits = _bits(pe)
    _assemble(asm, start_va, bits)      # 先确认汇编文本可用

    if direction == "down":
        lo, hi = start_va, start_va + span
    else:
        lo, hi = start_va - span, start_va + 1

    hits = _sweep(pe, data, bits, asm, lo, hi)
    return hits if direction == "down" else hits[::-1]


def find_insn(exe_path, start_va, asm, span=0x400, direction="down"):
    """find_insns 的便捷版，只返回第一个命中。

    Returns:
        int | None: 命中指令的 VA；未找到返回 None
    """
    hits = find_insns(exe_path, start_va, asm, span=span, direction=direction)
    return hits[0] if hits else None


# ---------------------------------------------------------------- 生成机器码

def build_replacement_code(exe_path, va, new_asm, pad=False):
    """计算把 va 处的指令替换为等长另一条指令的机器码。

    Args:
        va     : 原指令的 VA
        new_asm: 替换指令的汇编文本，长度须与原指令一致
        pad    : 新指令更短时用 NOP 补齐到原长度

    Returns:
        dict:
            exe / va / offset / old_asm / old_bytes / old_hex / old_size /
            asm / code / hex / size / padded / changed

    Raises:
        ValueError: 汇编失败 / 新指令更长 / 新指令更短且未开启 pad
    """
    exe, data, pe = _load(exe_path)
    bits = _bits(pe)
    old = _read_insn(pe, data, va)
    code = _assemble(new_asm, va, bits)
    padded = False

    if len(code) > old["size"]:
        raise ValueError(
            f"新指令 {len(code)} 字节，长于原指令 {old['size']} 字节"
            f"（0x{va:X}: {old['asm']}）；请换等长写法，"
            f"或改用 patch_insn(allow_overflow=True) 覆盖后续字节")
    if len(code) < old["size"]:
        if not pad:
            raise ValueError(
                f"新指令 {len(code)} 字节，短于原指令 {old['size']} 字节"
                f"（0x{va:X}: {old['asm']}）；加 pad=True 用 NOP 补齐")
        code = code + bytes([NOP]) * (old["size"] - len(code))
        padded = True

    return {
        "exe": str(exe),
        "va": va,
        "offset": old["offset"],
        "old_asm": old["asm"],
        "old_bytes": old["bytes"],
        "old_hex": old["hex"],
        "old_size": old["size"],
        "asm": new_asm,
        "code": code,
        "hex": fmt_bytes(code),
        "size": len(code),
        "padded": padded,
        "changed": code != old["bytes"],
    }


# ---------------------------------------------------------------- 写入补丁

def _update_checksum(buf, pe):
    """就地重算 PE 校验和，返回 (旧值, 新值)。"""
    try:
        off = pe.OPTIONAL_HEADER.get_field_absolute_offset("CheckSum")
    except Exception:
        off = pe.OPTIONAL_HEADER.get_file_offset() + 64

    old = struct.unpack_from("<I", buf, off)[0]
    struct.pack_into("<I", buf, off, 0)

    n = len(buf)
    body = bytes(buf) + (b"\x00" if n & 1 else b"")
    words = array.array("H")
    words.frombytes(body)
    if sys.byteorder != "little":
        words.byteswap()

    total = sum(words)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    total = (total + n) & 0xFFFFFFFF

    struct.pack_into("<I", buf, off, total)
    return old, total


def patch_insn(exe_path, va, code, out_path=None, pad=True, expect=None,
               allow_overflow=False, update_checksum=False):
    """把 va 处的指令替换为给定机器码，并写出新 exe。

    Args:
        va     : 原指令的 VA
        code   : 机器码，bytes 或 "74 13" / "0x74,0x13" 之类字符串
        out_path: 输出路径，缺省为 <脚本目录>/<原名>_patched.exe
        pad    : 机器码短于原指令时用 NOP 补齐
        expect : 期望的原字节，用于写前校验
        allow_overflow: 允许机器码长于原指令（会覆盖后续指令）
        update_checksum: 重算 PE 校验和

    Returns:
        dict:
            exe / out / va / offset / old_asm / old_bytes / old_hex / old_size /
            code / hex / size / pad_n / overflow / changed / checksum

    Raises:
        ValueError: 路径无效 / 地址不可解码 / 长度不符 / 原字节与 expect 不符
    """
    exe, data, pe = _load(exe_path)
    old = _read_insn(pe, data, va)
    patch = parse_code(code)
    if not patch:
        raise ValueError("机器码为空")

    if expect is not None:
        want = parse_code(expect)
        got = data[old["offset"]:old["offset"] + len(want)]
        if got != want:
            raise ValueError(
                f"原字节与 expect 不符: 实际 {fmt_bytes(got)}，期望 {fmt_bytes(want)}")

    overflow = False
    pad_n = 0
    if len(patch) > old["size"]:
        if not allow_overflow:
            raise ValueError(
                f"机器码 {len(patch)} 字节，长于原指令 {old['size']} 字节"
                f"（0x{va:X}: {old['asm']}），会覆盖后续指令；"
                f"确需覆盖请传 allow_overflow=True")
        overflow = True
    elif len(patch) < old["size"]:
        pad_n = old["size"] - len(patch)
        if not pad:
            raise ValueError(
                f"机器码 {len(patch)} 字节，短于原指令 {old['size']} 字节"
                f"（0x{va:X}: {old['asm']}）；传 pad=True 用 NOP 补齐")
        patch = patch + bytes([NOP]) * pad_n

    buf = bytearray(data)
    buf[old["offset"]:old["offset"] + len(patch)] = patch

    csum = None
    if update_checksum:
        csum = _update_checksum(buf, pe)

    out = (Path(out_path).expanduser().resolve() if out_path
           else SCRIPT_DIR / f"{exe.stem}_patched.exe")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(bytes(buf))

    with open(out, "rb") as f:
        f.seek(old["offset"])
        if f.read(len(patch)) != patch:
            raise ValueError(f"写盘后回读校验失败: {out}")

    return {
        "exe": str(exe),
        "out": str(out),
        "va": va,
        "offset": old["offset"],
        "old_asm": old["asm"],
        "old_bytes": old["bytes"],
        "old_hex": old["hex"],
        "old_size": old["size"],
        "code": patch,
        "hex": fmt_bytes(patch),
        "size": len(patch),
        "pad_n": pad_n,
        "overflow": overflow,
        "changed": patch != old["bytes"],
        "checksum": csum,
    }


def patch_asm(exe_path, va, new_asm, out_path=None, pad=True, expect=None,
              allow_overflow=False, update_checksum=False):
    """汇编 new_asm 并写入补丁，等价于 assemble_insn + patch_insn。

    Returns:
        dict: patch_insn 的返回值，另加 asm 字段

    Raises:
        ValueError: 汇编失败或 patch_insn 的校验失败
    """
    code = assemble_insn(exe_path, va, new_asm)
    r = patch_insn(exe_path, va, code, out_path, pad=pad, expect=expect,
                   allow_overflow=allow_overflow,
                   update_checksum=update_checksum)
    r["asm"] = new_asm
    return r
