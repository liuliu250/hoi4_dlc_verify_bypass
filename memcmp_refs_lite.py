#!/usr/bin/env python3
"""
memcmp_refs_lite.py
在指定的 PE 可执行文件中，定位对给定字节串的 RIP-relative LEA 引用（轻量版，~1s）。

纯 API 模块，不含命令行逻辑。命令行入口见 locate_memcmp.py。

与 memcmp_refs.py 的区别:
  lite : 手写字节模式匹配 RIP-relative LEA，快，但只认一种指令形式
  主版 : capstone 全量反汇编，慢，识别任意指令对目标的引用

两者的函数签名与返回结构完全一致，可直接互换。

=== 通用 API ===
    from memcmp_refs_lite import find_ref_addresses, find_refs

    addrs = find_ref_addresses(r"D:\\app\\foo.exe", [b"some_marker"])
    # -> [0x140012345, ...]

=== DLL 哈希便捷层 ===
    from memcmp_refs_lite import locate_dll_md5_refs

    addrs = locate_dll_md5_refs(
        r"D:\\game\\game.exe",
        dll_names=("steam_api64_o.dll", "steam_api64.dll"),
        markers=(b"UnexpectedDLLFile",),
    )["md5_refs"]

依赖: pip install pefile
只读分析，不修改文件。
"""
import re
import struct
import hashlib
from pathlib import Path

try:
    import pefile
except ImportError as e:
    raise ImportError(f"缺少依赖: {e}\n    pip install pefile") from e

HASH_RE = re.compile(rb"\b[0-9a-f]{32}\b")

DEFAULT_DLLS = ("steam_api64_o.dll", "steam_api64.dll")


# ---------------------------------------------------------------- 基础工具

def md5_file(path, chunk=1 << 20):
    """计算文件 MD5（小写十六进制）。"""
    h = hashlib.md5()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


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


def find_all(data, needle):
    """返回 needle 在 data 中所有出现位置。"""
    out, i = [], 0
    while True:
        i = data.find(needle, i)
        if i < 0:
            return out
        out.append(i)
        i += 1


def read_hashes_near(data, off, span=260):
    """读取 off 附近（前后 span 字节）出现的 32 位十六进制串。"""
    lo = max(0, off - span)
    return [m.group().decode() for m in HASH_RE.finditer(data[lo:off + span])]


def normalize_needles(needles):
    """统一成 dict {bytes: label}。"""
    if isinstance(needles, dict):
        out = {}
        for k, v in needles.items():
            out[k.encode() if isinstance(k, str) else k] = v
        return out
    out = {}
    for n in needles:
        b = n.encode() if isinstance(n, str) else n
        out.setdefault(b, b.decode("ascii", "replace"))
    return out


# ---------------------------------------------------------------- 核心扫描

def scan_refs(pe, data, needles, show_progress=False):
    """扫 .text，找指向 needles 中任一字节串的 RIP-relative LEA。

    模式: [REX.W/REX.WR] 8D ModRM(00 rrr 101) disp32
    目标 = 指令起始RVA + 7 + disp32

    Args:
        needles: dict {bytes: label}
        show_progress: 保留参数（本版无进度输出）

    Returns:
        (hits, total)
        hits : list[(insn_va, "lea", op_str, target_va, label)]
        total: 固定 0（本版不做全量反汇编）
    """
    text = next((s for s in pe.sections
                 if s.Name.rstrip(b"\x00") == b".text"), None)
    if not text or not needles:
        return [], 0

    base_img = pe.OPTIONAL_HEADER.ImageBase

    # 1) needles -> target_rva : label
    tset = {}
    for needle, label in needles.items():
        for off in find_all(data, needle):
            rva = pe.get_rva_from_offset(off)
            if rva is not None:
                tset[rva] = label
    if not tset:
        return [], 0

    # 2) 一次遍历 .text，匹配 LEA
    start, size = text.PointerToRawData, text.SizeOfRawData
    base_rva = text.VirtualAddress
    hits = []

    for i in range(start, start + size - 7):
        if data[i + 1] != 0x8D:
            continue
        if data[i] not in (0x48, 0x4C):
            continue
        if (data[i + 2] & 0xC7) != 0x05:
            continue
        disp = struct.unpack_from("<i", data, i + 3)[0]
        insn_rva = base_rva + (i - start)
        tgt_rva = insn_rva + 7 + disp
        if tgt_rva in tset:
            hits.append((base_img + insn_rva, "lea",
                         f"[rip+0x{disp & 0xFFFFFFFF:x}]",
                         base_img + tgt_rva, tset[tgt_rva]))

    return hits, 0


# ---------------------------------------------------------------- 通用 API

def find_refs(exe_path, needles, show_progress=False):
    """在 exe 中查找对给定字节串的 LEA 引用。

    Args:
        exe_path : exe 路径（文件，不接受目录）
        needles  : 字节串列表，或 dict {bytes: label}
        show_progress: 保留参数（本版无进度输出）

    Returns:
        dict:
            exe        : str
            needles    : list[str]
            refs       : list[(insn_va, "lea", op_str, target_va, label)]
            insn_count : int（固定 0）

    Raises:
        ValueError: 路径无效 / 所有 needle 在文件中都不存在
    """
    exe = resolve_exe(exe_path)
    nd = normalize_needles(needles)

    data = exe.read_bytes()
    pe = pefile.PE(data=data, fast_load=True)

    if not any(find_all(data, k) for k in nd):
        raise ValueError("所有目标字节串在文件中均不存在")

    hits, total = scan_refs(pe, data, nd)
    return {
        "exe": str(exe),
        "needles": list(nd.values()),
        "refs": hits,
        "insn_count": total,
    }


def find_ref_addresses(exe_path, needles, show_progress=False):
    """便捷函数：只返回引用地址列表（升序去重）。

    Returns:
        list[int]: 引用指令的虚拟地址
    """
    r = find_refs(exe_path, needles, show_progress=show_progress)
    return sorted({va for va, _, _, _, _ in r["refs"]})


# ---------------------------------------------------------------- DLL 哈希便捷层

def locate_dll_md5_refs(exe_path, dll_names=DEFAULT_DLLS,
                        markers=(), show_progress=False):
    """以「exe 同目录 DLL 的 MD5」为锚点，定位引用它的 LEA 指令。

    Args:
        exe_path : exe 路径（文件）
        dll_names: 参与计算 MD5 的 DLL 文件名，按优先级排列
        markers  : 备用锚点字节串
        show_progress: 保留参数

    Returns:
        dict: 字段与主版一致
            exe / hashes / used_hash / anchor / anchor_va /
            expected_hash / refs / md5_refs / insn_count

    Raises:
        ValueError: 路径无效 / 找不到 DLL / 锚点全部未命中
    """
    exe = resolve_exe(exe_path)
    game = exe.parent
    data = exe.read_bytes()
    pe = pefile.PE(data=data, fast_load=True)

    # 1) 计算候选哈希
    hashes = []
    for name in dll_names:
        p = game / name
        if p.is_file():
            hashes.append((md5_file(p), name))
    if not hashes:
        raise ValueError(f"exe 同目录下找不到指定的 DLL: {list(dll_names)}")

    # 2) 判断哪些哈希存在于 exe 内
    present = [(h, n) for h, n in hashes if find_all(data, h.encode())]

    nd = {}
    if present:
        for h, name in present:
            nd[h.encode()] = f"MD5({name})"
        anchor = "MD5"
        used_hash = present[0][0]
    else:
        anchor = "MARKER"
        used_hash = None
        for m in markers:
            mb = m.encode() if isinstance(m, str) else m
            nd[mb] = mb.decode("ascii", "replace")
            for off in find_all(data, mb):
                for hh in read_hashes_near(data, off):
                    nd.setdefault(hh.encode(), f"MD5({hh})")
        if not nd:
            raise ValueError("候选哈希未命中，且未提供 marker")

    # 3) 一次扫描
    hits, total = scan_refs(pe, data, nd)
    if not hits:
        raise ValueError("锚点存在于文件内，但未找到 LEA 引用（可能为其他指令形式）")

    md5_hits = [x for x in hits if x[4].startswith("MD5(")]
    md5_refs = sorted({x[0] for x in md5_hits})
    expected = md5_hits[0][4][4:-1] if md5_hits else None
    anchor_va = md5_hits[0][3] if md5_hits else hits[0][3]

    return {
        "exe": str(exe),
        "hashes": hashes,
        "used_hash": used_hash,
        "anchor": anchor,
        "anchor_va": anchor_va,
        "expected_hash": expected,
        "refs": hits,
        "md5_refs": md5_refs,
        "insn_count": total,
    }
