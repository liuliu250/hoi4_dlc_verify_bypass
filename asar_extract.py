#!/usr/bin/env python3
"""
asar_extract.py
把 asar 归档解包到目录树，头部声明但本地缺失的 unpacked 文件跳过并记录。

纯 API 模块，不含命令行逻辑。命令行入口见 extract_asar.py。
底层格式操作见 asar_kit.py。

=== 解包整个归档 ===
    from asar_extract import extract

    r = extract(r"D:\\app.asar", r"D:\\full")
    r["packed_count"], r["packed_bytes"]
    r["unpacked_count"], r["unpacked_bytes"]
    r["skipped"]                    # 声明为 unpacked 但本地不存在的条目
    r["report"]                     # <out>/_skipped_unpacked.txt

=== 只取一个文件 ===
    from asar_extract import extract_file

    extract_file(r"D:\\app.asar", "dist/main/index.mjs", r"D:\\tmp\\index.mjs")

头部无 offset 且未标 unpacked 的条目（链接等）不解包。
"""
import shutil

import asar_kit as _kit

SKIP_REPORT_NAME = "_skipped_unpacked.txt"


# ---------------------------------------------------------------- 报告

def write_skipped_report(path, skipped):
    """把跳过的条目写成一行一条的文本。

    Returns:
        str: 报告文件路径
    """
    p = _kit.resolve_path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(skipped), encoding="utf-8")
    return str(p)


# ---------------------------------------------------------------- 解包

def extract(asar, out, unpacked=None, report=True):
    """解包归档。

    Args:
        asar    : asar 文件路径
        out     : 输出目录，不存在时创建
        unpacked: unpacked 目录，缺省 <asar> + ".unpacked"
        report  : 是否在输出目录写 _skipped_unpacked.txt

    Returns:
        dict: asar / unpacked_dir / out / packed_count / packed_bytes /
              unpacked_count / unpacked_bytes / skipped / report

    Raises:
        ValueError: asar 路径无效 / out 是文件
        IOError: 读取长度与头部声明不符
    """
    src_asar = _kit.resolve_asar(asar)
    src_unpacked = _kit.unpacked_dir(src_asar, unpacked)
    out_dir = _kit.resolve_path(out)
    if out_dir.is_file():
        raise ValueError(f"输出路径是文件，需要目录: {out_dir}")

    header, data_start = _kit.read_header(src_asar)
    out_dir.mkdir(parents=True, exist_ok=True)

    packed_count = packed_bytes = 0
    unpacked_count = unpacked_bytes = 0
    skipped = []

    with open(src_asar, "rb") as f:
        for rel, info in _kit.iter_entries(header):
            dest = _kit.rel_to_path(out_dir, rel)
            size = int(info.get("size", 0))

            if "offset" in info:
                f.seek(data_start + int(info["offset"]))
                data = f.read(size)
                if len(data) != size:
                    raise IOError(f"读取长度不足: {rel}（期望 {size}，实际 {len(data)}）")
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
                packed_count += 1
                packed_bytes += size

            elif info.get("unpacked"):
                src = _kit.rel_to_path(src_unpacked, rel)
                if src.is_file():
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(src, dest)
                    unpacked_count += 1
                    unpacked_bytes += src.stat().st_size
                else:
                    skipped.append(rel)

    report_path = None
    if report:
        report_path = write_skipped_report(out_dir / SKIP_REPORT_NAME, skipped)

    return {
        "asar": str(src_asar),
        "unpacked_dir": str(src_unpacked),
        "out": str(out_dir),
        "packed_count": packed_count,
        "packed_bytes": packed_bytes,
        "unpacked_count": unpacked_count,
        "unpacked_bytes": unpacked_bytes,
        "skipped": skipped,
        "report": report_path,
    }


def extract_file(asar, rel, out, unpacked=None):
    """从归档中取出单个文件写到指定路径。

    Args:
        rel: 条目相对路径，"/" 分隔
        out: 输出文件路径，父目录不存在时创建

    Returns:
        dict: asar / rel / out / bytes

    Raises:
        KeyError: 条目不存在
        FileNotFoundError: unpacked 条目对应的本地文件不存在
    """
    data = _kit.read_file(asar, rel, unpacked=unpacked)
    dest = _kit.resolve_path(out)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return {"asar": str(_kit.resolve_asar(asar)), "rel": rel, "out": str(dest),
            "bytes": len(data)}
