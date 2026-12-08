#!/usr/bin/env python3
"""
asar_repack.py
用解包目录树重新打包 asar，沿用模板归档的头部结构与 unpack 规则。

纯 API 模块，不含命令行逻辑。命令行入口见 repack_asar.py。
底层格式操作见 asar_kit.py。

=== 重新打包 ===
    from asar_repack import repack

    r = repack(r"D:\\full", template=r"D:\\app.asar", out=r"D:\\repacked\\app.asar")
    r["packed_count"], r["unpacked_count"], r["skipped"]
    r["header_size"], r["data_start"], r["asar_size"]

规则:
    条目是否 unpacked 由模板头部决定，不看目录树。
    每个文件的 size 与 integrity 按磁盘上的实际内容重算。
    packed 条目缺文件 -> IOError；unpacked 条目缺文件 -> 记入 skipped（strict=True 时改为报错）。
    packed 条目按模板中的原 offset 顺序拼接，header_order=True 时改为头部顺序。
    unpacked 文件复制到 <out>.unpacked，write_unpacked=False 时跳过。
"""
import shutil

import asar_kit as _kit


# ---------------------------------------------------------------- 输出路径

def normalize_out(out):
    """输出路径规整：不是 .asar 文件路径时，在其后补 app.asar。

    Returns:
        Path
    """
    p = _kit.resolve_path(out)
    if p.is_dir() or p.suffix.lower() != ".asar":
        p = p / "app.asar"
    return p


# ---------------------------------------------------------------- 打包

def repack(src, template, out=None, header_order=False, write_unpacked=True,
           strict=False):
    """从解包目录树重新打包 asar。

    Args:
        src           : 解包目录树
        template      : 原 asar，其头部结构作为模板
        out           : 输出 asar 路径，缺省 <src 的父目录>/repacked/app.asar
        header_order  : 按头部顺序拼接，默认按模板中的原 offset 顺序
        write_unpacked: 是否把 unpacked 文件复制到 <out>.unpacked
        strict        : unpacked 条目缺文件时报错，默认跳过并记录

    Returns:
        dict: template / src / out / unpacked_dir / header_size / data_start /
              packed_count / packed_bytes / unpacked_count / skipped /
              entries / asar_size

    Raises:
        ValueError: src 不是目录
        IOError: packed 条目缺文件，或 strict 下 unpacked 条目缺文件
    """
    tpl = _kit.resolve_asar(template)
    src_dir = _kit.resolve_dir(src)
    out_asar = normalize_out(out if out is not None else src_dir.parent / "repacked" / "app.asar")
    out_unpacked = _kit.resolve_path(str(out_asar) + ".unpacked")

    header, _ = _kit.read_header(tpl)
    packed = []
    unpacked = []
    skipped = []

    for rel, info in _kit.iter_entries(header):
        source = _kit.rel_to_path(src_dir, rel)
        is_unpacked = bool(info.get("unpacked"))

        if not source.is_file():
            if is_unpacked:
                if strict:
                    raise IOError(f"缺少 unpacked 源文件: {rel}")
                skipped.append(rel)
                continue
            raise IOError(f"缺少 packed 源文件: {rel}")

        data = source.read_bytes()
        info["size"] = len(data)
        info["integrity"] = _kit.make_integrity(data)

        if is_unpacked:
            info.pop("offset", None)
            unpacked.append((rel, source))
        else:
            packed.append((int(info["offset"]), rel, info, data))

    if not header_order:
        packed.sort(key=lambda x: x[0])

    payload = bytearray()
    for _, _, info, data in packed:
        info["offset"] = str(len(payload))
        payload.extend(data)

    written = _kit.write_archive(out_asar, header, payload)

    if write_unpacked:
        for rel, source in unpacked:
            dst = _kit.rel_to_path(out_unpacked, rel)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, dst)

    check_header, _ = _kit.read_header(out_asar)

    return {
        "template": str(tpl),
        "src": str(src_dir),
        "out": written["out"],
        "unpacked_dir": str(out_unpacked) if write_unpacked else None,
        "header_size": written["header_size"],
        "data_start": written["data_start"],
        "packed_count": len(packed),
        "packed_bytes": len(payload),
        "unpacked_count": len(unpacked),
        "skipped": skipped,
        "entries": len(list(_kit.iter_entries(check_header))),
        "asar_size": written["size"],
    }
