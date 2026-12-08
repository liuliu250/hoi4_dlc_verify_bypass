#!/usr/bin/env python3
"""
asar_kit.py
Electron asar 归档的读写底层：解析头部、遍历条目、读单个文件、重算 integrity、
序列化头部、写出归档、校验归档。

纯 API 模块，不含命令行逻辑。asar_extract / asar_repack 建在本模块之上。

=== 读取 ===
    import asar_kit

    header, data_start = asar_kit.read_header(r"D:\\app.asar")
    names  = asar_kit.list_entries(r"D:\\app.asar")
    data   = asar_kit.read_file(r"D:\\app.asar", "dist/main/index.mjs")

=== 写出 ===
    header, _ = asar_kit.read_header(template)
    payload   = b"..."                      # 已按 offset 顺序拼好的数据体
    asar_kit.write_archive(r"D:\\out\\app.asar", header, payload)

=== 校验 ===
    r = asar_kit.verify(r"D:\\out\\app.asar")
    r["ok"]                                 # -> True
    r["errors"]                             # -> []
    r["missing"]                            # 声明为 unpacked 但本地不存在的条目

条目 rel 一律用 "/" 分隔、不带前导斜杠；落盘时由调用方换成 os.sep。

归档布局:
    [0:4]   魔数 4
    [4:8]   header_size = 8 + 头部字节数
    [8:12]  4 + 头部字节数
    [12:16] 头部 JSON 长度（不含 4 字节对齐补零）
    [16:]   头部 JSON + 补零，随后是数据体；数据体起点 = 8 + header_size
"""
import os
import json
import struct
import hashlib
from pathlib import Path

MAGIC = 4
PREFIX_SIZE = 16                 # 魔数 + header_size + 头部长度 + JSON 长度
ALIGN = 4
BLOCK_SIZE = 4 * 1024 * 1024     # integrity 分块大小


# ---------------------------------------------------------------- 基础工具

def resolve_path(arg):
    """展开环境变量与 ~，返回绝对路径。不校验存在性。

    Raises:
        ValueError: 参数为空
    """
    if arg is None or str(arg).strip() == "":
        raise ValueError("路径为空")
    return Path(os.path.expandvars(os.path.expanduser(str(arg)))).resolve()


def resolve_asar(arg):
    """校验并返回 asar 文件的绝对路径。

    Raises:
        ValueError: 不是文件
    """
    p = resolve_path(arg)
    if not p.is_file():
        raise ValueError(f"不是文件: {arg}")
    return p


def resolve_dir(arg):
    """校验并返回目录的绝对路径。

    Raises:
        ValueError: 不是目录
    """
    p = resolve_path(arg)
    if not p.is_dir():
        raise ValueError(f"不是目录: {arg}")
    return p


def unpacked_dir(asar, unpacked=None):
    """返回 unpacked 目录路径。缺省为 <asar 路径> + ".unpacked"。"""
    if unpacked is not None:
        return resolve_path(unpacked)
    return Path(str(resolve_asar(asar)) + ".unpacked")


def rel_to_path(base, rel):
    """把条目 rel 换成 base 下的本地路径。"""
    return Path(base) / rel.replace("/", os.sep)


# ---------------------------------------------------------------- 头部

def read_header(path):
    """读取头部。

    Returns:
        (header: dict, data_start: int)

    Raises:
        ValueError: 文件过短 / 魔数不符 / 头部 JSON 长度不符或无法解析
    """
    p = resolve_asar(path)
    with open(p, "rb") as f:
        head = f.read(PREFIX_SIZE)
        if len(head) < PREFIX_SIZE:
            raise ValueError(f"文件过短，不是 asar 归档: {p}")
        if struct.unpack("<I", head[0:4])[0] != MAGIC:
            raise ValueError(f"不是 asar 归档: {p}")
        header_size = struct.unpack("<I", head[4:8])[0]
        json_len = struct.unpack("<I", head[12:16])[0]
        f.seek(PREFIX_SIZE)
        js = f.read(json_len)

    if len(js) != json_len:
        raise ValueError(f"头部 JSON 长度不符: 声明 {json_len}，实际 {len(js)}")
    try:
        header = json.loads(js.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError(f"头部 JSON 无法解析: {e}") from e
    return header, 8 + header_size


def iter_entries(header, prefix=""):
    """遍历头部中的文件条目，产出 (rel, info)，跳过目录。

    Args:
        header: read_header 返回的头部 dict
        prefix: 内部递归用的前缀
    """
    for name, info in header.get("files", {}).items():
        rel = prefix + "/" + name
        if "files" in info:
            yield from iter_entries(info, rel)
        else:
            yield rel.lstrip("/"), info


def list_entries(path):
    """列出归档中的全部文件条目。

    Returns:
        list[str]
    """
    header, _ = read_header(path)
    return [rel for rel, _ in iter_entries(header)]


def find_entry(header, rel):
    """按 rel 取条目信息。

    Raises:
        KeyError: 条目不存在
    """
    key = rel.replace("\\", "/").strip("/")
    for r, info in iter_entries(header):
        if r == key:
            return info
    raise KeyError(f"条目不存在: {rel}")


# ---------------------------------------------------------------- 文件读写

def read_file(path, rel, unpacked=None):
    """读取归档中的单个文件。

    Args:
        rel     : 条目相对路径，"/" 分隔
        unpacked: unpacked 目录，缺省 <asar> + ".unpacked"

    Returns:
        bytes

    Raises:
        KeyError: 条目不存在
        FileNotFoundError: unpacked 条目对应的本地文件不存在
        IOError: 读取长度与头部声明不符
        ValueError: 条目既无 offset 也非 unpacked
    """
    p = resolve_asar(path)
    header, data_start = read_header(p)
    info = find_entry(header, rel)
    size = int(info.get("size", 0))

    if "offset" in info:
        with open(p, "rb") as f:
            f.seek(data_start + int(info["offset"]))
            data = f.read(size)
        if len(data) != size:
            raise IOError(f"读取长度不足: {rel}（期望 {size}，实际 {len(data)}）")
        return data

    if info.get("unpacked"):
        src = rel_to_path(unpacked_dir(p, unpacked), rel.replace("\\", "/").strip("/"))
        if not src.is_file():
            raise FileNotFoundError(f"unpacked 文件不存在: {src}")
        return src.read_bytes()

    raise ValueError(f"条目既无 offset 也非 unpacked: {rel}")


def make_integrity(data, block_size=BLOCK_SIZE):
    """按 asar 的 integrity 结构计算 SHA256 与分块摘要。

    Returns:
        dict: algorithm / hash / blockSize / blocks
    """
    data = bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    blocks = [
        hashlib.sha256(data[i:i + block_size]).hexdigest()
        for i in range(0, len(data), block_size)
    ]
    if not blocks:
        blocks = [digest]
    return {
        "algorithm": "SHA256",
        "hash": digest,
        "blockSize": block_size,
        "blocks": blocks,
    }


# ---------------------------------------------------------------- 写出

def serialize_header(header):
    """头部 dict -> (json_len, padded_bytes)。padded 已按 4 字节对齐补零。"""
    js = json.dumps(header, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    padded = js + b"\x00" * ((-len(js)) % ALIGN)
    return len(js), padded


def write_archive(out, header, payload):
    """写出归档。父目录不存在时自动创建。

    Args:
        out    : 输出 asar 路径（文件路径，不接受目录）
        header : 头部 dict，条目中的 offset / size / integrity 由调用方先填好
        payload: 数据体，顺序须与头部中的 offset 一致

    Returns:
        dict: out / header_size / data_start / json_bytes / header_bytes /
              payload_bytes / size
    """
    p = resolve_path(out)
    if p.is_dir():
        raise ValueError(f"输出路径是目录，需要文件路径: {p}")

    payload = bytes(payload)
    json_len, padded = serialize_header(header)
    header_size = 8 + len(padded)

    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "wb") as f:
        f.write(struct.pack("<I", MAGIC))
        f.write(struct.pack("<I", header_size))
        f.write(struct.pack("<I", 4 + len(padded)))
        f.write(struct.pack("<I", json_len))
        f.write(padded)
        f.write(payload)

    return {
        "out": str(p),
        "header_size": header_size,
        "data_start": 8 + header_size,
        "json_bytes": json_len,
        "header_bytes": len(padded),
        "payload_bytes": len(payload),
        "size": p.stat().st_size,
    }


# ---------------------------------------------------------------- 校验

def verify(path, check_integrity=True, unpacked=None):
    """校验归档：条目越界、文件长度、SHA256、条目类型。

    头部声明为 unpacked 但本地不存在的文件不算错误，单独列入 missing，
    与 asar_extract.extract 的 skipped 语义一致。

    Args:
        check_integrity: 是否逐条重算 SHA256 与头部 integrity.hash 比对

    Returns:
        dict: asar / entries / packed / unpacked / payload_bytes /
              header_size / data_start / file_size / tail / ok / errors / missing
    """
    p = resolve_asar(path)
    header, data_start = read_header(p)
    up = unpacked_dir(p, unpacked)
    file_size = p.stat().st_size

    errors = []
    missing = []
    packed = unpacked_count = 0
    payload_bytes = 0
    max_end = 0

    with open(p, "rb") as f:
        for rel, info in iter_entries(header):
            size = int(info.get("size", 0))

            if "offset" in info:
                packed += 1
                payload_bytes += size
                off = data_start + int(info["offset"])
                max_end = max(max_end, off + size)

                if off + size > file_size:
                    errors.append(f"数据越界: {rel}（{off}+{size} > {file_size}）")
                    continue

                f.seek(off)
                data = f.read(size)
                if len(data) != size:
                    errors.append(f"读取长度不足: {rel}")
                    continue

                if check_integrity:
                    want = (info.get("integrity") or {}).get("hash")
                    if want and hashlib.sha256(data).hexdigest() != want:
                        errors.append(f"哈希不符: {rel}")

            elif info.get("unpacked"):
                unpacked_count += 1
                if not rel_to_path(up, rel).is_file():
                    missing.append(rel)

            else:
                errors.append(f"条目既无 offset 也非 unpacked: {rel}")

    tail = file_size - max_end
    if tail < 0:
        errors.append(f"文件被截断: 需要 {max_end} 字节，实际 {file_size}")

    return {
        "asar": str(p),
        "entries": packed + unpacked_count,
        "packed": packed,
        "unpacked": unpacked_count,
        "payload_bytes": payload_bytes,
        "header_size": data_start - 8,
        "data_start": data_start,
        "file_size": file_size,
        "tail": max(tail, 0),
        "ok": not errors,
        "errors": errors,
        "missing": missing,
    }
