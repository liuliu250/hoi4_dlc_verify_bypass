import argparse
import pathlib
import re
import shutil
import sys

import asar_extract
import asar_kit
import asar_repack
import memcmp_refs_lite
import pekit

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent

DLC_CHECK = "this.steamAdapter.isSubscribedApp(e)||t.has(String(e))?!0:!!this.steamAdapter.isDLCInstalled(e)"

GATE_MAX_FUNC = 0x40       # 判据 thunk 的体量上限，用于从调用者里筛出来
MASK_RE = re.compile(r"^test\s+\w+,\s*(?:0x[0-9a-fA-F]+|\d+)$")


def backup(path):
    path = pathlib.Path(path)
    bak = path.with_name(path.name + ".bak")
    if not bak.exists():
        shutil.copy2(path, bak)
        print(f"备份: {bak}")
    return bak


def patch_launcher(asar_path, work_dir):
    r = asar_extract.extract(asar_path, work_dir, report=False)
    print(f"解包: packed {r['packed_count']}, unpacked {r['unpacked_count']}, "
          f"跳过 {len(r['skipped'])}")

    mjs = work_dir / "dist" / "main" / "index.mjs"
    text = mjs.read_text(encoding="utf-8")
    n = text.count(DLC_CHECK)
    if not n:
        if "isDLCInstalled" not in text:
            print("index.mjs: DLC 判断已替换，跳过")
            return
        raise ValueError("index.mjs 与紧凑格式不符（已排版或版本已变），未做修改")
    mjs.write_text(text.replace(DLC_CHECK, "!0"), encoding="utf-8", newline="")
    print(f"index.mjs: 替换 {n} 处 DLC 判断")

    out = SCRIPT_DIR / "app.asar"
    asar_repack.repack(work_dir, asar_path, out, write_unpacked=False)
    v = asar_kit.verify(out)
    if not v["ok"]:
        raise ValueError("重打包校验失败: " + "; ".join(v["errors"][:3]))
    print(f"重打包: {v['entries']} 条, {v['file_size']} 字节, 校验通过")

    backup(asar_path)
    shutil.copy2(out, asar_path)
    print(f"写回: {asar_path}")


def show_asm(exe_path, start, span, mark_va):
    """打印 [start, start+span) 的汇编，mark_va 那一行加标记。

    范围超出所在函数时截到函数末尾，并去掉尾部的 int3 对齐填充。
    """
    end = start + span
    f = pekit.func_of(exe_path, start)
    if f and f[1] < end:
        end = f[1]

    rows = pekit.disasm(exe_path, start, end - start)
    while rows and rows[-1]["asm"] == "int3":
        rows.pop()
    if not rows:
        print("    （范围内无可解码指令）")
        return
    for r in rows:
        flag = "  <<<" if r["va"] == mark_va else ""
        print(f"    0x{r['va']:X}  {r['hex']:<26} {r['asm']}{flag}")


def write_back(exe_path, va, new):
    """打补丁并写回原 exe，返回 patch 结果。"""
    out = SCRIPT_DIR / "hoi4_patched.exe"
    r = pekit.patch(exe_path, va, new, out=out)
    print(f"    -> {r['old_asm']}  [{r['old_hex']}]")
    print(f"    -> {r['hex']}")
    backup(exe_path)
    shutil.copy2(out, exe_path)
    print(f"写回: {exe_path}")
    return r


def find_mask_insn(exe_path, func):
    """在函数内找 `test reg8, imm8` 且下一条是 setne 的指令。

    Returns:
        int | None
    """
    rows = pekit.disasm(exe_path, func[0], func[1] - func[0])
    for i, r in enumerate(rows):
        if not MASK_RE.match(r["asm"]):
            continue
        nxt = rows[i + 1]["asm"] if i + 1 < len(rows) else ""
        if nxt.startswith("setne"):
            return r["va"]
    return None


def locate_gate_mask(exe_path, refs):
    """定位水印判据里的 `test reg8, imm8`。

    链路：MD5 引用所在函数（单次校验）→ 其调用者所在函数（合并返回码）
          → 掩码要么在合并函数末尾（旧版结构），
            要么在它的 thunk 调用者里（新版结构）。

    Returns:
        (掩码指令 VA, 所在函数区间) | (None, None)
    """
    for ref in refs:
        checker = pekit.func_of(exe_path, ref)
        if not checker:
            continue
        for c in pekit.callers(exe_path, checker[0]):
            merge = pekit.func_of(exe_path, c)
            if not merge:
                continue

            va = find_mask_insn(exe_path, merge)
            if va:
                return va, merge

            for d in pekit.callers(exe_path, merge[0]):
                f = pekit.func_of(exe_path, d)
                if f and f[1] - f[0] <= GATE_MAX_FUNC:
                    va = find_mask_insn(exe_path, f)
                    if va:
                        return va, f
    return None, None


def patch_gate_mask(exe_path, refs):
    """把水印判据的掩码清零，使 (状态 & 掩码) 恒为 0。"""
    va, func = locate_gate_mask(exe_path, refs)
    if not va:
        raise ValueError("未定位到水印判据，hoi4.exe 版本可能已变")

    old = pekit.read(exe_path, va)
    print()
    print(f"[补丁点] 水印判据  0x{va:X}")
    print(f"  范围 0x{func[0]:X} .. 0x{func[1]:X}")
    show_asm(exe_path, func[0], func[1] - func[0], va)

    if old["bytes"][-1] == 0:
        print("    掩码已为 0，跳过")
        return

    code = bytearray(old["bytes"])
    code[-1] = 0
    write_back(exe_path, va, bytes(code))


def patch_game(exe_path):
    r = memcmp_refs_lite.locate_dll_md5_refs(exe_path, markers=("UnexpectedDLLFile",))
    refs = r["md5_refs"] or [x[0] for x in r["refs"]]
    print(f"锚点: {r['anchor']}, 引用 {len(refs)} 处")

    patch_gate_mask(exe_path, refs)


def main():
    ap = argparse.ArgumentParser(description="hoi4 patcher")
    ap.add_argument("-ld", "--launcher-dir", required=True,
                    help="app.asar 所在目录（...\\launcher-vX.Y.Z\\resources），"
                         "也可直接给 app.asar 路径")
    ap.add_argument("-gd", "--game-dir", required=True, help="hoi4.exe 所在目录")
    args = ap.parse_args()

    p = asar_kit.resolve_path(args.launcher_dir)
    asar_path = asar_kit.resolve_asar(p / "app.asar" if p.is_dir() else p)

    exe_path = asar_kit.resolve_path(args.game_dir) / "hoi4.exe"
    if not exe_path.is_file():
        raise ValueError(f"找不到 hoi4.exe: {exe_path}")
    with open(exe_path, "rb") as f:
        if f.read(2) != b"MZ":
            raise ValueError(f"不是有效的 PE 文件: {exe_path}")

    print(f"启动器: {asar_path}")
    print(f"游戏  : {exe_path}")

    try:
        patch_launcher(asar_path, SCRIPT_DIR / "asar_resources")
    except Exception:
        pass

    patch_game(exe_path)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as e:
        sys.exit(f"错误: {e}")
