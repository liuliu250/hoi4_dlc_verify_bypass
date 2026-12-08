import argparse
import pathlib
import shutil
import sys

import asar_extract
import asar_kit
import asar_repack
import memcmp_refs_lite
import pekit

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent

DLC_CHECK = "this.steamAdapter.isSubscribedApp(e)||t.has(String(e))?!0:!!this.steamAdapter.isDLCInstalled(e)"

GATE_ASM = "mov ebx, 0x10"
GATE_DONE_ASM = "mov ebx, 0x1"
GATE_SPAN = 0x100


def backup(path):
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


def patch_game(exe_path):
    r = memcmp_refs_lite.locate_dll_md5_refs(exe_path, markers=("UnexpectedDLLFile",))
    refs = r["md5_refs"] or [r["anchor_va"]]
    print(f"锚点: {r['anchor']}, 引用 {len(refs)} 处")

    for ref in refs:
        va = pekit.find(exe_path, ref, GATE_ASM, span=GATE_SPAN)
        if va:
            out = SCRIPT_DIR / "hoi4_patched.exe"
            pekit.patch(exe_path, va, GATE_DONE_ASM, out=out)
            print(f"hoi4.exe: 0x{va:X} {GATE_ASM} -> {GATE_DONE_ASM}")
            backup(exe_path)
            shutil.copy2(out, exe_path)
            print(f"写回: {exe_path}")
            return

    for ref in refs:
        if pekit.find(exe_path, ref, GATE_DONE_ASM, span=GATE_SPAN):
            print("hoi4.exe: 门控已是补丁状态，跳过")
            return

    raise ValueError("未找到门控指令，hoi4.exe 版本可能已变")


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

    patch_launcher(asar_path, SCRIPT_DIR / "asar_resources")
    patch_game(exe_path)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as e:
        sys.exit(f"错误: {e}")
