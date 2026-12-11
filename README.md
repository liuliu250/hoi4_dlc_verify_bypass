# **HOI4 DLC Verify Bypass**

*作为钢丝学习版DLC玩家，你是否早就看够启动器的红色警告和游戏标题界面的盗版水印不爽了？这是一个一键打扫！这些标记的项目*

*不需要你再手动解包asar、手动反汇编exe了，我蛇伟大！（*

纯 Python 实现的 Electron `asar` 读写工具、JS 格式化封装与 PE 指令级补丁工具，附带一个 HOI4 一键补丁脚本。

除 `main.py` 外都是纯 API 模块：不打印、不带命令行逻辑，入参收敛、返回 dict。

## 环境

- Python 3.10+
- Node.js 18+（仅 `mjs_fmt` 需要）

```bash
pip install -r requirements.txt
npm install prettier        # 仅 mjs_fmt 需要
```

## 一键补丁

```bash
python main.py -ld "<launcher>\resources" -gd "<game dir>"
```

- `-ld`：启动器 `app.asar` 所在目录，通常是  
  `%LOCALAPPDATA%\Programs\Paradox Interactive\launcher\launcher-vX.Y.Z\resources`，也可直接给 `app.asar` 路径
- `-gd`：`hoi4.exe` 所在目录

流程：

1. 解包 `app.asar` 到 `asar_resources/`
2. 替换 `dist/main/index.mjs` 中的 DLC 判断
3. 以原 `app.asar` 为模板重打包，校验通过后写回启动器
4. 定位 `hoi4.exe` 的水印判据，把掩码清零（打印该函数的反汇编）
5. 写回前留 `<文件名>.bak`，已存在则不覆盖

两个目标都做了幂等判断：已打过补丁的会跳过，重复运行不会二次改写。定位失败时直接中止，不修改任何文件。

### hoi4.exe 的补丁点

只改一处：水印判据的掩码。

| 目标 | 原始 | 改为 |
| --- | --- | --- |
| 水印判据的掩码 | `test al, 0x70` | `test al, 0` |

判据是 `(合并状态 & 掩码) != 0` 则创建水印控件。掩码清 0 后恒为假，
不论哪个状态位被置起都不会再显示水印——新版本新增检查（`HookedSteamInterface`、
`PatchedSteamInterface` 等）时无需再逐个跟踪返回码。

旧版曾改 DLL 哈希校验失败分支的返回码（`mov ebx, 0x10` → `0x1`），
只能拦住单一返回码，版本一加检查就失效，已弃用。

掩码指令不写死地址，按调用链定位：MD5 引用所在函数（单次校验）
→ 其调用者所在函数（合并 8 个返回码）
→ 掩码在合并函数末尾，或在其 thunk 调用者里（取体量 ≤ 0x40 的那个）。

## 作为库使用

### asar 读写

```python
import asar_kit, asar_extract, asar_repack

asar_kit.list_entries(r"D:\app.asar")
asar_kit.read_file(r"D:\app.asar", "dist/main/index.mjs")     # 单文件，不必整包解

asar_extract.extract(r"D:\app.asar", r"D:\full")
asar_repack.repack(r"D:\full", template=r"D:\app.asar", out=r"D:\out\app.asar")

asar_kit.verify(r"D:\out\app.asar")["ok"]
```

`repack` 的额外开关：`header_order`（按头部顺序而非原 offset 拼接）、`write_unpacked`（是否复制 unpacked 文件）、`strict`（unpacked 缺文件时报错而非跳过）。

### JS 格式化

```python
import mjs_fmt

mjs_fmt.format_file(r"D:\full\dist\main\index.mjs", check=True)
mjs_fmt.format_text("const a=1")
```

Prettier 定位顺序：`prettier=` 参数 → 环境变量 `PRETTIER` → 从起点向上找 `node_modules/prettier/bin` → PATH。

### PE 指令级补丁

```python
import pekit, memcmp_refs_lite

addrs = pekit.refs(r"D:\game.exe", "SomeString")              # 引用该字符串的 LEA 地址
va = pekit.find(r"D:\game.exe", 0x140012345, "test al, al", span=0x100)
pekit.patch(r"D:\game.exe", va, "je 0x1400123C0")             # 只写新文件
```

反汇编与函数结构：

```python
pekit.disasm(r"D:\game.exe", 0x140012345, 0x100)   # 按范围顺序解码，返回指令列表
pekit.read(r"D:\game.exe", 0x140012345)            # 单条指令
pekit.func_of(r"D:\game.exe", 0x140012345)         # 所在函数区间，取自 .pdata
pekit.callers(r"D:\game.exe", 0x140012000)         # 所有 call 到该地址的指令地址
```

`pekit` 是 `memcmp_refs_lite` / `insn_patch_lite` 的参数封装层：地址可写 `0x140001000`、`"140001000h"`、`"$140001000"`；范围可写 `0x400`、`"1K"`、`"lo..hi"`；替换内容自动判别汇编还是机器码。

## 模块

| 文件                    | 作用                                         |
| --------------------- | ------------------------------------------ |
| `asar_kit.py`         | asar 格式底层：读头部、遍历条目、读单文件、算 integrity、写归档、校验 |
| `asar_extract.py`     | 解包到目录树，记录头部声明但本地缺失的 unpacked 文件            |
| `asar_repack.py`      | 以原归档为模板重打包，保留 unpack 规则                    |
| `mjs_fmt.py`          | 调用本地 Prettier 格式化 JS/MJS，可选 node 语法检查      |
| `memcmp_refs_lite.py` | 定位 PE 中引用指定字节串的 RIP-relative LEA           |
| `insn_patch_lite.py`  | 按 VA 定位、生成、写入单条指令补丁                        |
| `pekit.py`            | 两个 PE 模块的参数封装层                             |
| `main.py`             | 命令行入口                                      |

## 说明

- 归档布局：`[0:4]` 魔数 4，`[4:8]` header_size（= 8 + 头部字节数），`[8:12]` 4 + 头部字节数，  
  `[12:16]` JSON 长度，数据体起点 = `8 + header_size`。
- 头部每个条目都带 SHA256 `integrity`，`asar_repack` 按磁盘内容重算；Electron 默认不逐条校验。
- 条目路径一律 `/` 分隔、不带前导斜杠，落盘时由 `rel_to_path` 换成本地分隔符。
- PE 部分只处理 x86 / x64，地址一律用 VA。
- 补丁只写新文件，不改动原 exe；`shutil` 覆盖前请确认没有残留的 PE 对象持有文件映射。
- 启动器版本更新后 `index.mjs` 的写法可能变化，此时 `main.py` 会中止并保持文件原样。

修改 asar 相关代码后，可用原 `app.asar` 作模板重打包，产物应与原文件逐字节一致。

## 免责声明

仅供个人学习与本地环境研究使用，请支持正版。
