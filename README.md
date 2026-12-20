# qsv-cooked

![Platform](https://img.shields.io/badge/Platform-Windows-blue.svg)
![Python](https://img.shields.io/badge/Python-3.10%2B-yellow.svg)
![Status](https://img.shields.io/badge/Status-Stable-green.svg)
[![Release](https://img.shields.io/github/v/release/MoreFreeX/qsv-cooked)](https://github.com/MoreFreeX/qsv-cooked/releases)
[![Downloads](https://img.shields.io/github/downloads/MoreFreeX/qsv-cooked/total)](https://github.com/MoreFreeX/qsv-cooked/releases)
[![Stars](https://img.shields.io/github/stars/MoreFreeX/qsv-cooked)](https://github.com/MoreFreeX/qsv-cooked)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

把iQY PC 客户端下载的 `.qsv` 文件解密并转成普通 MP4 的 Windows 桌面工具。

**无重编码**：视频保持原来的 HEVC 码流、音频保持原来的 AAC，只做解密与重新封装，画质无损，速度快。

> 名字由来：cooked = 菜做好了。qsv 的原始文件像带壳的食材，这个工具把它做熟、端上桌。

## 特性

- 解析 QSV v2 容器：文件头、索引表、内嵌 JSON（qsv_info / m3u8 / drmticket）
- 从 `drmticket`（MonaLisa v3）离线解出该文件专属的 AES-128 内容密钥
- v5 ticket（ChinaDRM v5 / monaLisa v5）支持：自定义 10 轮 SM4 系块变换 F + 176 字节 key schedule；v5 的 key32 走全离线推导（调用 mctoplayer.dll 内部 v5 VM），不需要启动客户端、不需要联网；v1.4 的 exe 已把 mctoplayer.dll 及其依赖一起打包，解密机不需要安装爱奇艺
- 按 MPEG-TS 结构解密 BBTS 加密流（每个 PES 快照当前 SDT 里的 IV，逐段更新）
- ffmpeg `-c copy` 无损封装成 MP4
- 图形界面：添加 / 拖拽一个或多个 `.qsv`，实时进度、速度、剩余时间
- 跳过已完成文件、自定义输出目录、可选覆盖同名文件、磁盘空间预检
- 两个发行变体：内置 ffmpeg（开箱即用）/ 不内置（体积小，需自备 ffmpeg）
- 单文件 exe，双击即用：不需要装 Python，不需要联网，不需要iQY客户端

## 下载

到本仓库的 [Releases](../../releases) 页面下载，每个版本都有：

| 文件 | 说明 |
|---|---|
| `qsv-cooked-vX.Y-with-ffmpeg.exe` | 内置 ffmpeg，拿到就能用 |
| `qsv-cooked-vX.Y.exe` | 需要系统 PATH 中有 `ffmpeg`，或把 `ffmpeg.exe` 放程序同目录 / 启动后手动选择 |

五个版本（v1.0 / v1.1 / v1.2 / v1.3 / v1.4）的 exe 与对应的源码文件都挂在各自 Release 里。

## 使用方法

1. 双击 exe 打开。
2. 点「添加 QSV 文件…」或在窗口里直接拖入一个或多个 `.qsv` 文件。
3. 需要的话在「输出目录」里选择自定义目录（默认与源文件同目录）。
4. 点「开始解密」，等进度条走完；完成后点「打开输出目录」。
5. 输出为源文件同名的 `.mp4`（同名已存在默认自动改名 `xxx (1).mp4`，勾选「覆盖已存在的同名 MP4」才覆盖）。

## v5 ticket（ChinaDRM v5 / monaLisa v5）支持

新下载的 qsv 里 `license_version` 可能变成 5，旧版工具会报 `ticket 版本 5 暂不支持`。v5 的链路和 v3 完全不同：

1. ticket 解出来还是 TLV：`type0` 里 version=5；`type3` 内三块：`kind2` 128B（前 32 字节是要变换的 key 材料）、`kind1` 48B（CkeyCipherData）、`kind3` 128B。
2. 客户端 SDK（`mctoplayer.dll`）先校验 kind2 整块（内含 RSA-512 验签），通过后用内部逻辑把前 32 字节变换成 `key32`。
3. `key32` 配 14 轮 key schedule（`schedule(key32, rounds=14, nwords=8)`）做 CBC 解密（IV=ASCII `"0"*16`）解开 `kind1` → PKCS#7 unpad → 32 字节 `ckey32`。
4. `ckey32[0:16]` 再走 10 轮 key schedule → 176 字节 `ctx`。
5. 媒体流解密规则同 v3 的 BBTS（SDT 里的 `v<32hex>` 取前 12 字节 + `00000000` 作 counter，`c % 10 == 0` 或最后一块用块变换，其余块用递增 counter 原值），只是块变换由 `AES_ECB` 换成自定义的 `F(counter, ctx)`（10 轮 SM4 系 SPN，4 张 T 表以 AES S 盒打底，密钥表 176 字节）。

v5 的 `key32`（kind2 前 32 字节的变换）也是**全离线**的：工具用 ctypes 加载 `mctoplayer.dll`（验证版本 14.12.0.218 / 13,185,408 字节），调用它内部的两个函数完成推导。**v1.4 的 exe 已经把 mctoplayer.dll 和它的依赖 DLL 一起打包进去**，所以在没有安装爱奇艺的机器上也能直接解 v5：

- `0x15d60`：用内嵌的 1063 字节 v5 策略 blob（见 `_V5_BLOB_B64`）+ 全局会话对象初始化 v5 状态机（先对 blob 执行一次内部 VM 编译/解析）
- `0x15c50`：把 ticket 里的 128 字节 `kind2` 交给上面建好的状态机 → 校验整块合法后原地产出 32 字节 `key32`

拿到 `key32` 之后的步骤（14 轮 schedule + CBC 解 kind1 → `ckey32`、10 轮 schedule → 176 字节 `ctx`、媒体流 F 变换）全部在 Python 里完成，流程与旧版一致（seg 级 md5 与之前 helper 抓 ctx 的产物一致，整片 ffmpeg 0 错误）。

- 不需要启动/挂着爱奇艺客户端，不需要 frida，也不需要网络
- v1.4 的 exe 自带 `mctoplayer.dll` + 依赖 DLL（从 exe 包内加载，不需要装爱奇艺）；直接用源码跑时仍需本机有爱奇艺的 mctoplayer.dll，可用环境变量 `QSV_MCTOPLAYER` 或配置项 `mctoplayer` 指定路径
- 旧方案（`v5_ctx_helper.py` 抓一次 ctx 存到 `%APPDATA%\QSVDecryptTool\v5ctx\<ticket md5>.bin`）仍保留为后备：DLL 拿不到时会回退读该缓存文件

## 这个项目是怎么来的（发现过程）

整个过程从两个下不了会员、又只有 qsv 文件的视频开始，一步一步剥出来的：

### 1. 先看 QSV 容器

文件头是 `QIYI VIDEO` + 版本号 2。翻开源实现（nilaoda/qsv_unpacker、btnkij/qsv2flv）对上了结构：

- 前 90 字节是头部：`10s 签名 | u32 版本 | 16B vid | u32 | 32B 0 | u32 | u32 | u64 xml_offset | u32 xml_size | u32 nb_indices`
- 之后 `ceil(nb_indices/8)` 字节 flag 位图，再是 `nb_indices` 条 28 字节索引（`16B codetable + u64 offset + u32 size`），索引本身用 `decrypt_2` 置换加密
- `xml_offset` 处的 JSON 用 `decrypt_1`（`~i&3` 的 4 字节 XOR 'bgpy'）解密，得到 qsv_info：m3u8、drmticket（drmversion 3.1.0、license_version 3）
- 每个分段开头 1024 字节用 `decrypt_2` 混淆，后面是 MPEG-TS 流

按这套旧规则解开后：**第 0 段是纯明文 TS，能正常解码；第 1 段开始 ffmpeg 从 365 秒之后报 `PPS id out of range`**。

### 2. 确定是 payload 级加密

第 1 段之后 TS 的同步字节 0x47 是 100% 对齐的，PES 头、NAL 起始码和 NAL 头也都正常，但 NAL 负载是乱码 —— 说明不是容器混淆，是负载被加密了。这正是「前 6 分钟能看，后面不能看」的由来：第 0 段（约 6 分钟）是未加密试看片段。

### 3. 搜到 BBTS 加密规则

在 GitHub 上搜 qsv/decrypt 找到 `Acooldog/QSV-Decrypt`（提到 bbts dispatch key），顺着找到 `ReiDoBrega/bbtsdecrypt`，README 把 BBTS（Broadband Transport Stream）讲清楚了：

- 算法：AES-128-CTR 变体，加密视频 PES 的负载
- IV 藏在 SDT 里：服务名里带 `mdcm|...|v<32位hex>|...`，取 `v` 后面 16 字节，前 12 字节为 ivec 基值（后 4 字节 0）
- 密钥要 `--key` 参数传入 —— 卡在找密钥

### 4. 找密钥：MonaLisa v3 ticket

先找到 `ReiDoBrega/pymonalisa`：用 WASM 版 CDM 解 ticket（需要设备文件，本机没找到现成的 wasm）。继续搜「MonaLisa DRM / ticket」，找到 `Ooo0xffooO/monalisa_v3` —— 一个纯 Python 的 ticket 解析器，恰好匹配我们 license_version=3 的 ticket：

1. ticket（base64 套 base64）解出来是 TLV：type 0 = version(3)；type 1/2 = uid/DCID；type 3 内分块 kind1 = CkeyCipherData (48B)、kind2 = KekData (32B)
2. `AES-256-CBC(key=KekData, iv=ASCII "0"*16)` 解 CkeyCipherData → 去掉 padding → 36 字节
3. 取前 32 字节与固定掩码 `65ab3479…55d8` 异或 → 32 字节 ckey
4. 前 16 字节就是 AES-128 内容密钥

每个 qsv 有各自的 ticket，因此各自的密钥（实测两个文件密钥不同）。

### 5. 复刻 BBTS 解密，并修掉一个关键坑

按 bbtsdecrypt 的 Go 逻辑用 Python 复刻：

- 视频 PID 0x100（PES sid 0xE0）按 PES 聚合；每个 PES 在开头快照当前 SDT 的 IV
- 每个 PES 内按 `00 00 01` 找 NAL 边界，保留 start code + 2 字节 NAL header，只解密剩余负载：
  - 去掉防竞争字节 `00 00 03 → 00 00`
  - 第 c 个 16 字节块：`iv_c = base + c + 1`；`c % 10 == 0` 或最后一块时用 `AES_ECB(key, iv_c)`，其余块直接用 `iv_c` 原始字节当密钥流，异或到 ES
  - 长度有变化时补回尾部原字节保持 PES 长度不变
- 音频（AAC）没加密，原样保留

**关键坑**：每个 SDT（约 10 秒一个分片）都会换一次 IV，必须每个 PES 开头快照 IV，不能用 flush 时的 IV；修了这处后全段解码 0 错误。另一个坑是 ticket 的 CBC IV 是字符 `"0"` 的重复，不是 0x00。

### 6. 封装与验证

21 段按索引顺序拼成 TS → `ffmpeg -c copy -movflags +faststart` 封装 mp4（不重编码）。抽查多个时间点解码 0 错误，ffprobe 时长、帧数与原始一致。

之后做成 GUI 工具：v1.0 →（拖拽 / 跳过已完成 / 依赖检查 / 进度区…）v1.1 →（日志行距、输出目录、列宽修复…）v1.2。

## 技术要点速览

- QSV v2 容器：`decrypt_1`（4 字节 XOR）、`decrypt_2`（32 位状态驱动的置换）
- BBTS：AES-128-CTR 变体（每 10 块一次 AES、其余用递增 IV 原值），IV 来自 SDT `mdcm` 服务名，随分片变化
- MonaLisa v3 ticket：TLV → AES-256-CBC(KekData, iv="0"*16) → XOR 固定掩码 → AES-128 key
- 封装：MPEG-TS → MP4（-c copy）

## 版本历史

| 版本 | 主要变化 |
|---|---|
| **v1.4** | exe 内嵌 mctoplayer.dll 及依赖 DLL：没有任何爱奇艺客户端的机器也能解 v5（只要有 qsv 和解密工具 exe） |
| **v1.3** | 支持 v5 ticket（ChinaDRM v5 / monaLisa v5）且为全离线：自定义 F 变换 + key schedule；内嵌 1063B v5 策略 blob，用 mctoplayer.dll 的 v5 VM 由 ticket 直接算 key32 → ckey32 → ctx（不再需要客户端/frida，旧 ctx 缓存仍可回退） |
| **v1.2** | 状态列右对齐；日志区行距优化；完成耗时格式化；输出目录可选；列宽固定（所有列不能拖）；横向滚动条 |
| **v1.1** | ffmpeg 静默不弹窗；支持拖拽；跳过已完成；进度区排版重做；剩余时间格式化；依赖自检 + 手动选 ffmpeg；磁盘空间预检；同名文件策略；总进度 / 总剩余；停止及时生效；文件列表改表格 |
| **v1.0** | 首个版本：QSV 解析 + MonaLisa v3 ticket + BBTS 解密 + ffmpeg 无损封装 + GUI |

详细改动见对应 Release 说明。

## 已知限制

- `drmticket`：v3 完全离线；v5 也是全离线（v1.4 exe 自带 mctoplayer.dll 做 key32 推导，详见上文；源码运行需本机 DLL），没有 DLL 时回退到 `%APPDATA%\QSVDecryptTool\v5ctx\<ticket md5>.bin` 的 ctx 缓存；其他版本会报「DRM ticket 解析失败」
- 输入必须是iQY QSV v2（MPEG-TS / BBTS）文件
- 输出文件名与源文件同名；同名已存在默认自动改名，勾选覆盖才覆盖
- 临时 TS 写在输出目录，需要约 2×源文件大小的剩余空间
- exe 未做数字签名，首次运行可能触发 Windows SmartScreen「未知发布者」提示
- 仅 Windows x64

## 源码

- `src/qsv_tool.py` — v1.4 源码（最新）
- `src/qsv_tool_v1.0.py` — v1.0 源码快照
- `src/v5_ctx_helper.py` — v5 ctx 抓取辅助脚本（frida，备用方案）

构建（PyInstaller）：

```bat
pyinstaller --noconfirm --onefile --windowed --name QSVDecrypt_v14 ^
  --hidden-import tkinterdnd2 --collect-all tkinterdnd2 qsv_tool.py

:: 内置 ffmpeg 版
pyinstaller --noconfirm --onefile --windowed --name QSVDecrypt_v14_full ^
  --hidden-import tkinterdnd2 --collect-all tkinterdnd2 ^
  --add-binary "C:\path\to\ffmpeg.exe;." qsv_tool.py
```

依赖：Python 3.12、numpy、pycryptodome(x)、tkinterdnd2、ffmpeg（标准版需要）。

## 致谢

- [ReiDoBrega/bbtsdecrypt](https://github.com/ReiDoBrega/bbtsdecrypt) — BBTS 加密解析与 AES-CTR 解密逻辑
- [ReiDoBrega/pymonalisa](https://github.com/ReiDoBrega/pymonalisa) — MonaLisa ticket 处理思路
- [Ooo0xffooO/monalisa_v3](https://github.com/Ooo0xffooO/monalisa_v3) — MonaLisa v3 ticket 的纯 Python 解法
- [nilaoda/qsv_unpacker](https://github.com/nilaoda/qsv_unpacker)、[btnkij/qsv2flv](https://github.com/btnkij/qsv2flv) — QSV 容器格式的早期逆向

## 说明

本项目仅用于个人已下载内容的格式转换与学习交流。
