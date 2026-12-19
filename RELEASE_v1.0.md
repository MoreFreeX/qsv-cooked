# QSV解密工具 v1.0

首个公开版本：把iQY PC 客户端下载的 `.qsv` 文件解密为可直接播放的 `.mp4`，不重编码、不掉画质。

## 主要功能

- 解析 QSV v2 容器：文件头、索引表、内嵌 JSON（`qsv_info` / `m3u8` / `drmticket`）。
- 从 `drmticket`（MonaLisa v3）离线解出该文件专属的 AES-128 内容密钥。
- 按 MPEG-TS 结构解密 BBTS 加密流（每个 PES 快照当前 SDT 中的 `mdcm` IV，逐段更新）。
- ffmpeg `-c copy` 无重编码封装 MP4（`-movflags +faststart`），保持 HEVC/AAC 原始码流。
- 图形界面：支持一次添加一个或多个 `.qsv`，点击「开始解密」，实时显示当前文件 / 阶段 / 进度 / 速度 / 剩余时间；支持「停止」。
- 输出到源文件同目录，文件名同名的 `.mp4`。
- 单文件 exe，双击即用：不需要安装 Python，不需要联网，不需要iQY客户端。
- 音频不加密（明文 AAC），只解密视频 PES，音频原样保留。

## 使用方法

1. 双击 `qsv-cooked-v1.0.exe`。
2. 点「添加 QSV 文件…」，选择一个或多个 `.qsv` 文件。
3. 点「开始解密」。
4. 完成后在源文件同目录得到同名 `.mp4`。

## 运行环境

- Windows 10/11 x64。
- 系统 PATH 中需要有 `ffmpeg`（或默认安装路径 `C:\Users\<用户>\Tools\ffmpeg\bin\ffmpeg.exe`）。

## 验证记录

- 2.98 GB「超高清 4K」样本：完整解密 + 封装用时 429.7 秒；产出 MP4 与手工解密版本 MD5 逐位一致（`1EE9BF6C…`）。
- 抽查多个时间点（含分段边界）解码，ffmpeg 报错数为 0。
- 4.45 GB「帧绮映画 4K」样本：输出 4.29 GB MP4，时长 7727.8 秒，HEVC 3840×2160 25fps + AAC 44.1kHz 立体声。
- 三个分段文件按 (一)(二)(三) 顺序合并解密：输出 3.93 GB 合集 MP4，两个衔接点 DTS 连续无跳变。

## 已知限制

- `drmticket` 目前只支持 `license_version 3`（MonaLisa v3）；其他版本会报「DRM ticket 解析失败」。
- 输出文件会覆盖同目录下同名的 `.mp4`。
- 需要依赖外部 `ffmpeg`。
- 加密阶段需要全量读写一次 TS：耗时与文件大小成正比（约 7–10 MB/s）。
