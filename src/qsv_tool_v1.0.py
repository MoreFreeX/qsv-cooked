# -*- coding: utf-8 -*-
"""QSV 解密工具（GUI + CLI）

支持爱奇艺 QSV v2 (MPEG-TS / BBTS) 文件：
  - 解析 QSV 容器（头 / 索引 / 内嵌 JSON）
  - 从 drmticket 解出 MonaLisa v3 内容密钥
  - 逐段解密 BBTS（AES-128-CTR 变体）
  - ffmpeg 无重编码 remux 成 MP4
"""
import os
import sys
import struct
import base64
import json
import time
import threading
import queue
import subprocess
import shutil

try:
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import unpad
except Exception:  # pragma: no cover
    from Cryptodome.Cipher import AES
    from Cryptodome.Util.Padding import unpad

import numpy as np


# --------------------------------------------------------------------------
# QSV 容器
# --------------------------------------------------------------------------
HDR = struct.Struct("<10s I 16s I 32s I I Q I I")
IDX = struct.Struct("<16s Q I")


def decrypt_2(buffer):
    """QSV v2 索引/段首 1024 字节的置换解密（原地）。"""
    size = len(buffer)
    x = 0x62677079
    for i in range(size - 1, 0, -1):
        x = ((x << 1) | (x >> 31)) & 0xFFFFFFFF
        x ^= buffer[i] & 0xFF
    for i in range(1, size):
        x ^= buffer[i] & 0xFF
        x = ((x >> 1) | (x << 31)) & 0xFFFFFFFF
        j = x % i
        tmp = buffer[j]
        a = buffer[i]
        buffer[j] = tmp ^ (~a & 0xFF)
        buffer[i] = tmp


def decrypt_1(buffer):
    """QSV 内嵌 JSON 的 4 字节 XOR 解密（原地）。"""
    pad = (0x62, 0x67, 0x70, 0x79)
    for i in range(len(buffer) // 4 * 4):
        buffer[i] ^= pad[~i & 3]


def parse_qsv(path):
    with open(path, "rb") as f:
        h = HDR.unpack_from(f.read(HDR.size))
        sig, ver, vid, u1, u2, u3, u4, xml_off, xml_size, nidx = h
        if sig != b"QIYI VIDEO":
            raise ValueError("不是 QSV 文件（签名不符）")
        if ver not in (1, 2):
            raise ValueError("不支持的 QSV 版本: %s" % ver)
        f.read((nidx + 7) >> 3)
        segs = []
        for _ in range(nidx):
            b = bytearray(f.read(IDX.size))
            decrypt_2(b)
            segs.append(IDX.unpack_from(b))
        info = {
            "version": ver,
            "vid": vid.hex(),
            "xml_off": xml_off,
            "xml_size": xml_size,
            "segs": segs,
        }
        if ver == 2 and xml_off and xml_size:
            f.seek(xml_off)
            xml = bytearray(f.read(xml_size))
            decrypt_1(xml)
            s = bytes(xml[8:]).decode("utf-8", "replace")
            j, _ = json.JSONDecoder().raw_decode(s)
            info["json"] = j
            qi = j.get("qsv_info", {})
            info["qsv_info"] = qi
        else:
            info["json"] = None
            info["qsv_info"] = None
        return info


# --------------------------------------------------------------------------
# MonaLisa v3 ticket -> AES-128 key
# --------------------------------------------------------------------------
V3_UNWRAP_MASK_32 = bytes.fromhex(
    "65ab3479a2d83c6f60b891c024194e24a0d2a25c1f7a4926a3d4ac0c675255d8"
)


def _read_unit(buf, pos):
    if pos + 4 > len(buf):
        raise ValueError("truncated outer TLV header")
    typ = buf[pos]
    data_len = (buf[pos + 2] << 8) | buf[pos + 3]
    end = pos + 4 + data_len
    if end > len(buf):
        raise ValueError("truncated outer TLV payload")
    return typ, buf[pos + 1], buf[pos + 4:end], end


def _iter_type3_chunks(data):
    pos = 0
    while pos + 4 <= len(data):
        flag = data[pos]
        seg_len = (data[pos + 1] << 8) | data[pos + 2]
        mark_pos = pos + 3 + seg_len
        if mark_pos >= len(data):
            break
        seg = data[pos + 3:pos + 3 + seg_len]
        kind = data[mark_pos]
        yield flag, seg, kind
        pos += 4 + seg_len


def parse_ticket(license_b64):
    raw = base64.b64decode(license_b64)
    version = None
    uid = b""
    kek_data = b""
    ckey_cipher_data = b""
    pos = 0
    while pos + 4 <= len(raw):
        typ, _idx, data, pos_next = _read_unit(raw, pos)
        if typ == 0:
            version = data[0] if data else None
        elif typ == 1:
            uid = data[1:]
        elif typ == 2 and data and data[0] == 1:
            uid = data[1:]
        elif typ == 3:
            for flag, seg, kind in _iter_type3_chunks(data):
                if kind == 1 and flag == 1:
                    ckey_cipher_data = seg
                elif kind == 2:
                    kek_data = seg
        elif typ == 255:
            # 只做长度读取，不做强制校验
            pass
        pos = pos_next
    if version is None:
        raise ValueError("ticket 缺少 version")
    if not kek_data:
        raise ValueError("ticket 缺少 KekData")
    if not ckey_cipher_data:
        raise ValueError("ticket 缺少 CkeyCipherData")
    return version, uid, kek_data, ckey_cipher_data


def ticket_to_key(license_b64):
    """MonaLisa v3 ticket(base64 字符串) -> 16 字节 AES key。"""
    version, uid, kek_data, ckey_cipher = parse_ticket(license_b64)
    if version != 3:
        raise ValueError("ticket 版本 %s 暂不支持（只支持 v3）" % version)
    if len(kek_data) != 32:
        raise ValueError("KekData 长度异常: %d" % len(kek_data))
    plain = AES.new(kek_data, AES.MODE_CBC, b"0" * 16).decrypt(ckey_cipher)
    try:
        plain = unpad(plain, 16)
    except Exception:
        pass
    if len(plain) < 32:
        raise ValueError("ticket 解出的 ckey blob 长度不足: %d" % len(plain))
    ckey = bytes(a ^ b for a, b in zip(plain[:32], V3_UNWRAP_MASK_32))
    return ckey[:16]


def key_from_info(info):
    qi = info.get("qsv_info") or {}
    drm = qi.get("drmticket") or {}
    td = (drm.get("ticketdata") or "").strip()
    if not td:
        raise ValueError("QSV 内没有 drmticket.ticketdata")
    inner = base64.b64decode(td)
    try:
        b64 = inner.decode("ascii").strip()
    except UnicodeDecodeError:
        b64 = td
    return ticket_to_key(b64)


# --------------------------------------------------------------------------
# BBTS 解密
# --------------------------------------------------------------------------
def _sdt_iv(pkt):
    pl = pkt[4:]
    if not pl:
        return None
    ptr = pl[0]
    sec = pl[1 + ptr:]
    i = sec.find(b"mdcm|")
    if i < 0:
        return None
    j = i
    while j < len(sec) and 32 <= sec[j] < 127:
        j += 1
    s = sec[i:j].decode("ascii", "ignore")
    parts = s.split("|")
    if len(parts) >= 4:
        h = parts[3]
        if h.startswith("v"):
            h = h[1:]
        if len(h) >= 32:
            try:
                return bytes.fromhex(h[:32])
            except ValueError:
                return None
    return None


def _decrypt_es(es, block, iv_start):
    if b"\x00\x00\x03" in es:
        newES = es.replace(b"\x00\x00\x03", b"\x00\x00")
    else:
        newES = es
    n = len(newES)
    nb = (n + 15) // 16
    if nb == 0:
        return bytes(es)
    mask = (1 << 128) - 1
    base = int.from_bytes(iv_start, "big")
    ks = bytearray(nb * 16)
    for c in range(nb):
        iv = (base + c + 1) & mask
        cur = iv.to_bytes(16, "big")
        if c % 10 == 0 or c == nb - 1:
            ks[c * 16:(c + 1) * 16] = block.encrypt(cur)
        else:
            ks[c * 16:(c + 1) * 16] = cur
    out = np.bitwise_xor(
        np.frombuffer(newES, dtype=np.uint8),
        np.frombuffer(bytes(ks[:n]), dtype=np.uint8),
    ).tobytes()
    if n != len(es):
        out += es[n:]
    return out


def _decrypt_pes(pes, block, iv_snap):
    if len(pes) < 9:
        return bytes(pes)
    hdrlen = pes[8]
    header_end = 9 + hdrlen
    if header_end > len(pes):
        return bytes(pes)
    newPES = bytearray(pes[:header_end])
    nal_hdr = 2
    posSt = header_end
    i = posSt
    n = len(pes)
    while i < n:
        if i == n - 1:
            if n - 2 > posSt + 3 + nal_hdr:
                newPES += pes[posSt:posSt + 3 + nal_hdr]
                es = bytes(pes[posSt + 3 + nal_hdr:n - 2])
                newPES += _decrypt_es(es, block, iv_snap)
                newPES += pes[n - 2:]
            else:
                newPES += pes[posSt:]
        else:
            if i + 2 < n and pes[i] == 0 and pes[i + 1] == 0 and pes[i + 2] == 1:
                if i != posSt:
                    if i - 2 > posSt + 3 + nal_hdr:
                        newPES += pes[posSt:posSt + 3 + nal_hdr]
                        if pes[i - 1] == 0:
                            es = bytes(pes[posSt + 3 + nal_hdr:i - 3])
                        else:
                            es = bytes(pes[posSt + 3 + nal_hdr:i - 2])
                        if es:
                            newPES += _decrypt_es(es, block, iv_snap)
                        newPES += pes[i - 3:i] if pes[i - 1] == 0 else pes[i - 2:i]
                    else:
                        newPES += pes[posSt:i]
                    posSt = i
        i += 1
    return bytes(newPES)


def process_segment(seg, aes_block, on_bytes=None):
    """解密一个分段（seg 已做前 1024 字节 decrypt_2）。无 mdcm 的明文段原样返回。"""
    out = bytearray(seg)
    n = len(seg) // 188 * 188
    cur = bytearray()
    chunks = []
    ivbase = None
    cur_iv = None

    def flush():
        nonlocal cur, chunks, cur_iv
        if len(cur) > 9 and cur[3] == 0xE0 and cur_iv is not None:
            dec = _decrypt_pes(bytes(cur), aes_block, cur_iv)
            k = 0
            for off, ln in chunks:
                out[off:off + ln] = dec[k:k + ln]
                k += ln
        cur = bytearray()
        chunks = []
        cur_iv = None

    for pos in range(0, n, 188):
        pkt = seg[pos:pos + 188]
        if pkt[0] != 0x47:
            continue
        pid = ((pkt[1] & 0x1F) << 8) | pkt[2]
        if pid == 0x11:
            if pkt[1] & 0x40:
                iv = _sdt_iv(pkt)
                if iv:
                    nb = iv[:12] + b"\x00" * 4
                    if ivbase is None or nb != ivbase:
                        ivbase = nb
            if on_bytes and pos % (188 * 20000) < 188:
                on_bytes(pos)
            continue
        if pid != 0x100:
            if on_bytes and pos % (188 * 20000) < 188:
                on_bytes(pos)
            continue
        afc = (pkt[3] >> 4) & 3
        if afc == 0:
            continue
        po = 4
        if afc & 2:
            po = 5 + pkt[4]
        payload = pkt[po:]
        if not payload:
            continue
        pusi = (pkt[1] >> 6) & 1
        if pusi:
            flush()
            cur = bytearray(payload)
            chunks = [(pos + po, len(payload))]
            cur_iv = ivbase
        else:
            cur += payload
            chunks.append((pos + po, len(payload)))
        if on_bytes and pos % (188 * 20000) < 188:
            on_bytes(pos)
    flush()
    if on_bytes:
        on_bytes(n)
    return bytes(out)


# --------------------------------------------------------------------------
# 任务核心
# --------------------------------------------------------------------------
def find_ffmpeg():
    exe = shutil.which("ffmpeg")
    if exe:
        return exe
    for c in (
        r"C:\Users\Administrator\Tools\ffmpeg\bin\ffmpeg.exe",
        r"C:\Program Files\ffmpeg\bin\ffmpeg.exe",
    ):
        if os.path.exists(c):
            return c
    return "ffmpeg"


def find_ffprobe():
    exe = shutil.which("ffprobe")
    if exe:
        return exe
    p = find_ffmpeg()
    d = os.path.dirname(p)
    cand = os.path.join(d, "ffprobe.exe") if d else ""
    return cand if cand and os.path.exists(cand) else "ffprobe"


def probe_duration(ts_path):
    try:
        r = subprocess.run(
            [find_ffprobe(), "-v", "error", "-show_entries", "format=duration",
             "-of", "csv=p=0", ts_path],
            capture_output=True, timeout=120,
        )
        return float(r.stdout.decode("utf-8", "ignore").strip() or 0)
    except Exception:
        return 0.0


def decrypt_to_mp4(path, on_progress=None, stop_event=None):
    """处理单个 qsv，返回 (输出mp4路径, 用时秒)。

    on_progress(phase, done, total, speed, eta)  —— 由调用方映射到 UI。
    """
    t0 = time.time()
    info = parse_qsv(path)
    segs = info["segs"]
    total_bytes = sum(s[2] for s in segs)

    key = None
    qi = info.get("qsv_info") or {}
    has_ticket = bool((qi.get("drmticket") or {}).get("ticketdata"))
    if has_ticket:
        try:
            key = key_from_info(info)
        except Exception as e:
            raise RuntimeError("DRM ticket 解析失败: %s" % e)
    aes = AES.new(key, AES.MODE_ECB) if key else None

    base, _ = os.path.splitext(path)
    out_mp4 = base + ".mp4"
    tmp_ts = base + ".decrypt.tmp.ts"

    done = 0
    last_emit = [0.0]

    def emit_phase(phase, d, tot, extra=""):
        now = time.time()
        el = now - t0
        speed = d / el if el > 0 else 0.0
        eta = (tot - d) / speed if speed > 0 else 0.0
        if on_progress:
            on_progress(phase, d, tot, speed, eta)

    with open(path, "rb") as f, open(tmp_ts, "wb") as out:
        for i, (rid, off, sz) in enumerate(segs):
            if stop_event is not None and stop_event.is_set():
                raise RuntimeError("已停止")
            f.seek(off)
            head = bytearray(f.read(min(1024, sz)))
            decrypt_2(head)
            data = bytes(head) + f.read(sz - len(head))
            if aes is not None and i > 0 and b"mdcm|" in data[:200000]:
                def _cb(processed, _base=done, _sz=sz):
                    now = time.time()
                    if now - last_emit[0] < 0.2:
                        return
                    last_emit[0] = now
                    emit_phase("解密", _base + processed, total_bytes)
                dec = process_segment(data, aes, _cb)
            else:
                dec = data
            out.write(dec)
            done += sz
            emit_phase("解密", done, total_bytes)

    # remux
    emit_phase("封装", total_bytes, total_bytes)
    dur = probe_duration(tmp_ts)
    ff = find_ffmpeg()
    cmd = [ff, "-y", "-hide_banner", "-loglevel", "error",
           "-progress", "pipe:1", "-nostats",
           "-i", tmp_ts, "-map", "0:v:0", "-map", "0:a:0",
           "-c", "copy", "-movflags", "+faststart", out_mp4]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True, encoding="utf-8", errors="ignore")
    err_tail = ""
    remux_t0 = time.time()
    try:
        for line in p.stdout:
            line = line.strip()
            if line.startswith("out_time_ms=") or line.startswith("out_time_us="):
                try:
                    us = int(line.split("=", 1)[1])
                except ValueError:
                    continue
                frac = min(1.0, us / 1e6 / dur) if dur > 0 else 0
                el = time.time() - remux_t0
                sp = (total_bytes * frac / el) if el > 0 else 0
                eta = (el * (1 - frac) / frac) if frac > 0.01 else 0
                if on_progress:
                    on_progress("封装", total_bytes * frac, total_bytes, sp, eta)
        p.wait()
    finally:
        try:
            err_tail = p.stderr.read()[-2000:]
        except Exception:
            pass
    if p.returncode != 0:
        raise RuntimeError("ffmpeg 封装失败: " + err_tail)

    try:
        os.remove(tmp_ts)
    except OSError:
        pass
    emit_phase("完成", total_bytes, total_bytes)
    return out_mp4, time.time() - t0


# --------------------------------------------------------------------------
# CLI 模式（开发/测试用）
# --------------------------------------------------------------------------
def cli_main(args):
    for path in args:
        name = os.path.basename(path)
        print("== 处理:", name, flush=True)
        t0 = time.time()

        def cb(phase, d, tot, speed, eta):
            pct = d / tot * 100 if tot else 0
            print("\r[%s] %5.1f%%  %6.1f/%.1f MB  %.1f MB/s  ETA %s" % (
                phase, pct, d / 1e6, tot / 1e6, speed / 1e6,
                "%02d:%02d" % (int(eta) // 60, int(eta) % 60)), end="", flush=True)

        try:
            out, el = decrypt_to_mp4(path, cb)
            print("\n完成:", out, "用时 %.1fs" % el, flush=True)
        except Exception as e:
            print("\n失败:", e, flush=True)


# --------------------------------------------------------------------------
# GUI
# --------------------------------------------------------------------------
def gui_main():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox

    class App:
        def __init__(self, root):
            self.root = root
            root.title("QSV 解密工具")
            root.geometry("880x620")
            root.minsize(760, 520)

            top = ttk.Frame(root)
            top.pack(fill="x", padx=10, pady=8)
            self.btn_add = ttk.Button(top, text="添加 QSV 文件…", command=self.add_files)
            self.btn_add.pack(side="left")
            self.btn_del = ttk.Button(top, text="移除选中", command=self.remove_sel)
            self.btn_del.pack(side="left", padx=6)
            self.btn_clear = ttk.Button(top, text="清空列表", command=self.clear_list)
            self.btn_clear.pack(side="left")
            ttk.Label(top, text="  输出：源文件同目录同名 .mp4").pack(side="left", padx=10)

            lf = ttk.Frame(root)
            lf.pack(fill="both", expand=False, padx=10)
            self.listbox = tk.Listbox(lf, height=7, selectmode="extended",
                                      activestyle="none")
            sb = ttk.Scrollbar(lf, orient="vertical", command=self.listbox.yview)
            self.listbox.configure(yscrollcommand=sb.set)
            self.listbox.pack(side="left", fill="both", expand=True)
            sb.pack(side="right", fill="y")

            info = ttk.Frame(root)
            info.pack(fill="x", padx=10, pady=(8, 0))
            self.lbl_cur = ttk.Label(info, text="当前文件：—")
            self.lbl_cur.pack(anchor="w")
            self.lbl_stage = ttk.Label(info, text="阶段：待机")
            self.lbl_stage.pack(anchor="w")

            self.pbar = ttk.Progressbar(root, orient="horizontal", mode="determinate",
                                        maximum=100, length=800)
            self.pbar.pack(fill="x", padx=10, pady=6)

            self.lbl_prog = ttk.Label(root, text="进度：0.0%   速度：—   剩余：—")
            self.lbl_prog.pack(anchor="w", padx=10)

            lf2 = ttk.Frame(root)
            lf2.pack(fill="both", expand=True, padx=10, pady=6)
            self.log = tk.Text(lf2, height=12, state="disabled", wrap="word")
            sb2 = ttk.Scrollbar(lf2, orient="vertical", command=self.log.yview)
            self.log.configure(yscrollcommand=sb2.set)
            self.log.pack(side="left", fill="both", expand=True)
            sb2.pack(side="right", fill="y")

            bottom = ttk.Frame(root)
            bottom.pack(fill="x", padx=10, pady=(0, 10))
            self.btn_start = ttk.Button(bottom, text="开始解密", command=self.start)
            self.btn_start.pack(side="left")
            self.btn_stop = ttk.Button(bottom, text="停止", command=self.stop, state="disabled")
            self.btn_stop.pack(side="left", padx=6)

            self.files = []
            self.q = queue.Queue()
            self.worker = None
            self.stop_flag = threading.Event()
            self.running = False
            self.cur_index = -1
            self.cur_total_files = 0
            self.root.after(100, self.poll)

        # ---------- UI 操作 ----------
        def add_files(self):
            paths = filedialog.askopenfilenames(
                title="选择 QSV 文件",
                filetypes=[("QSV 文件", "*.qsv"), ("所有文件", "*.*")])
            for p in paths:
                if p not in self.files:
                    self.files.append(p)
                    self.listbox.insert("end", p)

        def remove_sel(self):
            for i in sorted(self.listbox.curselection(), reverse=True):
                self.listbox.delete(i)
                del self.files[i]

        def clear_list(self):
            self.files.clear()
            self.listbox.delete(0, "end")

        def logline(self, s):
            self.log.configure(state="normal")
            self.log.insert("end", s + "\n")
            self.log.see("end")
            self.log.configure(state="disabled")

        def start(self):
            if self.running:
                return
            if not self.files:
                messagebox.showinfo("提示", "请先添加 QSV 文件")
                return
            self.stop_flag.clear()
            self.running = True
            self.btn_start.configure(state="disabled")
            self.btn_stop.configure(state="normal")
            self.btn_add.configure(state="disabled")
            self.btn_del.configure(state="disabled")
            self.btn_clear.configure(state="disabled")
            self.cur_total_files = len(self.files)
            self.worker = threading.Thread(target=self.run_worker, daemon=True)
            self.worker.start()

        def stop(self):
            self.stop_flag.set()
            self.logline("已请求停止（当前段完成后停止）…")

        # ---------- worker ----------
        def run_worker(self):
            files = list(self.files)
            n = len(files)
            for i, path in enumerate(files):
                if self.stop_flag.is_set():
                    break
                name = os.path.basename(path)
                self.q.put(("log", "[%d/%d] 开始：%s" % (i + 1, n, name)))
                self.q.put(("cur", i, name))
                def cb(phase, d, tot, speed, eta):
                    self.q.put(("prog", phase, d, tot, speed, eta))
                try:
                    out, el = decrypt_to_mp4(path, cb, self.stop_flag)
                    self.q.put(("log", "    完成：%s  (%.1fs)" % (out, el)))
                except Exception as e:
                    self.q.put(("log", "    失败：%s -> %s" % (name, e)))
            self.q.put(("done",))

        # ---------- poll ----------
        def poll(self):
            try:
                while True:
                    msg = self.q.get_nowait()
                    kind = msg[0]
                    if kind == "log":
                        self.logline(msg[1])
                    elif kind == "cur":
                        _, i, name = msg
                        self.cur_index = i
                        self.lbl_cur.configure(text="当前文件：[%d/%d] %s" % (i + 1, self.cur_total_files, name))
                        self.pbar.configure(value=0)
                        self.lbl_stage.configure(text="阶段：分析")
                        self.lbl_prog.configure(text="进度：0.0%   速度：—   剩余：—")
                    elif kind == "prog":
                        _, phase, d, tot, speed, eta = msg
                        pct = d / tot * 100 if tot else 0
                        self.pbar.configure(value=pct)
                        self.lbl_stage.configure(text="阶段：%s" % phase)
                        self.lbl_prog.configure(text="进度：%.1f%%  (%.2f / %.2f GB)   速度：%.1f MB/s   剩余：%02d:%02d" % (
                            pct, d / 1e9, tot / 1e9, speed / 1e6, int(eta) // 60, int(eta) % 60))
                    elif kind == "done":
                        self.running = False
                        self.btn_start.configure(state="normal")
                        self.btn_stop.configure(state="disabled")
                        self.btn_add.configure(state="normal")
                        self.btn_del.configure(state="normal")
                        self.btn_clear.configure(state="normal")
                        self.lbl_stage.configure(text="阶段：全部完成" if not self.stop_flag.is_set() else "阶段：已停止")
                        self.logline("全部完成。")
            except queue.Empty:
                pass
            self.root.after(100, self.poll)

    root = tk.Tk()
    try:
        root.iconbitmap(default="")
    except Exception:
        pass
    App(root)
    root.mainloop()


if __name__ == "__main__":
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    if len(sys.argv) > 1:
        cli_main(sys.argv[1:])
    else:
        gui_main()
