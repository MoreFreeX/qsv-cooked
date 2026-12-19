# -*- coding: utf-8 -*-
"""QSV 解密工具 v1.1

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
import re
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

APP_VERSION = "1.2"

CREATE_NO_WINDOW = 0x08000000


class StopRequested(Exception):
    pass


def _hidden_kw():
    """Windows 下让子进程不弹控制台窗口的 kwargs。"""
    kw = {}
    if os.name == "nt":
        kw["creationflags"] = CREATE_NO_WINDOW
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0
        kw["startupinfo"] = si
    return kw


def run_hidden(cmd, timeout=None):
    return subprocess.run(cmd, capture_output=True, timeout=timeout, **_hidden_kw())


def popen_hidden(cmd, **kw):
    return subprocess.Popen(cmd, **_hidden_kw(), **kw)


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
        pos = pos_next
    if version is None:
        raise ValueError("ticket 缺少 version")
    if not kek_data:
        raise ValueError("ticket 缺少 KekData")
    if not ckey_cipher_data:
        raise ValueError("ticket 缺少 CkeyCipherData")
    return version, uid, kek_data, ckey_cipher_data


def ticket_to_key(license_b64):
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


def process_segment(seg, aes_block, on_bytes=None, stop_event=None):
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
        if stop_event is not None and (pos // 188) % 500 == 0 and stop_event.is_set():
            raise StopRequested("已停止")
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
# 依赖定位：ffmpeg
# --------------------------------------------------------------------------
def _config_path():
    base = os.environ.get("APPDATA") or os.path.expanduser("~")
    d = os.path.join(base, "QSVDecryptTool")
    try:
        os.makedirs(d, exist_ok=True)
    except OSError:
        pass
    return os.path.join(d, "config.json")


def load_config():
    try:
        with open(_config_path(), "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_config(cfg):
    try:
        with open(_config_path(), "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def find_ffmpeg():
    cands = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:  # PyInstaller onefile 解包目录（内置版）
        cands.append(os.path.join(meipass, "ffmpeg.exe"))
    if getattr(sys, "frozen", False):
        exedir = os.path.dirname(os.path.abspath(sys.executable))
    else:
        exedir = os.path.dirname(os.path.abspath(__file__))
    cands.append(os.path.join(exedir, "ffmpeg.exe"))
    cands.append(os.path.join(exedir, "bin", "ffmpeg.exe"))
    cfg = load_config()
    p = cfg.get("ffmpeg")
    if p:
        cands.append(p)
    for c in cands:
        if c and os.path.isfile(c):
            return c
    w = shutil.which("ffmpeg")
    if w:
        return w
    for c in (os.path.expanduser(r"~\Tools\ffmpeg\bin\ffmpeg.exe"),
              r"C:\ffmpeg\bin\ffmpeg.exe"):
        if os.path.isfile(c):
            return c
    return None


def probe_duration(ts_path, ffmpeg_path):
    """用 ffmpeg -i 的 stderr 解析 Duration（不依赖 ffprobe）。"""
    try:
        r = run_hidden([ffmpeg_path, "-hide_banner", "-i", ts_path], timeout=120)
        s = (r.stderr or b"").decode("utf-8", "ignore")
        m = re.search(r"Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)", s)
        if m:
            return int(m.group(1)) * 3600 + int(m.group(2)) * 60 + float(m.group(3))
    except Exception:
        pass
    return 0.0


# --------------------------------------------------------------------------
# 任务核心
# --------------------------------------------------------------------------
def decrypt_to_mp4(path, on_progress=None, stop_event=None, overwrite=True, out_dir=None):
    """处理单个 qsv，返回 (输出 mp4 路径, 用时秒)。

    on_progress(phase, done, total, speed, eta) —— 由调用方映射到 UI。
    out_dir: 输出目录；None 表示使用源文件所在目录。
    """
    t0 = time.time()
    info = parse_qsv(path)
    segs = info["segs"]
    total_bytes = sum(s[2] for s in segs)

    qi = info.get("qsv_info") or {}
    has_ticket = bool((qi.get("drmticket") or {}).get("ticketdata"))
    if has_ticket:
        try:
            key = key_from_info(info)
        except Exception as e:
            raise RuntimeError("DRM ticket 解析失败: %s" % e)
    else:
        key = None
    aes = AES.new(key, AES.MODE_ECB) if key else None

    ff = find_ffmpeg()
    if not ff:
        raise RuntimeError("未找到 ffmpeg：请把 ffmpeg.exe 放到程序同目录，或在界面里手动选择 ffmpeg 路径")

    # 输出目录：自定义优先，默认与源文件同目录
    if out_dir:
        folder = os.path.abspath(out_dir)
    else:
        folder = os.path.dirname(os.path.abspath(path))
    try:
        os.makedirs(folder, exist_ok=True)
    except OSError as e:
        raise RuntimeError("无法创建输出目录 %s: %s" % (folder, e))

    # 磁盘空间预检：临时 TS + 输出 MP4，约需 2×源文件大小
    need = int(total_bytes * 2.05) + (64 << 20)
    try:
        free = shutil.disk_usage(folder).free
    except OSError:
        free = None
    if free is not None and free < need:
        raise RuntimeError(
            "磁盘空间不足：需要约 %.2f GB（临时TS+输出MP4），当前可用 %.2f GB" %
            (need / 1e9, free / 1e9))

    name = os.path.splitext(os.path.basename(path))[0]
    out_mp4 = os.path.join(folder, name + ".mp4")
    if not overwrite and os.path.exists(out_mp4):
        k = 1
        while True:
            cand = os.path.join(folder, "%s (%d).mp4" % (name, k))
            if not os.path.exists(cand):
                out_mp4 = cand
                break
            k += 1
    tmp_ts = os.path.join(folder, name + ".decrypt.tmp.ts")

    done = 0
    last_emit = [0.0]

    def emit_phase(phase, d, tot):
        now = time.time()
        el = now - t0
        speed = d / el if el > 0 else 0.0
        eta = (tot - d) / speed if speed > 0 else 0.0
        if on_progress:
            on_progress(phase, d, tot, speed, eta)

    aborted = False
    try:
        with open(path, "rb") as f, open(tmp_ts, "wb") as out:
            for i, (rid, off, sz) in enumerate(segs):
                if stop_event is not None and stop_event.is_set():
                    raise StopRequested("已停止")
                f.seek(off)
                head = bytearray(f.read(min(1024, sz)))
                decrypt_2(head)
                data = bytes(head) + f.read(sz - len(head))
                if aes is not None and i > 0 and b"mdcm|" in data[:200000]:
                    def _cb(processed, _base=done):
                        now = time.time()
                        if now - last_emit[0] < 0.2:
                            return
                        last_emit[0] = now
                        emit_phase("解密", _base + processed, total_bytes)
                    dec = process_segment(data, aes, _cb, stop_event)
                else:
                    dec = data
                out.write(dec)
                done += sz
                emit_phase("解密", done, total_bytes)

        # ---- remux ----
        emit_phase("封装", total_bytes, total_bytes)
        dur = probe_duration(tmp_ts, ff)
        cmd = [ff, "-y", "-hide_banner", "-loglevel", "error",
               "-progress", "pipe:1", "-nostats",
               "-i", tmp_ts, "-map", "0:v:0", "-map", "0:a:0",
               "-c", "copy", "-movflags", "+faststart", out_mp4]
        p = popen_hidden(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True, encoding="utf-8", errors="ignore", bufsize=1)

        lq = queue.Queue()

        def _reader():
            try:
                for line in p.stdout:
                    lq.put(line)
            except Exception:
                pass
            lq.put(None)

        threading.Thread(target=_reader, daemon=True).start()
        remux_t0 = time.time()
        stopped = False
        while True:
            try:
                line = lq.get(timeout=0.2)
            except queue.Empty:
                if stop_event is not None and stop_event.is_set():
                    p.kill()
                    stopped = True
                    break
                continue
            if line is None:
                break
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
        if stopped:
            stopped = True
        try:
            err_tail = (p.stderr.read() or "")[-2000:]
        except Exception:
            err_tail = ""
        p.wait()
        if stopped:
            raise StopRequested("已停止")
        if p.returncode != 0:
            raise RuntimeError("ffmpeg 封装失败: " + (err_tail.strip() or ("exit %s" % p.returncode)))

        try:
            os.remove(tmp_ts)
        except OSError:
            pass
        emit_phase("完成", total_bytes, total_bytes)
        return out_mp4, time.time() - t0
    except BaseException:
        aborted = True
        try:
            if os.path.exists(tmp_ts):
                os.remove(tmp_ts)
        except OSError:
            pass
        raise


# --------------------------------------------------------------------------
# 时间格式化
# --------------------------------------------------------------------------
def fmt_eta(seconds):
    try:
        s = float(seconds)
    except Exception:
        return "—"
    if s < 0:
        s = 0
    s = int(round(s))
    if s < 60:
        return "%d秒" % s
    if s < 3600:
        return "%d分%d秒" % (s // 60, s % 60)
    return "%d小时%d分%d秒" % (s // 3600, (s % 3600) // 60, s % 60)


def fmt_size(n):
    try:
        n = float(n)
    except Exception:
        return "—"
    if n >= 1e9:
        return "%.2f GB" % (n / 1e9)
    if n >= 1e6:
        return "%.1f MB" % (n / 1e6)
    return "%.0f KB" % (n / 1e3)


# --------------------------------------------------------------------------
# CLI 模式（开发/测试用）
# --------------------------------------------------------------------------
def cli_main(args):
    for path in args:
        name = os.path.basename(path)
        print("== 处理:", name, flush=True)
        t0 = time.time()
        cancel = threading.Event()

        def cb(phase, d, tot, speed, eta):
            pct = d / tot * 100 if tot else 0
            print("\r[%s] %5.1f%%  %6.1f/%.1f MB  %.1f MB/s  ETA %s" % (
                phase, pct, d / 1e6, tot / 1e6, speed / 1e6,
                fmt_eta(eta)), end="", flush=True)

        try:
            out, el = decrypt_to_mp4(path, cb, cancel)
            print("\n完成:", out, "用时", fmt_eta(el), flush=True)
        except Exception as e:
            print("\n失败:", e, flush=True)


# --------------------------------------------------------------------------
# GUI
# --------------------------------------------------------------------------
def gui_main():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox

    try:
        from tkinterdnd2 import TkinterDnD, DND_FILES
        _HAS_DND = True
    except Exception:
        _HAS_DND = False

    class App:
        def __init__(self, root):
            self.root = root
            root.title("QSV 解密工具 v%s" % APP_VERSION)
            root.geometry("1020x700")
            root.minsize(860, 600)
            root.protocol("WM_DELETE_WINDOW", self.on_close)

            self.files = []          # path 列表
            self.rows = {}           # path -> tree iid
            self.completed = set()   # 已完成（本次会话）
            self.state = {}          # path -> 状态文本
            self.q = queue.Queue()
            self.worker = None
            self.stop_flag = threading.Event()
            self.running = False
            self.out_dir = None

            style = ttk.Style()
            try:
                style.configure("Treeview", rowheight=22)
            except Exception:
                pass

            # ---------- 顶部工具条 ----------
            top = ttk.Frame(root)
            top.pack(fill="x", padx=10, pady=(8, 4))
            self.btn_add = ttk.Button(top, text="添加 QSV 文件…", command=self.add_files)
            self.btn_add.pack(side="left")
            self.btn_del = ttk.Button(top, text="移除选中", command=self.remove_sel)
            self.btn_del.pack(side="left", padx=6)
            self.btn_clear = ttk.Button(top, text="清空列表", command=self.clear_list)
            self.btn_clear.pack(side="left")
            self.var_ow = tk.BooleanVar(value=False)
            self.chk_ow = ttk.Checkbutton(top, text="覆盖已存在的同名 MP4", variable=self.var_ow)
            self.chk_ow.pack(side="left", padx=12)
            ttk.Label(top, text="（也可以把 qsv 文件直接拖进窗口）").pack(side="left", padx=4)

            # ---------- 依赖状态 ----------
            dep = ttk.Frame(root)
            dep.pack(fill="x", padx=10, pady=(0, 4))
            self.var_dep = tk.StringVar(value="依赖检查：…")
            self.lbl_dep = ttk.Label(dep, textvariable=self.var_dep, font=("Microsoft YaHei UI", 9))
            self.lbl_dep.pack(side="left")
            self.btn_pickff = ttk.Button(dep, text="选择 ffmpeg…", command=self.pick_ffmpeg, width=14)
            self.btn_pickff.pack(side="right")

            # ---------- 输出目录 ----------
            of = ttk.Frame(root)
            of.pack(fill="x", padx=10, pady=(0, 4))
            ttk.Label(of, text="输出目录：").pack(side="left")
            self.var_outdir = tk.StringVar(value="默认：与源文件同目录")
            self.lbl_outdir = ttk.Label(of, textvariable=self.var_outdir, foreground="#555555")
            self.lbl_outdir.pack(side="left", padx=(4, 8))
            self.btn_outdir = ttk.Button(of, text="选择输出目录…", command=self.pick_outdir)
            self.btn_outdir.pack(side="right")
            self.btn_outreset = ttk.Button(of, text="恢复默认", command=self.reset_outdir)
            self.btn_outreset.pack(side="right", padx=4)
            self.custom_outdir = None

            # ---------- 文件列表 ----------
            lf = ttk.Frame(root)
            lf.pack(fill="both", expand=True, padx=10, pady=(0, 4))
            cols = ("idx", "name", "size", "status", "prog")
            self.tree = ttk.Treeview(lf, columns=cols, show="headings",
                                     selectmode="extended", height=8)
            self.tree.heading("idx", text="#")
            self.tree.column("idx", width=40, anchor="center", stretch=False)
            self.tree.heading("name", text="文件名")
            self.tree.column("name", width=610, anchor="w", stretch=False)
            self.tree.heading("size", text="大小")
            self.tree.column("size", width=95, anchor="e", stretch=False)
            self.tree.heading("status", text="状态")
            self.tree.column("status", width=170, anchor="e", stretch=False)
            self.tree.heading("prog", text="进度")
            self.tree.column("prog", width=70, anchor="e", stretch=False)
            sb = ttk.Scrollbar(lf, orient="vertical", command=self.tree.yview)
            xsb = ttk.Scrollbar(lf, orient="horizontal", command=self.tree.xview)
            self.tree.configure(yscrollcommand=sb.set, xscrollcommand=xsb.set)
            xsb.pack(side="bottom", fill="x")
            sb.pack(side="right", fill="y")
            self.tree.pack(side="left", fill="both", expand=True)

            # 所有列固定宽度：列头分隔线禁止拖动
            def _on_tree_click(event):
                try:
                    if self.tree.identify_region(event.x, event.y) == "separator":
                        return "break"
                except Exception:
                    pass
                return None
            self.tree.bind("<Button-1>", _on_tree_click, add="+")

            # ---------- 进度区 ----------
            pf = ttk.Frame(root)
            pf.pack(fill="x", padx=10, pady=(2, 2))
            self.var_cur = tk.StringVar(value="当前文件：—")
            self.var_stage = tk.StringVar(value="阶段：—")
            self.var_prog = tk.StringVar(value="进度：—")
            self.var_speed = tk.StringVar(value="速度：—")
            self.var_eta = tk.StringVar(value="剩余：—")
            ttk.Label(pf, textvariable=self.var_cur).grid(row=0, column=0, columnspan=4, sticky="w")

            f = ("Microsoft YaHei UI", 9)
            ttk.Label(pf, textvariable=self.var_stage, font=f, width=16).grid(row=1, column=0, sticky="w")
            ttk.Label(pf, textvariable=self.var_prog, font=f, width=26).grid(row=1, column=1, sticky="w")
            ttk.Label(pf, textvariable=self.var_speed, font=f, width=18).grid(row=1, column=2, sticky="w")
            ttk.Label(pf, textvariable=self.var_eta, font=f, width=18).grid(row=1, column=3, sticky="w")
            pf.columnconfigure(1, weight=1)

            self.pbar = ttk.Progressbar(root, orient="horizontal", mode="determinate",
                                        maximum=100, length=900)
            self.pbar.pack(fill="x", padx=10, pady=(4, 3))

            self.var_overall = tk.StringVar(value="总进度：—")
            ttk.Label(root, textvariable=self.var_overall, font=f).pack(anchor="w", padx=10)

            # ---------- 日志 ----------
            lf2 = ttk.Frame(root)
            lf2.pack(fill="both", expand=True, padx=10, pady=(4, 4))
            self.log = tk.Text(lf2, height=8, state="disabled", wrap="word",
                               font=("Consolas", 10))
            # 日志区行距：spacing1(行前)/spacing2(折行)/spacing3(行后)，让行高接近文件列表的 22px
            self.log.configure(spacing1=3, spacing2=3, spacing3=3)
            sb2 = ttk.Scrollbar(lf2, orient="vertical", command=self.log.yview)
            self.log.configure(yscrollcommand=sb2.set)
            self.log.pack(side="left", fill="both", expand=True)
            sb2.pack(side="right", fill="y")

            # ---------- 底部按钮 ----------
            bottom = ttk.Frame(root)
            bottom.pack(fill="x", padx=10, pady=(0, 8))
            self.btn_start = ttk.Button(bottom, text="开始解密", command=self.start)
            self.btn_start.pack(side="left")
            self.btn_stop = ttk.Button(bottom, text="停止", command=self.stop, state="disabled")
            self.btn_stop.pack(side="left", padx=6)
            self.btn_open = ttk.Button(bottom, text="打开输出目录", command=self.open_outdir)
            self.btn_open.pack(side="left", padx=6)

            # 拖拽（tkinterdnd2 / tkdnd 原生扩展，避免 ctypes WndProc 在 Tk 主循环里回调崩溃）
            if _HAS_DND:
                for w in (self.tree, root):
                    try:
                        w.drop_target_register(DND_FILES)
                        w.dnd_bind("<<Drop>>", self.on_drop)
                    except Exception:
                        pass

            self.refresh_dep()
            self.root.after(100, self.poll)

        def on_drop(self, event):
            try:
                paths = list(self.root.tk.splitlist(event.data))
            except Exception:
                paths = [str(event.data)]
            self.add_paths(paths)
            return getattr(event, "action", "copy")

        # ---------- 依赖 ----------
        def refresh_dep(self):
            ff = find_ffmpeg()
            self.ffmpeg_path = ff
            if ff:
                meipass = getattr(sys, "_MEIPASS", None)
                bundled = bool(meipass) and os.path.join(meipass, "ffmpeg.exe") == ff
                self.var_dep.set("依赖检查：ffmpeg 已找到（%s）  %s" % ("内置" if bundled else "外部", ff))
                self.lbl_dep.configure(foreground="#2e7d32")
                if not self.running:
                    self.btn_start.configure(state="normal")
            else:
                self.var_dep.set("依赖检查：未找到 ffmpeg —— 请把 ffmpeg.exe 放到程序同目录，或点右侧「选择 ffmpeg…」")
                self.lbl_dep.configure(foreground="#c62828")
                self.btn_start.configure(state="disabled")

        def pick_ffmpeg(self):
            p = filedialog.askopenfilename(title="选择 ffmpeg.exe",
                                           filetypes=[("ffmpeg.exe", "ffmpeg.exe"), ("所有文件", "*.*")])
            if p:
                cfg = load_config()
                cfg["ffmpeg"] = p
                save_config(cfg)
                self.refresh_dep()

        def pick_outdir(self):
            d = filedialog.askdirectory(title="选择输出目录")
            if d:
                self.custom_outdir = os.path.abspath(d)
                self.var_outdir.set(self.custom_outdir)

        def reset_outdir(self):
            self.custom_outdir = None
            self.var_outdir.set("默认：与源文件同目录")

        # ---------- 文件增删 ----------
        def add_files(self):
            paths = filedialog.askopenfilenames(
                title="选择 QSV 文件",
                filetypes=[("QSV 文件", "*.qsv"), ("所有文件", "*.*")])
            self.add_paths(list(paths))

        def add_paths(self, paths):
            added = 0
            for p in paths:
                try:
                    p = os.path.abspath(p)
                except Exception:
                    continue
                if not p.lower().endswith(".qsv"):
                    self.logline("忽略非 qsv 文件：%s" % p)
                    continue
                if p in self.rows:
                    continue
                try:
                    sz = os.path.getsize(p)
                except OSError:
                    self.logline("无法读取文件：%s" % p)
                    continue
                iid = p
                self.files.append(p)
                self.rows[p] = iid
                self.state[p] = "待处理"
                self.tree.insert("", "end", iid=iid, values=(
                    len(self.files), os.path.basename(p), fmt_size(sz), "待处理", "0%"))
                added += 1
            if added:
                self.logline("已添加 %d 个文件" % added)

        def remove_sel(self):
            if self.running:
                return
            for iid in list(self.tree.selection()):
                p = iid
                try:
                    self.tree.delete(iid)
                except Exception:
                    pass
                if p in self.files:
                    self.files.remove(p)
                self.rows.pop(p, None)
                self.completed.discard(p)
                self.state.pop(p, None)
            # 重排序号
            for i, p in enumerate(self.files):
                self.tree.set(self.rows[p], "idx", i + 1)

        def clear_list(self):
            if self.running:
                return
            self.files.clear()
            self.rows.clear()
            self.completed.clear()
            self.state.clear()
            for i in self.tree.get_children():
                self.tree.delete(i)

        # ---------- 日志 ----------
        def logline(self, s):
            self.log.configure(state="normal")
            self.log.insert("end", s + "\n")
            self.log.see("end")
            self.log.configure(state="disabled")

        # ---------- 开始/停止 ----------
        def start(self):
            if self.running:
                return
            if not self.files:
                messagebox.showinfo("提示", "请先添加 QSV 文件（点击「添加」或把 .qsv 拖进窗口）")
                return
            self.refresh_dep()
            if not getattr(self, "ffmpeg_path", None):
                messagebox.showwarning("缺少 ffmpeg", "未找到 ffmpeg，请先放到程序同目录或手动选择。")
                return
            self.stop_flag.clear()
            self.running = True
            self.btn_start.configure(state="disabled")
            self.btn_stop.configure(state="normal")
            self.worker = threading.Thread(target=self.run_worker, daemon=True)
            self.worker.start()

        def stop(self):
            self.stop_flag.set()
            self.logline("已请求停止…")

        def open_outdir(self):
            d = self.out_dir or (os.path.dirname(self.files[0]) if self.files else None)
            if d and os.path.isdir(d):
                try:
                    os.startfile(d)
                except Exception:
                    pass

        def on_close(self):
            self.stop_flag.set()
            self.root.destroy()

        # ---------- worker ----------
        def run_worker(self):
            tasks = [p for p in self.files if p not in self.completed]
            skipped = [p for p in self.files if p in self.completed]
            if skipped:
                self.q.put(("log", "跳过已完成 %d 个：%s" % (
                    len(skipped), ", ".join(os.path.basename(p) for p in skipped))))
            if not tasks:
                self.q.put(("log", "没有需要处理的文件（全部已完成）"))
                self.q.put(("done",))
                return
            sizes = {}
            for p in tasks:
                try:
                    info = parse_qsv(p)
                    sizes[p] = sum(s[2] for s in info["segs"])
                except Exception:
                    sizes[p] = os.path.getsize(p)
            overall_total = sum(sizes.values())
            overall_done_base = 0
            t_overall = time.time()
            done_files = 0
            n = len(tasks)
            out_dir_snapshot = self.custom_outdir

            for i, path in enumerate(tasks):
                if self.stop_flag.is_set():
                    break
                name = os.path.basename(path)
                self.q.put(("log", "[%d/%d] 开始：%s" % (i + 1, n, name)))
                self.q.put(("row", path, "处理中", "0%"))

                def cb(phase, d, tot, sp, eta, _i=i, _path=path, _name=name):
                    od = overall_done_base + d
                    oe = time.time() - t_overall
                    osp = od / oe if oe > 0 else 0
                    oeta = (overall_total - od) / osp if osp > 0 else 0
                    self.q.put(("progress", {
                        "phase": phase, "fname": _name, "fidx": _i + 1, "fnum": n,
                        "done": d, "total": tot, "speed": sp, "eta": eta,
                        "od": od, "ot": overall_total, "oeta": oeta,
                        "done_files": done_files, "path": _path,
                    }))

                try:
                    out, el = decrypt_to_mp4(path, cb, self.stop_flag,
                                             overwrite=self.var_ow.get(), out_dir=out_dir_snapshot)
                    self.completed.add(path)
                    done_files += 1
                    self.q.put(("row", path, "已完成", "100%"))
                    self.q.put(("log", "    完成：%s  (%s)" % (out, fmt_eta(el))))
                    self.out_dir = os.path.dirname(os.path.abspath(out))
                except StopRequested:
                    self.q.put(("row", path, "已停止", ""))
                    self.q.put(("log", "    已停止：%s" % name))
                    break
                except Exception as e:
                    self.q.put(("row", path, "失败", ""))
                    self.q.put(("log", "    失败：%s -> %s" % (name, e)))
                finally:
                    overall_done_base += sizes.get(path, 0)
            self.q.put(("done",))

        # ---------- poll ----------
        def poll(self):
            try:
                while True:
                    msg = self.q.get_nowait()
                    kind = msg[0]
                    if kind == "log":
                        self.logline(msg[1])
                    elif kind == "row":
                        _, path, status, prog = msg
                        iid = self.rows.get(path)
                        if iid:
                            try:
                                self.tree.set(iid, "status", status)
                                if prog != "":
                                    self.tree.set(iid, "prog", prog)
                            except Exception:
                                pass
                    elif kind == "progress":
                        p = msg[1]
                        pct = p["done"] / p["total"] * 100 if p["total"] else 0
                        self.var_cur.set("当前文件：[%d/%d] %s" % (p["fidx"], p["fnum"], p["fname"]))
                        self.var_stage.set("阶段：%s" % p["phase"])
                        self.var_prog.set("进度：%.1f%%  (%.2f / %.2f GB)" % (
                            pct, p["done"] / 1e9, p["total"] / 1e9))
                        self.var_speed.set("速度：%.1f MB/s" % (p["speed"] / 1e6))
                        self.var_eta.set("剩余：%s" % fmt_eta(p["eta"]))
                        self.pbar.configure(value=pct)
                        ot = p["ot"] or 1
                        self.var_overall.set("总进度：已完成 %d/%d 个 · %.1f%% (%.2f / %.2f GB) · 总剩余 %s" % (
                            p["done_files"], p["fnum"], p["od"] / ot * 100,
                            p["od"] / 1e9, ot / 1e9, fmt_eta(p["oeta"])))
                        iid = self.rows.get(p["path"])
                        if iid:
                            try:
                                self.tree.set(iid, "prog", "%.0f%%" % pct)
                                self.tree.set(iid, "status", p["phase"] + "中")
                            except Exception:
                                pass
                    elif kind == "done":
                        self.running = False
                        self.btn_stop.configure(state="disabled")
                        self.refresh_dep()
                        self.var_stage.set("阶段：全部完成" if not self.stop_flag.is_set() else "阶段：已停止")
                        self.logline("全部结束。")
            except queue.Empty:
                pass
            self.root.after(100, self.poll)

    if _HAS_DND:
        root = TkinterDnD.Tk()
    else:
        root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    _logp = os.environ.get("QSV_CLI_LOG")
    if _logp:
        try:
            sys.stdout = open(_logp, "w", encoding="utf-8")
            sys.stderr = sys.stdout
        except Exception:
            pass
    if len(sys.argv) > 1:
        cli_main(sys.argv[1:])
    else:
        gui_main()
