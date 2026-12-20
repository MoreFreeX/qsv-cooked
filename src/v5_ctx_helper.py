# -*- coding: utf-8 -*-
"""v5 ticket 的密钥上下文抓取辅助工具。

用法:
    python v5_ctx_helper.py <qsv文件路径>

先在爱奇艺客户端里点开播放这个 qsv（QyPlayer.exe 在跑），再执行本脚本。
脚本会 attach 到 QyPlayer，在它初始化 v5 解密器时抓下 176 字节 key schedule，
存到 %APPDATA%\\QSVDecryptTool\\v5ctx\\<ticket md5>.bin。
之后 qsv-cooked 工具就能解这个 v5 文件了（同一个 ticket 抓一次即可）。
"""
import base64
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import qsv_tool  # noqa: E402


JS = r'''
var m = Process.findModuleByName('mctoplayer.dll');
if (!m) { send('NOMOD'); } else {
  var base = m.base;
  Interceptor.attach(base.add(0x141b0), {
    onEnter: function (args) {
      this.ok = (args[2].toInt32() === 10 && args[3].toInt32() === 4);
      this.out = args[1];
    },
    onLeave: function () {
      if (!this.ok) return;
      try {
        var b = new Uint8Array(this.out.readByteArray(176));
        var s = '';
        for (var i = 0; i < b.length; i++) s += ('0' + b[i].toString(16)).slice(-2);
        send('CTX ' + s);
        this.ok = false;
      } catch (e) { send('ERR ' + e); }
    }
  });
  send('HOOKED');
}
'''


def ticket_b64_of(info):
    qi = info.get("qsv_info") or {}
    drm = qi.get("drmticket") or {}
    td = (drm.get("ticketdata") or "").strip()
    inner = base64.b64decode(td)
    try:
        return inner.decode("ascii").strip()
    except UnicodeDecodeError:
        return td


def main():
    if len(sys.argv) < 2:
        print("用法: python v5_ctx_helper.py <qsv文件路径>")
        return 1
    qsv = sys.argv[1]
    info = qsv_tool.parse_qsv(qsv)
    b64 = ticket_b64_of(info)
    version = qsv_tool.parse_ticket(b64)[0]
    print("ticket version:", version)
    if version != 5:
        print("这个文件的 ticket 不是 v5，不需要抓 ctx。")
        return 0
    outpath = qsv_tool._v5_ctx_path(b64)
    print("目标 ctx 文件:", outpath)

    try:
        import frida
    except ImportError:
        print("缺少 frida 模块：pip install frida")
        return 2

    dev = frida.get_local_device()
    deadline = time.time() + 180
    attached_pid = None
    session = None
    got = [None]

    while time.time() < deadline and got[0] is None:
        pid = None
        for p in dev.enumerate_processes():
            if p.name == "QyPlayer.exe":
                pid = p.pid
        if pid is None:
            if attached_pid is None:
                print("等待 QyPlayer.exe … 请先在客户端里点播放这个文件")
            time.sleep(1)
            continue
        if pid != attached_pid:
            try:
                session = dev.attach(pid)
                script = session.create_script(JS)

                def on_message(m, d):
                    p = m.get("payload")
                    if isinstance(p, str) and p.startswith("CTX "):
                        got[0] = p[4:].strip()
                    elif p not in ("HOOKED",):
                        print(m)

                script.on("message", on_message)
                script.load()
                attached_pid = pid
                print("已挂到 QyPlayer pid=%d，等待它初始化 v5 解密器（若已在播放，可能需重播一次）…" % pid)
            except Exception as e:
                print("attach 失败:", e)
        time.sleep(1)

    if got[0] is None:
        print("没抓到 ctx（超时）。请在客户端里重新点一次播放这个文件后再运行本脚本。")
        return 3
    ctx = bytes.fromhex(got[0])
    if len(ctx) != 176:
        print("ctx 长度异常:", len(ctx))
        return 4
    os.makedirs(os.path.dirname(outpath), exist_ok=True)
    with open(outpath, "wb") as f:
        f.write(ctx)
    print("已保存 ctx:", outpath)
    print(ctx.hex())
    return 0


if __name__ == "__main__":
    sys.exit(main())
