# SPDX-License-Identifier: AGPL-3.0-or-later
import socket
import struct
import subprocess
import sys

with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(5)
    proc = subprocess.Popen([sys.argv[1], "127.0.0.1:%d" % listener.getsockname()[1]])
    with listener.accept()[0] as peer:
        peer.settimeout(5)
        stream = peer.makefile("rb")
        hello = stream.read(68)
        assert hello[28:48] == bytes([3])*20
        peer.sendall(hello[:48]+bytes([8])*20+struct.pack(">IB", 1, 1))
        assert stream.read(5) == struct.pack(">IB", 1, 2)
        assert stream.read(17) == struct.pack(">IBIII", 13, 6, 0, 0, 3)
        peer.sendall(struct.pack(">IBII", 12, 7, 0, 0)+b"abc")
    assert proc.wait(timeout=5) == 0
