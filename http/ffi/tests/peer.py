# SPDX-License-Identifier: AGPL-3.0-or-later
import socket
import struct
import subprocess
import sys

with socket.socket() as listener, socket.socket(type=socket.SOCK_DGRAM) as tracker, socket.socket() as local:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(5)
    tracker.bind(("127.0.0.1", 0))
    tracker.settimeout(5)
    local.bind(("127.0.0.1", 0))
    local.listen()
    port = local.getsockname()[1]
    proc = subprocess.Popen([sys.argv[1], "127.0.0.1:%d" % listener.getsockname()[1],
                             "127.0.0.1:%d" % tracker.getsockname()[1], str(port)])
    connect, addr = tracker.recvfrom(1024)
    assert connect[:12] == struct.pack(">QI", 0x41727101980, 0)
    tracker.sendto(connect[8:] + bytes([7])*8, addr)
    announce, source = tracker.recvfrom(1024)
    assert source == addr and len(announce) == 98
    assert announce[:8] == bytes([7])*8 and announce[16:36] == bytes([3])*20
    assert announce[56:] == struct.pack(">QQQIIIIH", 0, 3, 0, 2, 0, 42, 32, port)
    tracker.sendto(announce[8:16] + struct.pack(">III4sH", 120, 0, 1, socket.inet_aton("127.0.0.1"),
                                              listener.getsockname()[1]), addr)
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
