# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the C++ client against a loopback-only libtorrent seed."""
import hashlib
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

import libtorrent as lt

with tempfile.TemporaryDirectory() as root:
    data = b"abc"
    Path(root, "fixture").write_bytes(data)
    info = {b"name": b"fixture", b"piece length": 262144, b"length": len(data),
            b"pieces": hashlib.sha1(data).digest()}
    ti = lt.torrent_info(lt.bencode({b"info": info}))
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port = sock.getsockname()[1]
    session = lt.session(dict(listen_interfaces=f"127.0.0.1:{port}", outgoing_interfaces="127.0.0.1",
                              enable_upnp=False, enable_natpmp=False, enable_dht=False,
                              enable_lsd=False, enable_incoming_utp=False, enable_outgoing_utp=False))
    params = lt.add_torrent_params()
    params.ti = ti
    params.save_path = root
    params.flags &= ~(lt.torrent_flags.auto_managed | lt.torrent_flags.paused)
    handle = session.add_torrent(params)
    for _ in range(200):
        if handle.status().is_seeding and session.listen_port():
            break
        time.sleep(0.05)
    else:
        print(handle.status().state,session.listen_port(),[str(a) for a in session.pop_alerts()][:20],flush=True)
        raise RuntimeError("seed failed to start")
    subprocess.run([sys.argv[1], f"127.0.0.1:{session.listen_port()}",
                    hashlib.sha1(lt.bencode(info)).hexdigest()], timeout=10, check=True)
    print("libtorrent", lt.version, "C++17 OK")
    session.remove_torrent(handle)
