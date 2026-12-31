"""Capture like `tcpdump -U -s 128 -w FILE`, but hand packets over every BLOCK_MS instead of about once a second.
tcpdump asks the kernel to release packets after up to 1 s; here the same libpcap library is asked for BLOCK_MS.
    sudo python3 ztcap.py IFACE FILE [BLOCK_MS]        stop with SIGTERM; prints packet and drop counts"""
import ctypes, ctypes.util, select, signal, sys


class Stat(ctypes.Structure):
    _fields_ = [("recv", ctypes.c_uint), ("drop", ctypes.c_uint), ("ifdrop", ctypes.c_uint)]


def main():
    iface, path = sys.argv[1], sys.argv[2]
    block_ms = int(sys.argv[3]) if len(sys.argv) > 3 else 100
    lib = ctypes.CDLL(ctypes.util.find_library("pcap") or "libpcap.so.0.8")
    V, C, I = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int
    for name, res, args in (("pcap_create", V, [C, C]), ("pcap_set_snaplen", I, [V, I]), ("pcap_set_promisc", I, [V, I]),
                            ("pcap_set_timeout", I, [V, I]), ("pcap_activate", I, [V]), ("pcap_dump_open", V, [V, C]),
                            ("pcap_dispatch", I, [V, I, V, V]), ("pcap_dump_flush", I, [V]), ("pcap_stats", I, [V, V]),
                            ("pcap_geterr", C, [V]), ("pcap_setnonblock", I, [V, I, C]), ("pcap_get_selectable_fd", I, [V])):
        f = getattr(lib, name)
        f.restype, f.argtypes = res, args
    stop = []
    signal.signal(signal.SIGTERM, lambda *a: stop.append(1))
    signal.signal(signal.SIGINT, lambda *a: stop.append(1))
    err = ctypes.create_string_buffer(256)
    p = lib.pcap_create(iface.encode(), err)
    if not p:
        sys.exit("pcap_create: " + err.value.decode())
    lib.pcap_set_snaplen(p, 128)
    lib.pcap_set_promisc(p, 1)
    lib.pcap_set_timeout(p, block_ms)
    if lib.pcap_activate(p) < 0:
        sys.exit("pcap_activate: " + lib.pcap_geterr(p).decode())
    out = lib.pcap_dump_open(p, path.encode())
    if not out:
        sys.exit("pcap_dump_open: " + lib.pcap_geterr(p).decode())
    lib.pcap_dump_flush(out)
    # A blocking pcap_dispatch does not come back while the link is silent, so SIGTERM was never seen.
    # Wait in Python instead (signals are handled there) and let libpcap only collect what is ready.
    if lib.pcap_setnonblock(p, 1, err) < 0:
        sys.exit("pcap_setnonblock: " + err.value.decode())
    fd = lib.pcap_get_selectable_fd(p)
    handler = ctypes.cast(lib.pcap_dump, V)          # libpcap writes the packets itself; no Python per packet
    while not stop:
        select.select([fd], [], [], block_ms / 1000)
        if lib.pcap_dispatch(p, -1, handler, out) < 0:
            sys.exit("pcap_dispatch: " + lib.pcap_geterr(p).decode())
        lib.pcap_dump_flush(out)
    s = Stat()
    lib.pcap_stats(p, ctypes.byref(s))
    lib.pcap_dump_flush(out)
    sys.stderr.write(f"{iface}: received {s.recv}  dropped {s.drop}\n")     # one write, lines do not mix
    sys.stderr.flush()


if __name__ == "__main__":
    main()
