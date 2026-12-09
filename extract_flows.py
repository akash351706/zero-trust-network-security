"""Turn the testbed captures into labelled flows with CICIDS2017-style feature names.
Run inside the Ubuntu VM:   python3 extract_flows.py
Reads sessions/*/server.pcap + session.json, writes data_testbed/flows.csv
Label rule: a flow started by an attacker IP inside its attack window gets the attack class, everything else is Benign."""
import json, socket, sys
from pathlib import Path
import dpkt, numpy as np, pandas as pd

IDLE, MAX_LEN, ACTIVE_GAP = 30.0, 120.0, 5.0        # seconds (flow idle timeout, max flow length, active/idle split)
CLASS = {"synflood": "DoS", "httpflood": "DoS", "slowloris": "DoS", "ddos": "DDoS", "portscan": "PortScan", "benign": "Benign"}

def stats(x):                                         # mean, std, max, min with 0 for empty
    x = np.asarray(x, dtype=float)
    return (x.mean(), x.std(ddof=1) if len(x) > 1 else 0.0, x.max(), x.min()) if len(x) else (0.0, 0.0, 0.0, 0.0)

def iat(t):
    d = np.diff(np.asarray(t)) * 1e6                  # microseconds, like CICFlowMeter
    return d

def finish(f):
    t = np.array([p[0] for p in f["pk"]]); ln = np.array([p[1] for p in f["pk"]], dtype=float)
    fw = np.array([p[2] for p in f["pk"]], dtype=bool); fl = np.array([p[3] for p in f["pk"]])
    hd = np.array([p[4] for p in f["pk"]], dtype=float)
    dur = (t[-1] - t[0]) * 1e6
    F, B = ln[fw], ln[~fw]
    fm, fs, fx, fn = stats(F); bm, bs, bx, bn = stats(B)
    pm, ps, px, pn = stats(ln)
    fi, bi, ai = iat(t[fw]), iat(t[~fw]), iat(t)
    am, as_, ax, an = stats(ai); fim, fis, fix_, fin = stats(fi); bim, bis, bix, bin_ = stats(bi)
    gaps = np.diff(t); idle = gaps[gaps > ACTIVE_GAP] * 1e6
    cuts = np.flatnonzero(gaps > ACTIVE_GAP); segs = np.split(t, cuts + 1); active = np.array([(s[-1] - s[0]) * 1e6 for s in segs])
    acm, acs, acx, acn = stats(active); im, is_, ix, in_ = stats(idle)
    flag = lambda bit, mask=None: int(((fl & bit) > 0)[mask if mask is not None else slice(None)].sum())
    nf, nb = int(fw.sum()), int((~fw).sum())
    secs = max(dur / 1e6, 1e-6)
    return {
        "Destination Port": f["dport"], "Protocol": f["proto"], "Flow Duration": dur, "Total Fwd Packets": nf, "Total Backward Packets": nb,
        "Total Length of Fwd Packets": F.sum(), "Total Length of Bwd Packets": B.sum(),
        "Fwd Packet Length Max": fx, "Fwd Packet Length Min": fn, "Fwd Packet Length Mean": fm, "Fwd Packet Length Std": fs,
        "Bwd Packet Length Max": bx, "Bwd Packet Length Min": bn, "Bwd Packet Length Mean": bm, "Bwd Packet Length Std": bs,
        "Flow Bytes/s": ln.sum() / secs, "Flow Packets/s": len(t) / secs,
        "Flow IAT Mean": am, "Flow IAT Std": as_, "Flow IAT Max": ax, "Flow IAT Min": an,
        "Fwd IAT Total": fi.sum(), "Fwd IAT Mean": fim, "Fwd IAT Std": fis, "Fwd IAT Max": fix_, "Fwd IAT Min": fin,
        "Bwd IAT Total": bi.sum(), "Bwd IAT Mean": bim, "Bwd IAT Std": bis, "Bwd IAT Max": bix, "Bwd IAT Min": bin_,
        "Fwd PSH Flags": flag(8, fw), "Bwd PSH Flags": flag(8, ~fw), "Fwd URG Flags": flag(32, fw), "Bwd URG Flags": flag(32, ~fw),
        "Fwd Header Length": hd[fw].sum(), "Bwd Header Length": hd[~fw].sum(),
        "Fwd Packets/s": nf / secs, "Bwd Packets/s": nb / secs,
        "Min Packet Length": pn, "Max Packet Length": px, "Packet Length Mean": pm, "Packet Length Std": ps,
        "Packet Length Variance": ps ** 2,
        "FIN Flag Count": flag(1), "SYN Flag Count": flag(2), "RST Flag Count": flag(4), "PSH Flag Count": flag(8),
        "ACK Flag Count": flag(16), "URG Flag Count": flag(32), "CWE Flag Count": flag(128), "ECE Flag Count": flag(64),
        "Down/Up Ratio": nb // nf if nf else 0, "Average Packet Size": pm, "Avg Fwd Segment Size": fm, "Avg Bwd Segment Size": bm,
        "Fwd Header Length.1": hd[fw].sum(),
        "Fwd Avg Bytes/Bulk": 0, "Fwd Avg Packets/Bulk": 0, "Fwd Avg Bulk Rate": 0,
        "Bwd Avg Bytes/Bulk": 0, "Bwd Avg Packets/Bulk": 0, "Bwd Avg Bulk Rate": 0,
        "Subflow Fwd Packets": nf, "Subflow Fwd Bytes": F.sum(), "Subflow Bwd Packets": nb, "Subflow Bwd Bytes": B.sum(),
        "Init_Win_bytes_forward": f["win_f"], "Init_Win_bytes_backward": f["win_b"],
        "act_data_pkt_fwd": int((F > 0).sum()), "min_seg_size_forward": f["minseg"],
        "Active Mean": acm, "Active Std": acs, "Active Max": acx, "Active Min": acn,
        "Idle Mean": im, "Idle Std": is_, "Idle Max": ix, "Idle Min": in_,
        "SrcIP": f["src"], "DstIP": f["dst"], "SrcPort": f["sport"], "Time": f["t0"],
    }

def flows_from_pcap(path):
    open_flows, done = {}, []
    with open(path, "rb") as fh:
        for ts, buf in dpkt.pcap.Reader(fh):
            try:
                ip = dpkt.ethernet.Ethernet(buf).data
                if not isinstance(ip, dpkt.ip.IP): continue
                l4 = ip.data
                src, dst = socket.inet_ntoa(ip.src), socket.inet_ntoa(ip.dst)
                if isinstance(l4, dpkt.tcp.TCP):
                    sp, dp, proto, hl, fl, win = l4.sport, l4.dport, 6, l4.off * 4, l4.flags, l4.win
                    pay = max(ip.len - ip.hl * 4 - hl, 0)
                elif isinstance(l4, dpkt.udp.UDP):
                    sp, dp, proto, hl, fl, win = l4.sport, l4.dport, 17, 8, 0, 0
                    pay = max(l4.ulen - 8, 0)
                else:
                    continue
            except Exception:
                continue
            key = (proto,) + tuple(sorted([(src, sp), (dst, dp)]))
            f = open_flows.get(key)
            if f and (ts - f["last"] > IDLE or ts - f["t0"] > MAX_LEN or f["closed"]):
                done.append(finish(f)); f = None
            if f is None:
                f = open_flows[key] = {"pk": [], "src": src, "dst": dst, "sport": sp, "dport": dp, "t0": ts, "last": ts,
                                       "proto": proto, "win_f": win if proto == 6 else 0, "win_b": 0, "minseg": hl, "closed": False, "fin": 0}
            fwd = src == f["src"] and sp == f["sport"]
            f["pk"].append((ts, pay, fwd, fl, hl)); f["last"] = ts
            if not fwd and f["win_b"] == 0 and proto == 6: f["win_b"] = win
            if proto == 6:
                f["fin"] += bool(fl & 1)
                if fl & 4 or f["fin"] >= 2: f["closed"] = True
    done += [finish(f) for f in open_flows.values()]
    return done

def main():
    rows = []
    for d in sorted(Path("sessions").glob("*/session.json")):
        meta = json.loads(d.read_text()); pcap = d.parent / "server.pcap"
        fl = pd.DataFrame(flows_from_pcap(pcap))
        if fl.empty: continue
        fl = fl[fl["DstIP"] == meta["server_ip"]] if "DstIP" in fl else fl      # keep flows started toward the server
        fl["Label"] = "Benign"; fl["Orig"] = "benign"
        for ip, (a, b) in meta["attack_windows"].items():
            m = (fl["SrcIP"] == ip) & (fl["Time"] >= a - 1) & (fl["Time"] <= b + 1)
            fl.loc[m, "Label"] = CLASS[meta["scenario"]]; fl.loc[m, "Orig"] = meta["scenario"]
        fl["Session"] = d.parent.name
        rows.append(fl)
        print(f"{d.parent.name}: {len(fl):>7,} flows  {fl['Label'].value_counts().to_dict()}", flush=True)
    out = pd.concat(rows, ignore_index=True)
    Path("data_testbed").mkdir(exist_ok=True)
    out.to_csv("data_testbed/flows.csv", index=False)
    print("\nTotal flows:", len(out)); print(out.groupby(["Label", "Orig"]).size().to_string())

if __name__ == "__main__":
    main()