"""Task 5 tests that call the Lambda directly (no detector). Run in the VM repo folder, no sudo:
    ~/score-env/bin/python task5_direct.py T5e     # 3 forbidden requests, each must be refused
    ~/score-env/bin/python task5_direct.py T5d     # 3 blocks WITHOUT unblock, 420 s each; probe.py must run on the attacker
Every answer is appended to task5_direct.csv. Nothing is deleted."""
import csv, json, os, socket, struct, sys, time

OUT = "task5_direct.csv"
COLS = "label run t_sent action ip status why rules t_answer clock_offset_s".split()
FORBIDDEN = ["10.20.1.1", "8.8.8.8", "10.20.1.0/24"]   # protected router, outside the lab, a whole network
ATTACKER, WAIT = "10.20.1.50", 420


def clock_offset():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        t0 = time.time()
        s.sendto(b"\x1b" + 47 * b"\0", ("time.google.com", 123))
        data = s.recv(48)
        t1 = time.time()
        sec, frac = struct.unpack("!II", data[40:48])
        return round(sec - 2208988800 + frac / 2 ** 32 - (t0 + t1) / 2, 3)
    except OSError:
        return None


def call(invoke, label, run, action, ip, offset):
    t0 = time.time()
    try:
        r = invoke({"action": action, "ip": ip, "decision_id": f"{label}-{run}", "reason": label})
    except Exception as exc:
        r = {"status": "ERROR", "why": str(exc)[:200]}
    row = {"label": label, "run": run, "t_sent": round(t0, 3), "action": action, "ip": ip, "status": r.get("status"),
           "why": r.get("why", ""), "rules": r.get("rules", r.get("rule", "")), "t_answer": round(time.time(), 3),
           "clock_offset_s": offset}
    new = not os.path.exists(OUT)
    with open(OUT, "a", newline="") as f:
        w = csv.DictWriter(f, COLS)
        if new:
            w.writeheader()
        w.writerow(row)
    print(time.strftime("%H:%M:%S"), label, "run", run, action, ip, "->", row["status"], row["why"], flush=True)
    return row


def main(label, invoke, sleep=time.sleep):
    offset = clock_offset()
    if label == "T5e":
        for run, ip in enumerate(FORBIDDEN, 1):
            call(invoke, label, run, "block", ip, offset)
    elif label == "T5d":
        for run in (1, 2, 3):
            call(invoke, label, run, "block", ATTACKER, offset)
            sleep(WAIT)
            call(invoke, label, run, "unblock", ATTACKER, offset)   # expect nothing_to_remove: already expired
            sleep(20)
    else:
        raise SystemExit("label must be T5e or T5d")
    print("done. appended to", OUT)


if __name__ == "__main__":
    from aws_bridge import make_invoke
    sys.exit(main(sys.argv[1], make_invoke("zt-block", "ap-south-1")))
