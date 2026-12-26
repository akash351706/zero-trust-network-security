"""Runs on the attacker EC2 instance: asks the victim's web server for a page 5 times a second and logs the result.
Low rate, own lab machines only.   python3 probe.py VICTIM_PRIVATE_IP [seconds=300]"""
import sys, time, urllib.request

url = f"http://{sys.argv[1]}/"
end = time.time() + float(sys.argv[2] if len(sys.argv) > 2 else 300)
with open("probe_log.csv", "a") as f:
    while time.time() < end:
        t = time.time()
        try:
            urllib.request.urlopen(url, timeout=1).read(100)
            ok = 1
        except Exception:
            ok = 0
        f.write(f"{t:.3f},{ok}\n")
        f.flush()
        print(f"{t:.3f} {'OK' if ok else 'BLOCKED/FAILED'}")
        time.sleep(max(0.0, 0.2 - (time.time() - t)))
