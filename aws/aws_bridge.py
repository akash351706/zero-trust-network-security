"""Task 5: forwards BLOCK / UNBLOCK decisions from the engine's command file to the Lambda.
The SDN controller reads the same file on its own, so the SDN block never waits for AWS.
Run in the VM:  ~/score-env/bin/python aws_bridge.py --function zt-block --region REGION --map 10.0.0.3=AWS_PRIVATE_IP"""
import argparse, csv, json, os, queue, threading, time

CMD_FILE = "/tmp/zt_cmds.txt"
LOG = "aws_bridge_log.csv"
BACKOFF = (1, 2)            # waits before attempt 2 and 3


def parse(line, mapping):
    parts = line.split()
    if len(parts) < 2 or parts[0] not in ("BLOCK", "UNBLOCK") or parts[1] not in mapping:
        return None
    return parts[0].lower(), parts[1], mapping[parts[1]], " ".join(parts[2:])


def deliver(invoke, action, lab_ip, aws_ip, reason, t_seen, log=LOG, sleep=time.sleep):
    """Try up to 3 times. Every attempt is logged. Returns True if the Lambda answered without error."""
    payload = {"action": action, "ip": aws_ip, "decision_id": f"{int(t_seen * 1000)}-{lab_ip}", "reason": reason}
    for attempt in (1, 2, 3):
        t0 = time.time()
        try:
            status, error = invoke(payload).get("status", "?"), ""
        except Exception as exc:
            status, error = "", str(exc).replace("\n", " ")[:200]
        new = not os.path.exists(log)
        with open(log, "a", newline="") as f:
            w = csv.writer(f)
            if new:
                w.writerow("t_seen action lab_ip aws_ip attempt status call_s t_end error".split())
            t1 = time.time()
            w.writerow([f"{t_seen:.3f}", action, lab_ip, aws_ip, attempt, status, f"{t1 - t0:.3f}", f"{t1:.3f}", error])
        print(time.strftime("%H:%M:%S"), action, aws_ip, "attempt", attempt, status or ("FAILED: " + error), flush=True)
        if not error:
            return True
        if attempt < 3:
            sleep(BACKOFF[attempt - 1])
    return False


def make_invoke(function, region):
    import boto3
    from botocore.config import Config
    client = boto3.client("lambda", region_name=region,
                          config=Config(connect_timeout=3, read_timeout=15, retries={"total_max_attempts": 1}))

    def invoke(payload):
        r = client.invoke(FunctionName=function, Payload=json.dumps(payload).encode())
        body = json.loads(r["Payload"].read() or b"{}")
        if r.get("FunctionError"):
            raise RuntimeError("Lambda error: " + str(body.get("errorMessage", body)))
        return body

    return invoke


def follow(path):
    """Yield lines written after start-up (old decisions are not replayed)."""
    open(path, "a").close()
    with open(path) as f:
        f.seek(0, os.SEEK_END)
        buf = ""
        while True:
            chunk = f.readline()
            if not chunk:
                time.sleep(0.05)
                continue
            buf += chunk
            if buf.endswith("\n"):
                yield buf.strip()
                buf = ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--function", required=True)
    ap.add_argument("--region", required=True)
    ap.add_argument("--map", action="append", required=True, help="LAB_IP=AWS_IP")
    a = ap.parse_args()
    mapping = dict(m.split("=", 1) for m in a.map)
    invoke = make_invoke(a.function, a.region)
    q = queue.Queue()                        # one worker keeps block/unblock in order

    def worker():
        while True:
            deliver(invoke, *q.get())

    threading.Thread(target=worker, daemon=True).start()
    print("aws bridge running:", mapping, "Ctrl+C to stop.", flush=True)
    for line in follow(CMD_FILE):
        hit = parse(line, mapping)
        if hit:
            q.put((*hit, time.time()))


if __name__ == "__main__":
    main()
