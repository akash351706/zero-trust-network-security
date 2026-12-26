"""Task 5: AWS side of the block decision. Lambda handler that adds/removes NACL deny entries.
Events: {"action": "block"|"unblock", "ip": "a.b.c.d", "decision_id": "...", "reason": "..."}  or {"action": "cleanup"}
Environment: NACL_ID, BUCKET, ALLOWED_CIDR, PROTECTED (comma list), TTL_S=300, FAULT=""|"fail"|"delay", DELAY_S=8
Rules 1..10 (inbound) belong to this function only. Other rules are never changed. See fail_safe_rules.md."""
import ipaddress
import json
import os
import time

RULE_MIN, RULE_MAX = 1, 10
EC2 = None
S3 = None


def clients():
    global EC2, S3
    if EC2 is None or S3 is None:
        import boto3
        EC2, S3 = boto3.client("ec2"), boto3.client("s3")
    return EC2, S3


def our_entries():
    ec2, _ = clients()
    acl = ec2.describe_network_acls(NetworkAclIds=[os.environ["NACL_ID"]])["NetworkAcls"][0]
    return [e for e in acl["Entries"]
            if not e["Egress"] and e["RuleAction"] == "deny" and RULE_MIN <= e["RuleNumber"] <= RULE_MAX]


def check_ip(ip):
    """Return (normalised ip, None) or (None, reason). Only single lab addresses may be blocked."""
    try:
        addr = ipaddress.IPv4Address(str(ip))
    except ValueError:
        return None, "not an IPv4 address"
    if addr not in ipaddress.ip_network(os.environ["ALLOWED_CIDR"]):
        return None, "outside the lab range"
    protected = {p.strip() for p in os.environ.get("PROTECTED", "").split(",") if p.strip()}
    if str(addr) in protected:
        return None, "protected address"
    return str(addr), None


def state_key(ip):
    return f"state/{ip}.json"


def delete_rules(ip):
    ec2, _ = clients()
    removed = []
    for e in our_entries():
        if e.get("CidrBlock") == ip + "/32":
            ec2.delete_network_acl_entry(NetworkAclId=os.environ["NACL_ID"], RuleNumber=e["RuleNumber"], Egress=False)
            removed.append(e["RuleNumber"])
    return removed


def block(ip, now):
    ec2, s3 = clients()
    fault = os.environ.get("FAULT", "")
    if fault == "fail":
        raise RuntimeError("injected AWS failure (FAULT=fail)")
    if fault == "delay":
        time.sleep(float(os.environ.get("DELAY_S", "8")))
    expires = now + float(os.environ.get("TTL_S", "300"))
    # expiry is stored BEFORE the rule exists, so a rule can never be left without an end time
    s3.put_object(Bucket=os.environ["BUCKET"], Key=state_key(ip), Body=json.dumps({"ip": ip, "expires": expires}).encode())
    for e in our_entries():
        if e.get("CidrBlock") == ip + "/32":
            return {"status": "already_blocked", "rule": e["RuleNumber"], "expires": expires}
    used = {e["RuleNumber"] for e in our_entries()}
    for number in range(RULE_MIN, RULE_MAX + 1):
        if number in used:
            continue
        try:
            ec2.create_network_acl_entry(NetworkAclId=os.environ["NACL_ID"], RuleNumber=number, Protocol="-1",
                                         RuleAction="deny", Egress=False, CidrBlock=ip + "/32")
            return {"status": "blocked", "rule": number, "expires": expires}
        except Exception as exc:                      # another call took this number: try the next
            if "NetworkAclEntryAlreadyExists" not in str(exc):
                raise
    s3.delete_object(Bucket=os.environ["BUCKET"], Key=state_key(ip))
    return {"status": "refused_limit", "limit": RULE_MAX}


def unblock(ip):
    _, s3 = clients()
    removed = delete_rules(ip)
    s3.delete_object(Bucket=os.environ["BUCKET"], Key=state_key(ip))
    return {"status": "unblocked" if removed else "nothing_to_remove", "rules": removed}


def cleanup(now):
    """Remove expired blocks, and any rule in our range that has no expiry record."""
    ec2, s3 = clients()
    entries = our_entries()          # read rules BEFORE the records: a block made meanwhile is then never seen as orphan
    live, expired = set(), []
    listing = s3.list_objects_v2(Bucket=os.environ["BUCKET"], Prefix="state/")
    for obj in listing.get("Contents", []):
        rec = json.loads(s3.get_object(Bucket=os.environ["BUCKET"], Key=obj["Key"])["Body"].read())
        if rec["expires"] <= now:
            expired.append(rec["ip"])
        else:
            live.add(rec["ip"] + "/32")
    for ip in expired:
        unblock(ip)
    orphans = []
    gone = {ip + "/32" for ip in expired}
    for e in entries:
        if e.get("CidrBlock") not in live and e.get("CidrBlock") not in gone:
            ec2.delete_network_acl_entry(NetworkAclId=os.environ["NACL_ID"], RuleNumber=e["RuleNumber"], Egress=False)
            orphans.append(e["RuleNumber"])
    return {"status": "cleaned", "expired": expired, "orphan_rules": orphans}


def audit(record):
    _, s3 = clients()
    t = record["t_lambda"]
    key = "audit/%s/%d-%s-%s.json" % (time.strftime("%Y/%m/%d", time.gmtime(t)), int(t * 1000),
                                      record.get("action"), record.get("ip", "none"))
    try:
        s3.put_object(Bucket=os.environ["BUCKET"], Key=key, Body=json.dumps(record).encode())
        return True
    except Exception as exc:                          # a failed audit write must not undo a block
        print("AUDIT WRITE FAILED", exc, json.dumps(record))
        return False


def handler(event, context=None):
    now = time.time()
    action = event.get("action")
    record = {"t_lambda": now, "action": action, "decision_id": event.get("decision_id"), "reason": event.get("reason")}
    if action == "cleanup":
        result = cleanup(now)
        if not result["expired"] and not result["orphan_rules"]:
            return result                             # nothing changed: no audit object
    elif action in ("block", "unblock"):
        ip, why = check_ip(event.get("ip"))
        if ip is None:
            record["ip"] = "refused"
            result = {"status": "refused", "why": why, "asked": str(event.get("ip"))[:64]}
        else:
            record["ip"] = ip
            result = block(ip, now) if action == "block" else unblock(ip)
    else:
        return {"status": "refused", "why": "unknown action"}
    record.update(result)
    record["t_done"] = time.time()
    result["audit_ok"] = audit(record)
    return result
