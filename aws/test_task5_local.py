"""Local tests with FAKE AWS objects. They check the program logic only, NOT real AWS.
python test_task5_local.py"""
import io, json, os, tempfile, time
import zt_block_lambda as L
import aws_bridge as B


class FakeEC2:
    def __init__(self):
        self.entries = [{"RuleNumber": 100, "Egress": False, "RuleAction": "allow", "CidrBlock": "0.0.0.0/0"}]
        self.collide = 0

    def describe_network_acls(self, NetworkAclIds):
        return {"NetworkAcls": [{"Entries": [dict(e) for e in self.entries]}]}

    def create_network_acl_entry(self, RuleNumber, RuleAction, Egress, CidrBlock, **kw):
        if self.collide or any(e["RuleNumber"] == RuleNumber and e["Egress"] == Egress for e in self.entries):
            self.collide = max(0, self.collide - 1)
            raise RuntimeError("NetworkAclEntryAlreadyExists")
        self.entries.append({"RuleNumber": RuleNumber, "Egress": Egress, "RuleAction": RuleAction, "CidrBlock": CidrBlock})

    def delete_network_acl_entry(self, RuleNumber, Egress, **kw):
        assert RuleNumber <= 10, "tried to delete a rule outside our range"
        self.entries = [e for e in self.entries if not (e["RuleNumber"] == RuleNumber and e["Egress"] == Egress)]


class FakeS3:
    def __init__(self):
        self.o, self.fail_audit = {}, False

    def put_object(self, Bucket, Key, Body):
        if self.fail_audit and Key.startswith("audit/"):
            raise RuntimeError("no access")
        self.o[Key] = Body

    def get_object(self, Bucket, Key):
        return {"Body": io.BytesIO(self.o[Key])}

    def delete_object(self, Bucket, Key):
        self.o.pop(Key, None)

    def list_objects_v2(self, Bucket, Prefix):
        return {"Contents": [{"Key": k} for k in list(self.o) if k.startswith(Prefix)]}


def fresh(**env):
    os.environ.update(NACL_ID="acl-test", BUCKET="b", ALLOWED_CIDR="10.20.1.0/24", PROTECTED="10.20.1.1,10.20.1.10",
                      TTL_S="300", FAULT="", DELAY_S="0")
    os.environ.update(env)
    L.EC2, L.S3 = FakeEC2(), FakeS3()


def denies():
    return sorted(e["CidrBlock"] for e in L.EC2.entries if e["RuleAction"] == "deny")


def ev(action, ip=None):
    return L.handler({"action": action, "ip": ip, "decision_id": "t"})


passed = []
def check(name, cond):
    assert cond, name
    passed.append(name)


fresh()
check("block adds one deny", ev("block", "10.20.1.50")["status"] == "blocked" and denies() == ["10.20.1.50/32"])
check("second block adds nothing", ev("block", "10.20.1.50")["status"] == "already_blocked" and len(denies()) == 1)
check("audit written", any(k.startswith("audit/") for k in L.S3.o))
check("unblock removes it", ev("unblock", "10.20.1.50")["status"] == "unblocked" and denies() == [])
for bad in ("10.20.1.1", "10.20.1.10", "8.8.8.8", "0.0.0.0", "10.20.1.0/24", "x; rm", None):
    check(f"refused {bad}", ev("block", bad)["status"] == "refused" and denies() == [])

fresh()
st = [ev("block", f"10.20.1.{i}")["status"] for i in range(50, 61)]
check("limit of 10 blocks", st == ["blocked"] * 10 + ["refused_limit"] and len(denies()) == 10)

fresh(TTL_S="-1")
ev("block", "10.20.1.50")
check("expired block removed", ev("cleanup")["expired"] == ["10.20.1.50"] and denies() == [])

fresh()
L.EC2.create_network_acl_entry(RuleNumber=3, RuleAction="deny", Egress=False, CidrBlock="10.20.1.99/32")
ev("block", "10.20.1.50")
r = ev("cleanup")
check("orphan rule removed, live kept", r["orphan_rules"] == [3] and denies() == ["10.20.1.50/32"])
check("allow rule 100 untouched", any(e["RuleNumber"] == 100 for e in L.EC2.entries))

fresh()
real_list = L.S3.list_objects_v2
def list_then_block(**kw):
    out = real_list(**kw)
    ev("block", "10.20.1.50")
    return out
L.S3.list_objects_v2 = list_then_block
ev("cleanup")
check("block made during cleanup survives", denies() == ["10.20.1.50/32"])

fresh(FAULT="fail")
try:
    ev("block", "10.20.1.50")
    check("fault=fail raises", False)
except RuntimeError:
    check("fault=fail raises and adds no rule", denies() == [])

fresh()
L.EC2.collide = 2
check("number collision retried", ev("block", "10.20.1.50")["rule"] == 3)

fresh()
L.S3.fail_audit = True
r = ev("block", "10.20.1.50")
check("audit failure keeps the block", r["status"] == "blocked" and r["audit_ok"] is False and len(denies()) == 1)

m = {"10.0.0.3": "10.20.1.50"}
check("bridge reads BLOCK", B.parse("BLOCK 10.0.0.3 Te=0.20 p=0.99", m)[:3] == ("block", "10.0.0.3", "10.20.1.50"))
check("bridge ignores others", B.parse("RATELIMIT 10.0.0.3 1000", m) is None and B.parse("BLOCK 10.0.0.9", m) is None)

log = os.path.join(tempfile.mkdtemp(), "log.csv")
calls = []
def down(payload):
    calls.append(payload)
    raise RuntimeError("timeout")
check("bridge gives up after 3 tries", B.deliver(down, "block", "10.0.0.3", "10.20.1.50", "", time.time(), log, lambda s: None) is False and len(calls) == 3)
check("bridge logs each try", len(open(log).read().splitlines()) == 4)

print(f"ALL {len(passed)} LOCAL CHECKS PASSED (fake AWS objects, not real AWS)")
