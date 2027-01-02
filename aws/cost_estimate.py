"""Cloud cost of the AWS blocking path, ESTIMATED from list prices (not from a bill). Run: python3 aws/cost_estimate.py"""
from pathlib import Path

# US dollars, on-demand list prices for ap-south-1 as read on 2 Jan 2027 from third-party price pages
LAMBDA_GB_S, LAMBDA_REQ = 0.0000166667, 0.20 / 1e6      # x86 list price; not confirmed on a Mumbai-specific page
S3_PUT_LIST, S3_GET = 0.005 / 1000, 0.0004 / 1000
T3_MICRO_H, IPV4_H, GP3_GB_MONTH = 0.0112, 0.005, 0.0912

MEM_GB = 128 / 1024        # template sets no MemorySize: Lambda default
BLOCK_S = 0.432            # measured median Lambda call time, results_part29_task8aws.txt
CLEAN_S = (0.5, 2.0)       # ASSUMED range for one cleanup call: not measured
MONTH_MIN = 30 * 24 * 60   # the cleanup timer runs once a minute

lines = ["CLOUD COST OF THE AWS BLOCKING PATH - ESTIMATE FROM LIST PRICES, NOT A BILL (2 Jan 2027)", "",
         "Idle cost of the blocking service per 30 days (cleanup timer once a minute):"]
for d in CLEAN_S:
    lam = MONTH_MIN * (d * MEM_GB * LAMBDA_GB_S + LAMBDA_REQ)
    s3 = MONTH_MIN * S3_PUT_LIST                           # one LIST per cleanup
    lines.append(f"  cleanup {d} s (assumed): Lambda ${lam:.3f} + S3 LIST ${s3:.3f} = ${lam + s3:.2f}")

# one blocked address: block call, record + 2 audit writes, about 6 reads of the record until it expires (TTL 300 s)
one = BLOCK_S * MEM_GB * LAMBDA_GB_S + LAMBDA_REQ + 3 * S3_PUT_LIST + 6 * S3_GET
lines += ["", f"Extra cost of 1,000 blocked addresses (block, record, audit, expiry): ${1000 * one:.3f}", "",
          "Lab test servers (not part of the blocking service):",
          f"  2 x t3.micro + 2 public IPv4 while running: ${2 * (T3_MICRO_H + IPV4_H):.4f} per hour"
          f" (${730 * 2 * (T3_MICRO_H + IPV4_H):.2f} per 730-hour month if left on)",
          f"  2 x 8 GiB gp3 disks, also while stopped: ${2 * 8 * GP3_GB_MONTH:.2f} per month", "",
          "Not included: free-tier allowances (not subtracted), CloudWatch logs, data transfer, tax.",
          "Network ACL rules have no charge of their own."]
text = "\n".join(lines) + "\n"
print(text)
(Path(__file__).resolve().parent.parent / "results_part37_cloud_cost.txt").write_text(text)
