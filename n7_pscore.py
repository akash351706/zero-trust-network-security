"""Task 7 extra measurement, added after the smoke run: the live model's score for SINGLE spaced SYN flows.
Same capture and sending code as the tests. No trust decision and no blocking. Writes n7_pscore.csv.
quiet = number of short windows with no attack before the window that holds the flow.
Run in the VM:  sudo ~/score-env/bin/python n7_pscore.py   (about 12 minutes)"""
import os, time
import joblib
import pandas as pd
import latency_harness as H
import n7_live as L
import n7_plan as P

OUT = "n7_pscore.csv"


def main():
    bundle = joblib.load("live_model.joblib")
    pid = H.host_pid("h1")
    L.reset(pid)
    if os.path.exists(OUT):
        os.remove(OUT)
    n = 0
    for block in range(10):                 # the two settings alternate, so drift in time hits both
        for quiet in (0, 7):
            for _ in range(10):
                engine = P.B2Engine(send=False)
                for _ in range(quiet):
                    L.one_window(bundle, engine, pid, 0, L.QUIET)
                w = L.one_window(bundle, engine, pid, 1, L.WINDOW)
                L.append(OUT, [dict(time=round(time.time(), 1), quiet=quiet, block=block,
                                    flows=w["flows"], p=w["p_med"])])
                n += 1
            d = pd.read_csv(OUT)
            g = d[d.quiet == quiet].p
            print(f"[{n}/200] quiet={quiet}  so far: flows scored={g.notna().sum()}  median p={g.median():.3f}"
                  f"  share p>=0.9: {(g >= 0.9).mean():.2f}  share p<0.5: {(g < 0.5).mean():.2f}", flush=True)
    print("done. file:", OUT)


if __name__ == "__main__":
    main()
