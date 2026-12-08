"""Phase 1.5 fix 3: corrected significance check, RF alone vs out-of-fold stacked.

Repeats the WHOLE pipeline (base models, out-of-fold features, meta-learner) for
several seeds, tests each time on KDDTest+, then reports:
  - mean +/- std of macro-F1 for RF alone and stacked
  - paired Wilcoxon over seeds
  - bootstrap 95% CI of the macro-F1 difference over test rows (seed 0 predictions)
Run with --fast for a quick smoke test (30 trees, 3 seeds).
"""
import sys, time, warnings
warnings.filterwarnings("ignore")
import numpy as np
from scipy.stats import wilcoxon
from sklearn.base import clone
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score
from sklearn.model_selection import StratifiedKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from phase15_baseline import CLASSES, build_pipeline, load_nsl_kdd

fast = "--fast" in sys.argv
N_TREES = 30 if fast else 200
N_SEEDS = 3 if fast else 8          # with 8 seeds the smallest possible Wilcoxon p is about 0.008
PRE = build_pipeline(1).named_steps["pre"]


def base_outputs(Xa, ya, Xb, seed):
    pre = clone(PRE).fit(Xa)
    A, B = pre.transform(Xa), pre.transform(Xb)
    rf = RandomForestClassifier(n_estimators=N_TREES, max_depth=20, random_state=seed, n_jobs=-1).fit(A, ya)
    order = [list(rf.classes_).index(c) for c in CLASSES]
    probs = rf.predict_proba(B)[:, order]
    iso = IsolationForest(n_estimators=100, random_state=seed, n_jobs=-1).fit(A[(ya == "Normal").values])
    return np.column_stack([probs, -iso.score_samples(B)])


def one_seed(Xtr, ytr, Xte, seed):
    oof = np.zeros((len(Xtr), len(CLASSES) + 1))
    for a, b in StratifiedKFold(5, shuffle=True, random_state=seed).split(Xtr, ytr):
        oof[b] = base_outputs(Xtr.iloc[a], ytr.iloc[a], Xtr.iloc[b], seed)
    meta = make_pipeline(StandardScaler(), LogisticRegression(max_iter=3000)).fit(oof, ytr)
    feats = base_outputs(Xtr, ytr, Xte, seed)
    return np.array(CLASSES)[feats[:, :5].argmax(1)], meta.predict(feats)


if __name__ == "__main__":
    out = []
    def say(s=""):
        print(s); out.append(str(s))
    t0 = time.time()
    Xtr, ytr = load_nsl_kdd("KDDTrain+.txt")
    Xte, yte = load_nsl_kdd("KDDTest+.txt")
    rf_f1, st_f1, keep = [], [], None
    for s in range(N_SEEDS):
        p_rf, p_st = one_seed(Xtr, ytr, Xte, s)
        rf_f1.append(f1_score(yte, p_rf, average="macro")); st_f1.append(f1_score(yte, p_st, average="macro"))
        if s == 0: keep = (p_rf, p_st)
        say(f"seed {s}: RF alone {rf_f1[-1]:.4f} | stacked {st_f1[-1]:.4f} | diff {st_f1[-1]-rf_f1[-1]:+.4f}  ({time.time()-t0:.0f} s)")
    rf_f1, st_f1 = np.array(rf_f1), np.array(st_f1); d = st_f1 - rf_f1
    say(f"\nKDDTest+ macro-F1 over {N_SEEDS} seeds: RF alone {rf_f1.mean():.4f} +/- {rf_f1.std(ddof=1):.4f} | "
        f"stacked {st_f1.mean():.4f} +/- {st_f1.std(ddof=1):.4f}")
    say(f"Mean difference (stacked - RF): {d.mean():+.4f}  (stacked better in {(d > 0).sum()}/{N_SEEDS} seeds)")
    if N_SEEDS >= 6:
        say(f"Paired Wilcoxon over seeds: p = {wilcoxon(st_f1, rf_f1).pvalue:.4f}")
    else:
        say("Too few seeds for a Wilcoxon test (need at least 6).")

    # bootstrap over test rows, seed-0 predictions (paired: same resample for both models)
    rng = np.random.default_rng(0); n = len(yte); y_arr = yte.to_numpy()
    diffs = []
    for _ in range(300 if fast else 1000):
        i = rng.integers(0, n, n)
        diffs.append(f1_score(y_arr[i], keep[1][i], average="macro") - f1_score(y_arr[i], keep[0][i], average="macro"))
    lo, hi = np.percentile(diffs, [2.5, 97.5])
    say(f"Bootstrap 95% CI of macro-F1 difference over test rows: [{lo:+.4f}, {hi:+.4f}] "
        f"({'excludes' if lo > 0 or hi < 0 else 'includes'} zero)")
    say("Note: seeds change the models, not the test set; the bootstrap covers test-set sampling only.")
    say(f"\nDone in {time.time() - t0:.0f} s")
    open("results_phase15_significance.txt", "w").write("\n".join(out))
