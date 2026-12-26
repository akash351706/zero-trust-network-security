"""Task 2b step 2 (VM, needs tensorflow): LSTM-AE keep rule, rolling-origin, 6 folds.
RULE FIXED BEFORE RUNNING: keep the LSTM-AE only if adding its reconstruction error to RF+IF
 (a) raises macro-F1 with a paired-bootstrap 95% CI that excludes zero (lower bound > 0), OR
 (b) raises rare-class recall (BruteForce, WebAttack, Other pooled) by >= 3 points with a CI that excludes zero.
Otherwise DROP it and report that.
Protocol: rows sorted by time, 7 equal chunks; fold k trains on chunks 0..k, tests on chunk k+1 (k = 0..5).
Inside the train part: first half fits RF, IF, LSTM-AE (benign rows only); second half fits the meta-learner. Same protocol for both variants.
Folds whose train halves hold fewer than 2 classes are SKIPPED and listed. Macro-F1 is over the classes present in the pooled test rows.
LSTM-AE: sequences of 10 consecutive rows of the sampled, time-ordered data (simplification, as in Phase 1). Row score = error of the window ending at it.
Run:  python keep_lstm.py keep_sample.npz     (SMOKE=1 python keep_lstm.py ... for a tiny test)"""
import sys, os, time, warnings
import numpy as np
warnings.filterwarnings("ignore")
os.environ["TF_CPP_MIN_LOG_LEVEL"] = "3"
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers
SMOKE = os.environ.get("SMOKE") == "1"
W, EPOCHS, AE_CAP, RF_CAP, REPS = 1, (1 if SMOKE else 6), (2000 if SMOKE else 30000), (5000 if SMOKE else 120000), (50 if SMOKE else 500)
tf.random.set_seed(0); np.random.seed(0)
z = np.load(sys.argv[1], allow_pickle=True)
X, y, classes = z["X"], z["y"].astype(int), list(z["classes"]); NC = len(classes)
n = len(y); chunk = np.array_split(np.arange(n), 7)
log = []
def say(s=""):
    print(s, flush=True); log.append(str(s))

def windows_err(ae, Xs):
    """error of the window ending at each row (first W-1 rows reuse the first window's error)"""
    m = len(Xs)
    if m < W: return np.zeros(m)
    idx = np.arange(W)[None, :] + np.arange(m - W + 1)[:, None]
    err = np.empty(m - W + 1, dtype="float32")
    for a in range(0, len(idx), 4096):
        ii = idx[a:a + 4096]; xb = Xs[ii]
        err[a:a + 4096] = ((ae.predict(xb, batch_size=2048, verbose=0) - xb) ** 2).mean(axis=(1, 2))
    return np.concatenate([np.full(W - 1, err[0]), err])

def build_ae(nf):
    m = keras.Sequential([layers.Input((W, nf)), layers.LSTM(32), layers.RepeatVector(W), layers.LSTM(32, return_sequences=True), layers.TimeDistributed(layers.Dense(nf))])
    m.compile("adam", "mse"); return m

def base_feats(rf, iso, Xa):
    P = np.zeros((len(Xa), NC)); P[:, rf.classes_.astype(int)] = rf.predict_proba(Xa)
    return np.column_stack([P, -iso.score_samples(Xa)])

pred0, pred1, true, skipped, perfold = [], [], [], [], []
t0 = time.time()
for k in range(6):
    tr = np.concatenate(chunk[:k + 1]); te = chunk[k + 1]
    A, B = tr[: len(tr) // 2], tr[len(tr) // 2:]
    if len(set(y[A])) < 2 or len(set(y[B])) < 2 or (y[A] == 0).sum() < 50:
        skipped.append((k, f"train halves have classes {sorted(int(v) for v in set(y[A]))}/{sorted(int(v) for v in set(y[B]))}")); say(f"fold {k}: SKIPPED ({skipped[-1][1]})"); continue
    rng = np.random.default_rng(k)
    Asub = np.sort(rng.permutation(A)[:RF_CAP])
    rf = RandomForestClassifier(n_estimators=(20 if SMOKE else 100), max_depth=20, random_state=0, n_jobs=-1).fit(X[Asub], y[Asub])
    iso = IsolationForest(n_estimators=(20 if SMOKE else 100), random_state=0, n_jobs=-1).fit(X[A][y[A] == 0])
    sc = StandardScaler().fit(X[A][y[A] == 0]); S = lambda ix: np.clip(sc.transform(X[ix]), -10, 10).astype("float32")
    SA = S(A); benign_end = np.flatnonzero(y[A] == 0)
    starts = benign_end[benign_end >= W - 1][:]
    starts = rng.permutation(starts)[:AE_CAP]
    wins = np.stack([SA[s - W + 1: s + 1] for s in starts])
    ae = build_ae(X.shape[1]); ae.fit(wins, wins, epochs=EPOCHS, batch_size=256, verbose=0)
    e_B = windows_err(ae, S(B)); e_te = windows_err(ae, S(te))
    fB, fT = base_feats(rf, iso, X[B]), base_feats(rf, iso, X[te])
    m0 = make_pipeline(StandardScaler(), LogisticRegression(max_iter=3000)).fit(fB, y[B])
    m1 = make_pipeline(StandardScaler(), LogisticRegression(max_iter=3000)).fit(np.column_stack([fB, np.log1p(e_B)]), y[B])
    p0 = m0.predict(fT); p1 = m1.predict(np.column_stack([fT, np.log1p(e_te)]))
    pred0.append(p0); pred1.append(p1); true.append(y[te])
    perfold.append(k); say(f"fold {k}: train {len(tr):,} test {len(te):,} classes in test {sorted(int(v) for v in set(y[te]))} done ({time.time()-t0:.0f} s)")

if not true:
    say("No usable folds: keep rule NOT evaluated."); open("results_part12b_lstm_keep_w1.txt", "w").write("\n".join(log)); sys.exit()
p0, p1, yt = np.concatenate(pred0), np.concatenate(pred1), np.concatenate(true)
present = sorted(set(yt)); lab = np.array(present)
def macro(yv, pv):
    cm = np.bincount(yv * NC + pv, minlength=NC * NC).reshape(NC, NC)
    tp = np.diag(cm)[lab]; fp = cm.sum(0)[lab] - tp; fn = cm.sum(1)[lab] - tp
    return np.mean(np.where(2 * tp + fp + fn > 0, 2 * tp / np.maximum(2 * tp + fp + fn, 1), 0))
rare_ids = [classes.index(c) for c in ("BruteForce", "WebAttack", "Other")]
rare_mask = np.isin(yt, rare_ids)
def rare_rec(yv, pv, mask): return (pv[mask] == yv[mask]).mean() if mask.any() else np.nan
F0, F1 = macro(yt, p0), macro(yt, p1)
say(f"\nPooled test rows {len(yt):,}; classes present: {[str(classes[i]) for i in present]}")
say(f"macro-F1  RF+IF: {F0:.4f} | RF+IF+LSTM-AE: {F1:.4f} | delta {F1-F0:+.4f}")
rng = np.random.default_rng(123); dm, dr = [], []
for _ in range(REPS):
    ii = rng.integers(0, len(yt), len(yt)); yy = yt[ii]
    dm.append(macro(yy, p1[ii]) - macro(yy, p0[ii]))
    mk = np.isin(yy, rare_ids)
    dr.append(100 * (rare_rec(yy, p1[ii], mk) - rare_rec(yy, p0[ii], mk)) if mk.any() else np.nan)
lo, hi = np.percentile(dm, [2.5, 97.5]); rl, rh = np.nanpercentile(dr, [2.5, 97.5]) if rare_mask.any() else (np.nan, np.nan)
say(f"macro-F1 delta bootstrap 95% CI ({REPS} reps over rows): [{lo:+.4f}, {hi:+.4f}]")
rr0, rr1 = rare_rec(yt, p0, rare_mask), rare_rec(yt, p1, rare_mask)
say(f"rare-class recall (BruteForce+WebAttack+Other pooled, {int(rare_mask.sum())} rows) RF+IF {rr0:.4f} | +LSTM-AE {rr1:.4f} | delta {100*(rr1-rr0):+.2f} points | CI [{rl:+.2f}, {rh:+.2f}]")
keep_a = lo > 0
keep_b = rare_mask.any() and (100 * (rr1 - rr0) >= 3) and rl > 0
say(f"RULE (a) macro-F1 CI excludes zero and positive: {keep_a} | RULE (b) rare recall +3 points with CI > 0: {keep_b}")
say("DECISION: " + ("KEEP the LSTM-AE" if (keep_a or keep_b) else "DROP the LSTM-AE (it does not meet the pre-set rule)"))
say(f"Folds used: {perfold}; skipped: {skipped}")
say("Limits: sampled and class-capped data; rows in a window are neighbours in the SAMPLE, not in real flow order; bootstrap resamples rows (flows are not independent); week-long data so early folds miss attack types; one seed.")
open("results_part12b_lstm_keep_w1.txt", "w").write("\n".join(log))
