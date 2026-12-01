"""Phase 1.5 fix 2: out-of-fold stacking (RF + Isolation Forest -> logistic regression).

The meta-learner is trained ONLY on predictions that the base models made for
rows they did not train on (out-of-fold). Final test is KDDTest+ (used once).
Run with --fast for a quick smoke test (fewer trees).
"""
import sys, time, warnings
warnings.filterwarnings("ignore")
import numpy as np
from sklearn.base import clone
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from phase15_baseline import CLASSES, build_pipeline, load_nsl_kdd

fast = "--fast" in sys.argv
N_TREES = 30 if fast else 200
PRE = build_pipeline(1).named_steps["pre"]          # one-hot + passthrough, no model


def base_outputs(Xa, ya, Xb):
    """Fit RF and IF on (Xa, ya); return meta-features for Xb: 5 class probs + IF score."""
    pre = clone(PRE).fit(Xa)
    A, B = pre.transform(Xa), pre.transform(Xb)
    rf = RandomForestClassifier(n_estimators=N_TREES, max_depth=20, random_state=42, n_jobs=-1).fit(A, ya)
    order = [list(rf.classes_).index(c) for c in CLASSES]
    probs = rf.predict_proba(B)[:, order]
    iso = IsolationForest(n_estimators=100, random_state=42, n_jobs=-1).fit(A[(ya == "Normal").values])
    score = -iso.score_samples(B)
    return np.column_stack([probs, score])


def macro(y, idx):  # idx = predicted class indices
    return f1_score(y, np.array(CLASSES)[idx], average="macro")


if __name__ == "__main__":
    out = []
    def say(s=""):
        print(s); out.append(str(s))
    t0 = time.time()
    Xtr, ytr = load_nsl_kdd("KDDTrain+.txt")
    Xte, yte = load_nsl_kdd("KDDTest+.txt")

    # 1) out-of-fold meta-features on the training file
    oof = np.zeros((len(Xtr), len(CLASSES) + 1))
    for k, (a, b) in enumerate(StratifiedKFold(5, shuffle=True, random_state=42).split(Xtr, ytr), 1):
        oof[b] = base_outputs(Xtr.iloc[a], ytr.iloc[a], Xtr.iloc[b])
        say(f"fold {k}/5 done ({time.time() - t0:.0f} s)")

    meta = make_pipeline(StandardScaler(), LogisticRegression(max_iter=3000))
    rf_oof = macro(ytr, oof[:, :5].argmax(1))
    meta_oof = macro(ytr, cross_val_predict(meta, oof, ytr.map({c: i for i, c in enumerate(CLASSES)}),
                                            cv=StratifiedKFold(5, shuffle=True, random_state=1)))
    say(f"\nOut-of-fold macro-F1 on KDDTrain+: RF alone {rf_oof:.4f} | stacked meta-learner {meta_oof:.4f}")

    # 2) final: refit base models on ALL training rows, meta-learner on the OOF features
    meta.fit(oof, ytr)
    test_feats = base_outputs(Xtr, ytr, Xte)
    pred_meta = meta.predict(test_feats)
    pred_rf = np.array(CLASSES)[test_feats[:, :5].argmax(1)]
    say(f"\nKDDTest+ macro-F1: RF alone {f1_score(yte, pred_rf, average='macro'):.4f} | "
        f"stacked {f1_score(yte, pred_meta, average='macro'):.4f}")
    say("\nPer-class report (stacked) on KDDTest+:\n" +
        classification_report(yte, pred_meta, labels=CLASSES, zero_division=0))
    say("Confusion matrix (rows=true, cols=pred, order " + str(CLASSES) + "):\n" +
        str(confusion_matrix(yte, pred_meta, labels=CLASSES)))
    coef = meta.named_steps["logisticregression"].coef_
    say("\nMeta-learner weight on the Isolation Forest score per class (standardised): " +
        str({c: round(float(v), 3) for c, v in zip(meta.classes_, coef[:, -1])}))
    say(f"\nDone in {time.time() - t0:.0f} s (trees={N_TREES})")
    open("results_phase15_stacking.txt", "w").write("\n".join(out))
