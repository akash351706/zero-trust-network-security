"""Phase 1.5 baseline: leak-free Random Forest on NSL-KDD with standard classes."""
import sys, time, warnings
warnings.filterwarnings("ignore")
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import StratifiedKFold, cross_val_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

COLUMNS = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate", "label", "difficulty",
]
CAT_COLS = ["protocol_type", "service", "flag"]

ATTACK_MAP = {"normal": "Normal"}
for a in ["back", "land", "neptune", "pod", "smurf", "teardrop", "apache2",
          "udpstorm", "processtable", "mailbomb", "worm"]:
    ATTACK_MAP[a] = "DoS"
for a in ["ipsweep", "nmap", "portsweep", "satan", "mscan", "saint"]:
    ATTACK_MAP[a] = "Probe"
for a in ["ftp_write", "guess_passwd", "imap", "multihop", "phf", "spy",
          "warezclient", "warezmaster", "xlock", "xsnoop", "snmpguess",
          "snmpgetattack", "httptunnel", "sendmail", "named"]:
    ATTACK_MAP[a] = "R2L"
for a in ["buffer_overflow", "loadmodule", "perl", "rootkit", "ps", "sqlattack", "xterm"]:
    ATTACK_MAP[a] = "U2R"
CLASSES = ["Normal", "DoS", "Probe", "R2L", "U2R"]


def load_nsl_kdd(path):
    df = pd.read_csv(path, names=COLUMNS).dropna()
    raw = df["label"].astype(str).str.strip().str.lower()
    unknown = sorted(set(raw) - set(ATTACK_MAP))
    if unknown:
        raise ValueError(f"Unmapped attack labels in {path}: {unknown}")
    y = raw.map(ATTACK_MAP)
    X = df.drop(columns=["label", "difficulty"])
    return X, y


def build_pipeline(n_trees):
    pre = ColumnTransformer(
        [("cat", OneHotEncoder(handle_unknown="ignore", sparse_output=False), CAT_COLS)],
        remainder="passthrough", sparse_threshold=0)
    rf = RandomForestClassifier(n_estimators=n_trees, max_depth=20,
                                random_state=42, n_jobs=-1)
    return Pipeline([("pre", pre), ("rf", rf)])


if __name__ == "__main__":
    fast = "--fast" in sys.argv
    n_trees = 30 if fast else 200
    out = []
    def say(s=""):
        print(s); out.append(str(s))

    t0 = time.time()
    Xtr, ytr = load_nsl_kdd("KDDTrain+.txt")
    Xte, yte = load_nsl_kdd("KDDTest+.txt")
    say(f"Train rows: {len(Xtr)}  Test rows: {len(Xte)}")
    say("Train class counts:\n" + ytr.value_counts().to_string())
    say("Test class counts:\n" + yte.value_counts().to_string())
    unseen_cat = {c: sorted(set(Xte[c]) - set(Xtr[c])) for c in CAT_COLS}
    say(f"Categories in test but not in train: {unseen_cat}")

    cv = StratifiedKFold(5, shuffle=True, random_state=42)
    scores = cross_val_score(build_pipeline(n_trees), Xtr, ytr, cv=cv, scoring="f1_macro")
    say(f"\n5-fold CV macro-F1 on KDDTrain+ (optimistic): "
        f"{scores.mean():.4f} +/- {scores.std():.4f}  folds={[round(float(s), 4) for s in scores]}")

    model = build_pipeline(n_trees).fit(Xtr, ytr)
    pred = model.predict(Xte)
    say(f"\nKDDTest+ macro-F1 (honest number): {f1_score(yte, pred, average='macro'):.4f}")
    say("\nPer-class report on KDDTest+:\n" +
        classification_report(yte, pred, labels=CLASSES, zero_division=0))
    say("Confusion matrix (rows=true, cols=pred, order " + str(CLASSES) + "):\n" +
        str(confusion_matrix(yte, pred, labels=CLASSES)))
    say(f"\nDone in {time.time() - t0:.0f} s (trees={n_trees})")
    open("results_phase15_rf.txt", "w").write("\n".join(out))
