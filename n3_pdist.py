import numpy as np, pandas as pd, joblib
from sklearn.ensemble import RandomForestClassifier
df = pd.read_csv("live_flows.csv")
feats = joblib.load("live_model.joblib")["features"]
size = df.groupby("Run")["Run"].transform("size")
df = df[size >= 10].reset_index(drop=True)
y = (df["Label"] == "Attack").astype(int).values
X = df[feats].replace([np.inf, -np.inf], np.nan).fillna(0).astype("float32")
test = np.zeros(len(df), dtype=bool)
for run, g in df.groupby("Run"):
    g = g.sort_values("Time")
    test[g.index[int(0.7 * len(g)):]] = True
rf = RandomForestClassifier(n_estimators=100, max_depth=12, min_samples_leaf=3, n_jobs=2, random_state=0, class_weight="balanced")
rf.fit(X[~test], y[~test])
df["p"] = np.nan
df.loc[test, "p"] = rf.predict_proba(X[test])[:, 1]
rows = []
for run, g in df[test].groupby("Run"):
    p = g["p"].values
    rows.append([run, g["Label"].iloc[0], len(p), round(np.median(p), 3), round(np.percentile(p, 5), 3), round(np.percentile(p, 95), 3), round((p >= 0.9).mean(), 3), round(((p >= 0.5) & (p < 0.9)).mean(), 3), round((p < 0.5).mean(), 3)])
out = pd.DataFrame(rows, columns=["run", "label", "flows", "p_median", "p_5", "p_95", "share_ge_0.9", "share_0.5_0.9", "share_lt_0.5"])
print(out.to_string(index=False))
out.to_csv("n3_pdist.csv", index=False)
