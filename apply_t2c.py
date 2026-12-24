"""Patch live_scorer.py so the live path uses the calibrated score when live_model.joblib has a calibrator.
Safe to run twice. Run in the VM project folder:  python3 apply_t2c.py"""
s = open("live_scorer.py").read()
old = '    return bundle["model"].set_params(n_jobs=1).predict_proba(X)[:, 1]\n'
new = ('    p = bundle["model"].set_params(n_jobs=1).predict_proba(X)[:, 1]\n'
       '    cal = bundle.get("calibrator")          # Task 2c: calibrated p if the model file has one\n'
       '    return cal.predict(p) if cal is not None else p\n')
if "Task 2c" in s:
    print("already patched")
elif old in s:
    open("live_scorer.py", "w").write(s.replace(old, new)); print("PATCHED_OK")
else:
    print("PATTERN NOT FOUND - send a photo, do not edit by hand")
