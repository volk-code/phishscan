"""real_world_test.py - tests the dashboard on REAL links that we did not write ourselves.

WHY THIS FILE EXISTS
The 100% scores in train.ipynb are measured on links made by fake_links.py, with the same patterns the model learned.
They show that the model learned our patterns, not how it does on real phishing. This script answers the real question:
"how many real phishing links does it catch, and how many real websites does it wrongly call phishing?"

THE TEST LINKS (folder data/real_world/, plain text, one link per line, saved so the test gives the same result every time)
  phishing_openphish_2026-12-17.txt     284  live phishing links from the OpenPhish public feed (github.com/openphish/public_feed),
                                             downloaded on 17 December 2026, one link per website name
  phishing_phishingdatabase_sample.txt  300  random sample of the Phishing.Database list (github.com/mitchellkrogza/Phishing.Database),
                                             older phishing links collected over several years
  legit_top_sites.txt                   300  home pages of popular websites (random sample of a top-10,000 domain list,
                                             github.com/zer0h/top-1000000-domains)
  legit_unb_urls.txt                    250  real pages WITH a path (articles, searches, products) from the benign list of the
                                             UNB ISCX-URL-2016 dataset, one link per website name
Adult websites were removed from the samples.

WHAT IS MEASURED (five ways of deciding, so we can see what each part adds)
  1. Part 1, old model      the 10 UCI features, trained on the UCI dataset only (the "before" model of train.ipynb)
  2. Part 1, final model    the 16-feature model of train.ipynb (UCI data + generated lookalike links)
  3. Real-links model       the model of train_real_links.ipynb, trained on 90,000 real links, WITHOUT the safety rules
  4. Rules alone            only the safety rules (IP, shortener, @, brand imitation, scam words, Unicode)
  5. Dashboard              what the dashboard shows: the real-links model + the safety rules + the known websites
The websites of the test links were removed from the training data of the real-links model (see make_real_dataset.py).

Run it with:  python real_world_test.py      (takes about 20 seconds)
It writes results/real_world_results.csv (the scores) and results/real_world_details.csv (every link and its verdict).
"""
import os

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

import predictor
from linkfeatures import link_features
from unicodecheck import report_for_url
from urlfeatures import LEXICAL, url_features

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "data", "real_world")
SETS = [("phishing_openphish_2026-12-17.txt", 1, "Phishing: OpenPhish (fresh)"),
        ("phishing_phishingdatabase_sample.txt", 1, "Phishing: Phishing.Database (older)"),
        ("legit_top_sites.txt", 0, "Legitimate: popular home pages"),
        ("legit_unb_urls.txt", 0, "Legitimate: real pages with a path")]


def old_model():
    """The 'before' model of train.ipynb: 10 features, original data only."""
    raw = pd.read_csv(os.path.join(BASE, "phishing.csv")).drop(columns="Index").drop_duplicates()
    model = RandomForestClassifier(n_estimators=300, random_state=42)
    model.fit(raw[LEXICAL], (raw["class"] == -1).astype(int))
    return model


def load_links():
    rows = []
    for file, label, name in SETS:
        with open(os.path.join(DATA, file), encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    rows.append({"set": name, "label": label, "url": line.strip()})
    return rows


def check_all(rows):
    old = old_model()
    part1 = joblib.load(os.path.join(BASE, "models", "model_url_only.joblib"))       # saved by train.ipynb
    real = predictor.bundle                                                         # saved by train_real_links.ipynb
    out = []
    for row in rows:
        try:
            url, p = predictor.normalize(row["url"])
        except predictor.BadURL:
            out.append({**row, "checked": False})        # not a valid web link for the dashboard: counted separately
            continue
        f = pd.DataFrame([url_features(url)])
        g = pd.DataFrame([link_features(url, predictor.PLATFORMS)])
        old_prob = float(old.predict_proba(f[LEXICAL])[0, 1])
        part1_prob = float(part1["model"].predict_proba(f[part1["features"]])[0, 1])
        real_prob = float(real["model"].predict_proba(g[real["features"]])[0, 1])
        uni = report_for_url(url)
        reasons = predictor.rule_reasons(p, uni)
        known = None if uni["spoof"] else predictor.known_site(p.hostname)
        final = predictor.decide(real_prob, reasons, known)
        out.append({**row, "checked": True,
                    "old_model": int(old_prob >= 0.5),
                    "part1_model": int(part1_prob >= 0.5),
                    "real_model": int(real_prob >= 0.5),
                    "rules_alone": int(bool(reasons)),
                    "dashboard": int(final >= 0.5),
                    "real_model_probability": round(real_prob, 3),
                    "first_reason": reasons[0] if reasons else ""})
    return pd.DataFrame(out)


def scores(d, column):
    """Accuracy, precision, recall (phishing caught) and false alarms for one way of deciding."""
    y, p = d["label"], d[column]
    tp = int(((p == 1) & (y == 1)).sum()); fp = int(((p == 1) & (y == 0)).sum())
    fn = int(((p == 0) & (y == 1)).sum()); tn = int(((p == 0) & (y == 0)).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {"Accuracy": round((tp + tn) / len(d), 3), "Precision": round(precision, 3),
            "Phishing caught (recall)": round(recall, 3),
            "False alarms": round(fp / (fp + tn), 3) if fp + tn else 0.0,
            "F1": round(2 * precision * recall / (precision + recall), 3) if precision + recall else 0.0}


def run(verbose=True):
    """Checks every test link and returns three tables: scores, share flagged per set, and every link."""
    details = check_all(load_links())
    skipped = details[~details["checked"]]
    d = details[details["checked"]].copy()
    names = {"old_model": "Part 1: old model (10 UCI features)", "part1_model": "Part 1: final model (16 features)",
             "real_model": "Real-links model alone", "rules_alone": "Safety rules alone",
             "dashboard": "Dashboard (real-links model + rules)"}
    for col in list(names) + ["label"]:
        d[col] = d[col].astype(int)

    # 1. the four ways of deciding, on all links together
    table = pd.DataFrame([{"Method": names[c], **scores(d, c)} for c in names])
    # 2. one set at a time: the share of links called phishing (high is good for phishing sets, low for legitimate sets)
    per_set = d.groupby("set", sort=False)[list(names)].mean().round(3).rename(columns=names)
    per_set.index.name = "Test set (share called phishing)"

    os.makedirs(os.path.join(BASE, "results"), exist_ok=True)
    table.to_csv(os.path.join(BASE, "results", "real_world_results.csv"), index=False)
    per_set.to_csv(os.path.join(BASE, "results", "real_world_per_set.csv"))
    details.to_csv(os.path.join(BASE, "results", "real_world_details.csv"), index=False)

    if verbose:
        ph = d[d["label"] == 1]
        print(f"{len(d)} links checked ({int(d['label'].sum())} phishing, {int((d['label'] == 0).sum())} legitimate); "
              f"{len(skipped)} skipped because the dashboard does not accept them as web links")
        print("Real phishing links caught by the dashboard: "
              f"rules and model {int(((ph.rules_alone == 1) & (ph.real_model == 1)).sum())}, "
              f"rules only {int(((ph.rules_alone == 1) & (ph.real_model == 0)).sum())}, "
              f"model only {int(((ph.rules_alone == 0) & (ph.real_model == 1)).sum())}, "
              f"missed {int((ph.dashboard == 0).sum())}")
        print("Saved results/real_world_results.csv, results/real_world_per_set.csv and results/real_world_details.csv")
    return table, per_set, details


if __name__ == "__main__":
    scores_table, per_set_table, _ = run()
    print()
    print(scores_table.to_string(index=False))
    print()
    print(per_set_table.to_string())
