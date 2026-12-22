"""build_model.py - trains the two models of the project and saves them (used by the cloud build, see render.yaml).

  1. models/model_url_only.joblib     part 1 model: the same work as the last cell of section 5 in train.ipynb
                                      (UCI dataset + generated lookalike links, 16 features). Used for comparisons.
  2. models/model_real_links.joblib   part 2 model, the one the DASHBOARD uses: real_model.train_and_save(),
                                      the same work as step 8 of train_real_links.ipynb (90,000 real links, 33 features).

A saved model file only loads safely with the scikit-learn version that created it, so the cloud server trains both again
with its own version. predictor.py also rebuilds the dashboard model by itself if the saved file cannot be loaded.

Run it by hand with:  python build_model.py      (about two minutes)
"""
import os

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

from fake_links import make_set
from urlfeatures import LEXICAL, LOOKALIKE, SCAM, ALL

BASE = os.path.dirname(os.path.abspath(__file__))
SEED = 42
ORIGINAL_WEIGHT = 3     # same value as in train.ipynb


def train_and_save():
    # 1. original data, cleaned the same way as in train.ipynb
    raw = pd.read_csv(os.path.join(BASE, "phishing.csv")).drop(columns="Index")
    df = raw.drop_duplicates().reset_index(drop=True)
    df["label"] = (df["class"] == -1).astype(int)          # 1 = phishing, 0 = legitimate

    # the original rows have no link text, so their 6 new features are 0
    original = df[LEXICAL + ["label"]].copy()
    for column in LOOKALIKE + SCAM:
        original[column] = 0

    # 2. practice links (same settings as train.ipynb)
    train_links = make_set(n_brand=700, n_ordinary=500, n_tricky=400, n_phish=1400, n_scam=600, seed=1,
                            n_unicode=500, n_idn=300)
    test_links = make_set(n_brand=300, n_ordinary=300, n_tricky=150, n_phish=600, n_scam=250, seed=2,
                           n_unicode=200, n_idn=120)

    # 3. train on everything and save
    all_data = pd.concat([original[ALL + ["label"]], train_links[ALL + ["label"]], test_links[ALL + ["label"]]],
                         ignore_index=True)
    # the original rows count 3 times, otherwise the generated links teach the model "no lookalike sign = safe"
    # (see section 5 of train.ipynb)
    weights = [ORIGINAL_WEIGHT] * len(original) + [1] * (len(train_links) + len(test_links))
    model = RandomForestClassifier(n_estimators=300, random_state=SEED)
    model.fit(all_data[ALL], all_data["label"], sample_weight=weights)

    bundle = {"model": model, "features": ALL, "name": "Random Forest"}
    os.makedirs(os.path.join(BASE, "models"), exist_ok=True)
    joblib.dump(bundle, os.path.join(BASE, "models", "model_url_only.joblib"))
    print("Saved models/model_url_only.joblib with", len(ALL), "features, trained on", len(all_data), "rows")
    return bundle


if __name__ == "__main__":
    train_and_save()                      # part 1 model (train.ipynb), used for the comparisons
    import real_model
    real_model.train_and_save()           # part 2 model (train_real_links.ipynb), used by the dashboard
