"""real_model.py - trains the REAL-LINKS model and saves it to models/model_real_links.joblib.

This is the model the dashboard uses. train_real_links.ipynb explains every step and compares it with other models;
this file is the same final step as a plain script, so build_model.py (the cloud build) and predictor.py (safety net)
can run it without the notebook.

  1. read data/real_links_train.csv.gz (90,000 real links, see make_real_dataset.py)
  2. learn the list of hosting platforms that scammers use (linkfeatures.shared_platforms)
  3. turn every link into the numbers of linkfeatures.py
  4. train a Histogram Gradient Boosting model and save it together with the platform list
"""
import os

import joblib
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier

from linkfeatures import NAMES, clean_link, link_features, shared_platforms, split_link

BASE = os.path.dirname(os.path.abspath(__file__))
SEED = 42
MODEL_PATH = os.path.join(BASE, "models", "model_real_links.joblib")


def load_training():
    df = pd.read_csv(os.path.join(BASE, "data", "real_links_train.csv.gz"))
    df["host"] = df["url"].map(lambda u: split_link(clean_link(u))[0])
    return df


def features_table(urls, platforms):
    """One row of numbers per link (the columns are linkfeatures.NAMES)."""
    return pd.DataFrame([link_features(u, platforms) for u in urls])[NAMES]


def make_model():
    return HistGradientBoostingClassifier(max_iter=300, random_state=SEED)


def train_and_save():
    df = load_training()
    platforms = shared_platforms(df["host"], df["label"])
    X = features_table(df["url"], platforms)
    model = make_model().fit(X, df["label"])
    bundle = {"model": model, "features": NAMES, "platforms": platforms, "name": "Histogram Gradient Boosting",
              "trained_on": len(df)}
    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    joblib.dump(bundle, MODEL_PATH, compress=3)
    print(f"Saved models/model_real_links.joblib: {len(NAMES)} features, {len(platforms)} hosting platforms, "
          f"trained on {len(df)} real links")
    return bundle


if __name__ == "__main__":
    train_and_save()
