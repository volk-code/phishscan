"""make_real_dataset.py - builds data/real_links_train.csv.gz, the REAL links used by train_real_links.ipynb.

You do NOT need to run this file: the finished table is already in data/. It is here to show exactly how it was made.

WHERE THE LINKS COME FROM (three public datasets, put the files in a folder called downloads/ to run this script)
  downloads/PhiUSIIL_Phishing_URL_Dataset.csv   PhiUSIIL Phishing URL Dataset (UCI Machine Learning Repository, 2024).
                                                235,795 links: 100,945 phishing and 134,850 legitimate home pages.
  downloads/dataset_phishing.csv                Web page phishing detection dataset (Hannousse and Yahiouche,
                                                Mendeley Data, 2021). 11,430 links, half phishing, half legitimate.
  downloads/malicious_phish.csv                 Malicious URLs dataset (Kaggle, 2021). We use only its 427,881 "benign"
                                                links, which come from the ISCX-URL-2016 dataset: real pages with a path.
  downloads/majestic_million.csv                Majestic Million (September 2022): the one million most linked websites.
Our copies were downloaded from public GitHub mirrors of these datasets.

WHAT THE SCRIPT DOES
  1. Reads the files and keeps: phishing = PhiUSIIL phishing + Hannousse phishing,
     legitimate = ISCX benign pages + PhiUSIIL legitimate home pages + Hannousse legitimate
                  + home pages of popular websites (Majestic ranks 10,001 to 200,000, so the model also learns what short,
                    well-known names look like; the top 10,000 go to the "known websites" list instead, see below).
     The phishing feeds of the real-world test (OpenPhish, Phishing.Database) are NOT used for training.
  2. Cleans every link the same way (linkfeatures.clean_link: no http://, no www., lower case) and removes copies.
  3. Removes every website that is also in the real-world test (data/real_world/), so the test stays fair.
  4. Keeps at most 3 links per website, so big websites (Wikipedia, YouTube ...) do not fill the table.
  5. Takes 45,000 phishing links and 45,000 legitimate links (50% ISCX pages, 25% PhiUSIIL home pages, 20% popular home
     pages, 5% Hannousse), so no single source decides what "legitimate" looks like.
  6. Saves the 10,000 most linked websites of Majestic to data/known_sites_top10k.txt. The dashboard treats them as
     known websites (like the brand websites of lookalike.py), except hosting platforms where anyone can publish.
"""
import os

import pandas as pd

from linkfeatures import clean_link, split_link

BASE = os.path.dirname(os.path.abspath(__file__))
DOWNLOADS = os.path.join(BASE, "downloads")
TEST = os.path.join(BASE, "data", "real_world")
SIZE = 45000            # links per class


def read_sources():
    rows = []
    h = pd.read_csv(os.path.join(DOWNLOADS, "dataset_phishing.csv"), usecols=["url", "status"])
    rows += [(u, int(s == "phishing"), "Hannousse 2021") for u, s in zip(h.url, h.status)]
    p = pd.read_csv(os.path.join(DOWNLOADS, "PhiUSIIL_Phishing_URL_Dataset.csv"), encoding="utf-8-sig",
                    usecols=["URL", "label"])
    rows += [(u, int(label == 0), "PhiUSIIL 2024") for u, label in zip(p.URL, p.label)]   # in PhiUSIIL 0 = phishing
    m = pd.read_csv(os.path.join(DOWNLOADS, "malicious_phish.csv"), engine="python", on_bad_lines="skip")
    rows += [(u, 0, "ISCX-URL-2016 benign") for u in m.loc[m["type"] == "benign", "url"]]
    top = majestic()
    rows += [(d, 0, "Majestic popular sites") for d in top["Domain"].iloc[10000:200000]]
    df = pd.DataFrame(rows, columns=["url", "label", "source"])
    df["url"] = df["url"].astype(str)
    return df[~df["url"].str.contains(r"\s")]


def majestic():
    return pd.read_csv(os.path.join(DOWNLOADS, "majestic_million.csv"), usecols=["GlobalRank", "Domain"]).sort_values("GlobalRank")


def test_websites():
    hosts = set()
    for name in os.listdir(TEST):
        with open(os.path.join(TEST, name), encoding="utf-8") as fh:
            hosts.update(split_link(clean_link(line.strip()))[0] for line in fh if line.strip())
    return hosts


def build():
    df = read_sources()
    df["clean"] = df["url"].map(clean_link)
    df["host"] = df["clean"].map(lambda c: split_link(c)[0])
    df = df[df["host"].str.contains(r"\.")]
    before = len(df)
    df = df[~df["host"].isin(test_websites())]
    print(f"removed {before - len(df)} links of websites that are in the real-world test")
    df = df.drop_duplicates("clean")
    df = df.sample(frac=1, random_state=1).groupby(["host", "label"]).head(3)
    phishing = df[df["label"] == 1].sample(SIZE, random_state=1)
    legit = df[df["label"] == 0]
    parts = [phishing]
    for source, share in [("ISCX-URL-2016 benign", 0.50), ("PhiUSIIL 2024", 0.25), ("Majestic popular sites", 0.20),
                          ("Hannousse 2021", 0.05)]:
        pool = legit[legit["source"] == source]
        parts.append(pool.sample(min(len(pool), int(SIZE * share)), random_state=1))
    out = pd.concat(parts).sample(frac=1, random_state=1)[["url", "label", "source"]]
    os.makedirs(os.path.join(BASE, "data"), exist_ok=True)
    out.to_csv(os.path.join(BASE, "data", "real_links_train.csv.gz"), index=False)
    print(out.groupby(["label", "source"]).size())
    print("saved data/real_links_train.csv.gz with", len(out), "links")
    known = majestic()["Domain"].str.lower().head(10000)
    with open(os.path.join(BASE, "data", "known_sites_top10k.txt"), "w", encoding="utf-8") as fh:
        fh.write("# The 10,000 most linked websites (Majestic Million, September 2022). Used by predictor.known_site.\n")
        fh.write("\n".join(known) + "\n")
    print("saved data/known_sites_top10k.txt")


if __name__ == "__main__":
    build()
