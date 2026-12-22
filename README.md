# PhishScan - phishing link detection (notebooks + dashboard)

A model that reads **only the text of a link** and says whether it looks like phishing, plus a web dashboard to try it.

The project has **two parts**:
* **Part 1 (`train.ipynb`)** works with the public UCI "Phishing Websites" dataset: cleaning, comparing 6 models, teaching the
  model to spot lookalike links (`google.c0m`, `g00gle.com`, `pаypal.com`). A test on 1,134 real links showed its limit:
  it catches only about 40% of real phishing, because the UCI dataset contains no links, only 30 numbers per website.
* **Part 2 (`train_real_links.ipynb`)** trains a new model on **90,000 real links** and reads 34 features from the text of
  each link. On the same real test it catches **85% of real phishing with 4% false alarms**. This is the model the dashboard uses.

The **dashboard** lets you paste a link, see the verdict and the reasons, check many links at once, and keep a history.

---

## 1. What to open (and in which order)

| Order | File | What you will see |
|---|---|---|
| 1 | `train.ipynb` | Part 1: the UCI dataset, 6 models, lookalike and Unicode links, and the test on real links that shows its limit |
| 2 | `train_real_links.ipynb` | Part 2: the model trained on real links, compared with part 1 on the same real test |
| 3 | `predict_url.ipynb` | A short notebook that checks links with the saved model, the safety rules and the known websites |
| 4 | the dashboard | Start it (section 2) and open http://127.0.0.1:8000 |

All notebooks are already run, so you can read them without running anything.

---

## 2. How to run

You need Python 3.10 or newer. Open a terminal **inside the project folder** (the folder where you can see `app.py`).

```
pip install --default-timeout=120 --retries 15 -r requirements.txt
python -m uvicorn app:app
```

Then open http://127.0.0.1:8000 in your browser. Press `Ctrl + C` in the terminal to stop the server.

**To run the notebooks** (optional, outputs are already saved):
```
pip install --default-timeout=120 --retries 15 -r requirements-notebooks.txt
```
Open the folder in VS Code, open a notebook, click **Select Kernel** (top right), choose your Python, then **Run All**.
`train.ipynb` takes about one minute, `train_real_links.ipynb` about three. Run them in the order of section 1:
each one saves the model the next ones load.

**Common mistake:** if the terminal says `requirements.txt` or `app` cannot be found, you are one folder too high or too low.
Folders are sometimes nested (`phishscan/phishscan`). Use `cd phishscan` until `dir` (Windows) or `ls` shows `app.py`.

---

## 3. What each file does

### Files you can open and read (our code)
| File | What it does |
|---|---|
| `train.ipynb` | Part 1: loads the UCI data, removes duplicates, compares 6 models, tests the best one, trains the lookalike model and saves it, then tests it on real links |
| `train_real_links.ipynb` | Part 2: trains the real-links model, compares 3 models, tests it on websites it never saw and on the real links, and saves it |
| `predict_url.ipynb` | Checks links with the dashboard's model, safety rules and known websites |
| `linkfeatures.py` | Part 2: turns a link into the 34 numbers of the real-links model (website name, hosting platform, path, sign-in words, lookalike checks) |
| `real_model.py` | Part 2: trains and saves the real-links model (used by the notebook, the cloud build and the dashboard's safety net) |
| `make_real_dataset.py` | Part 2: shows how `data/real_links_train.csv.gz` was built from public datasets (you do not need to run it) |
| `urlfeatures.py` | Part 1: turns a link into the 16 numbers of the part 1 model |
| `lookalike.py` | Finds fake web endings (`.c0m`), number-swapped or misspelled brands (`g00gle`, `gogle`), brand names on the wrong website, and scam words combined with a cheap web ending. Also holds the list of real brand websites |
| `unicodecheck.py` | Checks that the letters you **see** in a link are the characters it **really** contains: Cyrillic/Greek lookalikes (`pаypal.com`), mixed alphabets, full-width letters, hidden zero-width characters, fake `/` `.` `-`, and punycode (`xn--...`). Shows each character's code (`U+0430`) |
| `confusables_data.py` | The table of **438 look-alike characters** (Cyrillic, Greek, Armenian, Cherokee, Coptic, Canadian syllabics ...) taken from the official Unicode confusables list (with the small hand-made table in `unicodecheck.py`, 470 in total). Generated file, do not edit by hand |
| `make_confusables.py` | Builds `confusables_data.py` from the Unicode list (`pip install confusable_homoglyphs`). Only needed to update the table, the dashboard does not use it |
| `fake_links.py` | Part 1: makes the practice links used for lookalike, scam-word and Unicode training (the UCI dataset has no link text) |
| `predictor.py` | The dashboard's brain: validates the link, asks the real-links model, applies the safety rules and the known websites, writes the explanation |
| `app.py` | The web server: the addresses (API) the page talks to |
| `db.py` | The database that stores every checked link |
| `real_world_test.py` | Tests every model of the project on 1,134 real links that we did not write (real phishing feeds and real websites), see section 5c |
| `build_model.py` | Trains both models and saves them. Used by the cloud build |
| `static/index.html`, `static/style.css`, `static/app.js` | The dashboard page (structure, look, behaviour) |

### Data and results
| File or folder | What it is |
|---|---|
| `phishing.csv` | Part 1 dataset: 11,055 rows, 30 features per website, answer `class` (1 = legitimate, -1 = phishing). Public UCI "Phishing Websites" data |
| `data/real_links_train.csv.gz` | Part 2 dataset: 90,000 real links (45,000 phishing, 45,000 legitimate) with their source. Compressed CSV, pandas reads it directly |
| `data/known_sites_top10k.txt` | The 10,000 most linked websites (Majestic Million, 2022), used as known websites by the dashboard |
| `data/real_world/` | The real test links: 584 phishing links (OpenPhish, Phishing.Database) and 550 legitimate links (popular websites, UNB ISCX-URL-2016). Plain text, one link per line |
| `results/` | Charts (`.png`) and tables (`.csv`) created by the notebooks and `real_world_test.py` |
| `requirements.txt`, `requirements-notebooks.txt` | The Python packages to install |
| `render.yaml`, `DEPLOY_CLOUD.md`, `.gitignore` | Cloud deployment: the settings for the Render platform, the step-by-step guide, and the files Git should skip |

### Files that do NOT open as text (this is normal)
| File | Why it cannot be opened |
|---|---|
| `models/model_real_links.joblib` | The **dashboard's model** (part 2), saved in binary form. `train_real_links.ipynb` creates it |
| `models/model_url_only.joblib` | The **part 1 model**, kept for the comparisons. `train.ipynb` creates it |
| `static/fonts/*.woff2` | Compressed **font files** (Bricolage Grotesque, Instrument Sans, JetBrains Mono) so the page looks the same offline |
| `static/vendor/chart.umd.js` | The **Chart.js** library that draws the charts. It is not our code (it is one very long line) |
| `phishscan.db` | The **database file**. It appears after the first start of the server. Delete it any time to reset the history |
| `__pycache__/` | Python creates this folder by itself when you run the code. It can be ignored or deleted |

---

## 4. How a link is judged (dashboard)
1. The text is checked: it must look like a real web link.
2. The link is cleaned (no `http://`, no `www.`, lower case) and turned into 34 numbers (`linkfeatures.py`). Before that, `unicodecheck.py` compares the letters on screen with the real characters of the address.
3. The real-links model (Histogram Gradient Boosting) gives a phishing probability.
4. **Safety rules** raise it to at least 90% when the link uses an IP address, a link shortener, an `@` in the address part, imitates a well-known brand, has letters that are not what they look like (see section 4b), or combines a free/cheap web ending (`.ml`, `.top`, `.xyz` ...) with scam words.
5. **Known websites** lower it to at most 5% when no rule fired and the link is on a known website: the real website of a brand in `lookalike.py`, or one of the 10,000 most linked websites. Hosting platforms where anyone can publish (`x.github.io`, `x.blogspot.com`, `x.web.app`, Google Sites and Forms ...) are never known.
6. A probability of 50% or more is shown as **phishing**.

The page explains the result in plain words: the hosting platform, a random-looking name, sign-in words, an e-mail address inside the link, a lookalike spelling of a brand, letters that are not what they look like ...

---

## 4b. The Unicode letter check

The same letter can be written with different characters. The Latin `a` (U+0061) and the Cyrillic `а` (U+0430) look identical, so `paypal.com` and `pаypal.com` are two different websites, but a person cannot tell them apart. `unicodecheck.py` reads the real characters of the address and looks for:

| What it finds | Example |
|---|---|
| Two alphabets mixed in one word | `pаypal.com` (Latin + Cyrillic) |
| A word of lookalike letters on a normal ending | `аррӏе.com` (all Cyrillic) |
| Styled or full-width letters | `ｐａｙｐａｌ.com` |
| A character that imitates `.` `-` or `/` | `google.com∕login.evil.xyz` (U+2215) |
| Hidden characters and text-direction controls | `pay​pal.com` (zero-width space U+200B) |
| Punycode that decodes to a fake | `xn--pypal-4ve.com` is shown as `pаypal.com` |
| Accents that turn a brand into another address | `paypál.com` |

The look-alike table comes from the official Unicode confusables list (see `make_confusables.py`). Every lookalike is replaced by the plain letter it imitates (the "skeleton"). If the skeleton is the real website of a known brand but the address is different, the link is flagged as an imitation of that brand. The brand and scam-word checks also read the skeleton, so `раypal-login.xyz` is judged like `paypal-login.xyz`.

Honest international names are **not** flagged by this check: a name written in one alphabet (`россия.рф`, `ελλάδα.gr`, `中国.cn`) or with accents (`münchen.de`) is fine. The dashboard shows the real punycode address and a table of every non-English character with its code (`U+0430`), its Unicode name and the letter it imitates.

---

## 5. Results

### 5a. Part 1 - UCI dataset (`train.ipynb`)

Held-out test set (20% of the cleaned data, 1,170 websites the model never saw):

| Feature set | Model | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|---|
| All 30 features | Random Forest | 94.7% | 95.9% | 93.7% | 94.8% |
| URL only (10 features) | Random Forest | 89.1% | 92.5% | 85.8% | 89.0% |

Only the URL-only features can be computed from a pasted link: the 30-feature model needs live information (domain age, traffic) that a link does not carry.

**Duplicate rows.** The dataset has 5,205 duplicate rows. With them, accuracy looks like 97.3%, but only because the same rows end up in both the training and test parts. Without them, the honest number is 94.7%.

**Lookalike and Unicode training** (section 5 of `train.ipynb`):

| Test | Before | After |
|---|---|---|
| Original dataset (accuracy) | 89.1% | 89.1% |
| Generated lookalike, scam-word and Unicode links (phishing caught) | 9% | 100% (accuracy 99.5%) |
| Hand-made realistic links (accuracy, 53 links, 7 of them Unicode tricks and 5 honest international names) | 66.0% | 100% |

The generated links follow patterns we wrote ourselves and the hand-made list is small, so the last two rows show that the model learned those patterns, not how it performs on real-world phishing.

**The original rows count three times in training** (`ORIGINAL_WEIGHT = 3` in `train.ipynb` and `build_model.py`). In the generated data every phishing link has a lookalike sign, so without this weight the model learned a wrong shortcut, "no lookalike sign = safe", and forgot what the real dataset taught it (plain `http`, a hyphen, extra subdomains). The test on real links (section 5c) showed it: that version caught only 12% of real phishing. With the weight, the model keeps both lessons and is as good as before on the original dataset (89.1%).

The model is trained with 6 new features: `FakeEnding`, `BrandOnWrongSite`, `NumberSwappedBrand`, `BrandTypo`, `ScamWords` (a free or cheap web ending together with scam words) and `UnicodeSpoof` (the letters on screen are not the real characters). The generated training links also include *tricky legitimate* links such as `garden-news.top` and `free-games.org`, so the model does not learn that a cheap ending or the word `free` alone means phishing. In the same way, honest international names (`münchen.de`, `россия.рф`, `中国.cn`) are in the training data as legitimate links, so the model does not learn that every non-English letter is suspicious.
### 5b. Part 2 - real links (`train_real_links.ipynb`)

**Training data:** 90,000 real links from three public datasets (PhiUSIIL 2024, Hannousse and Yahiouche 2021, ISCX-URL-2016) and home pages of popular websites (Majestic Million 2022). Every link is cleaned the same way first, because the sources saved their links differently: most legitimate links had no `http://` and almost all phishing links had it, so a model could "win" by looking at `http://` alone. The model never sees these parts.

**Test on websites never seen** (20% of the table, split so that a website, and every page under the same registered domain, is in only one part; whole hosting platforms can be missing from training, so this is a strict test):

| Model | Accuracy | Precision | Recall | F1 | False alarms | Saved size |
|---|---|---|---|---|---|---|
| Random Forest | 75.0% | 89.8% | 65.1% | 75.5% | 10.7% | 65.5 MB |
| **Histogram Gradient Boosting (chosen)** | **75.2%** | **91.8%** | **63.8%** | **75.2%** | **8.3%** | **0.4 MB** |
| Logistic Regression | 63.3% | 92.2% | 41.6% | 57.3% | 5.1% | 0.0 MB |

We chose Histogram Gradient Boosting: almost the same F1 as Random Forest, fewer false alarms, and a file 150 times smaller for a free cloud server. In this strict test, a third of the phishing websites are missed: many PhiUSIIL phishing links are just a website name (`finalexam-thegame.com`) on a platform the model never saw. Legitimate links are recognised 88% to 94% of the time, depending on the source.

### 5c. Test on real links (both parts)
`real_world_test.py` (also section 6 of `train.ipynb` and section 9 of `train_real_links.ipynb`) checks **1,134 real links** from **other sources and other dates** than all the training data, saved in `data/real_world/` so the result is the same on every run. Their websites were removed from the part 2 training data.

| Set | Links | Source |
|---|---|---|
| Fresh phishing | 284 | OpenPhish public feed, downloaded on 17 December 2026 (one link per website name) |
| Older phishing | 300 | random sample of the Phishing.Database list |
| Popular home pages | 300 | random sample of a top-10,000 website list |
| Real pages with a path | 250 | benign list of the UNB ISCX-URL-2016 dataset (articles, searches, products) |

Adult websites were removed from the samples. 2 links were skipped because they are not valid web links for the dashboard.

| Method | Real phishing caught | False alarms on real websites | Accuracy |
|---|---|---|---|
| Part 1: old model (10 UCI features) | 38.3% | 1.1% | 67.7% |
| Part 1: final model (16 features) | 41.7% | 1.3% | 69.3% |
| Safety rules alone | 4.1% | 0.2% | 50.5% |
| Part 2: real-links model alone | 85.1% | 5.3% | 89.8% |
| **Dashboard (real-links model + rules + known websites)** | **84.6%** | **4.4%** | **89.9%** |

One set at a time (share of links the dashboard calls phishing):

| Set | Part 1 final model | Dashboard |
|---|---|---|
| Fresh phishing (OpenPhish) | 71.8% | **93.3%** |
| Older phishing (Phishing.Database) | 13.0% | **76.3%** |
| Popular home pages (legitimate) | 0.0% | 4.3% |
| Real pages with a path (legitimate) | 2.8% | 4.4% |

**What this means, honestly**
* Part 2 catches **twice as much real phishing** as part 1 (85% against 42%), and the gain is largest on the harder, more varied older phishing (76% against 13%). The price is more false alarms: about 4 honest websites in 100 instead of 1.
* Part 1 looked good on its own test (89%) but not on real links. The lesson of the project: **test on data from another source**, not only on a split of your own data.
* Most of the fresh phishing is on **one platform**: 222 of the 284 links are on `pages.dev`, most of them from the same campaign. So the 93% depends a lot on that platform. The older phishing set (76%) is the fairer picture.
* The safety rules are precise (0.2% false alarms) but rare in real phishing (4%). They explain the verdict for brand imitations; the model does most of the catching.
* 93 of the 300 popular home pages are in the known-websites list. The list did not change the result on that set (4.3% with or without it): the false alarms there are websites outside the list with short names made of digits (`18183.com`, `222nf.com`).
* The model was improved twice after looking at early tests: hosting platforms are never "known" (a first version trusted `x.github.io` because `github.io` belongs to GitHub), and the endings reserved for schools and governments became a feature (`um5.ac.ma` was flagged). Both are general rules, not tuned to particular test links, but the test links were not completely unseen by us.

---

## 5d. Cloud deployment
The dashboard can run in the cloud (PaaS, Render free plan) and get a public HTTPS address. See `DEPLOY_CLOUD.md` for the steps and the limits of the free plan.

---

## 6. Limitations
* The model reads only the text of the link. It cannot see the page, the age of the domain or who owns it.
* The real-links model misses about 1 phishing link in 6 on real feeds (section 5c), mostly phishing on a normal-looking website name with no path, or on a hacked honest website. From the text alone, such a link looks like any small website.
* It gives about 4% false alarms on real websites. Short names with digits or that look random (`18183.com`, `222nf.com`), some long pages full of parameters, and honest names in some non-Latin alphabets (`中国.cn`) can be flagged. Moroccan websites that are not in the known list (`barid.ma`, `um5.ac.ma` ...) get a low risk but are not "known".
* Every website on a free hosting platform (`x.web.app`, `x.weebly.com`, `x.github.io` ...) gets a high risk, also honest ones: from the link alone, a student's portfolio and a fake bank page on the same platform look alike.
* The training data comes from datasets of 2016 to 2024, and the list of known websites from 2022. New kinds of phishing, and websites that became popular after 2022 (`claude.ai` for example), are not in them.
* Brand pages and Google Forms links: a phishing page hosted on a known website that lets anyone publish (Google Sites, Google Forms ...) is judged by the model, but a phishing page on a **hacked** known website is not caught, because known websites are trusted.
* A misspelling that differs from a brand by **two or more** letters (`goool.com`) is not treated as an imitation. It is just another word.
* A real word that is one letter away from a brand name (the English town `goole`, for example) can be flagged by mistake. We accepted this to catch `gogle.com` and `paypl.com`.
* The lookalike test links of part 1 were generated by our own patterns, so they do not measure real-world accuracy. The real-world measure is section 5c.
* The Unicode check uses the official Unicode confusables list, filtered to the alphabets used in real fake websites (470 characters). Alphabets of living languages that only look a little like Latin by coincidence (Arabic, Hebrew, Chinese, Japanese, Korean, Thai, Indic scripts, Tifinagh) are left out on purpose, otherwise honest websites would be flagged. A disguise made only of such characters would be missed.
* A short real word written **only** with letters that look Latin, on a `.com` or other Latin ending (the Greek word `ναι.com` for example), is flagged, like Chrome does (it shows such names as `xn--...`). The same word on `.gr` is fine.
* Honest Latin letters of real languages (the Turkish `ı`) are not flagged on their own. They only matter if the address imitates a known brand.
* Lookalike letters are checked in the **website name**. Non-English letters in the path (for example an Arabic Wikipedia article) are ignored, except hidden text-direction characters, which are flagged anywhere in the link.
* A real brand that mixes alphabets on purpose would be flagged. This is rare and we accepted it.
* The legitimate test pages "with a path" come from the same collection (ISCX-URL-2016) as part of the legitimate training links (other websites), so they are easier for the model than truly new pages.
* A risk score is an estimate, not a guarantee.
* On the free cloud plan the service sleeps after 15 minutes without visits and its history is erased on restart (see `DEPLOY_CLOUD.md`).
* Next steps: train on a large dataset of **real raw links** with more features read from the text (length of each part, digits, random-looking names, words in the path, free hosting platforms), add live signals such as domain age, and use a managed database in the cloud.
* Next steps: add live signals that the text cannot give (domain age, certificate, the page content), train on fresher legitimate links, and use a managed database in the cloud.

---

## 7. Folder map
```
phishscan/
  README.md                  this file
  train.ipynb                part 1: UCI dataset, lookalike links (read this first)
  train_real_links.ipynb     part 2: the model trained on real links (the dashboard's model)
  predict_url.ipynb          checks links with the saved model
  linkfeatures.py            part 2: link -> 34 features
  real_model.py              part 2: trains and saves the real-links model
  make_real_dataset.py       part 2: how the real training links were collected
  urlfeatures.py             part 1: link -> 16 features
  lookalike.py               lookalike brand detection, real brand websites
  unicodecheck.py            letters on screen vs real characters (homoglyphs, punycode)
  confusables_data.py        438 look-alike characters (generated from the Unicode list)
  make_confusables.py        builds confusables_data.py
  fake_links.py              part 1: practice links for training
  predictor.py               dashboard brain
  app.py                     web server
  db.py                      database
  build_model.py             trains and saves both models (used by the cloud build)
  real_world_test.py         tests every model on 1,134 real links (section 5c)
  render.yaml                cloud deployment settings (Render)
  DEPLOY_CLOUD.md            how to put the dashboard in the cloud
  phishing.csv               part 1 dataset
  requirements.txt           packages for the dashboard
  requirements-notebooks.txt packages for the notebooks
  data/real_links_train.csv.gz   part 2 dataset (90,000 real links)
  data/known_sites_top10k.txt    the 10,000 most linked websites
  data/real_world/           the real test links (phishing and legitimate)
  models/                    the two trained models (binary)
  results/                   charts and tables
  static/                    dashboard page, fonts, Chart.js
```

## License
The code is released under the MIT license (see `LICENSE`). The datasets in `data/` and `phishing.csv` come from third parties (UCI, PhiUSIIL, Hannousse and Yahiouche, ISCX-URL-2016, Majestic Million, OpenPhish, Phishing.Database) and keep their own licenses and terms of use.
