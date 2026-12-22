"""fake_links.py - makes practice links for training (helper file, you do not need to read it line by line).

WHY THIS FILE EXISTS
The original dataset has no link text, only numbers. So the model never saw links like
"google.c0m" or "paypa1-login.xyz". This file CREATES such links with random choices, so the
model can learn from them.

It makes seven kinds of links:
  1. real-brand links     -> legitimate   (www.google.com, github.com, ...)
  2. ordinary-site links  -> legitimate   (weather-news.org, ...)
  3. tricky legitimate    -> legitimate   (cheap ending but no scam words: garden-news.top,
                                           scam words but a normal ending: free-games.org)
  4. lookalike links      -> phishing     (g00gle.com, paypal-login.xyz, ...)
  5. scam-word links      -> phishing     (free-iphone-winner.top/claim, steam-community-gift.ml, ...)
  6. unicode lookalikes   -> phishing     (pаypal.com with a Cyrillic а, xn--pypal-4ve.com, ｐａｙｐａｌ.com, ...)
  7. honest international -> legitimate   (münchen.de, россия.рф, café-paris.fr, 中国.cn, ...)

train.ipynb calls make_set(...) to get a table with the features of each link.
The random generator is given a fixed seed, so the result is the same on every run.
"""
import random

import pandas as pd

from lookalike import LEGIT, CC_BRANDS, KEYWORDS
from lookalike import FREE_ENDINGS as FREE_END, CHEAP_ENDINGS as CHEAP_END, SCAM_WORDS as RULE_WORDS
from urlfeatures import url_features, LOOKALIKE
from unicodecheck import LETTER_SWAPS, ascii_host

# ---------------------------------------------------------------- building blocks
BRANDS = sorted(LEGIT)             # google, paypal, netflix, ...
SCAM_WORDS = sorted(KEYWORDS)      # login, secure, verify, ...
SUBDOMAINS = ["www", "mail", "login", "accounts", "support", "docs", "m", "blog", "shop", "help", ""]
PATHS = ["", "/", "/index.html", "/login", "/signin", "/search?q=news", "/about", "/account/verify",
         "/products/item123", "/watch?v=abc123", "/article/2024/05/title", "/secure/update.php?id=88231"]
COMMON_ENDINGS = ["com", "org", "net", "fr", "ma", "de", "co.uk", "io", "info", "es", "it", "eu"]
CHEAP_ENDINGS = ["tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "online", "site", "click",
                 "pw", "cc", "ru", "icu", "buzz"]
FAKE_ENDINGS = ["c0m", "c0", "n3t", "0rg", "con", "cim", "ocm", "comm", "coom", "cpm", "ner", "ogr"]
WORDS = ["weather", "recipes", "garden", "football", "museum", "library", "news", "travel", "school", "music",
         "photo", "blog", "shop", "health", "science", "history", "cinema", "sport", "cooking", "fashion",
         "games", "books", "art", "nature", "finance", "jobs", "maps", "radio", "forum", "wiki", "clinic",
         "studio", "market", "cafe"]
# letters that scammers replace with look-alike digits (o -> 0, l -> 1, ...)
SWAP = {"o": "0", "l": "1", "e": "3", "a": "4", "s": "5", "i": "1"}


def make_url(r, host, chance_https=0.5):
    """Adds http/https, an optional port and a path in front of / behind a host name."""
    if r.random() < chance_https:
        scheme = "https"
    else:
        scheme = "http"
    if r.random() < 0.05:                       # 5% of links use an unusual port
        port = ":" + r.choice(["8080", "8000", "8443"])
    else:
        port = ""
    return scheme + "://" + host + port + r.choice(PATHS)


# ---------------------------------------------------------------- legitimate links
def real_brand_url(r):
    """A link to a REAL brand website, for example https://mail.google.com/login"""
    brand = r.choice(BRANDS)
    domain = r.choice(sorted(LEGIT[brand]))
    if brand in CC_BRANDS and r.random() < 0.3:     # real country versions: google.fr, amazon.de ...
        domain = brand + "." + r.choice(["fr", "de", "co.uk", "com.ma", "es", "it"])
    sub = r.choice(SUBDOMAINS)
    if sub:
        host = sub + "." + domain
    else:
        host = domain
    return make_url(r, host, 0.95)


def ordinary_site_url(r):
    """A link to an ordinary small website made of normal words, for example blog.cooking-music.org"""
    name = r.choice(WORDS)
    if r.random() < 0.5:                            # sometimes two words
        if r.random() < 0.15:
            name = name + "-"
        name = name + r.choice(WORDS)
    sub = r.choice(["www", "", "blog", "shop"])
    if sub:
        host = sub + "." + name + "." + r.choice(COMMON_ENDINGS)
    else:
        host = name + "." + r.choice(COMMON_ENDINGS)
    return make_url(r, host, 0.8)


# ---------------------------------------------------------------- phishing links
def swap_letters(r, brand):
    """google -> g00gle   paypal -> paypa1"""
    positions = [i for i in range(len(brand)) if brand[i] in SWAP]
    if not positions:
        return brand.replace("m", "rn", 1)          # m -> rn looks almost the same
    how_many = min(len(positions), r.choice([1, 1, 2]))
    chosen = r.sample(positions, how_many)
    new_name = ""
    for i in range(len(brand)):
        if i in chosen:
            new_name = new_name + SWAP[brand[i]]
        else:
            new_name = new_name + brand[i]
    return new_name


def make_typo(r, brand):
    """google -> gooogle (extra letter), gogle (missing letter), goolge (swapped letters)"""
    i = r.randrange(1, len(brand) - 1)
    op = r.choice(["insert", "delete", "swap", "double"])
    if op == "insert":
        return brand[:i] + r.choice("abcdefghijklmnopqrstuvwxyz") + brand[i:]
    if op == "delete":
        return brand[:i] + brand[i + 1:]
    if op == "swap":
        if i + 2 <= len(brand):
            return brand[:i] + brand[i + 1] + brand[i] + brand[i + 2:]
        return brand
    return brand[:i] + brand[i] + brand[i:]         # "double": repeat one letter


def lookalike_phish_url(r):
    """A phishing link that imitates a brand. Four different tricks are used (see lookalike.py)."""
    b = r.choice(BRANDS)
    k = r.choice(SCAM_WORDS)
    w = r.choice(WORDS)
    end = r.choice(COMMON_ENDINGS + CHEAP_ENDINGS * 2)
    trick = r.choice(["wrong_site", "wrong_site", "swapped", "typo", "fake_ending"])

    if trick == "wrong_site":            # real brand name, but on a website that is not theirs
        host = r.choice([f"{b}-{k}.{end}", f"{k}-{b}.{end}", f"{b}{k}.{end}", f"{b}.{k}-{w}.{end}",
                         f"{k}.{b}.{w}.{end}", f"{b}-{k}-{w}.{end}", f"{b}.{end}"])
    elif trick == "swapped":             # g00gle, paypa1
        h = swap_letters(r, b)
        host = r.choice([f"{h}.{end}", f"{h}-{k}.{end}", f"{k}-{h}.{end}", f"www.{h}.{end}", f"{h}.{k}-{w}.{end}"])
    elif trick == "typo":                # gooogle, paypall
        t = make_typo(r, b)
        host = r.choice([f"{t}.{end}", f"www.{t}.{end}", f"{t}-{k}.{end}"])
    else:                                # google.c0m, paypal.con
        f = r.choice(FAKE_ENDINGS)
        host = r.choice([f"www.{b}.{f}", f"{b}.{f}", f"{b}-{k}.{f}", f"{w}.{f}"])
    return make_url(r, host, 0.5)


# ---------------------------------------------------------------- scam-word links (no brand needed)
NEUTRAL = WORDS + ["steam", "community", "docs", "parcel", "crypto", "casino", "photos", "cloud"]
SCAM_PATHS = ["", "/", "/claim", "/claim?id=123", "/verify?id=88231", "/win/prize", "/invoice-2291.pdf",
              "/gift/free", "/login", "/index.html", "/account/update"]


def scam_phish_url(r):
    """A phishing link with scam words and a free or cheap web ending, for example free-iphone-winner.top/claim"""
    pool = sorted(RULE_WORDS)
    parts = [r.choice(pool)]                         # at least one scam word
    for _ in range(r.choice([0, 1, 2])):
        if r.random() < 0.5:
            parts.append(r.choice(pool))
        else:
            parts.append(r.choice(NEUTRAL))
    r.shuffle(parts)
    host = "-".join(parts) + "." + r.choice(sorted(FREE_END) + sorted(CHEAP_END))
    if r.random() < 0.2:
        host = "www." + host
    if r.random() < 0.5:
        scheme = "https"
    else:
        scheme = "http"
    return scheme + "://" + host + r.choice(SCAM_PATHS)


def tricky_legit_url(r):
    """A legitimate link that LOOKS a little like a scam, so the model does not learn the wrong lesson."""
    if r.random() < 0.5:
        # cheap web ending but ordinary words, for example garden-news.top
        host = r.choice(NEUTRAL) + "-" + r.choice(WORDS) + "." + r.choice(sorted(CHEAP_END))
    else:
        # scam words but a normal web ending, for example support.garden.org or free-games.com
        word = r.choice(sorted(RULE_WORDS))
        host = r.choice([word + "-" + r.choice(WORDS), word + "." + r.choice(WORDS), r.choice(WORDS) + "-" + word])
        host = host + "." + r.choice(COMMON_ENDINGS)
    return make_url(r, host, 0.8)


# ---------------------------------------------------------------- unicode links (letters that are not what they look like)
ACCENTS = {"a": "\u00e1", "e": "\u00e9", "i": "\u00ed", "o": "\u00f3", "u": "\u00fc"}


def spoof_name(r, name):
    """paypal -> pаypal (Cyrillic а).  Replaces 1 or 2 letters by letters of another alphabet that look the same."""
    spots = [i for i, c in enumerate(name) if c in LETTER_SWAPS]
    if not spots:
        return None
    chosen = r.sample(spots, min(len(spots), r.choice([1, 1, 2])))
    return "".join(r.choice(LETTER_SWAPS[c]) if i in chosen else c for i, c in enumerate(name))


def unicode_phish_url(r):
    """A phishing link whose letters are not what they look like (see unicodecheck.py for the tricks)."""
    b = r.choice(BRANDS)
    k = r.choice(SCAM_WORDS)
    w = r.choice(WORDS)
    domain = r.choice(sorted(LEGIT[b]))                              # the real website, e.g. paypal.com
    name, _, ending = domain.partition(".")
    if len(name) < 3:                                                # too short to disguise (x.com ...)
        return None
    end = r.choice(["com"] * 3 + COMMON_ENDINGS + CHEAP_ENDINGS)
    trick = r.choice(["cyrillic", "cyrillic", "cyrillic", "punycode", "punycode", "fullwidth", "hidden", "slash", "accent"])

    if trick in ("cyrillic", "punycode"):
        fake = spoof_name(r, name)
        if fake is None:
            return None
        host = r.choice([f"{fake}.{ending}", f"www.{fake}.{ending}", f"{fake}-{k}.{end}", f"{k}-{fake}.{end}",
                         f"{fake}.{k}-{w}.{end}", f"{fake}.{end}"])
        if trick == "punycode":
            host = ascii_host(host)                                  # what you see in many phishing mails: xn--...
    elif trick == "fullwidth":
        fake = "".join(chr(ord(c) + 0xFEE0) if c.isalpha() and r.random() < 0.7 else c for c in name)
        host = r.choice([f"{fake}.{ending}", f"{fake}-{k}.{end}"])
    elif trick == "hidden":
        i = r.randrange(1, len(name))
        host = r.choice([f"{name[:i]}\u200b{name[i:]}.{ending}", f"{name[:i]}\u00ad{name[i:]}-{k}.{end}"])
    elif trick == "slash":
        host = f"{domain}\u2215{k}.{w}.{end}"
    else:                                                            # accent: paypál.com
        spots = [i for i, c in enumerate(name) if c in ACCENTS]
        if not spots:
            return None
        i = r.choice(spots)
        host = f"{name[:i]}{ACCENTS[name[i]]}{name[i + 1:]}.{ending}"
    return make_url(r, host, 0.6)


IDN_HOSTS = ["m\u00fcnchen.de", "k\u00f6ln.de", "b\u00fccher.de", "stra\u00dfe.de", "caf\u00e9-paris.fr", "fran\u00e7ais.fr",
             "espa\u00f1ol.es", "\u00f8l.dk", "k\u00f8benhavn.dk", "\u00f6sterreich.at", "z\u00fcrich.ch",
             "\u0440\u043e\u0441\u0441\u0438\u044f.\u0440\u0444", "\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444",
             "\u044f\u043d\u0434\u0435\u043a\u0441.com", "\u4e2d\u56fd.cn", "\u4e2d\u6587.com", "\u65e5\u672c\u8a9e.jp",
             "\u03b5\u03bb\u03bb\u03ac\u03b4\u03b1.gr", "\u0645\u062b\u0627\u0644.\u0645\u0635\u0631", "\ud55c\uad6d.kr"]


def legit_idn_url(r):
    """An honest international link: normal words with accents, or a name written in one alphabet only."""
    if r.random() < 0.5:
        host = r.choice(IDN_HOSTS)
    else:
        word = r.choice(WORDS)
        spots = [i for i, c in enumerate(word) if c in ACCENTS]
        if spots:
            i = r.choice(spots)
            word = word[:i] + ACCENTS[word[i]] + word[i + 1:]
        else:
            word = word + "\u00e9"
        host = r.choice(["", "www."]) + word + "." + r.choice(COMMON_ENDINGS)
    if r.random() < 0.3:
        host = ascii_host(host)                                      # honest punycode form: xn--mnchen-3ya.de
    return make_url(r, host, 0.85)


# ---------------------------------------------------------------- the function used by train.ipynb
def make_set(n_brand, n_ordinary, n_tricky, n_phish, n_scam, seed, n_unicode=0, n_idn=0):
    """Makes a table: one row per link, with the 16 features, label (1 = phishing) and the link itself."""
    r = random.Random(seed)                         # fixed seed -> same links every time
    links = []                                      # list of (link, label, kind)
    for _ in range(n_brand):
        links.append((real_brand_url(r), 0, "real brand"))
    for _ in range(n_ordinary):
        links.append((ordinary_site_url(r), 0, "ordinary site"))
    for _ in range(n_tricky):
        links.append((tricky_legit_url(r), 0, "tricky legitimate"))

    made = 0
    skipped = 0
    while made < n_phish:
        link = lookalike_phish_url(r)
        features = url_features(link)
        # keep the link only if at least one lookalike feature really fires
        found = False
        for name in LOOKALIKE:
            if features[name]:
                found = True
        if found:
            links.append((link, 1, "lookalike"))
            made = made + 1
        else:
            skipped = skipped + 1

    made = 0
    while made < n_scam:
        link = scam_phish_url(r)
        if url_features(link)["ScamWords"] == 1:     # keep it only if the scam-word sign really fires
            links.append((link, 1, "scam words"))
            made = made + 1

    made = 0
    while made < n_unicode:
        link = unicode_phish_url(r)
        if link is not None and url_features(link)["UnicodeSpoof"] == 1:    # keep it only if the sign really fires
            links.append((link, 1, "unicode lookalike"))
            made = made + 1

    for _ in range(n_idn):
        links.append((legit_idn_url(r), 0, "honest international"))

    rows = []
    for link, label, kind in links:
        row = url_features(link)
        row["label"] = label
        row["kind"] = kind
        row["url"] = link
        rows.append(row)
    table = pd.DataFrame(rows)
    print(f"seed {seed}: {len(table)} links ({n_phish} lookalike + {n_scam} scam-word + {n_unicode} unicode phishing, "
          f"{n_brand + n_ordinary + n_tricky + n_idn} legitimate); {skipped} generated links had no lookalike sign and were dropped")
    return table
