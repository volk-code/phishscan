"""linkfeatures.py - turns the TEXT of a link into the numbers read by the real-links model (train_real_links.ipynb).

The first model of the project (train.ipynb) had to use the 10 numbers of the UCI dataset, because that dataset contains
no links. The real-links model is trained on real links, so it can read much more from the text. Every feature below is a
simple question about the link, so the dashboard can still explain its answer.

BEFORE THE FEATURES ARE COMPUTED the link is cleaned the same way for every source (see clean_link):
  * "http://", "https://" and a leading "www." are removed, and the link is put in lower case.
    Reason: in the training data the legitimate links were often saved without "http://" or "www." and in lower or mixed
    case, while the phishing links were not. A model would learn "no http:// = legitimate", which says nothing about phishing.
    So the model never sees these parts. (The dashboard still shows whether a link uses https, as information.)

GROUPS OF FEATURES
  Website name   length, dots, hyphens, digits, how random it looks (entropy), longest word, IP address, web ending
                 (free, cheap, country, or reserved for schools and governments like .gov .edu .ac.ma)
  Hosting        a free website builder or hosting platform that scammers use a lot (the list is learned from the
                 training data, see shared_platforms), a link shortener
  Path           length, number of folders, query parameters, digits, file type (.php .html), an e-mail address inside
  Words          login / verify / account ... words in the link, words of another brand
  Lookalikes     the checks of lookalike.py and unicodecheck.py (fake ending, brand on the wrong site, g00gle, gogle,
                 scam words with a cheap ending, letters that are not what they look like)
"""
import math
import re
from collections import Counter

from lookalike import brand_analysis, registered_domain, scam_word_reasons
from unicodecheck import _decode_host, report_for_url
from urlfeatures import is_shortener

FREE_ENDINGS = {"tk", "ml", "ga", "cf", "gq"}
CHEAP_ENDINGS = {"xyz", "top", "work", "click", "icu", "buzz", "online", "site", "cc", "pw", "info", "live", "shop",
                 "store", "club", "vip", "rest", "fit", "monster", "cyou", "sbs", "cfd", "lol", "bond", "beauty", "quest"}
# words that phishing links use to look official or urgent
SENSITIVE_WORDS = ["login", "signin", "sign-in", "logon", "verify", "verification", "account", "update", "secure",
                   "security", "banking", "confirm", "password", "webscr", "wallet", "recover", "unlock", "billing",
                   "invoice", "payment", "suspend", "authenticate", "auth", "session", "validate", "support", "appeal",
                   "claim", "reward", "gift", "bonus", "free", "admin", "office365", "owa", "webmail", "mailbox"]
# endings that only schools, universities, governments and armies can register: .gov .edu .ac.ma .gov.ma .ac.uk ...
RESTRICTED = {"gov", "edu", "mil", "ac", "gouv", "gob", "govt"}
FILE_TYPES = (".php", ".html", ".htm", ".asp", ".aspx", ".js", ".exe", ".zip", ".cgi")

NAMES = ["host_length", "host_dots", "host_hyphens", "host_digits", "host_entropy", "longest_host_word", "is_ip",
         "free_ending", "cheap_ending", "country_ending", "ending_length", "restricted_ending",
         "shared_platform", "shortener",
         "url_length", "path_length", "path_folders", "query_length", "query_params", "path_digits",
         "file_type", "email_in_link", "at_sign", "double_slash", "percent_codes", "special_chars",
         "sensitive_words", "brand_in_path",
         "fake_ending", "brand_on_wrong_site", "number_swapped_brand", "brand_typo", "scam_words", "unicode_spoof"]


def clean_link(url):
    """'HTTPS://WWW.PayPal.com/Login' -> 'paypal.com/login'  (no scheme, no leading www., lower case)"""
    u = url.strip()
    u = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", "", u)
    u = u.lower()
    if u.startswith("www."):
        u = u[4:]
    return u


def entropy(text):
    """How random a word looks: 'google' about 1.9, 'k6x5pe83qz' about 3.3 (Shannon entropy in bits per letter)."""
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values())


def split_link(clean):
    """'login.example.com:8080/a/b.php?x=1' -> host, path, query"""
    m = re.match(r"([^/?#]*)([^?#]*)\??([^#]*)", clean)
    authority, path, query = m.group(1), m.group(2), m.group(3)
    host = authority.rsplit("@", 1)[-1]
    host = re.sub(r":\d+$", "", host)
    return host, path, query


def shared_platforms(hosts, labels, min_hosts=20, min_phish_share=0.8):
    """Learns the list of hosting platforms from the training data: a registered domain (pages.dev, web.app, weebly.com ...)
    on which at least `min_hosts` different phishing websites were found, and where at least 80% of its websites are
    phishing. Anyone can create a website there for free, which is why scammers like them."""
    phish_hosts, all_hosts = Counter(), Counter()
    for host, y in set(zip(hosts, labels)):
        reg = registered_domain(host)
        if host == reg:                                   # the platform's own home page does not count
            continue
        all_hosts[reg] += 1
        if y == 1:
            phish_hosts[reg] += 1
    return sorted(reg for reg, n in phish_hosts.items()
                  if n >= min_hosts and n / all_hosts[reg] >= min_phish_share)


def link_features(url, platforms=()):
    """Returns a dict with the numbers listed in NAMES. `platforms` is the list made by shared_platforms."""
    clean = clean_link(url)
    host, path, query = split_link(clean)
    if "xn--" in host:                      # punycode (xn--mnchen-3ya.de): judge the name a person sees (münchen.de)
        host = _decode_host(host)[0]
    labels = [x for x in host.split(".") if x]
    ending = labels[-1] if labels else ""
    reg = registered_domain(host) if host else ""
    name = reg.split(".")[0] if reg else ""
    is_ip = bool(re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", host))
    host_words = [w for w in re.split(r"[.\-]", host) if w]
    full = host + path + ("?" + query if query else "")

    # the lookalike and Unicode checks need a full link
    uni = report_for_url("http://" + clean)
    look_host = uni["skeleton_host"] or host
    a = brand_analysis(look_host)
    brand_path = 0                                         # a brand name in the path of someone else's website
    for brand in ("paypal", "apple", "microsoft", "office365", "outlook", "netflix", "amazon", "google", "facebook",
                  "instagram", "whatsapp", "dhl", "fedex", "usps", "chase", "wellsfargo", "bankofamerica", "coinbase",
                  "binance", "metamask", "ledger", "dropbox", "docusign", "adobe", "linkedin", "yahoo", "aol", "steam"):
        if brand in path + query and brand not in reg:
            brand_path = 1
            break

    f = {
        "host_length": len(host),
        "host_dots": host.count("."),
        "host_hyphens": host.count("-"),
        "host_digits": sum(ch.isdigit() for ch in host),
        "host_entropy": round(entropy(name), 3),
        "longest_host_word": max((len(w) for w in host_words), default=0),
        "is_ip": int(is_ip),
        "free_ending": int(ending in FREE_ENDINGS),
        "cheap_ending": int(ending in CHEAP_ENDINGS),
        "country_ending": int(len(ending) == 2 and ending.isalpha()),
        "ending_length": len(ending),
        "restricted_ending": int(ending in RESTRICTED or (len(labels) >= 3 and labels[-2] in RESTRICTED)),
        "shared_platform": int(reg in platforms and host != reg),
        "shortener": int(is_shortener(host)),
        "url_length": len(full),
        "path_length": len(path),
        "path_folders": path.count("/"),
        "query_length": len(query),
        "query_params": query.count("&") + (1 if query else 0),
        "path_digits": sum(ch.isdigit() for ch in path + query),
        "file_type": int(path.endswith(FILE_TYPES) or any(t + "/" in path for t in (".php",))),
        "email_in_link": int(bool(re.search(r"[a-z0-9._%+\-]+(@|%40)[a-z0-9.\-]+\.[a-z]{2,}", path + "?" + query))),
        "at_sign": int("@" in clean.split("/", 1)[0]),
        "double_slash": int("//" in path),
        "percent_codes": clean.count("%"),
        "special_chars": sum(clean.count(c) for c in "=&_~+!*,;$"),
        "sensitive_words": sum(w in full for w in SENSITIVE_WORDS),
        "brand_in_path": brand_path,
        "fake_ending": int(a["bad_tld"] is not None),
        "brand_on_wrong_site": int(bool(a["exact"])),
        "number_swapped_brand": int(bool(a["homoglyph"])),
        "brand_typo": int(bool(a["typo"])),
        "scam_words": int(bool(scam_word_reasons(look_host, path + " " + query))),
        "unicode_spoof": int(uni["spoof"]),
    }
    return f
