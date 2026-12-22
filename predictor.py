"""predictor.py - the "brain" of the dashboard.

For one link it:  1) checks that the text is a valid web link,  2) computes the features of linkfeatures.py,
3) asks the real-links model (train_real_links.ipynb) for a phishing probability,  4) applies the safety rules
and the list of known websites,  5) builds the plain-language explanation shown on the page.
The same logic, in a shorter form, is in predict_url.ipynb.
"""
import re
from pathlib import Path

import joblib
import pandas as pd
from publicsuffixlist import PublicSuffixList

from linkfeatures import link_features
from lookalike import LEGIT, brand_reasons, is_legit, registered_domain, scam_word_reasons
from unicodecheck import report_for_url, safe_urlparse
from urlfeatures import is_ip_host, is_shortener

BASE = Path(__file__).resolve().parent


def _retrain():
    """Rebuilds the real-links model (used if the saved file cannot be loaded). See real_model.py."""
    from real_model import train_and_save
    return train_and_save()


try:
    bundle = joblib.load(BASE / "models" / "model_real_links.joblib")   # trained by train_real_links.ipynb
except Exception:                                                       # missing file or different scikit-learn version
    print("Saved model could not be loaded. Rebuilding it (real_model.py, about one minute) ...")
    bundle = _retrain()
PLATFORMS = set(bundle["platforms"])
RULE_FLOOR = 0.90        # a safety rule fired: the risk is at least 90%
KNOWN_CEILING = 0.05     # the real website of a known brand (google.com, paypal.com ...): the risk is at most 5%

SECOND_LEVEL = {"co", "com", "org", "net", "ac", "gov", "edu"}


class BadURL(ValueError):
    pass


def normalize(url: str):
    url = (url or "").strip()
    if not url:
        raise BadURL("Enter a link to check.")
    if len(url) > 2048:
        raise BadURL("That link is longer than 2,048 characters.")
    if re.search(r"\s", url):
        raise BadURL("A link cannot contain spaces. Enter a full web link, for example https://example.com.")
    if "://" not in url:
        url = "http://" + url
    try:
        p = safe_urlparse(url)
        host = p.hostname
        p.port  # raises ValueError for a bad port
    except ValueError:
        raise BadURL("That does not look like a web link. Try something like https://example.com.")
    valid_name = bool(host) and re.fullmatch(r"[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)+", host)
    valid_ip = bool(host) and re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", host)
    # international names (münchen.de, россия.рф, lookalike letters ...) are not plain ASCII: accept them here,
    # unicodecheck.py decides whether they are honest or fake
    valid_idn = bool(host) and not host.isascii() and bool(re.search(r"[.\u3002\uff0e\uff61]", host))
    if p.scheme not in ("http", "https") or not (valid_name or valid_ip or valid_idn):
        raise BadURL("That does not look like a web link. Try something like https://example.com.")
    return url, p


# Known websites: the brand websites of lookalike.py + the 10,000 most linked websites (data/known_sites_top10k.txt)
with open(BASE / "data" / "known_sites_top10k.txt", encoding="utf-8") as _fh:
    TOP_SITES = {line.strip() for line in _fh if line.strip() and not line.startswith("#")}
# Websites where ANYONE can publish a page: the brand owns the address, not the page. They are never "known".
#  * the "private" part of the Public Suffix List (x.github.io, x.blogspot.com, x.web.app, x.pages.dev ...)
#  * the hosting platforms learned from the training data (PLATFORMS) and a few big ones of our own
#  * Google Sites, Google Forms and Google storage, often used for phishing pages
_PSL_ALL, _PSL_ICANN = PublicSuffixList(), PublicSuffixList(only_icann=True)
USER_CONTENT = {"blogspot.com", "github.io", "githubusercontent.com", "googleusercontent.com", "dropboxusercontent.com",
                "amazonaws.com", "sharepoint.com", "azurewebsites.net", "windowsazure.com", "appspot.com"}
USER_CONTENT_HOSTS = {"sites.google.com", "docs.google.com", "forms.gle", "storage.googleapis.com",
                      "firebasestorage.googleapis.com"}


def is_user_content(host):
    reg = registered_domain(host)
    return (_PSL_ALL.publicsuffix(host) != _PSL_ICANN.publicsuffix(host) or reg in USER_CONTENT or reg in PLATFORMS
            or host in USER_CONTENT_HOSTS)


def known_site(host):
    """The registered website if it is a known website (google.com, paypal.com, amazon.fr, bbc.co.uk ...), else None."""
    host = (host or "").lower()
    if not host or is_user_content(host):
        return None
    reg = registered_domain(host)
    if reg in TOP_SITES or any(is_legit(brand, reg) for brand in LEGIT):
        return reg
    return None


def decide(model_probability, reasons, known):
    """The final risk: safety rules raise it, a known website lowers it, otherwise the model decides."""
    if reasons:
        return max(model_probability, RULE_FLOOR)
    if known:
        return min(model_probability, KNOWN_CEILING)
    return model_probability


def rule_reasons(p, uni):
    host = p.hostname or ""
    look_host = uni["skeleton_host"] or host        # lookalike letters replaced by the plain letters they imitate
    out = []
    if is_ip_host(host):
        out.append("Uses an IP address instead of a website name")
    if is_shortener(host):
        out.append("Uses a link shortener that hides the real destination")
    if p.username is not None:
        out.append("Has an @ in the address, which hides the real website")
    out.extend(uni["reasons"])
    out.extend(brand_reasons(look_host))
    out.extend(scam_word_reasons(look_host, p.path + " " + p.query))
    return out


def signals(f, url, p, known):
    """The things the model looks at, in plain words. f = the numbers of linkfeatures.py. status: good | warn | bad"""
    host = p.hostname or ""

    def S(name, status, text):
        return {"name": name, "status": status, "text": text}

    uni = report_for_url(url)
    look = brand_reasons(uni["skeleton_host"] or host)
    if not look and uni["impersonates"]:
        look = [f"Imitates {uni['impersonates']} with letters that are not what they look like"]
    ending = host.rsplit(".", 1)[-1] if "." in host else ""
    random_name = f["host_entropy"] >= 3.3 or f["host_digits"] >= 4
    long_path = f["path_folders"] >= 4 or f["url_length"] >= 100
    return [
        S("Known website", "good" if known else "warn",
          f"{known} is a well-known website (brand list or the 10,000 most linked websites)" if known
          else "Not in our list of well-known websites"),
        S("Secure connection", "good" if p.scheme == "https" else "warn",
          "Uses https" if p.scheme == "https" else "Uses plain http (most phishing uses https too, so this is only a hint)"),
        S("Website name", "bad" if f["is_ip"] or is_ip_host(host) else "good",
          "Uses a raw IP address" if f["is_ip"] or is_ip_host(host) else "Uses a normal domain name"),
        S("Hosting", "bad" if f["shared_platform"] else "good",
          f"Hosted on {registered_domain(host)}, a free platform where scammers often build fake pages"
          if f["shared_platform"] else "Not on a free hosting platform that scammers use a lot"),
        S("Link shortener", "bad" if f["shortener"] else "good",
          "Hides the destination behind a shortener" if f["shortener"] else "Not a shortened link"),
        S("Hidden @ sign", "bad" if f["at_sign"] else "good",
          "Contains an @ sign before the website name" if f["at_sign"] else "No @ sign hiding the website"),
        S("Random-looking name", "warn" if random_name else "good",
          "The website name looks random or has many digits" if random_name else "The website name looks like words"),
        S("Hyphens and dots", "warn" if f["host_hyphens"] >= 2 or f["host_dots"] >= 3 else "good",
          f"{f['host_hyphens']} hyphens and {f['host_dots']} dots in the website name"),
        S("Web ending", "bad" if f["free_ending"] else ("warn" if f["cheap_ending"] else "good"),
          f"'.{ending}' is a free web ending that scammers love" if f["free_ending"] else
          (f"'.{ending}' is a cheap web ending, common in scams" if f["cheap_ending"] else f"'.{ending}' is a common web ending")),
        S("Path", "warn" if long_path or f["file_type"] else "good",
          ("A long path with many folders" if long_path else "Points to a script or file (.php, .html ...)")
          if long_path or f["file_type"] else "Short and simple"),
        S("Sign-in words", "warn" if f["sensitive_words"] else "good",
          f"{f['sensitive_words']} word(s) like login, verify, account, update" if f["sensitive_words"] else "No login or urgency words"),
        S("E-mail in the link", "bad" if f["email_in_link"] else "good",
          "Contains an e-mail address, typical of a personalised phishing link" if f["email_in_link"] else "No e-mail address inside"),
        S("Lookalike name", "bad" if look else "good",
          look[0] if look else "Does not imitate a well-known brand or use a fake web ending"),
        S("Letter check", "bad" if uni["spoof"] else ("warn" if uni["idn"] else "good"),
          uni["reasons"][0] if uni["spoof"] else
          ("Contains non-English letters, all consistent with one alphabet" if uni["idn"]
           else "Every letter is a plain ASCII character, what you see is what it is")),
    ]


def anatomy(url, p):
    """Splits the link into labelled pieces so the page can mark risky parts on the link itself."""
    host = p.hostname or ""
    segs = [{"text": p.scheme + "://", "kind": "scheme",
             "flag": "warn" if p.scheme == "http" else None,
             "note": "Not encrypted" if p.scheme == "http" else None}]
    if p.username is not None:
        ui = p.username + (":" + p.password if p.password else "")
        segs.append({"text": ui + "@", "kind": "userinfo", "flag": "bad", "note": "Anything before @ is ignored by the browser"})
    if is_ip_host(host):
        segs.append({"text": host, "kind": "domain", "flag": "bad", "note": "IP address"})
    else:
        labels = host.split(".")
        k = 3 if (len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2) else 2
        k = min(k, len(labels))
        sub, dom = labels[:-k], ".".join(labels[-k:])
        if sub:
            sub_text = ".".join(sub) + "."
            many = len(sub) >= 2
            hy = "-" in sub_text
            segs.append({"text": sub_text, "kind": "subdomain",
                         "flag": "warn" if (many or hy) else None,
                         "note": "Several subdomains" if many else ("Hyphen" if hy else None)})
        flag, note = None, None
        if is_shortener(host):
            flag, note = "bad", "Link shortener"
        elif registered_domain(host) in PLATFORMS and host != registered_domain(host):
            flag, note = "bad", "Free hosting platform"
            if sub:
                segs[-1].update(flag="warn", note="Name chosen by whoever made the page")
        elif "-" in dom:
            flag, note = "warn", "Hyphen in domain"
        uni = report_for_url(url)
        look = brand_reasons(uni["skeleton_host"] or host)
        if look:
            flag, note = "bad", look[0]
        if uni["spoof"]:
            flag, note = "bad", "Letters are not what they look like"
        segs.append({"text": dom, "kind": "domain", "flag": flag, "note": note})
    try:
        port = p.port
    except ValueError:
        port = None
    if port is not None:
        segs.append({"text": f":{port}", "kind": "port",
                     "flag": "warn" if port not in (80, 443) else None,
                     "note": "Unusual port" if port not in (80, 443) else None})
    # everything after the address part (netloc keeps the original capital letters, the hostname does not)
    rest = url[url.index("://") + 3 + len(p.netloc):]
    if rest:
        segs.append({"text": rest, "kind": "path",
                     "flag": "bad" if "//" in rest else None,
                     "note": "Hidden redirect" if "//" in rest else None})
    return segs


def analyze_many(urls):
    """Checks a list of links and returns one result (verdict, risk, reasons, signals) per link."""
    prepared = [normalize(u) for u in urls]
    rows = [link_features(u, PLATFORMS) for u, p in prepared]
    X = pd.DataFrame(rows)[bundle["features"]]
    proba = bundle["model"].predict_proba(X)[:, 1]
    results = []
    for (u, p), f, model_prob in zip(prepared, rows, proba):
        uni = report_for_url(u)
        reasons = rule_reasons(p, uni)
        known = None if uni["spoof"] else known_site(p.hostname)
        prob = decide(float(model_prob), reasons, known)
        results.append({
            "url": u, "probability": round(prob, 4), "risk": round(prob * 100),
            "model_probability": round(float(model_prob), 4),
            "verdict": "phishing" if prob >= 0.5 else "safe",
            "reasons": reasons, "known_site": known,
            "signals": signals(f, u, p, known), "segments": anatomy(u, p),
            "unicode": {k: uni[k] for k in ("spoof", "idn", "host", "ascii_host", "skeleton_host", "impersonates", "chars")},
        })
    return results


def analyze(url):
    return analyze_many([url])[0]
