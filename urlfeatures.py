"""urlfeatures.py - turns a link into the 16 numbers (features) that the model reads.

A model cannot read text, it needs numbers. For every link we answer 16 simple questions.
Most answers are  1 = looks normal  and  -1 = looks suspicious  (a few use 0 = in between).

  Feature             Question it answers
  ------------------  ------------------------------------------------------------
  UsingIP             Is the website an IP address (192.168.1.5) instead of a name?
  LongURL             Is the link long? (long links hide things)
  ShortURL            Is it a shortened link (bit.ly ...)?
  Symbol              Does it contain an @ sign?
  Redirecting         Is there a second // inside the link?
  PrefixSuffix        Does the website name contain a hyphen (-)?
  SubDomains          How many dots does the link have?
  HTTPS               Does it start with https?
  NonStdPort          Does it use an unusual port number?
  HTTPSDomainURL      Is the word "https" written inside the website name?
  FakeEnding          Is the web ending fake, like .c0m or .con?          (1 = yes)
  BrandOnWrongSite    Does it use a brand name on a website that is not theirs?
  NumberSwappedBrand  Is a brand written with digits, like g00gle?
  BrandTypo           Is a brand misspelled by one letter, like gooogle or gogle?
  ScamWords           Does a free/cheap web ending (.ml .top .xyz) come with scam words (free, winner, claim)?
  UnicodeSpoof        Are the letters on screen different from the real characters (Cyrillic "а" posing as "a",
                      full-width letters, hidden characters, a fake "/")?  (1 = yes, see unicodecheck.py)

The same file is used by train.ipynb, predict_url.ipynb and the dashboard, so training and
prediction always compute the features in the same way.
"""
import re

from lookalike import brand_analysis, scam_word_reasons
from unicodecheck import report_for_url, safe_urlparse

SHORTENER_DOMAINS = {
    "bit.ly", "goo.gl", "shorte.st", "go2l.ink", "x.co", "ow.ly", "t.co", "tinyurl.com", "tr.im", "is.gd",
    "cli.gs", "yfrog.com", "migre.me", "ff.im", "tiny.cc", "url4.eu", "twit.ac", "su.pr", "twurl.nl",
    "snipurl.com", "short.to", "budurl.com", "ping.fm", "post.ly", "just.as", "bkite.com", "snipr.com",
    "fic.kr", "loopt.us", "doiop.com", "short.ie", "kl.am", "wp.me", "rubyurl.com", "om.ly", "to.ly",
    "bit.do", "lnkd.in", "db.tt", "qr.ae", "adf.ly", "bitly.com", "cur.lv", "ity.im", "q.gs", "po.st",
    "bc.vc", "twitthis.com", "u.to", "j.mp", "buzurl.com", "cutt.us", "u.bb", "yourls.org",
    "prettylinkpro.com", "scrnch.me", "filoops.info", "vzturl.com", "qr.net", "1url.com", "tweez.me",
    "v.gd", "link.zip.net", "rebrand.ly", "cutt.ly", "shorturl.at",
}

# The first 10 features are read from the text of the link (same meaning as in the original dataset)
LEXICAL = ["UsingIP", "LongURL", "ShortURL", "Symbol", "Redirecting",
           "PrefixSuffix", "SubDomains", "HTTPS", "NonStdPort", "HTTPSDomainURL"]
# 5 lookalike features added in this project (1 = found, 0 = not found)
# The first 4 are computed in lookalike.py, UnicodeSpoof in unicodecheck.py
LOOKALIKE = ["FakeEnding", "BrandOnWrongSite", "NumberSwappedBrand", "BrandTypo", "UnicodeSpoof"]
# 1 more feature: scam words together with a free or cheap web ending (1 = found, 0 = not found)
SCAM = ["ScamWords"]
ALL = LEXICAL + LOOKALIKE + SCAM


def is_ip_host(host):
    """True if the website part is an IP address such as 192.168.1.5"""
    return bool(re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", host)) or ":" in host


def is_shortener(host):
    """True if the website is a known link shortener (bit.ly, tinyurl.com ...)"""
    return any(host == d or host.endswith("." + d) for d in SHORTENER_DOMAINS)


def url_features(url):
    """url must start with http:// or https://. Returns a dict with all 16 features."""
    p = safe_urlparse(url)              # splits the link into scheme, host, port, path ...
    host = p.hostname or ""        # the website part, e.g. www.google.com
    try:
        port = p.port
    except ValueError:
        port = -1
    dots = url.count(".")          # number of dots in the whole link
    # first 10 features: 1 = normal, -1 = suspicious (LongURL and SubDomains also use 0 = in between)
    f = {
        "UsingIP": -1 if is_ip_host(host) else 1,
        "LongURL": 1 if len(url) < 54 else (0 if len(url) <= 75 else -1),
        "ShortURL": -1 if is_shortener(host) else 1,
        "Symbol": -1 if "@" in url else 1,
        "Redirecting": -1 if url.rfind("//") > 6 else 1,
        "PrefixSuffix": -1 if "-" in host else 1,
        "SubDomains": 1 if dots == 1 else (0 if dots == 2 else -1),
        "HTTPS": 1 if p.scheme == "https" else -1,
        "NonStdPort": -1 if port not in (None, 80, 443) else 1,
        "HTTPSDomainURL": -1 if "https" in host else 1,
    }
    # last 6 features: the lookalike, scam-word and Unicode checks (see lookalike.py and unicodecheck.py)
    # The brand checks read the "skeleton" of the host: every lookalike character is first replaced by the
    # plain letter it imitates, so  раypal-login.xyz  (Cyrillic р and а) is judged like  paypal-login.xyz
    uni = report_for_url(url)
    look_host = uni["skeleton_host"] or host
    a = brand_analysis(look_host)
    f["FakeEnding"] = int(a["bad_tld"] is not None)
    f["BrandOnWrongSite"] = int(bool(a["exact"]))
    f["NumberSwappedBrand"] = int(bool(a["homoglyph"]))
    f["BrandTypo"] = int(bool(a["typo"]))
    f["ScamWords"] = int(bool(scam_word_reasons(look_host, p.path + " " + p.query)))
    f["UnicodeSpoof"] = int(uni["spoof"])
    return f
