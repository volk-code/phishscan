"""lookalike.py - finds links that imitate a well-known brand. It reads only the text of the link.

Five checks (each one becomes a feature of the model, see urlfeatures.py):
  1. FakeEnding          the web ending does not exist:        google.c0m   paypal.con
  2. BrandOnWrongSite    a brand name on someone else's site:  paypal-login.xyz   amazon-prime-gift.top
  3. NumberSwappedBrand  letters replaced by digits:           g00gle.com   paypa1.com
  4. BrandTypo           one letter wrong, extra or missing:   gooogle.com  faceboook.com  gogle.com
  5. ScamWords          a free/cheap ending with scam words:  free-iphone-winner.top   steam-gift.ml   (function scam_word_reasons, bottom of this file)

How it works in simple words: we keep a list of famous brands and the websites they really own (LEGIT below).
If a link contains a brand name (or a copy of it) but its website is not in that list, the link is suspicious.

You do not need to read every function. The idea above is what matters.
"""
import re

# endings that come in two parts, like co.uk or com.ma
SECOND_LEVEL = {"co", "com", "org", "net", "ac", "gov", "edu"}

# brand -> real registered domains. Brands in CC_BRANDS also own their country versions (google.fr, amazon.co.uk ...)
LEGIT = {
    "google": {"google.com", "gstatic.com", "googleapis.com", "googleusercontent.com", "goo.gl", "gmail.com",
               "withgoogle.com", "googlevideo.com", "ggpht.com", "youtube.com", "youtu.be", "blogspot.com"},
    "youtube": {"youtube.com", "youtu.be", "ytimg.com", "youtube-nocookie.com"},
    "gmail": {"gmail.com", "google.com"},
    "facebook": {"facebook.com", "fb.com", "fb.me", "fbcdn.net", "messenger.com", "meta.com", "facebookmail.com"},
    "instagram": {"instagram.com", "cdninstagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net", "wa.me"},
    "paypal": {"paypal.com", "paypal.me", "paypalobjects.com", "paypal-community.com"},
    "amazon": {"amazon.com", "amazonaws.com", "amzn.to", "amzn.com", "a.co", "amazonpay.com"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "live.com", "outlook.com", "office.com", "office365.com",
                  "bing.com", "msn.com", "windows.com", "azure.com", "xbox.com", "skype.com", "sharepoint.com",
                  "onedrive.com", "windowsazure.com", "azurewebsites.net", "msftauth.net", "github.com"},
    "outlook": {"outlook.com", "live.com", "office.com", "office365.com", "microsoft.com", "microsoftonline.com"},
    "apple": {"apple.com", "icloud.com", "mzstatic.com", "me.com"},
    "icloud": {"icloud.com", "apple.com"},
    "netflix": {"netflix.com", "nflxso.net", "nflximg.net", "nflxext.com"},
    "linkedin": {"linkedin.com", "licdn.com", "lnkd.in"},
    "twitter": {"twitter.com", "x.com", "t.co", "twimg.com"},
    "dropbox": {"dropbox.com", "dropboxusercontent.com", "db.tt"},
    "github": {"github.com", "github.io", "githubusercontent.com", "githubassets.com", "github.blog"},
    "yahoo": {"yahoo.com", "yimg.com"},
    "ebay": {"ebay.com"},
    "spotify": {"spotify.com", "scdn.co"},
    "telegram": {"telegram.org", "t.me", "telegram.me"},
    "tiktok": {"tiktok.com", "tiktokcdn.com"},
    "snapchat": {"snapchat.com"},
    "adobe": {"adobe.com", "adobelogin.com"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "chase": {"chase.com", "jpmorgan.com", "jpmorganchase.com"},
    "bankofamerica": {"bankofamerica.com", "bofa.com"},
    "wellsfargo": {"wellsfargo.com"},
    "fedex": {"fedex.com"},
    "usps": {"usps.com"},
    "dhl": {"dhl.com"},
}
CC_BRANDS = {"google", "amazon", "ebay", "yahoo", "dhl"}     # brands that also own country versions (google.fr)
ABUSED_CC = {"tk", "ml", "ga", "cf", "gq"}           # free domains that scammers love
# .cm (Cameroon) is a very common typing mistake for .com. Google really owns google.cm,
# but amazon.cm, ebay.cm ... are not the real shops.
CM_OWNER = "google"
AMBIGUOUS = {"apple", "amazon", "chase", "adobe", "dhl"}     # also ordinary words: only flag with a scam keyword nearby
# words that scammers like to put in a link
KEYWORDS = {"secure", "security", "login", "signin", "sign", "verify", "verification", "account", "accounts",
            "support", "update", "service", "services", "help", "billing", "pay", "payment", "prime", "gift",
            "wallet", "id", "mail", "online", "bank", "banking", "confirm", "locked", "unlock", "recovery",
            "reset", "password", "alert", "free", "bonus", "claim", "delivery", "tracking", "upgrade", "webmail",
            "auth", "customer", "care", "center", "centre", "check", "resolution"}
# real words that look like a misspelled brand (finance is one letter away from binance, cloud from icloud)
COMMON_WORDS = {"finance", "twister", "cloud"}

# misspelled endings: people mistype .com as .con, .cim, .ocm ...
TLD_TYPOS = {"con", "cim", "vom", "ocm", "cmo", "comm", "coom", "cpm", "xom", "ner", "nte", "ogr"}

# digits and symbols that can replace a letter: 0 looks like o, 3 like e ...
HOMOGLYPHS = str.maketrans({"0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})


def registered_domain(host):
    """mail.google.com -> google.com     shop.example.co.uk -> example.co.uk"""
    labels = host.split(".")
    k = 3 if (len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2) else 2
    return ".".join(labels[-min(k, len(labels)):])


def _variants(token):
    """Undo the digit tricks: 'paypa1' -> 'paypal', 'g00gle' -> 'google', 'arnazon' -> 'amazon'."""
    t = token.lower().translate(HOMOGLYPHS)
    out = set()
    for one in ("l", "i"):                       # 1 can stand for l or i
        v = t.replace("1", one).replace("rn", "m").replace("vv", "w")
        out.add(v)
    return out


def _within_one_edit(a, b):
    """True if the two words differ by at most one change: one letter wrong, added, removed or two letters swapped."""
    if a == b:
        return True
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or (len(diff) == 2 and diff[1] == diff[0] + 1
                                  and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    s, l = (a, b) if len(a) < len(b) else (b, a)
    i = j = 0
    skipped = False
    while i < len(s) and j < len(l):
        if s[i] == l[j]:
            i += 1; j += 1
        elif skipped:
            return False
        else:
            skipped = True; j += 1
    return True


def is_legit(brand, reg):
    """True if the website 'reg' really belongs to the brand (for example google.com or google.fr for google)."""
    if reg in LEGIT.get(brand, ()):
        return True
    if brand in CC_BRANDS:
        m = re.fullmatch(rf"{brand}\.(com|co\.[a-z]{{2}}|com\.[a-z]{{2}}|[a-z]{{2}})", reg)
        ending = reg.rsplit(".", 1)[-1]
        if ending == "cm" and brand != CM_OWNER:
            return False                       # amazon.cm is not a real Amazon country site
        if m and ending not in ABUSED_CC:
            return True
    return False


def _token_is_brand(token, brand):
    """True if the token is the brand (exact, or brand+scam word like 'paypalsecure')."""
    if token == brand:
        return True
    if len(brand) >= 6:
        for kw in KEYWORDS:
            if token == brand + kw or token == kw + brand:
                return True
    return False


def brand_analysis(host):
    """Structured result used both for the explanations and as model features."""
    out = {"bad_tld": None, "exact": [], "homoglyph": [], "typo": []}
    host = (host or "").lower().strip(".")
    if not host or re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", host) or ":" in host:
        return out
    labels = host.split(".")
    tld = labels[-1]
    # a web ending that does not exist (digits in it, or a typo of .com / .net / .org)
    if not tld.startswith("xn--") and (not tld.isalpha() or tld in TLD_TYPOS):
        out["bad_tld"] = tld
    reg = registered_domain(host)
    tokens = [t for t in re.split(r"[.-]", host) if t]
    name_tokens = [t for t in re.split(r"[.-]", reg.rsplit(".", 1)[0]) if t]
    has_kw = bool(set(tokens) & KEYWORDS)
    seen = set()
    for brand in LEGIT:
        if is_legit(brand, reg):
            continue
        ambiguous_ok = brand not in AMBIGUOUS or has_kw or tld == "cm"
        # a) the brand name used on a website that is not the brand's
        if ambiguous_ok and any(_token_is_brand(t, brand) for t in tokens):
            out["exact"].append(brand); seen.add(brand); continue
        # b) number-swapped spelling anywhere in the host (paypa1, faceb00k, g00gle)
        hit = next((t for t in tokens if any(v != t and _token_is_brand(v, brand) for v in _variants(t))), None)
        if hit and ambiguous_ok:
            out["homoglyph"].append((hit, brand)); seen.add(brand); continue
        # c) one-letter typo of the brand in the domain name itself (gooogle, paypall)
        for t in name_tokens:
            if t in COMMON_WORDS:
                continue
            if len(t) >= 5 and len(brand) >= 6 and t != brand:   # 5-letter names catch gogle, paypl, amazn
                if any(_within_one_edit(v, brand) for v in _variants(t) | {t}):
                    out["typo"].append((t, brand)); seen.add(brand); break
    return out


def brand_reasons(host):
    """Plain-language reasons why this host imitates a well-known brand. Empty list = nothing found."""
    a = brand_analysis(host)
    reasons = []
    if a["bad_tld"]:
        reasons.append(f"'.{a['bad_tld']}' is not a real web ending")
    if (host or "").lower().endswith(".cm") and (a["exact"] or a["homoglyph"] or a["typo"]):
        reasons.append("'.cm' is often used to imitate '.com'")
    for b in a["exact"]:
        reasons.append(f"Uses the name '{b}' but is not the real {b} website")
    for t, b in a["homoglyph"] + a["typo"]:
        reasons.append(f"'{t}' is a lookalike spelling of '{b}'")
    return reasons[:3]


# ---------------------------------------------------------------------------------------------
# Scam words + cheap web ending  (catches phishing from brands that are NOT in our list)
# ---------------------------------------------------------------------------------------------
# Free web endings: almost no real business uses them, so ONE scam word is enough to flag the link.
FREE_ENDINGS = {"tk", "ml", "ga", "cf", "gq"}
# Cheap endings: real sites use them too, so we need TWO scam words.
CHEAP_ENDINGS = {"xyz", "top", "work", "click", "icu", "buzz", "online", "site", "cc", "pw"}
# words that scammers use to make you click, on top of the KEYWORDS above
NOISE_WORDS = {"id", "mail", "sign", "pay", "online", "check", "care", "center", "centre", "service", "services",
               "help", "customer", "auth", "bank"}      # too common in normal links to count as a scam sign
SCAM_WORDS = (KEYWORDS - NOISE_WORDS) | {"winner", "won", "prize", "giveaway", "lottery", "reward", "refund", "invoice",
                         "urgent", "suspended", "iphone", "congratulations", "survey", "voucher", "coupon"}


def scam_word_reasons(host, path=""):
    """Reasons if the link has a free/cheap web ending AND scam words (host name or path). Empty list = nothing found.
    Example: free-iphone-winner.top/claim  ->  '.top' + free, winner, claim."""
    host = (host or "").lower().strip(".")
    if not host or re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", host) or ":" in host or "." not in host:
        return []
    name_part, ending = host.rsplit(".", 1)              # the ending itself is not counted as a word
    in_host = {w for w in re.split(r"[^a-z]+", name_part) if w in SCAM_WORDS}
    in_path = {w for w in re.split(r"[^a-z]+", (path or "").lower()) if w in SCAM_WORDS}
    found = sorted(in_host | in_path)
    if ending in FREE_ENDINGS and found:
        return [f"Free web ending '.{ending}' with the word '{found[0]}', typical of scam links"]
    if ending in CHEAP_ENDINGS and in_host and len(found) >= 2:
        return [f"Cheap web ending '.{ending}' with scam words ({', '.join(found[:3])})"]
    return []
