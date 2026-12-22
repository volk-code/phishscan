"""unicodecheck.py - checks that the letters you SEE in a link are the letters the link REALLY contains.

THE TRICK THIS FILE CATCHES
Computers can write the letter "a" in many ways. The Latin "a" (U+0061) and the Cyrillic "а" (U+0430)
look identical on screen, but they are different characters, so  paypal.com  and  pаypal.com  are two
different websites. Scammers register the second one and the victim sees "paypal.com".

WHAT WE CHECK (only the text of the link is read, like in the rest of the project)
  1. Mixed alphabets      Latin + Cyrillic (or Greek, Armenian ...) letters inside ONE word
  2. Lookalike letters    a letter from another alphabet that looks like a Latin one (а о р с е х у і ...)
  3. Whole-word fakes     a word written only with lookalike letters on a normal ending (аррӏе.com)
  4. Styled characters    full-width or fancy letters (ｐａｙｐａｌ) and ligatures
  5. Separator lookalikes a character that looks like  .  -  /  but is not  (google.com∕login.evil.com)
  6. Hidden characters    zero-width characters and text-direction controls
  7. Punycode             a host written as xn--... is decoded, so we judge what the browser would SHOW
  8. Impersonation        after replacing every lookalike by its plain letter, the host becomes the real
                          website of a known brand (see LEGIT in lookalike.py) although it is a different address

The result is a dictionary (see report_for_url). Its "spoof" value becomes the model feature UnicodeSpoof,
and its "reasons" are shown on the dashboard. Only the standard library is used.

Normal international names are NOT flagged: münchen.de, россия.рф, 中国.cn, ελλάδα.gr are fine.
They are listed in the "idn" field for information only.
"""
import re
import unicodedata
from functools import lru_cache
from urllib.parse import urlparse

from confusables_data import LOOKALIKES               # 438 look-alike characters from the Unicode confusables list
from lookalike import LEGIT, is_legit, registered_domain

# ---------------------------------------------------------------------------------------------
# Table of characters that look like a plain ASCII character (written with \u codes so nothing is hidden)
# ---------------------------------------------------------------------------------------------
# The big table (confusables_data.py, generated from the official Unicode list by make_confusables.py) holds the
# look-alike LETTERS. The small table below adds what the official list does not give us in a usable form:
# small capitals, and characters that imitate  .  -  /  (the three kinds of separators). It wins when both disagree.
HAND_TABLE = {
    # Cyrillic
    "\u0430": "a", "\u0441": "c", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0445": "x", "\u0443": "y",
    "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u0501": "d", "\u051b": "q", "\u051d": "w", "\u04bb": "h",
    "\u04cf": "l", "\u0475": "v",
    # Greek
    "\u03bf": "o", "\u03bd": "v", "\u03b1": "a", "\u03c1": "p", "\u03b9": "i", "\u03ba": "k", "\u03c7": "x",
    "\u03c5": "u", "\u03f2": "c", "\u03f3": "j",
    # Armenian
    "\u057d": "u", "\u0585": "o", "\u0578": "n", "\u0570": "h",
    # Latin extensions and "small capital" letters
    "\u0251": "a", "\u0261": "g", "\u0131": "i", "\u0237": "j", "\u0269": "i", "\u01c0": "l",
    "\u1d00": "a", "\u0299": "b", "\u1d04": "c", "\u1d05": "d", "\u1d07": "e", "\u0262": "g", "\u029c": "h",
    "\u026a": "i", "\u1d0a": "j", "\u1d0b": "k", "\u029f": "l", "\u1d0d": "m", "\u0274": "n", "\u1d0f": "o",
    "\u1d18": "p", "\u0280": "r", "\ua731": "s", "\u1d1b": "t", "\u1d1c": "u", "\u1d20": "v", "\u1d21": "w",
    "\u028f": "y", "\u1d22": "z",
    # characters that look like a hyphen
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-", "\u2015": "-", "\u2212": "-",
    "\ufe63": "-", "\uff0d": "-",
    # characters that look like a dot (browsers even treat the first three as a real dot)
    "\u3002": ".", "\uff0e": ".", "\uff61": ".", "\u2024": ".",
    # characters that look like a slash
    "\u2215": "/", "\u2044": "/", "\uff0f": "/", "\u29f8": "/", "\u2571": "/",
}
CONFUSABLES = {**LOOKALIKES, **HAND_TABLE}
DOTS = {c for c, a in HAND_TABLE.items() if a == "."}
SEPARATORS = {c for c, a in HAND_TABLE.items() if a in ".-/"}

# alphabets that contain letters identical to Latin ones
PRONE_SCRIPTS = {"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE", "COPTIC", "CANADIAN", "LISU", "GEORGIAN", "OSAGE",
                 "WARANG", "CARIAN", "LYCIAN", "OLD", "DESERET", "ELBASAN", "RUNIC", "AHOM", "MIAO", "BAMUM"}


def _is_language_letter(ch):
    """Latin letters of real languages (Turkish dotless i 'ı' ...) look like plain letters but are honest.
    They are NOT flagged on their own; they only matter if the whole address imitates a known brand (impersonation)."""
    return script_of(ch) == "LATIN" and ord(ch) < 0x250

CJK_GROUP = {"CJK", "HIRAGANA", "KATAKANA", "HANGUL", "BOPOMOFO", "IDEOGRAPHIC"}

# hidden characters: zero-width, joiners, soft hyphen, byte-order mark, text-direction controls
HIDDEN = {"\u200b", "\u200c", "\u200d", "\u2060", "\u00ad", "\ufeff", "\u180e", "\u061c"}
BIDI = set("\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")

# ASCII letter -> lookalike letters from other alphabets (used by fake_links.py to make practice links;
# only the alphabets that are common in real attacks, so the practice links look like real ones)
LETTER_SWAPS = {}
for _ch, _asc in CONFUSABLES.items():
    if _asc.isalpha() and unicodedata.name(_ch, "").split(" ")[0] in {"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"}:
        LETTER_SWAPS.setdefault(_asc, []).append(_ch)


# ---------------------------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------------------------
def script_of(ch):
    """'CYRILLIC' for а, 'LATIN' for a, 'CJK' for 中 ... (the first word of the official Unicode name)."""
    first = unicodedata.name(ch, "UNKNOWN").split(" ")[0]
    return "CJK" if first in CJK_GROUP else first


def is_disguise(ch):
    """True for a non-ASCII letter that imitates a plain letter or digit (not an honest language letter like Turkish ı)."""
    return ch in CONFUSABLES and CONFUSABLES[ch].isalnum() and not _is_language_letter(ch)


def code(ch):
    return f"U+{ord(ch):04X}"


def skeleton(text):
    """The plain-letter version of a text: every lookalike is replaced by the character it imitates.
    'pаypal.com' (Cyrillic а) -> 'paypal.com'     'ｐａｙｐａｌ.com' -> 'paypal.com'     'paypál.com' -> 'paypal.com'"""
    s = unicodedata.normalize("NFKC", text).lower()
    out = []
    for ch in unicodedata.normalize("NFKD", s):
        if unicodedata.category(ch) == "Mn":              # accents: é -> e
            continue
        out.append(CONFUSABLES.get(ch, ch))
    return "".join(out)


def ascii_host(host):
    """The address as the network sees it (punycode): 'pаypal.com' -> 'xn--pypal-4ve.com'."""
    labels = []
    for label in host.split("."):
        label = unicodedata.normalize("NFKC", label)
        labels.append(label if label.isascii() else "xn--" + label.encode("punycode").decode("ascii"))
    return ".".join(labels)


_DANGEROUS = set("/?#@:\\")


def safe_urlparse(url):
    """Like urllib's urlparse, but does not crash on look-alike slashes such as the full-width '／'.
    Python refuses such a link ("invalid characters under NFKC normalization"). A phishing checker must
    not refuse it, it must analyse it, so those characters are hidden from the parser and put back."""
    try:
        return urlparse(url)
    except ValueError:
        if url.isascii():
            raise
    m = re.match(r"([A-Za-z][A-Za-z0-9+.\-]*://)([^/?#]*)(.*)", url, re.S)
    if not m:
        raise
    start, authority, rest = m.groups()
    restore, safe = {}, []
    for ch in authority:
        if not ch.isascii() and any(c in _DANGEROUS for c in unicodedata.normalize("NFKC", ch)):
            placeholder = chr(0xE000 + len(restore))        # a private-use character the parser accepts
            restore[placeholder] = ch
            safe.append(placeholder)
        else:
            safe.append(ch)
    p = urlparse(start + "".join(safe) + rest)
    netloc = p.netloc
    for placeholder, ch in restore.items():
        netloc = netloc.replace(placeholder, ch)
    return p._replace(netloc=netloc)


def _decode_host(host):
    """Turns punycode labels back into the letters a person would see. Returns (host, broken_labels)."""
    for d in DOTS:
        host = host.replace(d, ".")
    labels, broken = [], []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                labels.append(label[4:].encode("ascii").decode("punycode"))
                continue
            except (UnicodeError, ValueError):
                broken.append(label)
        labels.append(label)
    return ".".join(labels), broken


# ---------------------------------------------------------------------------------------------
# The check itself
# ---------------------------------------------------------------------------------------------
def analyze_host(host, url=""):
    """Returns a dictionary:
       spoof          True if something is wrong (this becomes the model feature UnicodeSpoof)
       reasons        plain-language reasons (only when spoof is True)
       idn            True if the address contains non-English letters (informational, not suspicious by itself)
       host           the address as a person sees it (punycode decoded)
       ascii_host     the same address as the network sees it (punycode)
       skeleton_host  the address with every lookalike replaced by the plain letter it imitates
       impersonates   the real website this one imitates, or None
       chars          the non-ASCII characters found: code point, name, alphabet and what they look like"""
    host = (host or "").lower()
    dot_fakes = sorted({c for c in host if c in DOTS})
    shown, broken = _decode_host(host)
    result = {"spoof": False, "reasons": [], "idn": False, "host": shown, "ascii_host": host,
              "skeleton_host": shown, "impersonates": None, "chars": []}

    reasons = {"imitation": [], "mixed": [], "letters": [], "separators": [], "styled": [], "hidden": [], "other": []}
    hits = {"letters": [], "separators": [], "styled": [], "hidden": []}     # characters, for one reason per kind
    hits["separators"].extend(dot_fakes)

    # hidden text-direction characters anywhere in the link (they can reverse how a link is displayed)
    bidi = sorted({c for c in url if c in BIDI})
    if bidi:
        reasons["hidden"].append("Contains hidden text-direction characters that can change how the link is displayed")
    for label in broken:
        reasons["other"].append(f"'{label}' is broken punycode and cannot be decoded")

    labels = shown.split(".")
    tld_ascii = labels[-1].isascii() if labels else True
    seen = {}
    for label in labels:
        lab = unicodedata.normalize("NFKC", label)
        letters = [c for c in lab if unicodedata.category(c).startswith("L")]
        has_ascii = any(c.isascii() for c in letters)
        groups = {script_of(c) for c in letters}

        if len(groups) > 1 and groups & PRONE_SCRIPTS:
            names = " and ".join(sorted(g.title() for g in groups))
            reasons["mixed"].append(f"Mixes {names} letters inside one word ('{label}'), a classic fake-letter trick")

        non_ascii = [c for c in letters if not c.isascii()]
        whole_fake = bool(non_ascii) and not has_ascii and all(is_disguise(c) for c in non_ascii)
        for ch in label:
            if ch.isascii():
                continue
            norm = unicodedata.normalize("NFKC", ch)
            look = CONFUSABLES.get(ch) or (norm if norm.isascii() and norm != ch and not ch in HIDDEN else None)
            if ch not in seen:
                seen[ch] = {"char": ch, "code": code(ch), "name": unicodedata.name(ch, "UNNAMED CHARACTER"),
                            "script": script_of(ch).title(), "looks_like": look, "suspicious": False}
            if ch in SEPARATORS:
                seen[ch]["suspicious"] = True
                hits["separators"].append(ch)
            elif is_disguise(ch) and (has_ascii or (whole_fake and tld_ascii)):
                seen[ch]["suspicious"] = True
                hits["letters"].append(ch)
            elif ch not in CONFUSABLES and look and look.isalnum():
                seen[ch]["suspicious"] = True
                hits["styled"].append(ch)
            elif (ch in HIDDEN or unicodedata.category(ch) == "Cf") and (has_ascii or ch not in "\u200c\u200d"):
                seen[ch]["suspicious"] = True
                hits["hidden"].append(ch)

    def listing(chars, with_look):
        uniq = list(dict.fromkeys(chars))
        shown_chars = []
        for c in uniq[:3]:
            piece = f"'{c}' ({code(c)}"
            if with_look:
                piece += f", {script_of(c).title()}" if script_of(c) in PRONE_SCRIPTS else ""
                piece += f") looks like '{CONFUSABLES.get(c) or unicodedata.normalize('NFKC', c)}'"
            else:
                piece += f", {unicodedata.name(c, 'invisible').lower()})"
            shown_chars.append(piece if not with_look else piece)
        more = f" and {len(uniq) - 3} more" if len(uniq) > 3 else ""
        return ", ".join(shown_chars) + more

    if hits["letters"]:
        reasons["letters"].append("Letters that are not the Latin letters they look like: " + listing(hits["letters"], True))
    if hits["separators"]:
        reasons["separators"].append("Contains a character that imitates a dot, hyphen or slash: " + listing(hits["separators"], True))
    if hits["styled"]:
        reasons["styled"].append("Uses styled or full-width characters instead of plain letters: " + listing(hits["styled"], True))
    if hits["hidden"]:
        reasons["hidden"].append("Contains hidden characters inside the address: " + listing(hits["hidden"], False))
    result["chars"] = list(seen.values())[:12]
    result["idn"] = any(not label.isascii() for label in labels) or "xn--" in host

    # impersonation: the plain-letter version is the real website of a known brand, but this is not it
    sk = skeleton(shown)
    if "/" in sk:                                      # google.com∕login.evil.com  ->  google.com
        sk = sk.split("/", 1)[0]
    result["skeleton_host"] = sk
    if sk != shown.lower() or sk != shown:
        reg_sk, reg_shown = registered_domain(sk), registered_domain(shown)
        for brand in LEGIT:
            if is_legit(brand, reg_sk) and not is_legit(brand, reg_shown):
                result["impersonates"] = reg_sk
                break
    if result["impersonates"]:
        try:
            real = ascii_host(shown)
        except UnicodeError:
            real = host
        if real == result["impersonates"]:
            reasons["imitation"].append(
                f"On screen this looks like {real}, but it is not written with the real characters of that address")
        else:
            reasons["imitation"].append(
                f"On screen this looks like {result['impersonates']}, but it is a different address (real address: {real})")

    ordered = []
    for key in ("imitation", "mixed", "letters", "separators", "styled", "hidden", "other"):
        for text in reasons[key]:
            if text not in ordered:
                ordered.append(text)
    result["reasons"] = ordered[:3]
    result["spoof"] = bool(ordered)
    try:
        result["ascii_host"] = ascii_host(shown)
    except UnicodeError:
        pass
    return result


EMPTY = {"spoof": False, "reasons": [], "idn": False, "host": "", "ascii_host": "", "skeleton_host": "",
         "impersonates": None, "chars": []}


@lru_cache(maxsize=4096)
def _report(url):
    # fast path: a plain ASCII link without punycode cannot contain a lookalike character
    if url.isascii() and "xn--" not in url.lower():
        try:
            host = (urlparse(url).hostname or "")
        except ValueError:
            host = ""
        return {**EMPTY, "host": host, "ascii_host": host, "skeleton_host": host}
    try:
        host = safe_urlparse(url).hostname or ""
    except ValueError:
        host = ""
    return analyze_host(host, url)


def report_for_url(url):
    """Unicode report for a full link (starts with http:// or https://). The result is cached, do not change it."""
    return _report(url)
