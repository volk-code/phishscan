"""db.py - the database. Every checked link is saved in a small SQLite file (phishscan.db) that is created
automatically the first time the server starts. The History and Activity pages read from it."""
import json
import random
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "phishscan.db"
_lock = threading.Lock()
_conn = sqlite3.connect(DB_PATH, check_same_thread=False)
_conn.row_factory = sqlite3.Row
_conn.execute("""CREATE TABLE IF NOT EXISTS checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL, verdict TEXT NOT NULL,
    probability REAL NOT NULL, reasons TEXT NOT NULL DEFAULT '[]',
    source TEXT NOT NULL DEFAULT 'manual', created_at TEXT NOT NULL)""")
_conn.commit()


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def save(result, source="manual", created_at=None):
    with _lock:
        cur = _conn.execute(
            "INSERT INTO checks (url, verdict, probability, reasons, source, created_at) VALUES (?,?,?,?,?,?)",
            (result["url"], result["verdict"], result["probability"], json.dumps(result["reasons"]),
             source, created_at or now()))
        _conn.commit()
        return cur.lastrowid


def history(q="", verdict="", limit=50, offset=0):
    where, args = [], []
    if q:
        where.append("url LIKE ?"); args.append(f"%{q}%")
    if verdict in ("safe", "phishing"):
        where.append("verdict = ?"); args.append(verdict)
    w = ("WHERE " + " AND ".join(where)) if where else ""
    with _lock:
        total = _conn.execute(f"SELECT COUNT(*) FROM checks {w}", args).fetchone()[0]
        rows = _conn.execute(f"SELECT * FROM checks {w} ORDER BY id DESC LIMIT ? OFFSET ?",
                             args + [limit, offset]).fetchall()
    return total, [dict(r, reasons=json.loads(r["reasons"])) for r in rows]


def all_rows():
    with _lock:
        return [dict(r) for r in _conn.execute("SELECT * FROM checks ORDER BY id DESC").fetchall()]


def clear(source=""):
    """Deletes every check, or only the checks of one source (for example 'demo' = the sample data)."""
    with _lock:
        if source:
            _conn.execute("DELETE FROM checks WHERE source = ?", (source,))
        else:
            _conn.execute("DELETE FROM checks")
        _conn.commit()


def stats(days=14):
    with _lock:
        total = _conn.execute("SELECT COUNT(*) FROM checks").fetchone()[0]
        phish = _conn.execute("SELECT COUNT(*) FROM checks WHERE verdict='phishing'").fetchone()[0]
        demo = _conn.execute("SELECT COUNT(*) FROM checks WHERE source='demo'").fetchone()[0]
        start = (datetime.now(timezone.utc) - timedelta(days=days - 1)).date().isoformat()
        rows = _conn.execute(
            "SELECT substr(created_at,1,10) d, verdict, COUNT(*) c FROM checks WHERE substr(created_at,1,10) >= ? GROUP BY d, verdict",
            (start,)).fetchall()
        today = _conn.execute("SELECT COUNT(*) FROM checks WHERE substr(created_at,1,10)=?",
                              (datetime.now(timezone.utc).date().isoformat(),)).fetchone()[0]
    series = {}
    for i in range(days):
        d = (datetime.now(timezone.utc) - timedelta(days=days - 1 - i)).date().isoformat()
        series[d] = {"safe": 0, "phishing": 0}
    for r in rows:
        if r["d"] in series:
            series[r["d"]][r["verdict"]] = r["c"]
    return {"total": total, "phishing": phish, "safe": total - phish, "today": today, "demo": demo,
            "phishing_rate": round(100 * phish / total, 1) if total else 0,
            "series": [{"date": d, **v} for d, v in series.items()]}


DEMO_URLS = [
    "https://www.google.com", "https://github.com/pallets/flask", "https://www.wikipedia.org/wiki/Phishing",
    "https://www.bbc.com/news", "https://stackoverflow.com/questions/11227809", "https://www.amazon.com/dp/B08N5WRWNW",
    "https://www.linkedin.com/in/someone", "https://docs.python.org/3/library/re.html", "https://www.netflix.com/browse",
    "https://www.coursera.org/learn/machine-learning", "https://www.who.int", "https://www.apple.com/iphone",
    "https://medium.com/@someone/post", "https://www.reddit.com/r/learnpython",
    "http://paypal-secure-login.verify-account.tk/signin", "http://192.168.0.1/paypal/login.php",
    "http://bit.ly/2xYz9aB", "http://www.paypal.com@evil-site.ru/login",
    "http://secure-bank-update.com//confirm/account/verify?id=12345",
    "http://login.microsoftonline.com.security-check.example-host.xyz:8080/auth",
    "http://185.234.12.9/~user/amazon/signin.html", "http://www.netflix.com.billing-update.account-help.cc/login",
    "http://tinyurl.com/y8abcde", "http://update-your-bank-details.online/secure/login.html?session=abc123",
    "http://webmail-upgrade.000webhostapp.com/owa/login.html", "http://paypa1.com-resolution.net/webapps/auth",
    "http://www.instagram.com.login-help.ga/accounts", "https://p\u0430ypal.com/signin", "https://xn--80ak6aa92e.com/login",
    "https://m\u00fcnchen.de/rathaus", "http://219.74.88.14:8081/bankofamerica/online/login",
]


def seed_demo(analyze_many):
    """Fills an empty database with sample checks spread over the last two weeks."""
    with _lock:
        if _conn.execute("SELECT COUNT(*) FROM checks").fetchone()[0]:
            return
    rng = random.Random(7)
    results = analyze_many(DEMO_URLS)
    for i in range(160):
        r = rng.choice(results)
        ts = datetime.now(timezone.utc) - timedelta(days=rng.random() * 13.9, minutes=rng.randint(0, 600))
        save(r, "demo", ts.isoformat(timespec="seconds"))
