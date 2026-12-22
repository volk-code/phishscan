"""app.py - the web server (backend) of the dashboard.

It offers addresses (API routes) that the web page calls, for example:
  POST /api/predict   check one link          GET /api/history   list the saved checks
  POST /api/batch     check many links        GET /api/stats     numbers for the charts
The page itself is static/index.html. Start the server with:  python -m uvicorn app:app
"""
import csv
import io
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import db
import predictor

BASE = Path(__file__).resolve().parent
app = FastAPI(title="PhishScan", description="Phishing link detection dashboard API")
db.seed_demo(predictor.analyze_many)


class One(BaseModel):
    url: str


class Many(BaseModel):
    urls: list[str]


@app.exception_handler(predictor.BadURL)
async def bad_url(_, exc):
    return JSONResponse({"detail": str(exc)}, status_code=422)


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.post("/api/predict")
def predict(body: One, save: bool = True):
    r = predictor.analyze(body.url)
    if save:
        r["id"] = db.save(r)
    return r


def run_batch(urls):
    urls = [u.strip() for u in urls if u and u.strip()]
    if not urls:
        raise HTTPException(422, "No links found.")
    if len(urls) > 500:
        raise HTTPException(422, "Check up to 500 links at a time.")
    ok, bad = [], []
    for u in urls:
        try:
            ok.append(predictor.analyze(u))
        except predictor.BadURL as e:
            bad.append({"url": u, "error": str(e)})
    for r in ok:
        r["id"] = db.save(r, "batch")
    slim = [{k: r[k] for k in ("id", "url", "verdict", "probability", "risk", "reasons")} for r in ok]
    return {"checked": len(ok), "phishing": sum(r["verdict"] == "phishing" for r in ok),
            "safe": sum(r["verdict"] == "safe" for r in ok), "results": slim, "skipped": bad}


@app.post("/api/batch")
def batch(body: Many):
    return run_batch(body.urls)


@app.post("/api/batch/upload")
async def batch_upload(file: UploadFile = File(...)):
    text = (await file.read()).decode("utf-8-sig", errors="ignore")    # utf-8-sig removes Excel's invisible BOM
    first_line = text.split("\n", 1)[0]
    sep = ";" if first_line.count(";") > first_line.count(",") else ","   # French Excel separates columns with ;
    urls = []
    for row in csv.reader(io.StringIO(text), delimiter=sep):
        if row and row[0].strip().lower() not in ("url", "link", "urls", "links"):
            urls.append(row[0])
    return run_batch(urls)


@app.get("/api/history")
def history(q: str = "", verdict: str = "", limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    total, rows = db.history(q, verdict, limit, offset)
    return {"total": total, "rows": rows}


@app.get("/api/history/export.csv")
def export_csv():
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "url", "verdict", "risk_percent", "source", "checked_at"])
    for r in db.all_rows():
        w.writerow([r["id"], r["url"], r["verdict"], round(r["probability"] * 100), r["source"], r["created_at"]])
    buf.seek(0)
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=phishscan_history.csv"})


@app.delete("/api/history")
def clear_history(source: str = ""):
    db.clear(source)                    # source=demo removes only the sample data
    return {"cleared": True}


@app.get("/api/stats")
def stats():
    return db.stats()


@app.get("/")
def index():
    return FileResponse(BASE / "static" / "index.html")


app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
