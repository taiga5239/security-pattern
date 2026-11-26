from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse, JSONResponse
from prometheus_client import Counter, make_asgi_app
import sqlite3
import datetime
import json
import os

app = FastAPI(title="Audit Service - журнал инцидентов УБИ.097 (R6)")
DB_PATH = os.environ.get("AUDIT_DB", "/data/audit.db")
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
db = sqlite3.connect(DB_PATH, check_same_thread=False)
db.execute("""CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, service TEXT,
    subject TEXT, resource TEXT, verdict TEXT, reason TEXT, raw TEXT)""")

EVENTS = Counter("audit_events_total", "Зарегистрированные события аудита", ["service", "verdict"])


@app.post("/events", status_code=201)
async def ingest(request: Request):
    e = await request.json()
    db.execute("INSERT INTO events(ts, service, subject, resource, verdict, reason, raw)"
               " VALUES (?,?,?,?,?,?,?)",
               (datetime.datetime.now(datetime.timezone.utc).isoformat(),
                e.get("service"), e.get("subject"), e.get("resource"),
                e.get("verdict"), e.get("reason"), json.dumps(e, ensure_ascii=False)))
    db.commit()
    EVENTS.labels(service=e.get("service", "?"), verdict=e.get("verdict", "?")).inc()
    return {"status": "stored"}

@app.delete("/events", status_code=200)
async def clear_journal():
    """Очистка журнала аудита (для подготовки тестовых прогонов)."""
    db.execute("DELETE FROM events")
    db.commit()
    return {"status": "cleared", "message": "Журнал аудита очищен"}

@app.get("/events")
async def search(limit: int = 50, subject: str | None = None, fmt: str = "text"):
    q, args = "SELECT ts, service, subject, resource, verdict, reason FROM events WHERE 1=1", []
    if subject:
        q += " AND subject = ?"
        args.append(subject)
    q += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    cols = ("ts", "service", "subject", "resource", "verdict", "reason")
    rows = [dict(zip(cols, row)) for row in db.execute(q, args).fetchall()]

    # fmt=json — прежнее поведение (JSON-массив для программных потребителей)
    if fmt == "json":
        return JSONResponse(content=rows)

    # fmt=text (по умолчанию) — читаемая таблица: одна запись на строку
    header = (f"{'ВРЕМЯ (UTC)':<21}{'СЕРВИС':<14}{'СУБЪЕКТ':<14}"
              f"{'РЕСУРС':<32}{'ВЕРДИКТ':<9}ПРИЧИНА")
    lines = [header, "-" * 130]
    if not rows:
        lines.append("(журнал пуст)")
    for r in rows:
        ts_short = str(r["ts"])[:19]   # отбрасываем микросекунды и часовой пояс
        lines.append(
            f"{ts_short:<21}{str(r['service']):<14}{str(r['subject']):<14}"
            f"{str(r['resource']):<32}{str(r['verdict']):<9}{r['reason']}"
        )
    return PlainTextResponse("\n".join(lines))


app.mount("/metrics", make_asgi_app())
