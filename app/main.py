"""shop-api: the online store's product and order service.

Besides the business endpoints it exposes Prometheus metrics, liveness/readiness probes and,
only when CHAOS_ENABLED=true (test environments), fault-injection endpoints that the release
gate uses to prove the platform heals itself.
"""
from __future__ import annotations

import os
import random
import shutil
import sqlite3
import threading
import time
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from pydantic import BaseModel, Field

from security import LoginRateLimiter, classify

VERSION = os.environ.get("APP_VERSION", "dev")
DATA = Path(os.environ.get("DATA_DIR", "/data"))
DISK_CAPACITY = int(os.environ.get("DATA_CAPACITY_BYTES", str(64 * 1024 * 1024)))
MEMORY_LIMIT = int(os.environ.get("MEMORY_LIMIT_BYTES", str(256 * 1024 * 1024)))
CHAOS = os.environ.get("CHAOS_ENABLED", "false").lower() == "true"
CHAOS_TOKEN = os.environ.get("CHAOS_TOKEN", "")
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")
ERROR_RATE = float(os.environ.get("FAULT_ERROR_RATE", "0"))      # simulates a bad release

REQUESTS = Counter("shop_http_requests_total", "HTTP requests", ["route", "method", "status"])
LATENCY = Histogram("shop_http_request_seconds", "Request latency", ["route"],
                    buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5))
ATTACKS = Counter("shop_attacks_blocked_total", "Requests blocked as attacks", ["type"])
ORDERS = Counter("shop_orders_total", "Orders placed")
MEM_LIMIT = Gauge("shop_memory_limit_bytes", "Container memory limit")
MEM_USED = Gauge("shop_memory_used_bytes", "Resident memory of the process")
DISK_CAP = Gauge("shop_data_capacity_bytes", "Capacity of the data volume")
DISK_USED = Gauge("shop_data_used_bytes", "Bytes used on the data volume")
INFO = Gauge("shop_build_info", "Build information", ["version"])
MEM_LIMIT.set(MEMORY_LIMIT)
DISK_CAP.set(DISK_CAPACITY)
INFO.labels(VERSION).set(1)

app = FastAPI(title="shop-api", version=VERSION)


def _redis():
    url = os.environ.get("REDIS_URL")
    if not url:
        return None
    import redis
    return redis.Redis.from_url(url, socket_timeout=0.5, socket_connect_timeout=0.5)


limiter = LoginRateLimiter(redis_client=_redis())
_leak: list[bytes] = []

# ---------- data: a small product catalogue in SQLite (parameterised queries only) ----------
DATA.mkdir(parents=True, exist_ok=True)
(DATA / "tmp").mkdir(exist_ok=True)
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB_LOCK = threading.Lock()
DB.executescript("""
CREATE TABLE product (id INTEGER PRIMARY KEY, name TEXT NOT NULL, price REAL NOT NULL CHECK (price > 0), stock INTEGER NOT NULL);
CREATE TABLE orders (id INTEGER PRIMARY KEY, product_id INTEGER NOT NULL REFERENCES product, quantity INTEGER NOT NULL,
                     total REAL NOT NULL, created REAL NOT NULL);
""")
DB.executemany("INSERT INTO product (name, price, stock) VALUES (?, ?, ?)", [
    ("Wireless earbuds", 799.0, 500), ("Phone charger 65W", 349.0, 800), ("Laptop stand", 459.0, 300),
    ("Mechanical keyboard", 1299.0, 150), ("USB-C hub", 589.0, 400), ("Smart watch", 2499.0, 120)])


def disk_used() -> int:
    return sum(f.stat().st_size for f in DATA.rglob("*") if f.is_file())


def rss() -> int:
    try:
        with open("/proc/self/statm") as f:
            return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
    except OSError:
        return 0


@app.middleware("http")
async def guard(request: Request, call_next):
    start = time.perf_counter()
    body = (await request.body()).decode("utf-8", "ignore") if request.method in ("POST", "PUT") else ""
    attack = classify(request.url.path, request.url.query, body, request.headers.get("user-agent", ""),
                      "\n".join(request.headers.values()))
    if attack and not request.url.path.startswith("/health"):
        ATTACKS.labels(attack).inc()
        REQUESTS.labels("blocked", request.method, "403").inc()
        return JSONResponse({"error": "request blocked", "blocked_by": "app", "reason": attack}, status_code=403)
    response = await call_next(request)
    route = request.scope.get("route").path if request.scope.get("route") else "unmatched"
    REQUESTS.labels(route, request.method, str(response.status_code)).inc()
    LATENCY.labels(route).observe(time.perf_counter() - start)
    return response


# ---------- probes and metrics ------------------------------------------------------------
@app.get("/health/live")
def live():
    return {"status": "alive"}


@app.get("/health/ready")
def ready():
    if disk_used() > 0.95 * DISK_CAPACITY:
        raise HTTPException(503, "data volume almost full")
    return {"status": "ready", "version": VERSION}


@app.get("/metrics")
def metrics():
    MEM_USED.set(rss())
    DISK_USED.set(disk_used())
    return PlainTextResponse(generate_latest(), media_type=CONTENT_TYPE_LATEST)


# ---------- business endpoints ----------------------------------------------------------
class OrderIn(BaseModel):
    product_id: int = Field(gt=0)
    quantity: int = Field(gt=0, le=10)


class LoginIn(BaseModel):
    email: str = Field(max_length=200)
    password: str = Field(max_length=200)


def maybe_fail():
    if ERROR_RATE and random.random() < ERROR_RATE:
        raise HTTPException(500, "internal error")


@app.get("/products")
def products(q: str = ""):
    maybe_fail()
    with DB_LOCK:
        rows = DB.execute("SELECT id, name, price, stock FROM product WHERE name LIKE ? ORDER BY id",
                          (f"%{q[:50]}%",)).fetchall()
    return [{"id": r[0], "name": r[1], "price": r[2], "stock": r[3]} for r in rows]


@app.get("/products/{product_id}")
def product(product_id: int):
    maybe_fail()
    with DB_LOCK:
        r = DB.execute("SELECT id, name, price, stock FROM product WHERE id = ?", (product_id,)).fetchone()
    if not r:
        raise HTTPException(404, "product not found")
    return {"id": r[0], "name": r[1], "price": r[2], "stock": r[3]}


@app.post("/orders", status_code=201)
def place_order(order: OrderIn):
    maybe_fail()
    with DB_LOCK:
        r = DB.execute("SELECT price, stock FROM product WHERE id = ?", (order.product_id,)).fetchone()
        if not r:
            raise HTTPException(404, "product not found")
        if r[1] < order.quantity:
            raise HTTPException(409, "not enough stock")
        DB.execute("UPDATE product SET stock = stock - ? WHERE id = ?", (order.quantity, order.product_id))
        cur = DB.execute("INSERT INTO orders (product_id, quantity, total, created) VALUES (?, ?, ?, ?)",
                         (order.product_id, order.quantity, r[0] * order.quantity, time.time()))
        DB.commit()
    ORDERS.inc()
    return {"order_id": cur.lastrowid, "total": r[0] * order.quantity}


@app.get("/recommendations/{product_id}")
def recommendations(product_id: int, n: int = 3):
    """'Customers also bought': scores every product pair. CPU-heavy on purpose, so a traffic
    spike genuinely saturates the service and the autoscaler has to react."""
    maybe_fail()
    with DB_LOCK:
        rows = DB.execute("SELECT id, name, price FROM product").fetchall()
    target = next((r for r in rows if r[0] == product_id), None)
    if not target:
        raise HTTPException(404, "product not found")
    scores = []
    for r in rows:
        if r[0] == product_id:
            continue
        s = 0.0
        for i in range(1, 25000):                       # stand-in for a real similarity model
            s += ((r[2] * i) % 97) / (1 + abs(r[2] - target[2]) % 13)
        scores.append((s, r))
    return [{"id": r[0], "name": r[1]} for _, r in sorted(scores, reverse=True)[:min(max(n, 1), 5)]]


def client_ip(request: Request) -> str:
    """The address our own WAF saw. The WAF appends it as the LAST X-Forwarded-For entry;
    earlier entries are written by the client and can be faked, so they are ignored."""
    xff = request.headers.get("x-forwarded-for", "")
    return xff.split(",")[-1].strip() if xff else (request.client.host if request.client else "?")


@app.post("/login")
def login(body: LoginIn, request: Request):
    # limit both per client address and per targeted account (stops guessing spread over many addresses)
    if not (limiter.allow(f"ip:{client_ip(request)}") and limiter.allow(f"acct:{body.email.lower()}")):
        ATTACKS.labels("brute_force").inc()
        return JSONResponse({"error": "too many login attempts", "blocked_by": "app"}, status_code=429)
    raise HTTPException(401, "invalid credentials")          # demo store: no real accounts


# ---------- operations ---------------------------------------------------------------------
@app.post("/admin/cleanup")
def cleanup(x_admin_token: str = Header(default="")):
    """Runbook action: delete temporary files from the data volume."""
    if not ADMIN_TOKEN or x_admin_token != ADMIN_TOKEN:
        raise HTTPException(403, "forbidden")
    before = disk_used()
    shutil.rmtree(DATA / "tmp", ignore_errors=True)
    (DATA / "tmp").mkdir(exist_ok=True)
    return {"freed_bytes": before - disk_used()}


def _chaos_auth(token: str):
    if not CHAOS or not CHAOS_TOKEN or token != CHAOS_TOKEN:
        raise HTTPException(404, "not found")


@app.post("/chaos/leak")
def chaos_leak(x_chaos_token: str = Header(default=""), mb_per_second: int = 8):
    """Simulate a memory leak: allocate memory steadily until the platform intervenes."""
    _chaos_auth(x_chaos_token)

    def leak():
        while True:
            _leak.append(b"x" * (mb_per_second * 1024 * 1024))
            time.sleep(1)
    threading.Thread(target=leak, daemon=True).start()
    return {"leaking_mb_per_second": mb_per_second}


@app.post("/chaos/disk")
def chaos_disk(x_chaos_token: str = Header(default=""), mb: int = 56):
    """Simulate a runaway log/temp file filling the data volume."""
    _chaos_auth(x_chaos_token)
    with open(DATA / "tmp" / f"junk-{time.time_ns()}.bin", "wb") as f:
        for _ in range(mb):
            f.write(os.urandom(1024 * 1024))
    return {"written_mb": mb, "used_bytes": disk_used()}


@app.post("/chaos/crash")
def chaos_crash(x_chaos_token: str = Header(default="")):
    """Simulate a crash: the process exits and Kubernetes must restart it."""
    _chaos_auth(x_chaos_token)
    threading.Timer(0.2, lambda: os._exit(1)).start()
    return {"crashing": True}
