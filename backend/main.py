import os

from fastapi import FastAPI
from sqlalchemy import inspect, text
from fastapi.middleware.cors import CORSMiddleware
from database import engine, Base, SessionLocal
from routers import users, endpoints, scans
import models

# Create all tables in the database
Base.metadata.create_all(bind=engine)

# create_all doesn't add columns to existing tables; add the ones introduced later.
_scan_columns = {c["name"] for c in inspect(engine).get_columns("scans")}
if "deep" not in _scan_columns:
    with engine.begin() as conn:
        # FALSE works on both SQLite and PostgreSQL; PostgreSQL rejects 0 as a boolean default.
        conn.execute(text("ALTER TABLE scans ADD COLUMN deep BOOLEAN NOT NULL DEFAULT FALSE"))

# Scans run as background tasks inside this process. Any scan still marked running
# when the backend starts was cut off by a restart and will never finish; without this
# it stays "running" forever and blocks new deep scans.
with SessionLocal() as _db:
    _db.query(models.Scan).filter(models.Scan.status.in_(["pending", "running"])).update(
        {models.Scan.status: "failed"}, synchronize_session=False
    )
    _db.commit()

app = FastAPI(title="EIRA API", version="1.0.0")

# Only the dashboard may call the API from a browser. Set CORS_ORIGINS (comma-separated)
# when the dashboard runs somewhere other than localhost:3000.
_cors_origins = [o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=False,  # the dashboard sends a bearer token, not cookies
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(users.router)
app.include_router(endpoints.router)
app.include_router(scans.router)

@app.get("/")
def read_root():
    return {"message": "Welcome to EIRA API"}
