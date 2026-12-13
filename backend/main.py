from fastapi import FastAPI
from sqlalchemy import inspect, text
from fastapi.middleware.cors import CORSMiddleware
from database import engine, Base
from routers import users, endpoints, scans

# Create all tables in the database
Base.metadata.create_all(bind=engine)

# create_all doesn't add columns to existing tables; add the ones introduced later.
_scan_columns = {c["name"] for c in inspect(engine).get_columns("scans")}
if "deep" not in _scan_columns:
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE scans ADD COLUMN deep BOOLEAN NOT NULL DEFAULT 0"))

app = FastAPI(title="EIRA API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], # In production, restrict this
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(users.router)
app.include_router(endpoints.router)
app.include_router(scans.router)

@app.get("/")
def read_root():
    return {"message": "Welcome to EIRA API"}
