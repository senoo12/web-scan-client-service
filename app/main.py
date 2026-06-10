# main.py

from fastapi import FastAPI
from app.routers import scanner

app = FastAPI(
    title="Website Security Scanner API",
    version="1.0.0"
)

app.include_router(scanner.router)