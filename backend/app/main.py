
from fastapi import FastAPI

app = FastAPI(
    title="AegisAI",
    description="AI-powered Cybersecurity Monitoring and Investigation Platform",
    version="1.0.0"
)


@app.get("/")
def home():
    return {
        "message": "Welcome to AegisAI",
        "status": "running"
    }


@app.get("/api/health")
def health():
    return {
        "status": "healthy",
        "service": "AegisAI Backend"
    }
