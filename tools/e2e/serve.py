"""Run the unchanged application against isolated E2E storage and real Ollama."""
from __future__ import annotations

import argparse
from pathlib import Path
import secrets
import os
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8013)
    parser.add_argument("--frontend-port", type=int, default=5183)
    args = parser.parse_args()
    artifacts = args.artifacts.resolve()
    if ROOT not in artifacts.parents:
        raise ValueError("E2E artifacts must be inside the workspace")
    artifacts.mkdir(parents=True, exist_ok=True)
    os.environ["SECURE_MESSAGING_SECRET_KEY"] = secrets.token_urlsafe(48)
    # Sequential model requests avoid consuming each other's bounded queue wait.
    os.environ["SECURECHAT_MAX_CONCURRENT_ANALYSIS_JOBS"] = "1"
    from backend import database

    database.DATABASE_NAME = str(artifacts / "e2e.db")
    from backend import main as application

    for name, relative in {
        "UPLOAD_DIR": "uploads", "FILES_DIR": "uploads/files",
        "IMAGES_DIR": "uploads/images", "DOCUMENTS_DIR": "uploads/documents",
        "REPORTS_DIR": "reports",
    }.items():
        destination = artifacts / relative
        destination.mkdir(parents=True, exist_ok=True)
        setattr(application, name, str(destination))
    from fastapi.middleware.cors import CORSMiddleware
    application.app.add_middleware(
        CORSMiddleware,
        allow_origins=[f"http://127.0.0.1:{args.frontend_port}"],
        allow_credentials=True, allow_methods=["*"], allow_headers=["*"],
    )
    import uvicorn
    uvicorn.run(application.app, host="127.0.0.1", port=args.port, access_log=False)


if __name__ == "__main__":
    main()
