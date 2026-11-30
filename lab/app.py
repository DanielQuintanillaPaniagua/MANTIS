"""FastAPI application for the MANTIS local lab (intentionally vulnerable)."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from lab.database import get_connection, init_db
from lab.routes import identity, invoices, lab
from lab.seed import apply_seed


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Create and seed the lab database on first start.

    Without this, a fresh checkout has no tables and every endpoint
    (including /lab/reset, which needs an admin user) fails with HTTP 500.
    """
    conn = get_connection()
    try:
        init_db(conn)
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            apply_seed(conn)
    finally:
        conn.close()
    yield


app = FastAPI(
    title="MANTIS Lab",
    version="0.1.0",
    description="Local vulnerable API lab for authorized security testing.",
    lifespan=lifespan,
)

app.include_router(identity.router)
app.include_router(invoices.router)
app.include_router(lab.router)


@app.get("/health")
def health() -> dict[str, str]:
    """Liveness probe. Public, local-only, no auth."""
    return {"status": "ok"}
