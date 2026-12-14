"""Minimal FastAPI bootstrap with the container health endpoint."""

from fastapi import FastAPI


def create_app() -> FastAPI:
    """Build the FastAPI application and register its health route."""
    application = FastAPI(title="Target Recon & Attack Surface Management")

    @application.get("/health")
    async def health() -> dict[str, str]:
        """Report container liveness for the Docker healthcheck."""
        return {"status": "ok"}

    return application


app = create_app()
