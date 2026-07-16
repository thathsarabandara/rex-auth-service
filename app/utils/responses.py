from fastapi.responses import JSONResponse


def success_response(message: str, extra: dict | None = None, status_code: int = 200) -> JSONResponse:
    """Return a consistent JSON response with a message and extra fields."""
    content = {"message": message}
    if extra:
        content.update(extra)
    return JSONResponse(status_code=status_code, content=content)
