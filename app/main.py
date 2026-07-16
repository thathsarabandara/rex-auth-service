from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.config.kafka import close_kafka, init_kafka
from app.config.redis import close_redis, init_redis
from app.config.storage import init_storage
from app.middleware.error_handler import exception_handler
from app.middleware.request_id import RequestIDMiddleware
from app.routes.auth import router as auth_router
from app.routes.health import router as health_router
from app.routes.password import router as password_router
from app.routes.profile import router as profile_router
from app.routes.security import router as security_router
from app.routes.sessions import router as sessions_router
from app.workers.outbox_worker import start_outbox_worker, stop_outbox_worker


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    init_redis()
    await init_kafka()
    init_storage()
    start_outbox_worker()
    yield
    # Shutdown
    await stop_outbox_worker()
    await close_kafka()
    close_redis()

app = FastAPI(
    title="REX Auth & User Profile Service",
    version="1.0.0",
    description="Clean, production-minded authentication and user-profile microservice for the REX robot platform",
    lifespan=lifespan
)

# Attach request-id tracking middleware
app.add_middleware(RequestIDMiddleware)

# CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Custom configurations can be applied via settings
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Custom exception handlers for unified response schemas
app.add_exception_handler(RequestValidationError, exception_handler)
app.add_exception_handler(StarletteHTTPException, exception_handler)
app.add_exception_handler(Exception, exception_handler)

# Include v1 prefix routes
v1_router = APIRouter(prefix="/api/v1")
v1_router.include_router(auth_router)
v1_router.include_router(password_router)
v1_router.include_router(profile_router)
v1_router.include_router(sessions_router)
v1_router.include_router(security_router)

app.include_router(v1_router)

# Include health routes at root level
app.include_router(health_router)
