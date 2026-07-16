# 🔐 REX-47 Authentication & Profile Microservice (v1.0.0)

> **Repository `06`** · High-security, enterprise-ready authentication and user-profile management microservice for the REX-47 platform. Built with FastAPI, SQLAlchemy 2, MySQL 8, and Redis, it implements secure Argon2id password hashing, opaque token refresh rotations, account lockouts, transactional outbox publishing via Kafka, and WebP avatar optimizations stored on MinIO object storage.

[![Language](https://img.shields.io/badge/Language-Python%203.12-blue.svg?style=flat-square&logo=python)]()
[![Framework](https://img.shields.io/badge/Framework-FastAPI-009688.svg?style=flat-square&logo=fastapi)]()
[![ORM](https://img.shields.io/badge/ORM-SQLAlchemy%202.0-red.svg?style=flat-square)]()
[![Database](https://img.shields.io/badge/Database-MySQL%208-00758f.svg?style=flat-square&logo=mysql)]()
[![Messaging](https://img.shields.io/badge/Messaging-Apache%20Kafka-black.svg?style=flat-square&logo=apachekafka)]()
[![Object Storage](https://img.shields.io/badge/Storage-MinIO%20%7C%20S3-darkgreen.svg?style=flat-square)]()

---

## 🧭 System Architecture

The microservice handles security and user profiles, coordinating database commits, cache limits, storage uploads, and message publishes through a structured layer:

```mermaid
graph TD
    subgraph Client [API Ingress / API Gateway]
        Gateway[05-rex-api-gateway Port 8000]
    end

    subgraph AuthSrv [FastAPI Auth Service Port 8001]
        %% Middleware
        Trace[RequestIDMiddleware]
        Error[ErrorHandler]
        
        %% Routes
        Router[v1 APIRouter]
        AuthR[auth.py]
        PassR[password.py]
        ProfR[profile.py]
        SessR[sessions.py]
        SecR[security.py]
        HealthR[health.py]

        %% Services
        AuthS[auth_service.py]
        TokenS[token_service.py]
        PassS[password_service.py]
        ProfS[profile_service.py]
        SessS[session_service.py]
        SecS[security_service.py]
        OutboxS[outbox_service.py]
        StorageS[storage_service.py]
    end

    subgraph Data [Data Stores]
        DB[(MySQL 8 Database)]
        Cache[(Redis Cache)]
        S3[(MinIO Object Storage)]
    end

    subgraph Messaging [Asynchronous Event Workers]
        Worker[outbox_worker.py background worker]
        Kafka{Apache Kafka Broker}
    end

    %% Routing Flow
    Gateway -->|HTTP Requests| Trace
    Trace --> Error
    Error --> Router
    Router --> AuthR & PassR & ProfR & SessR & SecR & HealthR

    %% Route to Service Actions
    AuthR --> AuthS
    PassR --> PassS
    ProfR --> ProfS
    SessR --> SessS
    SecR --> SecS
    HealthR --> DB & Cache & Kafka & S3

    %% Service connections
    AuthS & PassS & SessS & SecS --> TokenS
    TokenS --> Cache
    AuthS & PassS & SessS & SecS & ProfS --> DB
    ProfS --> StorageS
    StorageS --> S3
    AuthS & PassS & SessS & SecS & ProfS -->|Write Outbox Event| OutboxS
    OutboxS --> DB

    %% Outbox pattern worker
    Worker -->|Polls outbox_event table| DB
    Worker -->|Publishes Events| Kafka
```

---

## 📦 Project Structure

```
06-rex-auth-service/
├── app/
│   ├── main.py               # FastAPI application setup and lifespan
│   ├── config/               # Settings & driver initializers
│   │   ├── settings.py       # Pydantic Settings env schema parser
│   │   ├── database.py       # SQLAlchemy engine & session scopes
│   │   ├── kafka.py          # AIOKafka producer connection manager
│   │   ├── redis.py          # Redis database connection setup
│   │   └── storage.py        # MinIO S3 client configuration
│   ├── routes/               # API endpoint routing implementations
│   │   ├── auth.py           # Login, OTP verification, registration, logouts
│   │   ├── password.py       # Forgot & reset password tokens flows
│   │   ├── profile.py        # User profile reads & avatar file uploads
│   │   ├── sessions.py       # Session query list & remote cancellations
│   │   ├── security.py       # Security configurations & lockout settings
│   │   └── health.py         # Observability health checks and metrics endpoints
│   ├── models/               # SQLAlchemy ORM schemas
│   │   ├── user.py           # Core credentials, state, status parameters
│   │   ├── user_profile.py   # Names, contact details, MinIO image url
│   │   ├── verification.py   # Temporary OTP tokens database
│   │   ├── session.py        # JWT token session details, refresh keys
│   │   ├── password_reset.py # Security password-reset tokens database
│   │   ├── password_change.py# Password update auditing logs
│   │   ├── login_attempt.py  # Login request records verifying limits
│   │   ├── security_event.py # Audit trails tracking user credentials actions
│   │   └── outbox_event.py   # Transactional outbox records to process
│   ├── schemas/              # Pydantic validation schemas
│   │   ├── auth.py           # Login & register input schemas
│   │   ├── password.py       # Password change & resets validation
│   │   ├── profile.py        # Profile attributes validation
│   │   ├── session.py        # Session payload validation
│   │   └── common.py         # Standard generic envelopes
│   ├── services/             # Core business service logic
│   │   ├── auth_service.py   # Implements core register & authenticate logic
│   │   ├── token_service.py  # Generates symmetric JWTs and secure opaque tokens
│   │   ├── password_service.py# Argon2id password checks
│   │   ├── profile_service.py # Image conversions and MinIO upload triggers
│   │   ├── session_service.py # Sessions tracking and cancellations
│   │   ├── security_service.py# Lockout checks, audit log entries
│   │   ├── kafka_service.py  # Event builder for outbox publishes
│   │   ├── outbox_service.py # Transactional database updates wrapper
│   │   └── storage_service.py# MinIO bucket uploads & delete queries
│   ├── middleware/           # FastAPI interceptors
│   │   ├── auth.py           # Extracts user auth profiles from headers
│   │   ├── rate_limit.py     # Local IP checking rate limits
│   │   ├── request_id.py     # UUID injection tracking requests
│   │   └── error_handler.py  # Generic exception parsing mapping
│   ├── utils/                # Utility helper functions
│   │   ├── passwords.py      # Core Argon2 functions
│   │   ├── tokens.py         # Cryptographic string helpers
│   │   ├── otp.py            # OTP verification generator
│   │   ├── files.py          # File resize, WebP conversion pipelines
│   │   ├── dates.py          # Expiry calculators
│   │   └── responses.py      # Standard envelope JSON generators
│   └── workers/              # Asynchronous event polling
│       └── outbox_worker.py  # Transactional Outbox loop database scheduler
├── migrations/               # Alembic database migration scripts
│   ├── versions/             # Generated database upgrade revisions
│   └── env.py                # Alembic CLI environment loader
├── tests/                    # Pytest automation testing scripts
├── Dockerfile                # Production multi-stage packaging
├── Jenkinsfile               # Jenkins CI/CD pipeline automation setup
├── alembic.ini               # Alembic configuration mappings
├── requirements.txt          # Production package requirements
├── requirements-dev.txt      # Development package requirements
├── pyproject.toml            # Ruff, MyPy, and Pytest configuration rules
└── README.md                 # This file
```

---

## 🔐 Service Boundaries & Security Policies

### 1. Functional Isolation
This service strictly manages **human user authentication, credentials, and profiles**. 
* **Out of Scope**: Robot registrations, robot token validations, robot pairing binds, and commands are explicitly isolated inside the `07-robot-service`.

### 2. Transactional Outbox Pattern
To prevent partial failure anomalies where database updates succeed but the Kafka event publish fails, the service uses the Transactional Outbox pattern:
1. When a change happens (e.g. user registers), a record is inserted into the `outbox_event` table inside the *same database transaction* as the user record update.
2. The background worker [outbox_worker.py](app/workers/outbox_worker.py) queries the `outbox_event` table every 100ms.
3. It publishes events to Kafka. Upon confirmation of success from the broker, it deletes the outbox record, ensuring **at-least-once event delivery**.

### 3. Cryptographic Token Lifetimes
* **Access Tokens (JWT)**: Symmetric HS256 token signed via a shared key. Expires in **24 hours**. Contains user ID, session ID, email verification status, and claims.
* **Refresh Tokens (Opaque)**: Opaque, high-entropy cryptographic strings. Expires in **30 days**. Rotating refresh validation triggers a new key on every refresh call, revoking old sessions and detecting replay attacks.

### 4. Account Lockout & Hashing Policies
* **Hashing Alg**: Secure Argon2id password encryption utilizing `argon2-cffi`.
* **Lockout Rules**:
  * Tracks failed login attempts per email/IP in `login_attempt`.
  * If attempts exceed **5 failures**, the user's account is locked for **1 hour**.
  * A second lockout series locks the account for **6 hours**.
  * A security notification is published to alert the user of suspicious activity.

---

## 📡 REST API Routing Specification

| Method | Endpoint | Description | Authentication |
|:---:|---|---|:---:|
| **POST** | `/api/v1/auth/register` | Register a new user (initial verification state) | Public |
| **POST** | `/api/v1/auth/verify-email` | Validate registration email OTP code | Public |
| **POST** | `/api/v1/auth/resend-otp` | Re-request validation OTP (Rate Limited) | Public |
| **POST** | `/api/v1/auth/login` | Authenticate email/password credentials | Public |
| **POST** | `/api/v1/auth/refresh` | Rotate opaque session refresh token | Public |
| **POST** | `/api/v1/auth/logout` | Terminate the active session | Protected |
| **POST** | `/api/v1/auth/logout-all` | Terminate all active sessions | Protected |
| **POST** | `/api/v1/auth/logout-others`| Terminate all active sessions except current | Protected |
| **POST** | `/api/v1/password/forgot` | Request password reset code (Rate Limited) | Public |
| **POST** | `/api/v1/password/reset-token/validate` | Verify reset code validity | Public |
| **POST** | `/api/v1/password/reset` | Update password using valid reset code | Public |
| **POST** | `/api/v1/password/change` | Authenticated password change | Protected |
| **GET** | `/api/v1/profile/me` | Fetch active user profile details | Protected |
| **PATCH** | `/api/v1/profile/me` | Update allowed fields in profile | Protected |
| **POST** | `/api/v1/profile/me/picture`| Upload/replace profile avatar picture (MinIO WebP) | Protected |
| **DELETE**| `/api/v1/profile/me/picture`| Delete profile avatar from storage bucket | Protected |
| **GET** | `/api/v1/sessions` | Query active sessions listing for user | Protected |
| **DELETE**| `/api/v1/sessions/{session_id}`| Revoke a specific active session | Protected |
| **GET** | `/api/v1/security/activity`| Fetch user security event logs (audit trail) | Protected |
| **GET** | `/health/live` | Liveness health probe | Public |
| **GET** | `/health/ready` | Readiness checks evaluating MySQL, Redis, S3, & Kafka | Public |
| **GET** | `/metrics` | Export Prometheus telemetry | Public |

---

## 📬 Apache Kafka Notification & Status Schema

### 1. Notification Event Requests
Published to trigger user-facing emails/actions via the notification service:
* `rex.notification.auth.registration-otp.requested.v1` — Email Verification OTP codes.
* `rex.notification.auth.welcome.requested.v1` — Welcome onboarding instructions.
* `rex.notification.auth.login-alert.requested.v1` — Suspicious login location warning.
* `rex.notification.auth.account-locked.requested.v1` — Security account lockout notification.
* `rex.notification.auth.password-reset.requested.v1` — Password recovery tokens.
* `rex.notification.auth.password-changed.requested.v1` — Password updated confirmation warnings.

### 2. State Mutation Updates
Broadcasting internal state changes for service coordination:
* `rex.auth.user.registered.v1` | `rex.auth.user.email-verified.v1`
* `rex.auth.user.logged-in.v1` | `rex.auth.user.login-failed.v1` | `rex.auth.user.account-locked.v1`
* `rex.auth.user.logged-out.v1`
* `rex.auth.user.password-reset.v1` | `rex.auth.user.password-changed.v1`
* `rex.auth.user.profile-updated.v1` | `rex.auth.user.profile-picture-updated.v1`
* `rex.auth.session.revoked.v1`

---

## 🛠️ Compilation & Getting Started

### Prerequisites
* **Python**: `^3.12`
* **MySQL**: `^8.0`
* **Redis**: `^6.0`
* **MinIO / S3**: Object storage bucket configuration
* **Kafka**: Connection address mapping

### Local Configuration

1. **Clone the repository**
   ```bash
   git clone https://github.com/thathsarabandara/06-rex-auth-service.git
   cd 06-rex-auth-service
   ```

2. **Setup virtual environment**
   ```bash
   python -m venv .venv
   source .venv/bin/activate
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   pip install -r requirements-dev.txt
   ```

4. **Environment Settings**
   ```bash
   cp .env.example .env
   ```
   *Edit `.env` values to match your database, caching, and storage configurations.*

5. **Run Alembic Migrations**
   ```bash
   alembic upgrade head
   ```

6. **Launch local ASGI development server**
   ```bash
   uvicorn app.main:app --reload --port 8001
   ```
   *Swagger API docs are available locally at http://localhost:8001/docs.*

---

## 🧪 Testing & Code Quality

Run tests, type-checking, and lint checks:
```bash
# Run ESLint-style lint check with Ruff
ruff check .

# Validate type annotations with MyPy
mypy app

# Execute Pytest test suite
pytest
```

---

## 📦 Deployment & CI/CD Pipelines

### Docker Packaging
Package and execute the microservice inside a Docker container:
```bash
# Build production container image
docker build -t rex-auth-service .

# Run container with environment configuration file
docker run --env-file .env -p 8001:8001 rex-auth-service
```

### Automated CI/CD
* **GitHub Actions**: The workflow at `.github/workflows/ci.yml` validates code, launches MySQL/Redis mock containers, runs Pytest scripts, compiles the container, and publishes it to GitHub Container Registry (GHCR) upon merges to `main`.
* **Jenkins**: Jenkins reads configuration maps inside [Jenkinsfile](Jenkinsfile) to run lint validations, compile binaries, and publish Docker tags directly to GHCR using Jenkins secret credentials.

---

## 📈 Feature Roadmap

| Module | Feature Description | Status |
|:---:|---|:---:|
| **Auth** | Argon2id credentials hashing & validations | ✅ Implemented |
| **Auth** | Session refresh rotations and session tracking schemas | ✅ Implemented |
| **Outbox** | Transactional Outbox pattern worker for event publishing | ✅ Implemented |
| **Kafka** | Outbox event schemas publishing | ✅ Implemented |
| **Storage** | Avatar sizing/WebP conversion & MinIO upload pipelines | ✅ Implemented |
| **Security** | Rate limiters & temporary account lockouts | ✅ Implemented |
| **Security** | Extensive profile changes security auditing event logs | ✅ Implemented |
| **Observability**| Ready check health probes & Prometheus client counters | ✅ Implemented |
| **Security** | GeoIP analysis logging login coordinates | ⏳ Planned |
| **Security** | Expose security logs straight to external SIEM systems | ⏳ Planned |

---

<div align="center">
  <sub>Part of the <strong>REX-47</strong> Autonomous Robotic Platform Ecosystem</sub>
</div>
