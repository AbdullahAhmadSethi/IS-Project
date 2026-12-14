"""
Django settings for SafeVoice.

Configured for:
- Local Windows development with SQLite (zero external dependencies)
- Production deployment on Render + Neon PostgreSQL via environment variables
"""

import base64
import os
from pathlib import Path

import dj_database_url
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent

# Load .env in local development (no-op if file does not exist in production)
load_dotenv(BASE_DIR / ".env")


def _env_bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def _parse_key(env_name: str, fallback_seed: str) -> bytes:
    """
    Load a 32-byte cryptographic key from an environment variable.
    Accepts 64-character hex or URL-safe/standard base64 encoding.
    In DEBUG/test mode only, derives a deterministic dev fallback if unset so
    `manage.py test` works out-of-the-box without manual setup, while production
    (`DEBUG=False`) strictly requires explicit environment keys.
    """
    raw = os.environ.get(env_name, "").strip()
    if raw:
        if len(raw) == 64:
            try:
                key = bytes.fromhex(raw)
                if len(key) == 32:
                    return key
            except ValueError:
                pass
        try:
            key = base64.urlsafe_b64decode(raw)
            if len(key) == 32:
                return key
        except Exception as exc:
            raise ValueError(f"{env_name} must be a 32-byte key (base64 or 64-char hex).") from exc
        raise ValueError(f"{env_name} decoded to {len(key)} bytes; expected 32 bytes.")

    if _env_bool("DJANGO_DEBUG", False):
        import hashlib

        return hashlib.sha256(fallback_seed.encode("utf-8")).digest()
    raise RuntimeError(f"Missing required environment variable: {env_name}")


DEBUG = _env_bool("DJANGO_DEBUG", False)

SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "").strip()
if not SECRET_KEY:
    if DEBUG:
        SECRET_KEY = "dev-only-insecure-fallback-key-change-in-env"
    else:
        raise RuntimeError("Missing required environment variable: DJANGO_SECRET_KEY")

ALLOWED_HOSTS = [
    h.strip()
    for h in os.environ.get("DJANGO_ALLOWED_HOSTS", "127.0.0.1,localhost").split(",")
    if h.strip()
]
if DEBUG and "testserver" not in ALLOWED_HOSTS:
    ALLOWED_HOSTS.append("testserver")

CSRF_TRUSTED_ORIGINS = [
    o.strip()
    for o in os.environ.get(
        "DJANGO_CSRF_TRUSTED_ORIGINS",
        "http://127.0.0.1:8000,http://localhost:8000",
    ).split(",")
    if o.strip()
]

# SafeVoice Cryptographic Keys (stored outside SQLite/PostgreSQL)
SAFEVOICE_AES_KEY = _parse_key("SAFEVOICE_AES_KEY", "safevoice-local-dev-aes-key-v1")
SAFEVOICE_AUDIT_HMAC_KEY = _parse_key("SAFEVOICE_AUDIT_HMAC_KEY", "safevoice-local-dev-hmac-key-v1")

# Protected local checkpoint file for Watch the Watchers
_checkpoint_env = os.environ.get("SAFEVOICE_CHECKPOINT_FILE", "secrets/audit_checkpoint.json").strip()
SAFEVOICE_CHECKPOINT_FILE = (
    Path(_checkpoint_env) if Path(_checkpoint_env).is_absolute() else BASE_DIR / _checkpoint_env
)

# Development-only security demonstration toggle (disabled in production)
SAFEVOICE_ENABLE_SECURITY_DEMO = _env_bool("SAFEVOICE_ENABLE_SECURITY_DEMO", DEBUG)

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "complaints",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "safevoice_project.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "complaints.context_processors.safevoice_globals",
            ],
        },
    },
]

WSGI_APPLICATION = "safevoice_project.wsgi.application"

# Database: SQLite locally, PostgreSQL (e.g. Neon) when DATABASE_URL is configured
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
if DATABASE_URL:
    DATABASES = {
        "default": dj_database_url.parse(
            DATABASE_URL,
            conn_max_age=600,
            ssl_require=True,
        )
    }
else:
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": BASE_DIR / "db.sqlite3",
        }
    }

AUTH_USER_MODEL = "complaints.CommitteeUser"

LOGIN_URL = "committee_login"
LOGIN_REDIRECT_URL = "committee_dashboard"
LOGOUT_REDIRECT_URL = "landing"

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 10}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "/static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
STATIC_ROOT = BASE_DIR / "staticfiles"

STORAGES = {
    "default": {
        "BACKEND": "django.core.files.storage.FileSystemStorage",
    },
    "staticfiles": {
        "BACKEND": "whitenoise.storage.CompressedStaticFilesStorage",
    },
}

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# Availability & Request Size Limits (1 MB max payload)
DATA_UPLOAD_MAX_MEMORY_SIZE = 1024 * 1024
FILE_UPLOAD_MAX_MEMORY_SIZE = 1024 * 1024

# Session & Cookie Security
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_AGE = 3600
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
CSRF_COOKIE_HTTPONLY = True
CSRF_COOKIE_SAMESITE = "Lax"
X_FRAME_OPTIONS = "DENY"
SECURE_CONTENT_TYPE_NOSNIFF = True

if not DEBUG:
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    SECURE_SSL_REDIRECT = _env_bool("DJANGO_SECURE_SSL_REDIRECT", True)
    SECURE_HSTS_SECONDS = 31536000
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True

# Privacy-preserving logging: never log request bodies or complaint details
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
        },
    },
    "root": {
        "handlers": ["console"],
        "level": "WARNING",
    },
}
