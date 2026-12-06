import os
from datetime import timedelta
from urllib.parse import urlparse
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, 'instance')
DEFAULT_SQLITE_PATH = os.path.join(INSTANCE_DIR, 'lasermed.db')

UPLOAD_ROOT = os.path.join(BASE_DIR, 'uploads')
PHOTO_UPLOAD_DIR = os.path.join(UPLOAD_ROOT, 'encrypted_photos')
DOC_UPLOAD_DIR = os.path.join(UPLOAD_ROOT, 'encrypted_docs')


def _resolve_database_uri() -> str:
    """
    Использует PostgreSQL из DATABASE_URL, если сервер БД запущен и доступен.
    При недоступности PostgreSQL автоматически переключается на локальную SQLite (instance/lasermed.db),
    чтобы приложение запускалось сразу после клонирования репозитория.
    """
    env_uri = os.getenv('DATABASE_URL', '').strip()
    default_pg = 'postgresql://lasermed_user:lasermed_password_2026@localhost:5432/lasermed_db'
    candidate = env_uri or default_pg

    if candidate.startswith('postgresql'):
        try:
            import psycopg
            parsed = urlparse(candidate)
            pg_conn_uri = candidate.replace('postgresql+psycopg://', 'postgresql://', 1)
            with psycopg.connect(pg_conn_uri, connect_timeout=1):
                return candidate
        except Exception:
            os.makedirs(INSTANCE_DIR, exist_ok=True)
            return f"sqlite:///{DEFAULT_SQLITE_PATH}"
    return candidate


class Config:
    SECRET_KEY = os.getenv('SECRET_KEY', 'default-lasermed-secret-key-2026')
    ENCRYPTION_KEY = os.getenv('ENCRYPTION_KEY', 'PzBklnuvcE-qOJbQ1wXnKcZO2lvArIoKbMJD5zpKMf8=')
    HMAC_INTEGRITY_KEY = os.getenv(
        'HMAC_INTEGRITY_KEY',
        '3a78fbf53f03e32f2b45492b316c6e934834802a3034a4055d2ad07c7eb949d5'
    )

    SQLALCHEMY_DATABASE_URI = _resolve_database_uri()
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Сессионный токен на 5 минут (300 сек) контролируется в БД (UserSession)
    PERMANENT_SESSION_LIFETIME = timedelta(hours=24)
    SESSION_TOKEN_TTL_SECONDS = 300
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SECURE = False
    SESSION_COOKIE_SAMESITE = 'Lax'
    WTF_CSRF_TIME_LIMIT = 3600

    # Изолированные хранилища зашифрованных файлов (вне static/)
    UPLOAD_ROOT = UPLOAD_ROOT
    PHOTO_UPLOAD_DIR = PHOTO_UPLOAD_DIR
    DOC_UPLOAD_DIR = DOC_UPLOAD_DIR
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB
