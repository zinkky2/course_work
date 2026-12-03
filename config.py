import os
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_ROOT = os.path.join(BASE_DIR, 'uploads')
PHOTO_UPLOAD_DIR = os.path.join(UPLOAD_ROOT, 'encrypted_photos')
DOC_UPLOAD_DIR = os.path.join(UPLOAD_ROOT, 'encrypted_docs')


class Config:
    SECRET_KEY = os.getenv('SECRET_KEY', 'default-lasermed-secret-key-2026')
    ENCRYPTION_KEY = os.getenv('ENCRYPTION_KEY', 'PzBklnuvcE-qOJbQ1wXnKcZO2lvArIoKbMJD5zpKMf8=')
    HMAC_INTEGRITY_KEY = os.getenv(
        'HMAC_INTEGRITY_KEY',
        '3a78fbf53f03e32f2b45492b316c6e934834802a3034a4055d2ad07c7eb949d5'
    )

    SQLALCHEMY_DATABASE_URI = os.getenv(
        'DATABASE_URL',
        'postgresql://lasermed_user:lasermed_password_2026@localhost:5432/lasermed_db'
    )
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
