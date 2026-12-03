import hashlib
import hmac
import io
import os
from cryptography.fernet import Fernet, InvalidToken
from PIL import Image, ImageDraw, ImageFont, ImageOps
from config import Config

# Симметричный криптопровайдер Fernet (AES-128-CBC + HMAC-SHA256)
_raw_key = Config.ENCRYPTION_KEY
if isinstance(_raw_key, str):
    _raw_key = _raw_key.encode('utf-8')
fernet = Fernet(_raw_key)

_hmac_key = Config.HMAC_INTEGRITY_KEY.encode('utf-8')


def encrypt_data(data: str):
    """Шифрует открытую строку персональных данных в токен Fernet."""
    if data is not None and str(data).strip() != '':
        return fernet.encrypt(str(data).encode('utf-8')).decode('utf-8')
    return None


def decrypt_data(data: str):
    """Расшифровывает токен Fernet обратно в открытую строку."""
    if data is not None and str(data).strip() != '':
        try:
            return fernet.decrypt(str(data).encode('utf-8')).decode('utf-8')
        except (InvalidToken, Exception):
            return '[Ошибка расшифрования]'
    return None


def encrypt_bytes(raw_bytes: bytes) -> bytes:
    """Шифрует бинарные данные (изображение или документ) для безопасного хранения на диске."""
    return fernet.encrypt(raw_bytes)


def decrypt_bytes(enc_bytes: bytes) -> bytes:
    """Расшифровывает бинарные данные из изолированного хранилища."""
    return fernet.decrypt(enc_bytes)


def compute_sha256(data_bytes: bytes) -> str:
    """Вычисляет SHA-256 контрольную сумму бинарных данных."""
    return hashlib.sha256(data_bytes).hexdigest()


def compute_hmac_signature(payload: str) -> str:
    """Формирует HMAC-SHA256 подпись для контроля целостности документов и платежей."""
    return hmac.new(_hmac_key, payload.encode('utf-8'), hashlib.sha256).hexdigest()


def verify_hmac_signature(payload: str, signature: str) -> bool:
    """Безопасно сверяет HMAC-SHA256 подпись в постоянное время."""
    if not signature:
        return False
    expected = compute_hmac_signature(payload)
    return hmac.compare_digest(expected, signature)


def mask_phone(phone: str) -> str:
    """Обезличивание телефона для публичных и ограниченных представлений (+7(999)***-**-12)."""
    if not phone:
        return 'Не указан'
    digits = ''.join(ch for ch in str(phone) if ch.isdigit())
    if len(digits) < 6:
        return '***'
    return f"+{digits[0]}({digits[1:4]})***-**-{digits[-2:]}"


def sanitize_and_strip_exif(raw_bytes: bytes, max_side: int = 1600):
    """
    Проверяет графический файл через Pillow (защита от подмены расширения/вредоносных вставок),
    полностью удаляет EXIF, GPS и XMP метаданные путём пересборки пикселей в чистый PNG/JPEG.
    Возвращает (clean_bytes, format_ext, sha256_hex).
    """
    buf = io.BytesIO(raw_bytes)
    with Image.open(buf) as img:
        img.verify()

    buf.seek(0)
    with Image.open(buf) as img:
        fmt = (img.format or '').upper()
        if fmt not in ('PNG', 'JPEG', 'WEBP'):
            raise ValueError('Недопустимый формат изображения. Разрешены PNG, JPEG, WEBP.')

        # Применяем ориентацию из EXIF до сброса метаданных, затем переводим в RGB
        img = ImageOps.exif_transpose(img)
        if img.mode not in ('RGB', 'RGBA'):
            img = img.convert('RGB')

        # Ограничиваем габариты для защиты от Decompression Bomb / DoS
        if max(img.size) > max_side:
            img.thumbnail((max_side, max_side), Image.Resampling.LANCZOS)

        out = io.BytesIO()
        if fmt == 'PNG' or img.mode == 'RGBA':
            # Пересобираем чистый PNG без текстовых/EXIF чанков
            clean_img = Image.new(img.mode, img.size)
            clean_img.paste(img)
            clean_img.save(out, format='PNG', optimize=True)
            ext = 'png'
        else:
            clean_img = Image.new('RGB', img.size)
            clean_img.paste(img)
            clean_img.save(out, format='JPEG', quality=90)
            ext = 'jpg'

    clean_bytes = out.getvalue()
    return clean_bytes, ext, compute_sha256(clean_bytes)


def apply_dynamic_watermark(image_bytes: bytes, watermark_text: str) -> bytes:
    """
    Накладывает динамический полупрозрачный водяной знак (кто и когда открыл фото)
    поверх расшифрованного в памяти изображения для предотвращения неконтролируемого копирования.
    """
    with Image.open(io.BytesIO(image_bytes)) as base:
        rgba = base.convert('RGBA')
        overlay = Image.new('RGBA', rgba.size, (255, 255, 255, 0))
        draw = ImageDraw.Draw(overlay)
        font = ImageFont.load_default()

        w, h = rgba.size
        step_x = max(240, w // 2)
        step_y = max(90, h // 4)

        for y in range(20, h, step_y):
            for x in range(15, w, step_x):
                draw.text((x, y), watermark_text, fill=(13, 110, 128, 95), font=font)
                draw.text((x + 1, y + 1), watermark_text, fill=(255, 255, 255, 85), font=font)

        # Нижняя плашка с аудитом просмотра
        bar_h = 26
        draw.rectangle([(0, h - bar_h), (w, h)], fill=(15, 35, 55, 185))
        draw.text((10, h - bar_h + 7), watermark_text, fill=(220, 248, 255, 240), font=font)

        watermarked = Image.alpha_composite(rgba, overlay).convert('RGB')
        out = io.BytesIO()
        watermarked.save(out, format='PNG')
        return out.getvalue()
