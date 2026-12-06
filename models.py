from datetime import datetime, timezone
import hashlib
import threading
from flask_login import UserMixin
from sqlalchemy.orm import Session
from werkzeug.security import generate_password_hash, check_password_hash
from extensions import db
from encryption import (
    encrypt_data,
    decrypt_data,
    compute_hmac_signature,
    verify_hmac_signature,
    mask_phone,
)


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


SESSION_DISCOUNTS = {
    1: 1.00,   # 1 сеанс — базовая стоимость
    3: 0.90,   # курс 3 сеанса — скидка 10%
    5: 0.85,   # курс 5 сеансов — скидка 15%
}


def calculate_procedure_cost(procedure, zone, zones_count: int, sessions_count: int, with_anesthesia: bool) -> float:
    """
    Единая серверная функция расчёта стоимости лазерной процедуры.
    Используется при оформлении записи и проверке оплаты (защита от Price Tampering).
    """
    zones_count = max(1, min(int(zones_count), 10))
    sessions_count = int(sessions_count) if int(sessions_count) in SESSION_DISCOUNTS else 1
    discount = SESSION_DISCOUNTS[sessions_count]
    per_visit = (procedure.base_price * zone.price_multiplier * zones_count)
    if with_anesthesia:
        per_visit += procedure.anesthesia_price
    return round(per_visit * sessions_count * discount, 2)


class User(UserMixin, db.Model):
    """
    Пользователь ИС «ЛюменМед».
    Роли: client (пациент), worker (врач-лазеротерапевт), admin (администратор), owner (владелец/главврач).
    Персональные данные (ФИО, телефон, паспорт/СНИЛС) шифруются алгоритмом Fernet.
    """
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), nullable=False, default='client', index=True)

    _full_name = db.Column('full_name', db.String(512))
    _phone = db.Column('phone', db.String(256))
    _passport_snils = db.Column('passport_snils', db.String(512))

    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    @property
    def full_name(self):
        return decrypt_data(self._full_name) or self.email

    @full_name.setter
    def full_name(self, value):
        self._full_name = encrypt_data(value)

    @property
    def phone(self):
        return decrypt_data(self._phone)

    @phone.setter
    def phone(self, value):
        self._phone = encrypt_data(value)

    @property
    def masked_phone(self):
        return mask_phone(self.phone)

    @property
    def passport_snils(self):
        return decrypt_data(self._passport_snils)

    @passport_snils.setter
    def passport_snils(self, value):
        self._passport_snils = encrypt_data(value)

    def set_password(self, password: str):
        self.password_hash = generate_password_hash(password, method='pbkdf2:sha256')

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)

    @property
    def is_admin(self):
        return self.role in ('admin', 'owner')

    @property
    def is_owner(self):
        return self.role == 'owner'

    def can_manage_user(self, target_user) -> bool:
        if self.role == 'owner':
            return True
        if self.role == 'admin':
            if target_user.id == self.id:
                return True
            return target_user.role not in ('admin', 'owner')
        return False

    def can_delete_user(self, target_user) -> bool:
        if self.role == 'owner':
            return target_user.id != self.id
        if self.role == 'admin':
            if target_user.id == self.id:
                return False
            return target_user.role not in ('admin', 'owner')
        return False

    def can_logout_user(self, target_user) -> bool:
        if self.role == 'owner':
            return True
        if self.role == 'admin':
            if target_user.id == self.id:
                return True
            return target_user.role not in ('admin', 'owner')
        return False


class DoctorProfile(db.Model):
    """Профиль врача-лазеротерапевта (сотрудник, роль worker)."""
    __tablename__ = 'doctor_profiles'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), unique=True, nullable=False)
    specialty = db.Column(db.String(120), nullable=False)
    laser_equipment = db.Column(db.String(160), nullable=False)
    experience_years = db.Column(db.Integer, default=5, nullable=False)
    bio = db.Column(db.Text)

    user = db.relationship('User', backref=db.backref('doctor_profile', uselist=False, cascade='all, delete-orphan'))


class LaserProcedure(db.Model):
    """Справочник лазерных процедур центра."""
    __tablename__ = 'laser_procedures'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(140), nullable=False)
    category = db.Column(db.String(80), nullable=False, index=True)
    laser_type = db.Column(db.String(120), nullable=False)
    base_price = db.Column(db.Float, nullable=False)
    anesthesia_price = db.Column(db.Float, default=1200.0, nullable=False)
    duration_min = db.Column(db.Integer, default=30, nullable=False)
    description = db.Column(db.Text, nullable=False)
    contraindications = db.Column(db.Text)


class TreatmentZone(db.Model):
    """Анатомическая зона обработки с коэффициентом площади/импульсов."""
    __tablename__ = 'treatment_zones'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False, unique=True)
    price_multiplier = db.Column(db.Float, nullable=False, default=1.0)


class Appointment(db.Model):
    """Запись на лазерную процедуру с серверным расчётом стоимости и врачебной картой."""
    __tablename__ = 'appointments'

    id = db.Column(db.Integer, primary_key=True)
    patient_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    doctor_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    procedure_id = db.Column(db.Integer, db.ForeignKey('laser_procedures.id'), nullable=False)
    zone_id = db.Column(db.Integer, db.ForeignKey('treatment_zones.id'), nullable=False)

    zones_count = db.Column(db.Integer, default=1, nullable=False)
    sessions_count = db.Column(db.Integer, default=1, nullable=False)
    with_anesthesia = db.Column(db.Boolean, default=False, nullable=False)
    total_price = db.Column(db.Float, nullable=False)

    scheduled_at = db.Column(db.DateTime, nullable=False, index=True)
    status = db.Column(db.String(20), default='scheduled', nullable=False)  # scheduled / completed / cancelled
    _clinical_notes = db.Column('clinical_notes', db.Text)  # шифруется Fernet (врачебная тайна)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    patient = db.relationship('User', foreign_keys=[patient_id], backref='patient_appointments')
    doctor = db.relationship('User', foreign_keys=[doctor_id], backref='doctor_appointments')
    procedure = db.relationship('LaserProcedure')
    zone = db.relationship('TreatmentZone')

    @property
    def clinical_notes(self):
        return decrypt_data(self._clinical_notes)

    @clinical_notes.setter
    def clinical_notes(self, value):
        self._clinical_notes = encrypt_data(value)


class Payment(db.Model):
    """Платёжная транзакция с серверной проверкой стоимости и HMAC-подписью."""
    __tablename__ = 'payments'

    id = db.Column(db.Integer, primary_key=True)
    appointment_id = db.Column(db.Integer, db.ForeignKey('appointments.id', ondelete='CASCADE'), nullable=False)
    payer_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    amount = db.Column(db.Float, nullable=False)
    status = db.Column(db.String(20), default='paid', nullable=False)
    _transaction_ref = db.Column('transaction_ref', db.String(512))
    hmac_signature = db.Column(db.String(128))
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    appointment = db.relationship('Appointment', backref=db.backref('payment', uselist=False, cascade='all, delete-orphan'))
    payer = db.relationship('User')

    @property
    def transaction_ref(self):
        return decrypt_data(self._transaction_ref)

    @transaction_ref.setter
    def transaction_ref(self, value):
        self._transaction_ref = encrypt_data(value)

    def sign(self):
        payload = f"{self.appointment_id}|{self.payer_id}|{self.amount:.2f}|{self.status}"
        self.hmac_signature = compute_hmac_signature(payload)

    def verify_signature(self) -> bool:
        payload = f"{self.appointment_id}|{self.payer_id}|{self.amount:.2f}|{self.status}"
        return verify_hmac_signature(payload, self.hmac_signature)


class PhotoPair(db.Model):
    """
    Архив клинических фотографий «до/после» (защита графических ПДн).
    Исходные пиксели очищаются от EXIF и шифруются Fernet в uploads/encrypted_photos/.
    """
    __tablename__ = 'photo_pairs'

    id = db.Column(db.Integer, primary_key=True)
    appointment_id = db.Column(db.Integer, db.ForeignKey('appointments.id', ondelete='CASCADE'), nullable=False, index=True)
    patient_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    doctor_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)

    title = db.Column(db.String(160), nullable=False)
    before_enc_filename = db.Column(db.String(256), nullable=False)
    after_enc_filename = db.Column(db.String(256), nullable=False)
    before_sha256 = db.Column(db.String(64), nullable=False)
    after_sha256 = db.Column(db.String(64), nullable=False)
    exif_stripped = db.Column(db.Boolean, default=True, nullable=False)

    # Обезличенный показ на витрине только при явном согласии пациента
    is_public_portfolio = db.Column(db.Boolean, default=False, nullable=False)
    public_caption = db.Column(db.String(200))
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    appointment = db.relationship('Appointment', backref=db.backref('photo_pairs', cascade='all, delete-orphan'))
    patient = db.relationship('User', foreign_keys=[patient_id])
    doctor = db.relationship('User', foreign_keys=[doctor_id])

    def can_view_clinical(self, user) -> bool:
        """
        Матрица доступа к графическим ПДн:
        - admin НЕ имеет доступа к медицинским фото пациентов (врачебная тайна).
        - client видит только свои фото.
        - worker (врач) видит только фото своих пациентов/приёмов.
        - owner имеет полный доступ с фиксацией в AuditLog.
        """
        if not user or not user.is_authenticated:
            return False
        if user.role == 'owner':
            return True
        if user.role == 'admin':
            return False
        if user.role == 'client':
            return self.patient_id == user.id
        if user.role == 'worker':
            return self.doctor_id == user.id
        return False


class MedicalDocument(db.Model):
    """
    Архив документов клиники с ролевым разграничением и контролем целостности (SHA-256 + HMAC).
    Категории:
    - medical_protocol: врачебный протокол / информированное согласие (пациент + лечащий врач + owner; admin -> 403)
    - financial_contract: договор на платные медуслуги / акт (пациент + admin + owner; чужой врач -> 403)
    - clinic_license: лицензия / РУ на лазерное оборудование (доступно авторизованным)
    """
    __tablename__ = 'medical_documents'

    id = db.Column(db.Integer, primary_key=True)
    appointment_id = db.Column(db.Integer, db.ForeignKey('appointments.id', ondelete='SET NULL'), nullable=True, index=True)
    patient_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=True, index=True)
    doctor_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True, index=True)
    uploaded_by_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True)

    doc_category = db.Column(db.String(40), nullable=False, index=True)
    title = db.Column(db.String(180), nullable=False)
    original_filename = db.Column(db.String(256), nullable=False)
    enc_filename = db.Column(db.String(256), nullable=False)
    file_sha256 = db.Column(db.String(64), nullable=False)
    hmac_signature = db.Column(db.String(128), nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    appointment = db.relationship('Appointment', backref=db.backref('documents', lazy='dynamic'))
    patient = db.relationship('User', foreign_keys=[patient_id])
    doctor = db.relationship('User', foreign_keys=[doctor_id])
    uploaded_by = db.relationship('User', foreign_keys=[uploaded_by_id])

    def build_signature_payload(self) -> str:
        return f"{self.doc_category}|{self.patient_id or 0}|{self.doctor_id or 0}|{self.enc_filename}|{self.file_sha256}"

    def sign(self):
        self.hmac_signature = compute_hmac_signature(self.build_signature_payload())

    def verify_integrity(self, decrypted_bytes: bytes = None) -> bool:
        if not verify_hmac_signature(self.build_signature_payload(), self.hmac_signature):
            return False
        if decrypted_bytes is not None:
            actual_hash = hashlib.sha256(decrypted_bytes).hexdigest()
            return actual_hash == self.file_sha256
        return True

    def can_access(self, user) -> bool:
        """Разграничение доступа к архивам документов по категориям и IDOR-проверкам."""
        if not user or not user.is_authenticated:
            return False
        if user.role == 'owner':
            return True
        if self.doc_category == 'clinic_license':
            return True
        if self.doc_category == 'medical_protocol':
            if user.role == 'admin':
                return False  # Принцип минимальных привилегий / врачебная тайна
            if user.role == 'client':
                return self.patient_id == user.id
            if user.role == 'worker':
                return self.doctor_id == user.id
            return False
        if self.doc_category == 'financial_contract':
            if user.role == 'admin':
                return True
            if user.role == 'client':
                return self.patient_id == user.id
            if user.role == 'worker':
                return False  # Врач не имеет доступа к финансовым договорам
            return False
        return False


class UserSession(db.Model):
    """Сессионный токен на 5 минут (300 секунд), контролируемый на сервере."""
    __tablename__ = 'user_sessions'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    token = db.Column(db.String(128), unique=True, nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    ip_address = db.Column(db.String(64))
    user_agent = db.Column(db.String(256))

    user = db.relationship('User', backref=db.backref('sessions', cascade='all, delete-orphan', lazy='dynamic'))

    def is_expired(self) -> bool:
        return utc_now() > self.expires_at

    @property
    def remaining_seconds(self) -> int:
        rem = (self.expires_at - utc_now()).total_seconds()
        return max(0, int(rem))

    @property
    def remaining_str(self) -> str:
        if not self.is_active:
            return 'Отозвана'
        rem = self.remaining_seconds
        if rem <= 0:
            return 'Истекла'
        mins = int(rem // 60)
        secs = int(rem % 60)
        return f"{mins} мин {secs:02d} сек"


_audit_lock = threading.Lock()


class AuditLog(db.Model):
    """
    Неизменяемый журнал аудита безопасности с цепочкой хешей (Hash Chaining).
    Каждая запись содержит prev_hash и curr_hash = SHA256(prev_hash|user_id|action|details|ip|timestamp).
    """
    __tablename__ = 'audit_logs'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True, index=True)
    action = db.Column(db.String(80), nullable=False, index=True)
    details = db.Column(db.Text, nullable=False)
    ip_address = db.Column(db.String(64))
    user_agent = db.Column(db.String(256))
    prev_hash = db.Column(db.String(64), nullable=False)
    curr_hash = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False, index=True)

    user = db.relationship('User')

    @staticmethod
    def compute_hash(prev_hash: str, user_id, action: str, details: str, ip_address: str, ts_iso: str) -> str:
        payload = f"{prev_hash}|{user_id or 0}|{action}|{details}|{ip_address or ''}|{ts_iso}"
        return hashlib.sha256(payload.encode('utf-8')).hexdigest()

    @classmethod
    def log_event(cls, user_id, action: str, details: str, ip_address: str = None, user_agent: str = None, commit: bool = True):
        """
        Потокобезопасная запись в журнал аудита с цепочкой хешей.
        Отдельная сессия и блокировка _audit_lock исключают гонку потоков
        при параллельной загрузке нескольких защищённых фотографий браузером.
        """
        with _audit_lock:
            with Session(db.engine) as audit_sess:
                last = audit_sess.query(cls).order_by(cls.id.desc()).first()
                prev_hash = last.curr_hash if last else '0' * 64
                now = utc_now()
                ts_iso = now.isoformat(timespec='microseconds')
                curr_hash = cls.compute_hash(prev_hash, user_id, action, details, ip_address, ts_iso)
                entry = cls(
                    user_id=user_id,
                    action=action,
                    details=details,
                    ip_address=ip_address,
                    user_agent=user_agent[:255] if user_agent else None,
                    prev_hash=prev_hash,
                    curr_hash=curr_hash,
                    created_at=now,
                )
                audit_sess.add(entry)
                audit_sess.commit()
                return entry

    @classmethod
    def verify_chain(cls) -> tuple[bool, int, str]:
        """Проверяет целостность всей цепочки хешей журнала аудита."""
        rows = cls.query.order_by(cls.id.asc()).all()
        expected_prev = '0' * 64
        for idx, row in enumerate(rows, start=1):
            if row.prev_hash != expected_prev:
                return False, row.id, f"Нарушена связь prev_hash на записи #{row.id}"
            ts_iso = row.created_at.isoformat(timespec='microseconds')
            recalc = cls.compute_hash(row.prev_hash, row.user_id, row.action, row.details, row.ip_address, ts_iso)
            if row.curr_hash != recalc:
                return False, row.id, f"Обнаружена модификация содержимого в записи #{row.id}"
            expected_prev = row.curr_hash
        return True, len(rows), f"Целостность подтверждена ({len(rows)} записей)"
