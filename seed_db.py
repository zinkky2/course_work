import io
import os
import random
import secrets
from datetime import datetime, timedelta

from faker import Faker
from PIL import Image, ImageDraw, ImageFont

from app import app, ensure_system_data
from encryption import (
    compute_sha256,
    encrypt_bytes,
    sanitize_and_strip_exif,
)
from extensions import db
from models import (
    Appointment,
    AuditLog,
    DoctorProfile,
    LaserProcedure,
    MedicalDocument,
    Payment,
    PhotoPair,
    TreatmentZone,
    User,
    calculate_procedure_cost,
)

fake = Faker('ru_RU')


def make_clinical_demo_image(label: str, is_after: bool, bg_rgb: tuple) -> bytes:
    """Генерирует наглядное клиническое изображение «до/после» через Pillow (без ПДн/EXIF)."""
    img = Image.new('RGB', (640, 420), bg_rgb)
    draw = ImageDraw.Draw(img)
    font = ImageFont.load_default()

    # Имитация зоны лазерной обработки (сетка / маркеры дерматологии)
    accent = (16, 185, 129) if is_after else (239, 68, 68)
    draw.rectangle([(40, 40), (600, 380)], outline=accent, width=3)

    cx, cy = 320, 210
    if not is_after:
        for r, offset in [(55, (-45, -20)), (38, (50, 15)), (25, (-15, 55))]:
            ox, oy = offset
            draw.ellipse([(cx + ox - r, cy + oy - r), (cx + ox + r, cy + oy + r)], fill=(215, 115, 115), outline=(180, 60, 60))
    else:
        for r in [60, 40, 20]:
            draw.ellipse([(cx - r, cy - r), (cx + r, cy + r)], outline=(52, 211, 153), width=2)

    badge = 'ПОСЛЕ ПРОЦЕДУРЫ' if is_after else 'ДО ПРОЦЕДУРЫ'
    draw.rectangle([(40, 40), (600, 82)], fill=(15, 45, 70))
    draw.text((55, 55), f"LumenMed Clinical Scan | {badge} | {label}", fill=(240, 253, 255), font=font)
    draw.text((55, 352), "EXIF/GPS stripped | Encrypted at rest (Fernet AES-128-CBC)", fill=(200, 225, 235), font=font)

    buf = io.BytesIO()
    img.save(buf, format='PNG')
    clean_bytes, _, _ = sanitize_and_strip_exif(buf.getvalue())
    return clean_bytes


def clear_upload_dirs():
    for folder in (app.config['PHOTO_UPLOAD_DIR'], app.config['DOC_UPLOAD_DIR']):
        os.makedirs(folder, exist_ok=True)
        for name in os.listdir(folder):
            path = os.path.join(folder, name)
            if os.path.isfile(path):
                os.remove(path)


def seed_database():
    with app.app_context():
        db.drop_all()
        db.create_all()
        clear_upload_dirs()
        ensure_system_data()

        print("Начинаем генерацию данных ИС «ЛюменМед» за 2026 год...")

        owner = User.query.filter_by(email='owner@lasermed.ru').first()
        admin = User.query.filter_by(email='admin@lasermed.ru').first()
        main_doctor = User.query.filter_by(email='doctor1@lasermed.ru').first()
        main_patient = User.query.filter_by(email='patient1@lasermed.ru').first()

        specialties = [
            ('Врач-лазеротерапевт, косметолог', 'DEKA SmartXide DOT CO2'),
            ('Дерматохирург', 'Fotona SP Dynamis (Er:YAG / Nd:YAG)'),
            ('Специалист лазерной эпиляции', 'Candela GentleMax Pro'),
            ('Врач сосудистой лазерной терапии', 'Lumenis M22 IPL / Nd:YAG'),
        ]

        created_users = []
        used_emails = {'owner@lasermed.ru', 'admin@lasermed.ru', 'doctor1@lasermed.ru', 'patient1@lasermed.ru'}

        for i in range(100):
            role = 'worker' if i < 12 else 'client'
            email = f"{'doc' if role == 'worker' else 'pat'}_{i + 1}_{secrets.token_hex(2)}@lasermed-demo.ru"
            while email in used_emails:
                email = f"user_{i}_{secrets.token_hex(3)}@lasermed-demo.ru"
            used_emails.add(email)

            u = User(
                email=email,
                role=role,
                full_name=fake.name(),
                phone=fake.phone_number(),
                passport_snils=f"{random.randint(4000, 4999)} {random.randint(100000, 999999)}" if role == 'client' else None,
            )
            u.set_password('password123')
            db.session.add(u)
            created_users.append(u)

        db.session.commit()

        doctors = [main_doctor] + [u for u in created_users if u.role == 'worker']
        patients = [main_patient] + [u for u in created_users if u.role == 'client']

        for doc in doctors:
            if not doc.doctor_profile:
                spec, eq = random.choice(specialties)
                db.session.add(
                    DoctorProfile(
                        user_id=doc.id,
                        specialty=spec,
                        laser_equipment=eq,
                        experience_years=random.randint(3, 18),
                        bio='Сертифицированный специалист по высокоточным лазерным технологиям.',
                    )
                )
        db.session.commit()

        procedures = LaserProcedure.query.all()
        zones = TreatmentZone.query.all()

        # Гарантированные демо-приёмы для patient1 и doctor1 (строго 2026 год)
        demo_appointments = []
        for idx, days_shift in enumerate([-25, -10, 5]):
            proc = procedures[idx % len(procedures)]
            zone = zones[idx % len(zones)]
            sched = datetime(2026, 6, 15, 11 + idx, 0) + timedelta(days=days_shift)
            total = calculate_procedure_cost(proc, zone, 1, 3 if idx == 0 else 1, idx % 2 == 0)
            appt = Appointment(
                patient_id=main_patient.id,
                doctor_id=main_doctor.id,
                procedure_id=proc.id,
                zone_id=zone.id,
                zones_count=1,
                sessions_count=3 if idx == 0 else 1,
                with_anesthesia=(idx % 2 == 0),
                total_price=total,
                scheduled_at=sched,
                status='completed' if days_shift < 0 else 'scheduled',
            )
            if days_shift < 0:
                appt.clinical_notes = f"Протокол лазера: флюенс 18 Дж/см², импульс 1.2 мс, охлаждение Cryo-6. Реакция кожи в норме."
            db.session.add(appt)
            demo_appointments.append(appt)
        db.session.commit()

        # Генерация 5000 записей на процедуры за 2026 год
        appointments = list(demo_appointments)
        statuses = ['scheduled', 'completed', 'cancelled']
        for i in range(5000):
            proc = random.choice(procedures)
            zone = random.choice(zones)
            zones_cnt = random.randint(1, 3)
            sessions_cnt = random.choice([1, 1, 1, 3, 5])
            anesthesia = random.choice([True, False])
            total = calculate_procedure_cost(proc, zone, zones_cnt, sessions_cnt, anesthesia)

            appt = Appointment(
                patient_id=random.choice(patients).id,
                doctor_id=random.choice(doctors).id,
                procedure_id=proc.id,
                zone_id=zone.id,
                zones_count=zones_cnt,
                sessions_count=sessions_cnt,
                with_anesthesia=anesthesia,
                total_price=total,
                scheduled_at=fake.date_time_between(start_date=datetime(2026, 1, 1), end_date=datetime(2026, 12, 31)),
                status=random.choice(statuses),
            )
            appointments.append(appt)

        db.session.add_all(appointments[len(demo_appointments):])
        db.session.commit()
        print(f"Создано {len(appointments)} записей на процедуры (2026 год)")

        # Генерация ~2000 платежей с HMAC-подписью и шифрованием номера транзакции
        completed_appts = [a for a in appointments if a.status == 'completed'][:2000]
        payments = []
        for idx, appt in enumerate(completed_appts):
            pay = Payment(
                appointment_id=appt.id,
                payer_id=appt.patient_id,
                amount=appt.total_price,
                status='paid',
                created_at=appt.scheduled_at,
            )
            pay.transaction_ref = f"TXN-2026-{idx + 1000:06d}"
            pay.sign()
            payments.append(pay)
        db.session.add_all(payments)
        db.session.commit()
        print(f"Создано {len(payments)} защищённых платежей")

        # Генерация зашифрованных пар фото «до/после» (включая публичные обезличенные и приватные)
        photo_specs = [
            (demo_appointments[0], 'CO2 омоложение периорбитальной зоны', True, 'Фракционное обновление CO2: 1 процедура, 2026'),
            (demo_appointments[1], 'Удаление телеангиэктазий Nd:YAG', True, 'Коагуляция сосудистой сетки: курс 2 сеанса, 2026'),
            (appointments[10], 'Коррекция гиперпигментации IPL', True, 'Осветление пигментации Lumenis M22, 2026'),
            (appointments[15], 'Шлифовка рубца постакне Er:YAG', False, None),
        ]
        for idx, (appt, title, is_pub, caption) in enumerate(photo_specs):
            before_bytes = make_clinical_demo_image(f"Case #{idx + 1}", False, (242, 232, 232))
            after_bytes = make_clinical_demo_image(f"Case #{idx + 1}", True, (226, 245, 240))
            b_name = f"seed_before_{idx + 1}_{secrets.token_hex(6)}.enc"
            a_name = f"seed_after_{idx + 1}_{secrets.token_hex(6)}.enc"

            with open(os.path.join(app.config['PHOTO_UPLOAD_DIR'], b_name), 'wb') as f:
                f.write(encrypt_bytes(before_bytes))
            with open(os.path.join(app.config['PHOTO_UPLOAD_DIR'], a_name), 'wb') as f:
                f.write(encrypt_bytes(after_bytes))

            db.session.add(
                PhotoPair(
                    appointment_id=appt.id,
                    patient_id=appt.patient_id,
                    doctor_id=appt.doctor_id,
                    title=title,
                    before_enc_filename=b_name,
                    after_enc_filename=a_name,
                    before_sha256=compute_sha256(before_bytes),
                    after_sha256=compute_sha256(after_bytes),
                    exif_stripped=True,
                    is_public_portfolio=is_pub,
                    public_caption=caption,
                )
            )
        db.session.commit()
        print("Создано 4 зашифрованные пары фото «до/после» в uploads/encrypted_photos/")

        # Генерация зашифрованных документов всех 3 категорий с HMAC-подписью
        doc_specs = [
            (
                demo_appointments[0],
                'medical_protocol',
                'Информированное добровольное согласие и протокол CO2-лазера',
                'protocol_co2_2026.txt',
                (
                    "КЛИНИЧЕСКИЙ ПРОТОКОЛ ЛАЗЕРНОГО ВМЕШАТЕЛЬСТВА (2026)\n"
                    "Клиника: Центр лазерной медицины «ЛюменМед»\n"
                    "Аппарат: DEKA SmartXide DOT (10600 нм)\n"
                    "Параметры: Мощность 14 Вт, Длительность 800 мкс, Стек 2.\n"
                    "Осложнений не выявлено. Доступ строго по врачебной тайне.\n"
                ).encode('utf-8'),
                main_doctor.id,
            ),
            (
                demo_appointments[0],
                'financial_contract',
                'Договор №ЛМ-2026/001 на оказание платных лазерных услуг и акт',
                'contract_lm_2026_001.txt',
                (
                    "ДОГОВОР ОКАЗАНИЯ ПЛАТНЫХ МЕДИЦИНСКИХ УСЛУГ №ЛМ-2026/001\n"
                    f"Итоговая стоимость по прейскуранту: {demo_appointments[0].total_price:.2f} RUB\n"
                    "Статус оплаты: Оплачено. Подписано ЭЦП клиники.\n"
                ).encode('utf-8'),
                admin.id,
            ),
            (
                None,
                'clinic_license',
                'Лицензия Минздрава ЛО-46-01-002026 на медицинскую деятельность',
                'license_minzdrav_2026.txt',
                (
                    "ВЫПИСКА ИЗ РЕЕСТРА ЛИЦЕНЗИЙ 2026\n"
                    "ООО «ЛюменМед» — Лицензия № ЛО-46-01-002026 от 12.01.2026\n"
                    "Виды работ: дерматовенерология, косметология, лазерная хирургия.\n"
                ).encode('utf-8'),
                owner.id,
            ),
        ]
        for idx, (appt, cat, title, orig_name, content_bytes, uploader_id) in enumerate(doc_specs):
            enc_name = f"seed_doc_{idx + 1}_{secrets.token_hex(6)}.enc"
            with open(os.path.join(app.config['DOC_UPLOAD_DIR'], enc_name), 'wb') as f:
                f.write(encrypt_bytes(content_bytes))
            doc = MedicalDocument(
                appointment_id=appt.id if appt else None,
                patient_id=appt.patient_id if appt else None,
                doctor_id=appt.doctor_id if appt else None,
                uploaded_by_id=uploader_id,
                doc_category=cat,
                title=title,
                original_filename=orig_name,
                enc_filename=enc_name,
                file_sha256=compute_sha256(content_bytes),
                hmac_signature='',
            )
            doc.sign()
            db.session.add(doc)
        db.session.commit()
        print("Создано 3 зашифрованных документа в uploads/encrypted_docs/")

        # Инициализация цепочки Hash-Chained AuditLog
        AuditLog.log_event(owner.id, 'DB_SEEDED', 'Первичное наполнение БД (104 пользователя, 5000+ записей 2026 года)', '127.0.0.1', 'seed_db.py')
        total_records = (
            User.query.count()
            + DoctorProfile.query.count()
            + LaserProcedure.query.count()
            + TreatmentZone.query.count()
            + Appointment.query.count()
            + Payment.query.count()
            + PhotoPair.query.count()
            + MedicalDocument.query.count()
            + AuditLog.query.count()
        )
        print(f"База данных успешно наполнена! Всего записей в БД: {total_records}")


if __name__ == '__main__':
    seed_database()
