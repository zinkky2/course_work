import io
import os
import secrets
import time
from datetime import datetime, timedelta, timezone

import bleach
from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from flask_login import LoginManager, current_user, login_required, login_user, logout_user
from werkzeug.utils import secure_filename

from config import Config
from encryption import (
    apply_dynamic_watermark,
    compute_sha256,
    decrypt_bytes,
    encrypt_bytes,
    sanitize_and_strip_exif,
)
from extensions import csrf, db
from forms import (
    AdminChangePasswordForm,
    BookProcedureForm,
    ChangeRoleForm,
    DocumentUploadForm,
    LoginForm,
    PaymentForm,
    PhotoUploadForm,
    RegisterForm,
    UserChangePasswordForm,
    UserProfileForm,
)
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
    UserSession,
    calculate_procedure_cost,
    utc_now,
)

app = Flask(__name__)
app.config.from_object(Config)

os.makedirs(app.config['PHOTO_UPLOAD_DIR'], exist_ok=True)
os.makedirs(app.config['DOC_UPLOAD_DIR'], exist_ok=True)

db.init_app(app)
csrf.init_app(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def client_ip():
    return request.headers.get('X-Forwarded-For', request.remote_addr)


def client_ua():
    return request.user_agent.string[:255] if request.user_agent else None


def clean_text(text: str) -> str:
    """Санитизация пользовательского ввода от XSS."""
    if not text:
        return ''
    return bleach.clean(str(text), tags=[], strip=True).strip()


def check_rate_limit(action_key: str, min_interval_sec: int = 3) -> bool:
    """Защита от спам-запросов в рамках текущей сессии (Rate Limiting)."""
    now_ts = time.time()
    last_ts = session.get(f'rl_{action_key}', 0)
    if now_ts - last_ts < min_interval_sec:
        return False
    session[f'rl_{action_key}'] = now_ts
    return True


def ensure_system_data():
    """Гарантирует наличие 4 стартовых учетных записей и базовых справочников."""
    owner = User.query.filter_by(email='owner@lasermed.ru').first()
    if not owner:
        owner = User(email='owner@lasermed.ru', role='owner', full_name='Орлов Максим Викторович', phone='+79991110001')
        owner.set_password('owner123')
        db.session.add(owner)
    elif owner.role != 'owner':
        owner.role = 'owner'

    admin = User.query.filter_by(email='admin@lasermed.ru').first()
    if not admin:
        admin = User(email='admin@lasermed.ru', role='admin', full_name='Соколова Анна Игоревна', phone='+79991110002')
        admin.set_password('admin123')
        db.session.add(admin)

    doctor = User.query.filter_by(email='doctor1@lasermed.ru').first()
    if not doctor:
        doctor = User(email='doctor1@lasermed.ru', role='worker', full_name='Волкова Елена Сергеевна', phone='+79991110003')
        doctor.set_password('doctor123')
        db.session.add(doctor)
        db.session.flush()
        db.session.add(
            DoctorProfile(
                user_id=doctor.id,
                specialty='Врач-лазеротерапевт, дерматовенеролог',
                laser_equipment='DEKA SmartXide DOT CO2 / Candela GentleMax Pro',
                experience_years=9,
                bio='Специалист по фракционной лазерной шлифовке, удалению сосудистых патологий и эпиляции.',
            )
        )

    patient = User.query.filter_by(email='patient1@lasermed.ru').first()
    if not patient:
        patient = User(
            email='patient1@lasermed.ru',
            role='client',
            full_name='Петров Дмитрий Алексеевич',
            phone='+79991110004',
            passport_snils='4518 742910 / 112-445-890 12',
        )
        patient.set_password('patient123')
        db.session.add(patient)

    if TreatmentZone.query.count() == 0:
        zones = [
            TreatmentZone(name='Локальный элемент (до 2 см²)', price_multiplier=0.5),
            TreatmentZone(name='Периорбитальная зона', price_multiplier=0.7),
            TreatmentZone(name='Лицо полностью', price_multiplier=1.0),
            TreatmentZone(name='Шея и зона декольте', price_multiplier=1.3),
            TreatmentZone(name='Голени / Предплечья', price_multiplier=1.5),
            TreatmentZone(name='Спина полностью', price_multiplier=2.0),
        ]
        db.session.add_all(zones)

    if LaserProcedure.query.count() == 0:
        procedures = [
            LaserProcedure(
                name='Фракционное лазерное омоложение CO2',
                category='Омоложение',
                laser_type='DEKA SmartXide DOT (10600 нм)',
                base_price=14500.0,
                anesthesia_price=1800.0,
                duration_min=45,
                description='Глубокое контролируемое обновление дермы, коррекция рубцов постакне и морщин.',
                contraindications='Острые воспаления кожи, беременность, прием фотосенсибилизаторов.',
            ),
            LaserProcedure(
                name='Александритовая лазерная эпиляция',
                category='Эпиляция',
                laser_type='Candela GentleMax Pro (755/1064 нм)',
                base_price=4800.0,
                anesthesia_price=900.0,
                duration_min=30,
                description='Бесконтактное удаление волос с динамическим крио-охлаждением кожи.',
                contraindications='Свежий загар менее 14 дней, онкологические заболевания.',
            ),
            LaserProcedure(
                name='Лазерное удаление сосудистых звёздочек',
                category='Сосудистая терапия',
                laser_type='Lumenis M22 Nd:YAG (1064 нм)',
                base_price=6200.0,
                anesthesia_price=1000.0,
                duration_min=25,
                description='Селективная фотокоагуляция телеангиэктазий и розацеа без повреждения эпидермиса.',
                contraindications='Нарушения свертываемости крови, декомпенсированный диабет.',
            ),
            LaserProcedure(
                name='Лазерное удаление пигментных пятен IPL',
                category='Пигментация',
                laser_type='Lumenis M22 IPL (515-695 нм)',
                base_price=5500.0,
                anesthesia_price=1000.0,
                duration_min=30,
                description='Осветление солнечного лентиго и поствоспалительной гиперпигментации.',
                contraindications='Фотодерматозы, активный герпес.',
            ),
            LaserProcedure(
                name='Лазерная шлифовка рубцов и стрий',
                category='Шлифовка',
                laser_type='Er:YAG Fotona SP Dynamis (2940 нм)',
                base_price=9800.0,
                anesthesia_price=1500.0,
                duration_min=40,
                description='Послойная абляция фиброзной ткани для выравнивания рельефа кожи.',
                contraindications='Склонность к келоидным рубцам, аутоиммунные процессы в обострении.',
            ),
            LaserProcedure(
                name='Удаление доброкачественных новообразований',
                category='Хирургия',
                laser_type='Ланцет CO2 (10600 нм)',
                base_price=3500.0,
                anesthesia_price=700.0,
                duration_min=20,
                description='Бескровное удаление папиллом, кератом и невусов после дерматоскопии.',
                contraindications='Подозрение на злокачественный процесс без заключения онколога.',
            ),
        ]
        db.session.add_all(procedures)

    db.session.commit()


with app.app_context():
    db.create_all()
    ensure_system_data()


# ─────────────────────────────────────────────
# КОНТРОЛЬ 5-МИНУТНЫХ СЕССИЙ В @app.before_request
# ─────────────────────────────────────────────
@app.before_request
def validate_session():
    if request.endpoint in ('static', 'logout', 'login', 'register'):
        return

    if current_user.is_authenticated:
        if current_user.role == 'owner':
            return

        token = session.get('auth_token')
        if not token:
            logout_user()
            session.pop('auth_token', None)
            flash('Сессия авторизации не найдена. Выполните вход.', 'warning')
            return redirect(url_for('login'))

        user_sess = UserSession.query.filter_by(token=token).first()
        if not user_sess or not user_sess.is_active:
            logout_user()
            session.pop('auth_token', None)
            flash('Ваша сессия была отозвана администратором.', 'danger')
            return redirect(url_for('login'))

        if user_sess.is_expired():
            user_sess.is_active = False
            AuditLog.log_event(
                current_user.id,
                'SESSION_EXPIRED',
                f"Истек 5-минутный токен сессии для {current_user.email}",
                client_ip(),
                client_ua(),
                commit=False,
            )
            db.session.commit()
            logout_user()
            session.pop('auth_token', None)
            flash('Срок действия токена авторизации (5 минут) истёк. Пожалуйста, войдите снова.', 'info')
            return redirect(url_for('login'))


@app.context_processor
def inject_session_info():
    if current_user.is_authenticated and current_user.role != 'owner':
        token = session.get('auth_token')
        if token:
            user_sess = UserSession.query.filter_by(token=token, is_active=True).first()
            if user_sess and not user_sess.is_expired():
                return {'current_session': user_sess}
    return {'current_session': None}


# ─────────────────────────────────────────────
# ГЛАВНАЯ И ПУБЛИЧНАЯ ВИТРИНА
# ─────────────────────────────────────────────
@app.route('/')
def index():
    procedures = LaserProcedure.query.order_by(LaserProcedure.id.asc()).limit(6).all()
    doctors = (
        User.query.filter_by(role='worker')
        .join(DoctorProfile)
        .order_by(User.id.asc())
        .limit(4)
        .all()
    )
    # В публичную витрину попадают ТОЛЬКО обезличенные фото с явным согласием пациента
    portfolio_pairs = (
        PhotoPair.query.filter_by(is_public_portfolio=True)
        .order_by(PhotoPair.created_at.desc())
        .limit(4)
        .all()
    )
    return render_template('index.html', procedures=procedures, doctors=doctors, portfolio_pairs=portfolio_pairs)


@app.route('/procedures')
def procedures():
    category = request.args.get('category', '').strip()
    query = LaserProcedure.query
    if category:
        query = query.filter_by(category=category)
    items = query.order_by(LaserProcedure.base_price.asc()).all()
    categories = [row[0] for row in db.session.query(LaserProcedure.category).distinct().all()]
    doctors = User.query.filter_by(role='worker').join(DoctorProfile).all()
    zones = TreatmentZone.query.order_by(TreatmentZone.price_multiplier.asc()).all()
    return render_template(
        'procedures.html',
        procedures=items,
        categories=categories,
        selected_category=category,
        doctors=doctors,
        zones=zones,
    )


@app.route('/api/calculate_price')
def api_calculate_price():
    """Предварительный расчёт для UX калькулятора (итоговая цена всё равно пересчитывается в POST)."""
    proc_id = request.args.get('procedure_id', type=int)
    zone_id = request.args.get('zone_id', type=int)
    zones_count = request.args.get('zones_count', default=1, type=int)
    sessions_count = request.args.get('sessions_count', default=1, type=int)
    with_anesthesia = request.args.get('with_anesthesia', default='0') in ('1', 'true', 'True', 'on')

    proc = db.session.get(LaserProcedure, proc_id) if proc_id else None
    zone = db.session.get(TreatmentZone, zone_id) if zone_id else None
    if not proc or not zone:
        return jsonify({'error': 'Некорректные параметры процедуры'}), 400

    total = calculate_procedure_cost(proc, zone, zones_count, sessions_count, with_anesthesia)
    return jsonify({
        'total_price': total,
        'duration_min': proc.duration_min * max(1, min(zones_count, 10)),
        'laser_type': proc.laser_type,
    })


# ─────────────────────────────────────────────
# АВТОРИЗАЦИЯ И РЕГИСТРАЦИЯ
# ─────────────────────────────────────────────
@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    form = RegisterForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        if User.query.filter_by(email=email).first():
            flash('Пользователь с таким email уже зарегистрирован.', 'danger')
            return redirect(url_for('register'))

        user = User(
            email=email,
            role='client',
            full_name=clean_text(form.full_name.data),
            phone=clean_text(form.phone.data),
        )
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.flush()
        AuditLog.log_event(user.id, 'USER_REGISTERED', f"Регистрация пациента {email}", client_ip(), client_ua(), commit=False)
        db.session.commit()
        flash('Регистрация успешна! Войдите в систему.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html', form=form)


@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated and request.method == 'GET':
        return redirect(url_for('index'))
    form = LoginForm()
    if form.validate_on_submit():
        if current_user.is_authenticated:
            logout_user()
            session.pop('auth_token', None)

        email = form.email.data.strip().lower()
        user = User.query.filter_by(email=email).first()
        if user and user.check_password(form.password.data):
            login_user(user)
            session.permanent = True

            if user.role == 'owner':
                session.pop('auth_token', None)
                AuditLog.log_event(user.id, 'LOGIN_OWNER', f"Вход владельца {user.email}", client_ip(), client_ua())
                flash('Вход выполнен под учётной записью Владельца (без 5-минутного лимита).', 'success')
                return redirect(url_for('index'))

            token = secrets.token_urlsafe(32)
            now = utc_now()
            expires_at = now + timedelta(seconds=app.config['SESSION_TOKEN_TTL_SECONDS'])
            user_sess = UserSession(
                user_id=user.id,
                token=token,
                created_at=now,
                expires_at=expires_at,
                is_active=True,
                ip_address=client_ip(),
                user_agent=client_ua(),
            )
            db.session.add(user_sess)
            AuditLog.log_event(user.id, 'LOGIN_SUCCESS', f"Вход {user.email} (роль {user.role}), токен на 5 мин", client_ip(), client_ua(), commit=False)
            db.session.commit()
            session['auth_token'] = token
            flash('Авторизация успешна! Сессия активна на 5 минут.', 'success')
            return redirect(url_for('index'))

        AuditLog.log_event(None, 'LOGIN_FAILED', f"Неудачная попытка входа для {email}", client_ip(), client_ua())
        flash('Неверный email или пароль.', 'danger')
    return render_template('login.html', form=form)


@app.route('/logout')
def logout():
    if current_user.is_authenticated:
        token = session.get('auth_token')
        if token:
            UserSession.query.filter_by(token=token).update({'is_active': False})
        AuditLog.log_event(current_user.id, 'LOGOUT', f"Выход пользователя {current_user.email}", client_ip(), client_ua(), commit=False)
        db.session.commit()
    logout_user()
    session.pop('auth_token', None)
    flash('Вы вышли из системы.', 'info')
    return redirect(url_for('login'))


# ─────────────────────────────────────────────
# КАЛЬКУЛЯТОР И ЗАПИСЬ НА ПРОЦЕДУРУ (ANTI-PRICE TAMPERING + ANTI-RACE)
# ─────────────────────────────────────────────
@app.route('/book', methods=['GET', 'POST'])
@login_required
def book():
    if current_user.role not in ('client', 'owner'):
        flash('Запись на процедуры оформляется из учётной записи пациента.', 'warning')
        return redirect(url_for('procedures'))

    procs = LaserProcedure.query.order_by(LaserProcedure.id.asc()).all()
    zones = TreatmentZone.query.order_by(TreatmentZone.price_multiplier.asc()).all()
    doctors = User.query.filter_by(role='worker').join(DoctorProfile).order_by(User.id.asc()).all()

    form = BookProcedureForm()
    form.procedure_id.choices = [(p.id, f"{p.name} (база {p.base_price:.0f} ₽)") for p in procs]
    form.zone_id.choices = [(z.id, f"{z.name} (×{z.price_multiplier})") for z in zones]
    form.doctor_id.choices = [
        (d.id, f"{d.full_name} — {d.doctor_profile.specialty}") for d in doctors if d.doctor_profile
    ]

    if request.method == 'GET':
        pre_proc = request.args.get('procedure_id', type=int)
        if pre_proc and any(p.id == pre_proc for p in procs):
            form.procedure_id.data = pre_proc
        default_dt = (utc_now() + timedelta(days=2)).replace(year=2026, hour=11, minute=0, second=0, microsecond=0)
        form.scheduled_at.data = default_dt

    if form.validate_on_submit():
        if not check_rate_limit('book', 3):
            AuditLog.log_event(current_user.id, 'RATE_LIMIT_BOOK', 'Слишком частые попытки бронирования', client_ip(), client_ua())
            flash('Слишком частые запросы. Подождите 3 секунды перед повторной записью.', 'warning')
            return redirect(url_for('book'))

        proc = db.session.get(LaserProcedure, form.procedure_id.data)
        zone = db.session.get(TreatmentZone, form.zone_id.data)
        doctor = User.query.filter_by(id=form.doctor_id.data, role='worker').first()
        if not proc or not zone or not doctor:
            abort(400)

        sched = form.scheduled_at.data
        if sched.year != 2026:
            flash('Запись возможна только в рамках расписания 2026 года.', 'danger')
            return render_template('book.html', form=form, procedures=procs, zones=zones)

        # Строгий серверный пересчёт стоимости (Anti-Price Tampering)
        server_price = calculate_procedure_cost(
            proc,
            zone,
            form.zones_count.data,
            form.sessions_count.data,
            form.with_anesthesia.data,
        )

        # Проверка попытки подмены цены в DevTools (если клиент передал tampered total)
        client_price_raw = request.form.get('client_calculated_price')
        if client_price_raw:
            try:
                if abs(float(client_price_raw) - server_price) > 0.01:
                    AuditLog.log_event(
                        current_user.id,
                        'PRICE_TAMPERING_DETECTED',
                        f"Попытка подмены цены при записи: клиент передал {client_price_raw} ₽, сервер пересчитал {server_price} ₽",
                        client_ip(),
                        client_ua(),
                    )
            except ValueError:
                pass

        # Защита от Race Condition: блокируем строку профиля врача и проверяем пересечение слотов ±30 мин
        DoctorProfile.query.filter_by(user_id=doctor.id).with_for_update().first()
        slot_start = sched - timedelta(minutes=29)
        slot_end = sched + timedelta(minutes=29)
        conflict = Appointment.query.filter(
            Appointment.doctor_id == doctor.id,
            Appointment.status != 'cancelled',
            Appointment.scheduled_at.between(slot_start, slot_end),
        ).first()
        if conflict:
            flash('Выбранное время у врача уже занято (защита от двойного бронирования). Выберите другой слот.', 'danger')
            return render_template('book.html', form=form, procedures=procs, zones=zones)

        appt = Appointment(
            patient_id=current_user.id,
            doctor_id=doctor.id,
            procedure_id=proc.id,
            zone_id=zone.id,
            zones_count=form.zones_count.data,
            sessions_count=form.sessions_count.data,
            with_anesthesia=form.with_anesthesia.data,
            total_price=server_price,
            scheduled_at=sched,
            status='scheduled',
        )
        db.session.add(appt)
        db.session.flush()
        AuditLog.log_event(
            current_user.id,
            'APPOINTMENT_CREATED',
            f"Запись #{appt.id}: {proc.name}, зона {zone.name} x{appt.zones_count}, курс {appt.sessions_count}, сумма {server_price:.2f} ₽",
            client_ip(),
            client_ua(),
            commit=False,
        )
        db.session.commit()
        flash(f'Запись #{appt.id} создана! Итоговая стоимость по серверу: {server_price:.2f} ₽.', 'success')
        return redirect(url_for('payment', appointment_id=appt.id))

    return render_template('book.html', form=form, procedures=procs, zones=zones)


@app.route('/appointments')
@login_required
def appointments():
    if current_user.role == 'client':
        items = (
            Appointment.query.filter_by(patient_id=current_user.id)
            .order_by(Appointment.scheduled_at.desc())
            .limit(100)
            .all()
        )
    elif current_user.role == 'worker':
        items = (
            Appointment.query.filter_by(doctor_id=current_user.id)
            .order_by(Appointment.scheduled_at.desc())
            .limit(100)
            .all()
        )
    elif current_user.role in ('admin', 'owner'):
        items = Appointment.query.order_by(Appointment.scheduled_at.desc()).limit(100).all()
    else:
        items = []
    return render_template('appointments.html', appointments=items)


@app.route('/appointments/<int:appointment_id>/complete', methods=['POST'])
@login_required
def complete_appointment(appointment_id):
    appt = Appointment.query.get_or_404(appointment_id)
    if current_user.role == 'worker' and appt.doctor_id != current_user.id:
        abort(403)
    if current_user.role not in ('worker', 'owner'):
        abort(403)
    appt.status = 'completed'
    AuditLog.log_event(current_user.id, 'APPOINTMENT_COMPLETED', f"Приём #{appt.id} завершён", client_ip(), client_ua(), commit=False)
    db.session.commit()
    flash(f'Приём #{appt.id} переведён в статус «Завершён».', 'success')
    return redirect(url_for('appointments'))


# ─────────────────────────────────────────────
# ОПЛАТА (ANTI-PRICE TAMPERING + HMAC)
# ─────────────────────────────────────────────
@app.route('/payment/<int:appointment_id>', methods=['GET', 'POST'])
@login_required
def payment(appointment_id):
    appt = Appointment.query.get_or_404(appointment_id)
    if appt.patient_id != current_user.id and current_user.role != 'owner':
        AuditLog.log_event(current_user.id, 'IDOR_PAYMENT_BLOCKED', f"Попытка доступа к оплате чужой записи #{appointment_id}", client_ip(), client_ua())
        abort(403)

    if appt.payment and appt.payment.status == 'paid':
        flash('Данная процедура уже оплачена.', 'info')
        return redirect(url_for('appointments'))

    # Серверный пересчёт цены прямо из справочника БД
    expected_amount = calculate_procedure_cost(
        appt.procedure,
        appt.zone,
        appt.zones_count,
        appt.sessions_count,
        appt.with_anesthesia,
    )
    form = PaymentForm()
    if form.validate_on_submit():
        submitted_amount = request.form.get('tampered_amount')
        if submitted_amount:
            try:
                if abs(float(submitted_amount) - expected_amount) > 0.01:
                    AuditLog.log_event(
                        current_user.id,
                        'PRICE_TAMPERING_PAYMENT',
                        f"Блокировка подмены суммы при оплате #{appt.id}: передано {submitted_amount} ₽ вместо {expected_amount} ₽",
                        client_ip(),
                        client_ua(),
                    )
                    flash(f'Обнаружена попытка подмены суммы оплаты! Сумма принудительно пересчитана сервером: {expected_amount:.2f} ₽.', 'warning')
            except ValueError:
                pass

        tx_id = f"TXN-2026-{secrets.token_hex(6).upper()}"
        pay = Payment(
            appointment_id=appt.id,
            payer_id=current_user.id,
            amount=expected_amount,
            status='paid',
        )
        pay.transaction_ref = tx_id
        pay.sign()
        db.session.add(pay)
        AuditLog.log_event(
            current_user.id,
            'PAYMENT_COMPLETED',
            f"Оплата записи #{appt.id} на сумму {expected_amount:.2f} ₽ (HMAC подписана)",
            client_ip(),
            client_ua(),
            commit=False,
        )
        db.session.commit()
        flash(f'Оплата прошла успешно! Сумма: {expected_amount:.2f} ₽, транзакция {tx_id}.', 'success')
        return redirect(url_for('appointments'))

    return render_template('payment.html', appointment=appt, expected_amount=expected_amount, form=form)


# ─────────────────────────────────────────────
# ЗАЩИЩЁННЫЙ АРХИВ ФОТО «ДО/ПОСЛЕ» (ГРАФИЧЕСКИЕ ПДН)
# ─────────────────────────────────────────────
@app.route('/photo-archive', methods=['GET', 'POST'])
@login_required
def photo_archive():
    # Администратор клиники НЕ имеет доступа к медицинским фото пациентов (врачебная тайна)
    if current_user.role == 'admin':
        AuditLog.log_event(
            current_user.id,
            'ACCESS_DENIED_PHOTO_ADMIN',
            'Попытка администратора открыть клинический фотоархив (врачебная тайна)',
            client_ip(),
            client_ua(),
        )
        abort(403)

    form = PhotoUploadForm()
    if current_user.role == 'worker':
        appts = Appointment.query.filter_by(doctor_id=current_user.id).order_by(Appointment.scheduled_at.desc()).limit(50).all()
    elif current_user.role == 'owner':
        appts = Appointment.query.order_by(Appointment.scheduled_at.desc()).limit(50).all()
    else:
        appts = []

    form.appointment_id.choices = [
        (a.id, f"#{a.id} — {a.patient.full_name} ({a.procedure.name}, {a.scheduled_at.strftime('%d.%m.%Y')})")
        for a in appts
    ]

    if request.method == 'POST':
        if current_user.role not in ('worker', 'owner'):
            abort(403)
        if not check_rate_limit('photo_upload', 3):
            flash('Подождите 3 секунды перед следующей загрузкой фото.', 'warning')
            return redirect(url_for('photo_archive'))

        if form.validate_on_submit():
            appt = db.session.get(Appointment, form.appointment_id.data)
            if not appt:
                abort(404)
            if current_user.role == 'worker' and appt.doctor_id != current_user.id:
                abort(403)

            try:
                before_raw = form.before_photo.data.read()
                after_raw = form.after_photo.data.read()
                before_clean, _, before_sha = sanitize_and_strip_exif(before_raw)
                after_clean, _, after_sha = sanitize_and_strip_exif(after_raw)
            except Exception as exc:
                flash(f'Ошибка проверки графического файла: {exc}', 'danger')
                return redirect(url_for('photo_archive'))

            before_enc_name = f"before_{secrets.token_hex(12)}.enc"
            after_enc_name = f"after_{secrets.token_hex(12)}.enc"

            with open(os.path.join(app.config['PHOTO_UPLOAD_DIR'], before_enc_name), 'wb') as f:
                f.write(encrypt_bytes(before_clean))
            with open(os.path.join(app.config['PHOTO_UPLOAD_DIR'], after_enc_name), 'wb') as f:
                f.write(encrypt_bytes(after_clean))

            if form.clinical_notes.data:
                appt.clinical_notes = clean_text(form.clinical_notes.data)

            pair = PhotoPair(
                appointment_id=appt.id,
                patient_id=appt.patient_id,
                doctor_id=appt.doctor_id,
                title=clean_text(form.title.data),
                before_enc_filename=before_enc_name,
                after_enc_filename=after_enc_name,
                before_sha256=before_sha,
                after_sha256=after_sha,
                exif_stripped=True,
                is_public_portfolio=bool(form.is_public_portfolio.data),
                public_caption=clean_text(form.public_caption.data) if form.is_public_portfolio.data else None,
            )
            db.session.add(pair)
            db.session.flush()
            AuditLog.log_event(
                current_user.id,
                'PHOTO_PAIR_UPLOADED',
                f"Загружена и зашифрована пара фото #{pair.id} (EXIF удалён, SHA256 зафиксирован) для приёма #{appt.id}",
                client_ip(),
                client_ua(),
                commit=False,
            )
            db.session.commit()
            flash('Фотографии «до/после» очищены от EXIF-метаданных, зашифрованы Fernet и сохранены в защищённый архив.', 'success')
            return redirect(url_for('photo_archive'))

    if current_user.role == 'client':
        pairs = PhotoPair.query.filter_by(patient_id=current_user.id).order_by(PhotoPair.created_at.desc()).limit(60).all()
    elif current_user.role == 'worker':
        pairs = PhotoPair.query.filter_by(doctor_id=current_user.id).order_by(PhotoPair.created_at.desc()).limit(60).all()
    else:  # owner
        pairs = PhotoPair.query.order_by(PhotoPair.created_at.desc()).limit(60).all()

    return render_template('photo_archive.html', pairs=pairs, form=form)


@app.route('/media/photo/<int:pair_id>/<string:side>')
@login_required
def serve_clinical_photo(pair_id, side):
    """
    Защищённая выдача графических ПДн:
    1) Проверка RBAC/IDOR (admin -> 403; чужой пациент/врач -> 403).
    2) Расшифровка Fernet в памяти + сверка SHA-256.
    3) Наложение динамического водяного знака (email и время просмотра).
    4) Запись просмотра в неизменяемый AuditLog.
    """
    if side not in ('before', 'after'):
        abort(404)

    pair = PhotoPair.query.get_or_404(pair_id)
    if not pair.can_view_clinical(current_user):
        AuditLog.log_event(
            current_user.id,
            'IDOR_PHOTO_BLOCKED',
            f"Отказ 403 при попытке доступа к фото #{pair_id} ({side}) пользователем {current_user.email} (роль {current_user.role})",
            client_ip(),
            client_ua(),
        )
        abort(403)

    enc_name = pair.before_enc_filename if side == 'before' else pair.after_enc_filename
    expected_sha = pair.before_sha256 if side == 'before' else pair.after_sha256
    file_path = os.path.join(app.config['PHOTO_UPLOAD_DIR'], enc_name)
    if not os.path.isfile(file_path):
        abort(404)

    with open(file_path, 'rb') as f:
        enc_bytes = f.read()

    raw_bytes = decrypt_bytes(enc_bytes)
    if compute_sha256(raw_bytes) != expected_sha:
        AuditLog.log_event(current_user.id, 'PHOTO_INTEGRITY_ALERT', f"Нарушение целостности фото #{pair_id} ({side})!", client_ip(), client_ua())
        abort(500)

    wm_text = f"LumenMed | {current_user.email} | {utc_now().strftime('%d.%m.%Y %H:%M')} UTC"
    watermarked_bytes = apply_dynamic_watermark(raw_bytes, wm_text)

    AuditLog.log_event(
        current_user.id,
        'PHOTO_VIEWED',
        f"Просмотр защищённого фото #{pair_id} ({side}) с водяным знаком",
        client_ip(),
        client_ua(),
    )

    resp = send_file(io.BytesIO(watermarked_bytes), mimetype='image/png')
    resp.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, private'
    resp.headers['Pragma'] = 'no-cache'
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    return resp


@app.route('/media/portfolio/<int:pair_id>/<string:side>')
def serve_public_portfolio_photo(pair_id, side):
    """Обезличенная выдача для публичной витрины — только при явном согласии пациента."""
    if side not in ('before', 'after'):
        abort(404)
    pair = PhotoPair.query.get_or_404(pair_id)
    if not pair.is_public_portfolio:
        abort(403)

    enc_name = pair.before_enc_filename if side == 'before' else pair.after_enc_filename
    file_path = os.path.join(app.config['PHOTO_UPLOAD_DIR'], enc_name)
    if not os.path.isfile(file_path):
        abort(404)

    with open(file_path, 'rb') as f:
        raw_bytes = decrypt_bytes(f.read())

    watermarked = apply_dynamic_watermark(raw_bytes, "LumenMed Demo | Обезличено (согласие пациента)")
    resp = send_file(io.BytesIO(watermarked), mimetype='image/png')
    resp.headers['Cache-Control'] = 'public, max-age=300'
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    return resp


# ─────────────────────────────────────────────
# КОНТРОЛЬ ДОСТУПА К АРХИВАМ ДОКУМЕНТОВ
# ─────────────────────────────────────────────
@app.route('/documents', methods=['GET', 'POST'])
@login_required
def doc_archive():
    form = DocumentUploadForm()

    if current_user.role == 'worker':
        appts = Appointment.query.filter_by(doctor_id=current_user.id).order_by(Appointment.scheduled_at.desc()).limit(50).all()
        form.doc_category.choices = [('medical_protocol', 'Медицинский протокол / ИДС (врач + пациент)')]
    elif current_user.role == 'admin':
        appts = Appointment.query.order_by(Appointment.scheduled_at.desc()).limit(50).all()
        form.doc_category.choices = [
            ('financial_contract', 'Договор / Акт оплаты (админ + пациент)'),
            ('clinic_license', 'Лицензия / Сертификат лазера (общий)'),
        ]
    elif current_user.role == 'owner':
        appts = Appointment.query.order_by(Appointment.scheduled_at.desc()).limit(50).all()
    else:
        appts = []

    form.appointment_id.choices = [(0, '— Без привязки к приёму —')] + [
        (a.id, f"#{a.id} — {a.patient.full_name} ({a.procedure.name})") for a in appts
    ]

    if request.method == 'POST':
        if current_user.role not in ('worker', 'admin', 'owner'):
            abort(403)
        if not check_rate_limit('doc_upload', 3):
            flash('Подождите 3 секунды перед следующей загрузкой документа.', 'warning')
            return redirect(url_for('doc_archive'))

        if form.validate_on_submit():
            cat = form.doc_category.data
            if current_user.role == 'admin' and cat == 'medical_protocol':
                AuditLog.log_event(current_user.id, 'DOC_ROLE_VIOLATION', 'Администратор попытался загрузить медицинский протокол', client_ip(), client_ua())
                abort(403)
            if current_user.role == 'worker' and cat != 'medical_protocol':
                abort(403)

            appt_id = form.appointment_id.data if form.appointment_id.data and form.appointment_id.data > 0 else None
            appt = db.session.get(Appointment, appt_id) if appt_id else None
            if cat in ('medical_protocol', 'financial_contract') and not appt:
                flash('Для медицинских протоколов и договоров выберите конкретный приём пациента.', 'danger')
                return redirect(url_for('doc_archive'))
            if appt and current_user.role == 'worker' and appt.doctor_id != current_user.id:
                abort(403)

            raw_bytes = form.file.data.read()
            if not raw_bytes:
                flash('Файл пуст.', 'danger')
                return redirect(url_for('doc_archive'))

            file_sha = compute_sha256(raw_bytes)
            orig_name = secure_filename(form.file.data.filename) or 'document.bin'
            enc_name = f"doc_{secrets.token_hex(12)}.enc"

            with open(os.path.join(app.config['DOC_UPLOAD_DIR'], enc_name), 'wb') as f:
                f.write(encrypt_bytes(raw_bytes))

            doc = MedicalDocument(
                appointment_id=appt.id if appt else None,
                patient_id=appt.patient_id if appt else None,
                doctor_id=appt.doctor_id if appt else None,
                uploaded_by_id=current_user.id,
                doc_category=cat,
                title=clean_text(form.title.data),
                original_filename=orig_name,
                enc_filename=enc_name,
                file_sha256=file_sha,
                hmac_signature='',
            )
            doc.sign()
            db.session.add(doc)
            db.session.flush()
            AuditLog.log_event(
                current_user.id,
                'DOC_UPLOADED',
                f"Загружен документ #{doc.id} ({cat}): '{doc.title}', SHA256={file_sha[:12]}...",
                client_ip(),
                client_ua(),
                commit=False,
            )
            db.session.commit()
            flash('Документ зашифрован Fernet, подписан HMAC-SHA256 и помещён в защищённый архив.', 'success')
            return redirect(url_for('doc_archive'))

    # Фильтрация списка документов по матрице доступа
    all_docs = MedicalDocument.query.order_by(MedicalDocument.created_at.desc()).limit(150).all()
    visible_docs = [d for d in all_docs if d.can_access(current_user)]
    return render_template('doc_archive.html', documents=visible_docs, form=form)


@app.route('/documents/<int:doc_id>/download')
@login_required
def download_document(doc_id):
    doc = MedicalDocument.query.get_or_404(doc_id)
    if not doc.can_access(current_user):
        AuditLog.log_event(
            current_user.id,
            'IDOR_DOC_BLOCKED',
            f"Отказ 403 при попытке скачать документ #{doc_id} ({doc.doc_category}) пользователем {current_user.email}",
            client_ip(),
            client_ua(),
        )
        abort(403)

    file_path = os.path.join(app.config['DOC_UPLOAD_DIR'], doc.enc_filename)
    if not os.path.isfile(file_path):
        abort(404)

    with open(file_path, 'rb') as f:
        decrypted = decrypt_bytes(f.read())

    if not doc.verify_integrity(decrypted):
        AuditLog.log_event(
            current_user.id,
            'DOC_INTEGRITY_ALERT',
            f"КРИТИЧНО: Нарушена целостность или HMAC-подпись документа #{doc.id}!",
            client_ip(),
            client_ua(),
        )
        flash('ВНИМАНИЕ: Обнаружено нарушение целостности документа (SHA-256 / HMAC не совпадают)!', 'danger')
        return redirect(url_for('doc_archive'))

    AuditLog.log_event(
        current_user.id,
        'DOC_DOWNLOADED',
        f"Скачивание документа #{doc.id} ({doc.doc_category}): {doc.original_filename}",
        client_ip(),
        client_ua(),
    )

    resp = send_file(io.BytesIO(decrypted), as_attachment=True, download_name=doc.original_filename)
    resp.headers['Cache-Control'] = 'no-store, private'
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    return resp


# ─────────────────────────────────────────────
# ПРОФИЛЬ ПОЛЬЗОВАТЕЛЯ
# ─────────────────────────────────────────────
@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    profile_form = UserProfileForm(
        full_name=current_user.full_name,
        phone=current_user.phone,
        passport_snils=current_user.passport_snils,
    )
    pwd_form = UserChangePasswordForm()

    if 'submit_profile' in request.form and profile_form.validate_on_submit():
        current_user.full_name = clean_text(profile_form.full_name.data)
        current_user.phone = clean_text(profile_form.phone.data)
        if profile_form.passport_snils.data is not None:
            current_user.passport_snils = clean_text(profile_form.passport_snils.data)
        AuditLog.log_event(current_user.id, 'PROFILE_UPDATED', f"Обновление зашифрованных ПДн профиля {current_user.email}", client_ip(), client_ua(), commit=False)
        db.session.commit()
        flash('Персональные данные обновлены и зашифрованы в БД.', 'success')
        return redirect(url_for('profile'))

    if 'submit_password' in request.form and pwd_form.validate_on_submit():
        if not current_user.check_password(pwd_form.old_password.data):
            flash('Текущий пароль указан неверно.', 'danger')
            return redirect(url_for('profile'))
        current_user.set_password(pwd_form.new_password.data)
        current_token = session.get('auth_token')
        if current_token:
            UserSession.query.filter(
                UserSession.user_id == current_user.id,
                UserSession.token != current_token,
            ).update({'is_active': False})
        AuditLog.log_event(current_user.id, 'PASSWORD_CHANGED_SELF', f"Смена пароля пользователем {current_user.email}", client_ip(), client_ua(), commit=False)
        db.session.commit()
        flash('Пароль успешно изменён! Прочие сессии отозваны.', 'success')
        return redirect(url_for('profile'))

    return render_template('profile.html', profile_form=profile_form, pwd_form=pwd_form)


# ─────────────────────────────────────────────
# ПАНЕЛЬ АДМИНИСТРАТОРА И ВЛАДЕЛЬЦА (/admin)
# ─────────────────────────────────────────────
@app.route('/admin')
@login_required
def admin_panel():
    if current_user.role not in ('admin', 'owner'):
        abort(403)

    users = User.query.order_by(User.id.asc()).limit(150).all()
    sessions = UserSession.query.order_by(UserSession.created_at.desc()).limit(60).all()
    audit_logs = AuditLog.query.order_by(AuditLog.id.desc()).limit(80).all()
    payments = Payment.query.order_by(Payment.created_at.desc()).limit(50).all()
    docs = MedicalDocument.query.order_by(MedicalDocument.created_at.desc()).limit(50).all()

    chain_ok, chain_info_num, chain_msg = AuditLog.verify_chain()
    return render_template(
        'admin.html',
        users=users,
        sessions=sessions,
        audit_logs=audit_logs,
        payments=payments,
        docs=docs,
        chain_ok=chain_ok,
        chain_msg=chain_msg,
        pwd_form=AdminChangePasswordForm(),
        role_form=ChangeRoleForm(),
    )


@app.route('/admin/verify-integrity', methods=['POST'])
@login_required
def admin_verify_integrity():
    if current_user.role not in ('admin', 'owner'):
        abort(403)

    chain_ok, _, chain_msg = AuditLog.verify_chain()
    doc_errors = []
    for doc in MedicalDocument.query.all():
        path = os.path.join(app.config['DOC_UPLOAD_DIR'], doc.enc_filename)
        if not os.path.isfile(path):
            doc_errors.append(f"Файл #{doc.id} отсутствует")
            continue
        try:
            with open(path, 'rb') as f:
                dec = decrypt_bytes(f.read())
            if not doc.verify_integrity(dec):
                doc_errors.append(f"Документ #{doc.id}: невалидный SHA-256/HMAC")
        except Exception:
            doc_errors.append(f"Документ #{doc.id}: ошибка расшифровки")

    pay_errors = [p.id for p in Payment.query.all() if not p.verify_signature()]

    AuditLog.log_event(
        current_user.id,
        'INTEGRITY_AUDIT_RUN',
        f"Проверка целостности: Audit={chain_ok}, DocErrors={len(doc_errors)}, PayErrors={len(pay_errors)}",
        client_ip(),
        client_ua(),
    )

    if chain_ok and not doc_errors and not pay_errors:
        flash(f'Все проверки пройдены успешно! {chain_msg}; архив документов и платежи валидны.', 'success')
    else:
        flash(f'Обнаружены нарушения! Журнал: {chain_msg}; Документы: {doc_errors}; Платежи: {pay_errors}', 'danger')
    return redirect(url_for('admin_panel'))


@app.route('/admin/users/<int:user_id>/logout', methods=['POST'])
@login_required
def admin_logout_user(user_id):
    if current_user.role not in ('admin', 'owner'):
        abort(403)
    target = User.query.get_or_404(user_id)
    if not current_user.can_logout_user(target):
        AuditLog.log_event(current_user.id, 'HIERARCHY_VIOLATION', f"Админ {current_user.email} попытался разлогинить {target.email}", client_ip(), client_ua())
        abort(403)

    active = UserSession.query.filter_by(user_id=target.id, is_active=True).all()
    for s in active:
        s.is_active = False
    AuditLog.log_event(current_user.id, 'ADMIN_LOGOUT_USER', f"Принудительный разлогин {target.email} (сессий: {len(active)})", client_ip(), client_ua(), commit=False)
    db.session.commit()

    if target.id == current_user.id:
        logout_user()
        session.pop('auth_token', None)
        return redirect(url_for('login'))

    flash(f'Пользователь {target.email} разлогинен (отозвано сессий: {len(active)}).', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/sessions/<int:session_id>/revoke', methods=['POST'])
@login_required
def admin_revoke_session(session_id):
    if current_user.role not in ('admin', 'owner'):
        abort(403)
    sess = UserSession.query.get_or_404(session_id)
    if not current_user.can_logout_user(sess.user):
        abort(403)
    sess.is_active = False
    AuditLog.log_event(current_user.id, 'SESSION_REVOKED', f"Отзыв сессии #{sess.id} пользователя {sess.user.email}", client_ip(), client_ua(), commit=False)
    db.session.commit()

    if sess.token == session.get('auth_token'):
        logout_user()
        session.pop('auth_token', None)
        return redirect(url_for('login'))

    flash(f'Сессия #{sess.id} отозвана.', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/users/<int:user_id>/change_password', methods=['POST'])
@login_required
def admin_change_password(user_id):
    if current_user.role not in ('admin', 'owner'):
        abort(403)
    target = User.query.get_or_404(user_id)
    if not current_user.can_manage_user(target):
        AuditLog.log_event(current_user.id, 'HIERARCHY_VIOLATION', f"Админ {current_user.email} попытался сменить пароль {target.email}", client_ip(), client_ua())
        abort(403)

    new_pwd = request.form.get('new_password', '').strip()
    if len(new_pwd) < 6:
        flash('Пароль должен содержать минимум 6 символов.', 'danger')
        return redirect(url_for('admin_panel'))

    target.set_password(new_pwd)
    UserSession.query.filter_by(user_id=target.id).update({'is_active': False})
    AuditLog.log_event(current_user.id, 'ADMIN_PASSWORD_RESET', f"Смена пароля пользователя {target.email}", client_ip(), client_ua(), commit=False)
    db.session.commit()
    flash(f'Пароль для {target.email} изменён, активные сессии сброшены.', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/users/<int:user_id>/change_role', methods=['POST'])
@login_required
def admin_change_role(user_id):
    if current_user.role != 'owner':
        AuditLog.log_event(current_user.id, 'ROLE_CHANGE_BLOCKED', f"Попытка смены роли без прав owner", client_ip(), client_ua())
        abort(403)

    target = User.query.get_or_404(user_id)
    new_role = request.form.get('role', '').strip()
    if new_role not in ('client', 'worker', 'admin', 'owner'):
        flash('Недопустимая роль.', 'danger')
        return redirect(url_for('admin_panel'))

    if target.id == current_user.id and new_role != 'owner':
        flash('Владелец не может понизить свою роль.', 'warning')
        return redirect(url_for('admin_panel'))

    old_role = target.role
    target.role = new_role
    if new_role == 'worker' and not target.doctor_profile:
        db.session.add(
            DoctorProfile(
                user_id=target.id,
                specialty='Врач-лазеротерапевт',
                laser_equipment='Lumenis M22 / Candela GentleMax Pro',
                experience_years=5,
                bio='Специалист лазерной клиники «ЛюменМед».',
            )
        )
    AuditLog.log_event(current_user.id, 'ROLE_CHANGED', f"Роль {target.email} изменена с {old_role} на {new_role}", client_ip(), client_ua(), commit=False)
    db.session.commit()
    flash(f'Роль {target.email} изменена с {old_role} на {new_role}.', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/users/<int:user_id>/delete', methods=['POST'])
@login_required
def admin_delete_user(user_id):
    if current_user.role not in ('admin', 'owner'):
        abort(403)
    target = User.query.get_or_404(user_id)
    if not current_user.can_delete_user(target):
        AuditLog.log_event(current_user.id, 'HIERARCHY_VIOLATION', f"Админ {current_user.email} попытался удалить {target.email}", client_ip(), client_ua())
        abort(403)

    email = target.email
    db.session.delete(target)
    AuditLog.log_event(current_user.id, 'USER_DELETED', f"Удалена учётная запись {email}", client_ip(), client_ua(), commit=False)
    db.session.commit()
    flash(f'Пользователь {email} удалён.', 'success')
    return redirect(url_for('admin_panel'))


if __name__ == '__main__':
    app.run(debug=True)
