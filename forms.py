from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileAllowed, FileRequired
from wtforms import (
    StringField,
    PasswordField,
    SubmitField,
    TextAreaField,
    IntegerField,
    SelectField,
    BooleanField,
    DateTimeLocalField,
)
from wtforms.validators import DataRequired, Email, Length, NumberRange, Optional, EqualTo


class RegisterForm(FlaskForm):
    full_name = StringField('ФИО', validators=[DataRequired(), Length(min=3, max=120)])
    email = StringField('Email', validators=[DataRequired(), Email()])
    phone = StringField('Телефон', validators=[DataRequired(), Length(min=6, max=30)])
    password = PasswordField('Пароль', validators=[DataRequired(), Length(min=6)])
    submit = SubmitField('Зарегистрироваться')


class LoginForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Пароль', validators=[DataRequired()])
    submit = SubmitField('Войти')


class BookProcedureForm(FlaskForm):
    """Форма выбора процедуры, зоны, курса и врача (стоимость пересчитывается на сервере)."""
    procedure_id = SelectField('Процедура', coerce=int, validators=[DataRequired()])
    doctor_id = SelectField('Врач-лазеротерапевт', coerce=int, validators=[DataRequired()])
    zone_id = SelectField('Зона обработки', coerce=int, validators=[DataRequired()])
    zones_count = IntegerField('Количество зон', default=1, validators=[DataRequired(), NumberRange(min=1, max=10)])
    sessions_count = SelectField(
        'Курс сеансов',
        coerce=int,
        choices=[(1, '1 сеанс (базовая цена)'), (3, '3 сеанса (скидка 10%)'), (5, '5 сеансов (скидка 15%)')],
        default=1,
        validators=[DataRequired()],
    )
    with_anesthesia = BooleanField('Аппликационная анестезия')
    scheduled_at = DateTimeLocalField(
        'Дата и время визита (2026)',
        format='%Y-%m-%dT%H:%M',
        validators=[DataRequired()],
    )
    submit = SubmitField('Рассчитать и записаться')


class PaymentForm(FlaskForm):
    """Форма оплаты процедуры (сумма игнорируется и берётся строго из расчёта сервера)."""
    confirm = BooleanField('Подтверждаю оплату услуги', validators=[DataRequired()])
    submit = SubmitField('Оплатить процедуру')


class PhotoUploadForm(FlaskForm):
    """Форма загрузки пары фото «до/после» в зашифрованное хранилище."""
    appointment_id = SelectField('Запись / Пациент', coerce=int, validators=[DataRequired()])
    title = StringField('Описание зоны и этапа', validators=[DataRequired(), Length(max=150)])
    before_photo = FileField(
        'Фото «ДО» (PNG/JPG/WEBP)',
        validators=[FileRequired(), FileAllowed(['png', 'jpg', 'jpeg', 'webp'], 'Только изображения PNG, JPG, WEBP')],
    )
    after_photo = FileField(
        'Фото «ПОСЛЕ» (PNG/JPG/WEBP)',
        validators=[FileRequired(), FileAllowed(['png', 'jpg', 'jpeg', 'webp'], 'Только изображения PNG, JPG, WEBP')],
    )
    clinical_notes = TextAreaField('Врачебный комментарий (параметры лазера, зашифровано)', validators=[Optional(), Length(max=1000)])
    is_public_portfolio = BooleanField('Пациент подписал согласие на обезличенный показ в портфолио')
    public_caption = StringField('Обезличенная подпись (без ФИО)', validators=[Optional(), Length(max=180)])
    submit = SubmitField('Очистить EXIF, зашифровать и сохранить')


class DocumentUploadForm(FlaskForm):
    """Форма загрузки документа в защищённый архив с контролем доступа и HMAC-подписью."""
    doc_category = SelectField(
        'Категория документа',
        choices=[
            ('medical_protocol', 'Медицинский протокол / ИДС (врач + пациент)'),
            ('financial_contract', 'Договор / Акт оплаты (админ + пациент)'),
            ('clinic_license', 'Лицензия / Сертификат лазера (общий)'),
        ],
        validators=[DataRequired()],
    )
    appointment_id = SelectField('Привязать к приёму', coerce=int, validators=[Optional()])
    title = StringField('Название документа', validators=[DataRequired(), Length(max=160)])
    file = FileField(
        'Файл документа (PDF/PNG/JPG/TXT)',
        validators=[FileRequired(), FileAllowed(['pdf', 'png', 'jpg', 'jpeg', 'txt'], 'Разрешены PDF, PNG, JPG, TXT')],
    )
    submit = SubmitField('Зашифровать, подписать HMAC и поместить в архив')


class UserProfileForm(FlaskForm):
    """Редактирование ПДн профиля (данные шифруются Fernet на лету)."""
    full_name = StringField('ФИО', validators=[DataRequired(), Length(min=3, max=120)])
    phone = StringField('Телефон', validators=[DataRequired(), Length(min=6, max=30)])
    passport_snils = StringField('Паспорт / СНИЛС (для медкарты)', validators=[Optional(), Length(max=60)])
    submit = SubmitField('Сохранить профиль')


class UserChangePasswordForm(FlaskForm):
    old_password = PasswordField('Текущий пароль', validators=[DataRequired()])
    new_password = PasswordField('Новый пароль', validators=[DataRequired(), Length(min=6)])
    confirm_password = PasswordField('Подтверждение пароля', validators=[DataRequired(), EqualTo('new_password', message='Пароли должны совпадать')])
    submit = SubmitField('Сменить пароль')


class AdminChangePasswordForm(FlaskForm):
    new_password = PasswordField('Новый пароль', validators=[DataRequired(), Length(min=6)])
    submit = SubmitField('Сохранить')


class ChangeRoleForm(FlaskForm):
    role = SelectField(
        'Новая роль',
        choices=[
            ('client', 'Пациент (client)'),
            ('worker', 'Врач-лазеротерапевт (worker)'),
            ('admin', 'Администратор (admin)'),
            ('owner', 'Владелец / Главврач (owner)'),
        ],
        validators=[DataRequired()],
    )
    submit = SubmitField('Сохранить роль')
