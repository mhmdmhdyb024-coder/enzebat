import os
import secrets
import string
from datetime import datetime
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, flash, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy.exc import IntegrityError

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'local-development-key-change-before-deploy')
db_url = os.environ.get('DATABASE_URL', 'sqlite:///enhezbat_yar.db')
if db_url.startswith('postgres://'):
    db_url = db_url.replace('postgres://', 'postgresql://', 1)
app.config.update(
    SQLALCHEMY_DATABASE_URI=db_url,
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE', 'false').lower() == 'true',
    WTF_CSRF_TIME_LIMIT=3600,
)
db = SQLAlchemy(app)
CSRFProtect(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = 'برای ادامه ابتدا وارد انضباط‌یار شوید.'
login_manager.login_message_category = 'warning'
limiter = Limiter(get_remote_address, app=app, default_limits=[])


class AppInstance(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(120), nullable=False, default='انضباط‌یار')
    code = db.Column(db.String(20), unique=True, nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    fullname = db.Column(db.String(120), nullable=False)
    username = db.Column(db.String(60), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default='staff')
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)


class Student(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    fullname = db.Column(db.String(120), nullable=False)
    student_code = db.Column(db.String(50))
    grade = db.Column(db.String(30))
    class_name = db.Column(db.String(50))
    parent_phone = db.Column(db.String(30))
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)


class Event(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.Integer, db.ForeignKey('student.id'), nullable=False, index=True)
    event_type = db.Column(db.String(20), nullable=False, default='تذکر')
    title = db.Column(db.String(160), nullable=False)
    description = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    created_by = db.Column(db.String(120))
    student = db.relationship('Student', backref='events')


@login_manager.user_loader
def load_user(user_id):
    try:
        return db.session.get(User, int(user_id))
    except (TypeError, ValueError):
        return None


@app.context_processor
def inject_globals():
    instance = AppInstance.query.first()
    return {'now_year': datetime.now().year, 'app_instance': instance}


@app.before_request
def ensure_database():
    if not getattr(app, '_db_initialized', False):
        with app.app_context():
            db.create_all()
        app._db_initialized = True


def make_app_code():
    alphabet = string.ascii_uppercase + string.digits
    while True:
        code = 'ENZ-' + ''.join(secrets.choice(alphabet) for _ in range(8))
        if not AppInstance.query.filter_by(code=code).first():
            return code


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if current_user.role != 'admin':
            abort(403)
        return view(*args, **kwargs)
    return wrapped


@app.route('/')
@login_required
def dashboard():
    events_q = Event.query
    recent = events_q.order_by(Event.id.desc()).limit(8).all()
    return render_template('dashboard.html', students_count=Student.query.count(),
                           events_count=events_q.count(),
                           positive_count=events_q.filter_by(event_type='تشویق').count(),
                           negative_count=events_q.filter_by(event_type='تذکر').count(), recent=recent)


@app.route('/setup', methods=['GET', 'POST'])
@limiter.limit('5 per hour', methods=['POST'])
def setup():
    if AppInstance.query.first():
        return redirect(url_for('login'))
    if request.method == 'POST':
        fullname = request.form.get('fullname', '').strip()
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        password2 = request.form.get('password2', '')
        title = request.form.get('title', 'انضباط‌یار').strip() or 'انضباط‌یار'
        if not fullname or len(username) < 3:
            flash('نام و نام کاربری معتبر را وارد کنید.', 'danger')
        elif len(password) < 10:
            flash('رمز عبور باید حداقل ۱۰ نویسه باشد.', 'danger')
        elif password != password2:
            flash('تکرار رمز عبور مطابقت ندارد.', 'danger')
        elif User.query.filter_by(username=username).first():
            flash('این نام کاربری قبلاً استفاده شده است.', 'danger')
        else:
            instance = AppInstance(title=title, code=make_app_code())
            admin = User(fullname=fullname, username=username,
                         password_hash=generate_password_hash(password), role='admin')
            db.session.add(instance)
            db.session.add(admin)
            try:
                db.session.commit()
                login_user(admin)
                flash('انضباط‌یار ساخته شد. کد اختصاصی برنامه را یادداشت کنید.', 'success')
                return redirect(url_for('dashboard'))
            except IntegrityError:
                db.session.rollback()
                flash('راه‌اندازی انجام نشد؛ دوباره تلاش کنید.', 'danger')
    return render_template('setup.html')


@app.route('/login', methods=['GET', 'POST'])
@limiter.limit('8 per minute', methods=['POST'])
def login():
    if not AppInstance.query.first():
        return redirect(url_for('setup'))
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        code = request.form.get('app_code', '').strip().upper()
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        instance = AppInstance.query.filter_by(code=code).first()
        user = User.query.filter_by(username=username).first() if instance else None
        if instance and user and check_password_hash(user.password_hash, password):
            login_user(user)
            return redirect(url_for('dashboard'))
        flash('کد انضباط‌یار، نام کاربری یا رمز عبور اشتباه است.', 'danger')
    return render_template('login.html')


@app.post('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))


@app.route('/students')
@login_required
def students():
    return render_template('students.html', students=Student.query.order_by(Student.id.desc()).all())


@app.route('/students/new', methods=['GET', 'POST'])
@login_required
def student_new():
    if request.method == 'POST':
        fullname = request.form.get('fullname', '').strip()
        if not fullname:
            flash('نام دانش‌آموز را وارد کنید.', 'danger')
        else:
            db.session.add(Student(fullname=fullname,
                student_code=request.form.get('student_code', '').strip(),
                grade=request.form.get('grade', '').strip(),
                class_name=request.form.get('class_name', '').strip(),
                parent_phone=request.form.get('parent_phone', '').strip()))
            db.session.commit()
            flash('دانش‌آموز ثبت شد.', 'success')
            return redirect(url_for('students'))
    return render_template('student_form.html')


@app.route('/students/<int:student_id>')
@login_required
def student_detail(student_id):
    student = Student.query.get_or_404(student_id)
    events = Event.query.filter_by(student_id=student.id).order_by(Event.id.desc()).all()
    return render_template('student_detail.html', student=student, events=events)


@app.route('/events')
@login_required
def events():
    return render_template('events.html', events=Event.query.order_by(Event.id.desc()).all())


@app.route('/events/new', methods=['GET', 'POST'])
@login_required
def event_new():
    students_list = Student.query.order_by(Student.fullname).all()
    if request.method == 'POST':
        try:
            student_id = int(request.form.get('student_id', ''))
        except ValueError:
            student_id = 0
        student = db.session.get(Student, student_id)
        event_type = request.form.get('event_type', 'تذکر')
        title = request.form.get('title', '').strip()
        if not student:
            flash('دانش‌آموز انتخاب‌شده معتبر نیست.', 'danger')
        elif event_type not in ('تشویق', 'تذکر') or not title:
            flash('نوع و عنوان سابقه را بررسی کنید.', 'danger')
        else:
            db.session.add(Event(student_id=student.id, event_type=event_type, title=title,
                description=request.form.get('description', '').strip(), created_by=current_user.fullname))
            db.session.commit()
            flash('سابقه ثبت شد.', 'success')
            return redirect(url_for('student_detail', student_id=student.id))
    return render_template('event_form.html', students=students_list)


@app.route('/users')
@admin_required
def users():
    return render_template('users.html', users=User.query.order_by(User.id).all())


@app.route('/users/new', methods=['GET', 'POST'])
@admin_required
def user_new():
    if request.method == 'POST':
        fullname = request.form.get('fullname', '').strip()
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        role = request.form.get('role', 'staff')
        if role not in ('staff', 'supervisor'):
            role = 'staff'
        if not fullname or len(username) < 3 or len(password) < 10:
            flash('نام را وارد کنید؛ نام کاربری حداقل ۳ و رمز حداقل ۱۰ نویسه باشد.', 'danger')
        elif User.query.filter_by(username=username).first():
            flash('این نام کاربری قبلاً ثبت شده است.', 'danger')
        else:
            db.session.add(User(fullname=fullname, username=username,
                password_hash=generate_password_hash(password), role=role))
            try:
                db.session.commit()
                flash('حساب کاربر ساخته شد. کد انضباط‌یار برای همه یکسان است.', 'success')
                return redirect(url_for('users'))
            except IntegrityError:
                db.session.rollback()
                flash('ساخت حساب انجام نشد؛ دوباره تلاش کنید.', 'danger')
    return render_template('user_form.html')


@app.errorhandler(403)
def forbidden(_error):
    return render_template('error.html', code=403, message='اجازه دسترسی به این بخش را ندارید.'), 403


@app.errorhandler(404)
def not_found(_error):
    return render_template('error.html', code=404, message='صفحه موردنظر پیدا نشد.'), 404


@app.route('/health')
def health():
    return {'status': 'ok', 'app': 'EnhezbatYar'}


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', '5000')), debug=False)
