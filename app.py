import os
import json
import re
import gzip
import hashlib
import sqlite3
import requests
import secrets
import shutil
import subprocess
import tempfile
import unicodedata
from dotenv import load_dotenv
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from functools import wraps
from io import BytesIO
from flask import send_file
from openpyxl import Workbook, load_workbook

from flask import Flask, render_template, request, redirect, url_for, flash, session
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import text
from sqlalchemy.engine import make_url
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
TEST_DATA_DIR = os.path.join(BASE_DIR, "data")
os.makedirs(TEST_DATA_DIR, exist_ok=True)

load_dotenv(os.path.join(BASE_DIR, ".env"), override=False)

raw_db_url = os.environ.get("DATABASE_URL", "").strip()
if raw_db_url.startswith("postgres://"):
    raw_db_url = "postgresql://" + raw_db_url[len("postgres://"):]

IS_PRODUCTION = bool(raw_db_url)
MAX_BACKUP_MB = int(os.environ.get("MAX_BACKUP_MB", "500"))

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_BACKUP_MB * 1024 * 1024

secret_key = os.environ.get("SECRET_KEY", "").strip()
if IS_PRODUCTION and not secret_key:
    raise RuntimeError("Thiếu biến môi trường SECRET_KEY khi chạy trên web.")
app.config["SECRET_KEY"] = secret_key or "LOCAL-ATTENDANCE-TEST-ONLY"

TEST_DATABASE_PATH = os.path.join(TEST_DATA_DIR, "attendance_test.db")
app.config["SQLALCHEMY_DATABASE_URI"] = (
    raw_db_url if IS_PRODUCTION else ("sqlite:///" + TEST_DATABASE_PATH.replace("\\", "/"))
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {"pool_pre_ping": True}
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = IS_PRODUCTION

# Tạm ngưng gửi Zalo cho đến khi đăng ký xong Zalo OA.
app.config["ZALO_TEST_MODE"] = os.environ.get("ZALO_TEST_MODE", "0") == "1"
app.config["ZALO_LIVE_SEND_ENABLED"] = os.environ.get("ZALO_LIVE_SEND_ENABLED", "0") == "1"
db = SQLAlchemy(app)

# Bat kiem tra khoa ngoai cho moi ket noi SQLite.
# Khong tac dong den PostgreSQL/Neon.
from sqlalchemy import event as _sqlalchemy_event

with app.app_context():
    if db.engine.dialect.name == "sqlite":
        def _enable_sqlite_foreign_keys(dbapi_connection, connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        _sqlalchemy_event.listen(
            db.engine, "connect", _enable_sqlite_foreign_keys
        )
        db.engine.dispose()


@app.errorhandler(413)
def request_entity_too_large(error):
    return (
        f"Dung lượng tệp tải lên vượt quá giới hạn {MAX_BACKUP_MB} MB. "
        "Vui lòng chọn tệp nhỏ hơn và thử lại."
    ), 413


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    display_name = db.Column(db.String(120), nullable=False, default="Quản trị viên")
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(30), nullable=False, default="admin")
    active = db.Column(db.Boolean, default=True, nullable=False)

    teacher_id = db.Column(db.Integer, db.ForeignKey("teacher.id", ondelete="SET NULL"), nullable=True, unique=True)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class SystemActivityLog(db.Model):
    """Nhật ký đăng nhập và thao tác trên hệ thống."""
    __tablename__ = "system_activity_log"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="SET NULL"), nullable=True, index=True)
    username = db.Column(db.String(80), nullable=False, default="system", index=True)
    display_name = db.Column(db.String(120), nullable=False, default="")
    role = db.Column(db.String(30), nullable=False, default="")
    action = db.Column(db.String(40), nullable=False, index=True)
    module = db.Column(db.String(60), nullable=False, index=True)
    target = db.Column(db.String(160), nullable=False, default="")
    detail = db.Column(db.Text, nullable=False, default="")
    ip_address = db.Column(db.String(64), nullable=False, default="")
    user_agent = db.Column(db.String(255), nullable=False, default="")
    created_at = db.Column(db.DateTime, default=datetime.now, nullable=False, index=True)


def _client_ip():
    forwarded = request.headers.get("X-Forwarded-For", "").strip()
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    return (request.remote_addr or "")[:64]


def log_activity(action, module, target="", detail="", user_obj=None, auto_commit=True):
    """Ghi nhật ký đăng nhập và thao tác hệ thống; lỗi log không làm gián đoạn nghiệp vụ."""
    try:
        actor = user_obj or current_user()
        uid = actor.id if actor else session.get("user_id")
        uname = (actor.username if actor else session.get("username")) or "anonymous"
        dname = (actor.display_name if actor else "") or uname
        urole = (actor.role if actor else session.get("role")) or ""
        ua = (request.headers.get("User-Agent", "") or "")[:255]

        entry = SystemActivityLog(
            user_id=uid,
            username=uname[:80],
            display_name=dname[:120],
            role=urole[:30],
            action=str(action)[:40],
            module=str(module)[:60],
            target=str(target)[:160],
            detail=str(detail)[:2000],
            ip_address=_client_ip(),
            user_agent=ua,
            created_at=datetime.now(),
        )
        db.session.add(entry)
        if auto_commit:
            db.session.commit()
    except Exception:
        db.session.rollback()
        app.logger.exception("Không thể ghi nhật ký hoạt động hệ thống.")


class Classroom(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(40), unique=True, nullable=False)
    name = db.Column(db.String(120), nullable=False)
    subject = db.Column(db.String(50), nullable=False)
    grade = db.Column(db.String(30), nullable=False)
    teacher_name = db.Column(db.String(120), default="")
    schedule = db.Column(db.String(160), default="")
    campus = db.Column(db.String(80), default="Cơ sở 1")
    room = db.Column(db.String(40), default="")
    status = db.Column(db.String(30), default="Đang hoạt động")
    default_tuition = db.Column(db.Integer, nullable=False, default=0)
    students = db.relationship("Student", backref="classroom", lazy=True)


class Teacher(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(40), unique=True, nullable=False)
    full_name = db.Column(db.String(160), nullable=False)
    subject = db.Column(db.String(100), nullable=False)
    phone = db.Column(db.String(30), default="")
    status = db.Column(db.String(30), nullable=False, default="Đang dạy")
    note = db.Column(db.String(250), default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)


class SubjectCatalog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(40), unique=True, nullable=False)
    name = db.Column(db.String(100), unique=True, nullable=False)


class GradeCatalog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(40), unique=True, nullable=False)
    name = db.Column(db.String(100), unique=True, nullable=False)


class StudySchedule(db.Model):
    """Hồ sơ lịch của một lớp; các buổi cụ thể nằm trong ScheduleSession."""
    id = db.Column(db.Integer, primary_key=True)
    classroom_id = db.Column(db.Integer, db.ForeignKey("classroom.id"), nullable=True)
    class_name = db.Column(db.String(120), nullable=False)
    subject = db.Column(db.String(100), nullable=False)
    teacher_name = db.Column(db.String(160), nullable=False)
    weekday = db.Column(db.String(20), nullable=False, default="Thứ 2")
    start_time = db.Column(db.String(5), nullable=False, default="18:00")
    end_time = db.Column(db.String(5), nullable=False, default="19:30")
    campus = db.Column(db.String(80), default="Cơ sở 1")
    room = db.Column(db.String(40), default="")
    note = db.Column(db.String(250), default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    classroom = db.relationship("Classroom", backref=db.backref("study_schedules", lazy=True))
    sessions = db.relationship("ScheduleSession", backref="schedule", cascade="all, delete-orphan", lazy=True, order_by="ScheduleSession.weekday_order, ScheduleSession.start_time")


class ScheduleSession(db.Model):
    """Một buổi học cụ thể trong tuần; mỗi lớp có thể có nhiều buổi."""
    id = db.Column(db.Integer, primary_key=True)
    schedule_id = db.Column(db.Integer, db.ForeignKey("study_schedule.id", ondelete="CASCADE"), nullable=False, index=True)
    weekday = db.Column(db.String(20), nullable=False)
    weekday_order = db.Column(db.Integer, nullable=False, default=1)
    start_time = db.Column(db.String(5), nullable=False)
    end_time = db.Column(db.String(5), nullable=False)
    campus = db.Column(db.String(80), default="Cơ sở 1")
    room = db.Column(db.String(40), default="")
    note = db.Column(db.String(250), default="")


class Student(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    student_code = db.Column(db.String(40), unique=True, nullable=False)
    full_name = db.Column(db.String(160), nullable=False)
    grade = db.Column(db.String(30), nullable=False, default="10")
    school = db.Column(db.String(160), default="")
    student_phone = db.Column(db.String(30), default="")
    parent_phone = db.Column(db.String(30), default="")
    classroom_id = db.Column(db.Integer, db.ForeignKey("classroom.id"), nullable=True)
    admission_date = db.Column(db.Date, default=date.today)
    leave_date = db.Column(db.Date, nullable=True)
    status = db.Column(db.String(30), default="Đang học", nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)


class TuitionPayment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.Integer, db.ForeignKey("student.id"), nullable=False)
    tuition_month = db.Column(db.String(7), nullable=False)  # YYYY-MM
    amount = db.Column(db.Integer, nullable=False, default=0)  # Số tiền phải thu
    paid_amount = db.Column(db.Integer, nullable=False, default=0)  # Số tiền đã thu
    payment_date = db.Column(db.Date, nullable=True)
    status = db.Column(db.String(20), nullable=False, default="Chưa đóng")
    note = db.Column(db.String(250), default="")
    recorded_by = db.Column(db.String(80), default="admin")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    student = db.relationship("Student", backref="payments")
    __table_args__ = (db.UniqueConstraint("student_id", "tuition_month", name="uq_student_month"),)


class Attendance(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.Integer, db.ForeignKey("student.id"), nullable=False)
    attendance_date = db.Column(db.Date, nullable=False)
    status = db.Column(db.String(30), nullable=False, default="Có")
    note = db.Column(db.String(250), default="")
    recorded_by = db.Column(db.String(80), default="admin")
    student = db.relationship("Student", backref="attendance_records")
    __table_args__ = (db.UniqueConstraint("student_id", "attendance_date", name="uq_student_attendance_date"),)


class ZaloNotificationLog(db.Model):
    """Nhật ký gửi thông báo điểm danh qua ZBS Template Message."""
    id = db.Column(db.Integer, primary_key=True)
    attendance_id = db.Column(db.Integer, db.ForeignKey("attendance.id"), nullable=False, index=True)
    phone = db.Column(db.String(30), nullable=False, default="")
    attendance_status = db.Column(db.String(30), nullable=False)
    send_status = db.Column(db.String(30), nullable=False, default="Đang gửi")
    message_id = db.Column(db.String(120), default="")
    response_text = db.Column(db.Text, default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)


# ============================================================
# DIEM DANH THEO TUNG BUOI HOC - CAC MODEL MOI, DOC LAP
# Khong thay the Attendance va ZaloNotificationLog cu.
# ============================================================

class StudentClassEnrollment(db.Model):
    __tablename__ = "student_class_enrollment"

    id = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.Integer, db.ForeignKey("student.id", ondelete="RESTRICT"), nullable=False, index=True)
    classroom_id = db.Column(db.Integer, db.ForeignKey("classroom.id", ondelete="RESTRICT"), nullable=False, index=True)
    start_date = db.Column(db.Date, nullable=False)
    end_date = db.Column(db.Date, nullable=True)
    status = db.Column(db.String(30), nullable=False, default="Đang học")
    source = db.Column(db.String(30), nullable=False, default="manual")
    note = db.Column(db.String(250), default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    created_by_user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="SET NULL"), nullable=True)

    __table_args__ = (
        db.UniqueConstraint("student_id", "classroom_id", "start_date", name="uq_student_class_enrollment_start"),
    )


class TeacherClassAssignment(db.Model):
    __tablename__ = "teacher_class_assignment"

    id = db.Column(db.Integer, primary_key=True)
    teacher_id = db.Column(db.Integer, db.ForeignKey("teacher.id", ondelete="RESTRICT"), nullable=False, index=True)
    classroom_id = db.Column(db.Integer, db.ForeignKey("classroom.id", ondelete="RESTRICT"), nullable=False, index=True)
    start_date = db.Column(db.Date, nullable=False)
    end_date = db.Column(db.Date, nullable=True)
    active = db.Column(db.Boolean, nullable=False, default=True)
    note = db.Column(db.String(250), default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    created_by_user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="SET NULL"), nullable=True)

    __table_args__ = (
        db.UniqueConstraint("teacher_id", "classroom_id", "start_date", name="uq_teacher_class_assignment_start"),
    )


class ClassMeeting(db.Model):
    __tablename__ = "class_meeting"

    id = db.Column(db.Integer, primary_key=True)
    classroom_id = db.Column(db.Integer, db.ForeignKey("classroom.id", ondelete="SET NULL"), nullable=True, index=True)
    schedule_id = db.Column(db.Integer, db.ForeignKey("study_schedule.id", ondelete="SET NULL"), nullable=True)
    schedule_session_id = db.Column(db.Integer, db.ForeignKey("schedule_session.id", ondelete="SET NULL"), nullable=True)
    meeting_date = db.Column(db.Date, nullable=False, index=True)
    start_time = db.Column(db.String(5), nullable=False)
    end_time = db.Column(db.String(5), nullable=False)

    class_code_snapshot = db.Column(db.String(40), default="")
    class_name_snapshot = db.Column(db.String(120), nullable=False)
    subject_snapshot = db.Column(db.String(100), default="")
    teacher_id = db.Column(db.Integer, db.ForeignKey("teacher.id", ondelete="SET NULL"), nullable=True)
    teacher_name_snapshot = db.Column(db.String(160), default="")
    campus_snapshot = db.Column(db.String(80), default="")
    room_snapshot = db.Column(db.String(40), default="")
    note = db.Column(db.String(250), default="")

    status = db.Column(db.String(30), nullable=False, default="Đã lên lịch")
    source_type = db.Column(db.String(30), nullable=False, default="auto")
    generation_key = db.Column(db.String(160), nullable=True, unique=True)
    manually_modified = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    __table_args__ = (
        db.Index("ix_class_meeting_date_class", "meeting_date", "classroom_id"),
    )


class ClassMeetingStudent(db.Model):
    __tablename__ = "class_meeting_student"

    id = db.Column(db.Integer, primary_key=True)
    meeting_id = db.Column(db.Integer, db.ForeignKey("class_meeting.id", ondelete="RESTRICT"), nullable=False, index=True)
    student_id = db.Column(db.Integer, db.ForeignKey("student.id", ondelete="SET NULL"), nullable=True, index=True)
    enrollment_id = db.Column(db.Integer, db.ForeignKey("student_class_enrollment.id", ondelete="SET NULL"), nullable=True)

    student_code_snapshot = db.Column(db.String(40), nullable=False)
    student_name_snapshot = db.Column(db.String(160), nullable=False)
    parent_phone_snapshot = db.Column(db.String(30), default="")
    roster_source = db.Column(db.String(30), nullable=False, default="enrollment")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    __table_args__ = (
        db.UniqueConstraint("meeting_id", "student_id", name="uq_meeting_student"),
        db.Index("ix_meeting_student_snapshot_name", "student_name_snapshot"),
    )


class SessionAttendance(db.Model):
    __tablename__ = "session_attendance"

    id = db.Column(db.Integer, primary_key=True)
    meeting_student_id = db.Column(db.Integer, db.ForeignKey("class_meeting_student.id", ondelete="RESTRICT"), nullable=False, unique=True)
    status = db.Column(db.String(30), nullable=False, default="Có mặt")
    note = db.Column(db.String(250), default="")
    recorded_by_user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="SET NULL"), nullable=True)
    recorder_name_snapshot = db.Column(db.String(120), default="")
    recorded_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)


class SessionAttendanceAudit(db.Model):
    __tablename__ = "session_attendance_audit"

    id = db.Column(db.Integer, primary_key=True)
    attendance_id = db.Column(db.Integer, db.ForeignKey("session_attendance.id", ondelete="RESTRICT"), nullable=False, index=True)
    old_status = db.Column(db.String(30), nullable=True)
    new_status = db.Column(db.String(30), nullable=False)
    old_note = db.Column(db.String(250), nullable=True)
    new_note = db.Column(db.String(250), nullable=True)
    changed_by_user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="SET NULL"), nullable=True)
    changed_by_snapshot = db.Column(db.String(120), default="")
    reason = db.Column(db.String(250), default="")
    changed_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)


class SessionZaloNotificationLog(db.Model):
    __tablename__ = "session_zalo_notification_log"

    id = db.Column(db.Integer, primary_key=True)
    attendance_id = db.Column(db.Integer, db.ForeignKey("session_attendance.id", ondelete="RESTRICT"), nullable=False, index=True)
    meeting_student_id = db.Column(db.Integer, db.ForeignKey("class_meeting_student.id", ondelete="RESTRICT"), nullable=False)
    phone_snapshot = db.Column(db.String(30), nullable=False, default="")
    attendance_status_snapshot = db.Column(db.String(30), nullable=False)
    send_status = db.Column(db.String(30), nullable=False, default="Chờ gửi")
    idempotency_key = db.Column(db.String(180), nullable=False, unique=True)
    provider_message_id = db.Column(db.String(120), default="")
    response_text = db.Column(db.Text, default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    sent_at = db.Column(db.DateTime, nullable=True)
    corrected_by_audit_id = db.Column(db.Integer, db.ForeignKey("session_attendance_audit.id", ondelete="SET NULL"), nullable=True)


def generate_class_meetings(start_date=None, days=60):
    """
    Sinh buoi hoc thuc te tu lich dinh ky.
    Mac dinh tao tu ngay bat dau den het ngay thu N.
    Moi lich buoi + ngay chi tao mot lan.
    Khong gui Zalo.
    """
    from datetime import timedelta

    if start_date is None:
        start_date = date.today()

    if not isinstance(start_date, date):
        raise ValueError("start_date phai la datetime.date.")

    try:
        days = int(days)
    except (TypeError, ValueError):
        raise ValueError("days phai la so nguyen.")

    if days < 1 or days > 180:
        raise ValueError("Chi cho phep tao lich tu 1 den 180 ngay.")

    weekday_map = {
        "Thứ 2": 0, "Thứ Hai": 0,
        "Thứ 3": 1, "Thứ Ba": 1,
        "Thứ 4": 2, "Thứ Tư": 2,
        "Thứ 5": 3, "Thứ Năm": 3,
        "Thứ 6": 4, "Thứ Sáu": 4,
        "Thứ 7": 5, "Thứ Bảy": 5,
        "Chủ nhật": 6, "Chủ Nhật": 6,
    }

    created_count = 0
    skipped_count = 0
    end_date = start_date + timedelta(days=days)

    try:
        schedules = StudySchedule.query.order_by(StudySchedule.id).all()

        for schedule in schedules:
            sessions = ScheduleSession.query.filter_by(
                schedule_id=schedule.id
            ).order_by(
                ScheduleSession.weekday_order,
                ScheduleSession.start_time
            ).all()

            for recurring in sessions:
                weekday = weekday_map.get((recurring.weekday or "").strip())

                if weekday is None:
                    skipped_count += 1
                    continue

                classroom = None

                if schedule.classroom_id:
                    classroom = db.session.get(
                        Classroom, schedule.classroom_id
                    )

                if classroom is None:
                    class_name = (schedule.class_name or "").strip()
                    classroom = Classroom.query.filter(
                        db.or_(
                            Classroom.name == class_name,
                            Classroom.code == class_name
                        )
                    ).first()

                if classroom is None:
                    skipped_count += 1
                    continue

                teacher_name = (schedule.teacher_name or "").strip()
                teacher = None

                if teacher_name:
                    teacher = Teacher.query.filter(
                        db.func.lower(Teacher.full_name) ==
                        teacher_name.lower()
                    ).first()

                first_offset = (weekday - start_date.weekday()) % 7
                meeting_date = start_date + timedelta(days=first_offset)

                while meeting_date <= end_date:
                    generation_key = (
                        f"schedule_session:{recurring.id}:{meeting_date.isoformat()}"
                    )

                    existing = ClassMeeting.query.filter_by(
                        generation_key=generation_key
                    ).first()

                    if existing:
                        skipped_count += 1
                        meeting_date += timedelta(days=7)
                        continue

                    campus = (
                        recurring.campus
                        or schedule.campus
                        or classroom.campus
                        or ""
                    )
                    room = (
                        recurring.room
                        or schedule.room
                        or classroom.room
                        or ""
                    )

                    meeting = ClassMeeting(
                        classroom_id=classroom.id,
                        schedule_id=schedule.id,
                        schedule_session_id=recurring.id,
                        meeting_date=meeting_date,
                        start_time=recurring.start_time,
                        end_time=recurring.end_time,
                        class_code_snapshot=classroom.code or "",
                        class_name_snapshot=classroom.name,
                        subject_snapshot=schedule.subject or classroom.subject or "",
                        teacher_id=teacher.id if teacher else None,
                        teacher_name_snapshot=teacher_name,
                        campus_snapshot=campus,
                        room_snapshot=room,
                        note=recurring.note or schedule.note or "",
                        status="Đã lên lịch",
                        source_type="auto",
                        generation_key=generation_key,
                        manually_modified=False,
                    )
                    db.session.add(meeting)
                    db.session.flush()

                    enrollments = StudentClassEnrollment.query.filter(
                        StudentClassEnrollment.classroom_id == classroom.id,
                        StudentClassEnrollment.start_date <= meeting_date,
                        db.or_(
                            StudentClassEnrollment.end_date.is_(None),
                            StudentClassEnrollment.end_date >= meeting_date
                        )
                    ).order_by(
                        StudentClassEnrollment.start_date.desc(),
                        StudentClassEnrollment.id.desc()
                    ).all()

                    selected = {}
                    for enrollment in enrollments:
                        if enrollment.student_id not in selected:
                            selected[enrollment.student_id] = (
                                enrollment, "enrollment"
                            )

                    students = Student.query.order_by(Student.id).all()

                    for student in students:
                        if student.id in selected:
                            continue

                        has_enrollment = StudentClassEnrollment.query.filter_by(
                            student_id=student.id
                        ).first()

                        if has_enrollment:
                            continue

                        if student.classroom_id != classroom.id:
                            continue

                        if student.admission_date and (
                            student.admission_date > meeting_date
                        ):
                            continue

                        if student.leave_date and (
                            student.leave_date < meeting_date
                        ):
                            continue

                        if student.status != "Đang học":
                            continue

                        selected[student.id] = (None, "legacy")

                    for student_id, (enrollment, roster_source) in selected.items():
                        student = db.session.get(Student, student_id)
                        if student is None:
                            continue

                        roster = ClassMeetingStudent(
                            meeting_id=meeting.id,
                            student_id=student.id,
                            enrollment_id=(
                                enrollment.id if enrollment else None
                            ),
                            student_code_snapshot=student.student_code or "",
                            student_name_snapshot=student.full_name or "",
                            parent_phone_snapshot=student.parent_phone or "",
                            roster_source=roster_source,
                        )
                        db.session.add(roster)
                        db.session.flush()

                        db.session.add(SessionAttendance(
                            meeting_student_id=roster.id,
                            status="Có mặt",
                            note="",
                            recorder_name_snapshot="",
                        ))

                    created_count += 1
                    meeting_date += timedelta(days=7)

        db.session.commit()

    except Exception:
        db.session.rollback()
        raise

    return {
        "created": created_count,
        "skipped": skipped_count,
        "start_date": start_date.isoformat(),
        "end_date": end_date.isoformat(),
    }


def record_session_attendance(
    meeting_student_id,
    status,
    note="",
    user=None,
    reason="",
    commit=True
):
    """
    Ghi diem danh theo buoi hoc.
    Moi lan chuyen sang vang khong phep tao mot thong bao rieng.
    Khong gui Zalo tu ham nay.
    """
    allowed_statuses = {
        "Có mặt",
        "Đi trễ",
        "Vắng có phép",
        "Vắng không phép",
    }
    unexcused_status = "Vắng không phép"
    waiting_status = "Chờ gửi"
    cancelled_status = "Đã hủy"

    if status not in allowed_statuses:
        raise ValueError("Trang thai diem danh khong hop le.")

    note = (note or "").strip()[:250]
    reason = (reason or "").strip()[:250]

    try:
        roster = db.session.get(
            ClassMeetingStudent, int(meeting_student_id)
        )
        if roster is None:
            raise ValueError("Khong tim thay hoc sinh trong buoi hoc.")

        attendance = SessionAttendance.query.filter_by(
            meeting_student_id=roster.id
        ).first()

        if attendance is None:
            attendance = SessionAttendance(
                meeting_student_id=roster.id,
                status="Có mặt",
                note="",
            )
            db.session.add(attendance)
            db.session.flush()

        old_status = attendance.status
        old_note = attendance.note or ""
        changed = old_status != status or old_note != note
        audit = None

        if changed:
            actor_name = ""
            actor_id = None

            if user is not None:
                actor_id = getattr(user, "id", None)
                actor_name = (
                    getattr(user, "display_name", None)
                    or getattr(user, "username", None)
                    or ""
                )

            audit = SessionAttendanceAudit(
                attendance_id=attendance.id,
                old_status=old_status,
                new_status=status,
                old_note=old_note,
                new_note=note,
                changed_by_user_id=actor_id,
                changed_by_snapshot=actor_name,
                reason=reason,
            )
            db.session.add(audit)
            db.session.flush()

            attendance.status = status
            attendance.note = note
            attendance.recorded_by_user_id = actor_id
            attendance.recorder_name_snapshot = actor_name
            attendance.updated_at = datetime.utcnow()

        latest_notification = (
            SessionZaloNotificationLog.query
            .filter_by(attendance_id=attendance.id)
            .order_by(SessionZaloNotificationLog.id.desc())
            .first()
        )

        notification = latest_notification
        notification_created = False

        if status == unexcused_status:
            new_absence_episode = (
                changed and old_status != unexcused_status
            )

            if new_absence_episode or latest_notification is None:
                episode_id = (
                    str(audit.id) if audit is not None else "initial"
                )
                idempotency_key = (
                    f"session-attendance:{attendance.id}:"
                    f"unexcused:{episode_id}"
                )

                notification = (
                    SessionZaloNotificationLog.query
                    .filter_by(idempotency_key=idempotency_key)
                    .first()
                )

                if notification is None:
                    notification = SessionZaloNotificationLog(
                        attendance_id=attendance.id,
                        meeting_student_id=roster.id,
                        phone_snapshot=roster.parent_phone_snapshot or "",
                        attendance_status_snapshot=status,
                        send_status=waiting_status,
                        idempotency_key=idempotency_key,
                        response_text=(
                            "Chua gui. Cho phe duyet va xu ly rieng."
                        ),
                    )
                    db.session.add(notification)
                    notification_created = True

        elif (
            latest_notification is not None
            and latest_notification.send_status == waiting_status
        ):
            latest_notification.send_status = cancelled_status
            latest_notification.response_text = (
                "Huy do trang thai diem danh da duoc dieu chinh."
            )
            if audit is not None:
                latest_notification.corrected_by_audit_id = audit.id

            notification = latest_notification

        if commit:
            db.session.commit()

        return {
            "attendance_id": attendance.id,
            "meeting_student_id": roster.id,
            "status": attendance.status,
            "changed": changed,
            "audit_id": audit.id if audit else None,
            "notification_status": (
                notification.send_status if notification else None
            ),
            "notification_created": notification_created,
            "sent_automatically": False,
        }

    except Exception:
        db.session.rollback()
        raise


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        user = current_user()
        if not user or user.role != "admin":
            flash("Chỉ quản trị viên mới được quản lý tài khoản.", "danger")
            return redirect(url_for("dashboard"))
        return view(*args, **kwargs)
    return wrapped


def current_user():
    if session.get("user_id"):
        return db.session.get(User, session["user_id"])
    return None


@app.context_processor
def inject_globals():
    return {"current_user": current_user(), "today": date.today()}


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = User.query.filter_by(username=username, active=True).first()
        if user and user.check_password(password):
            session.clear()
            session["user_id"] = user.id
            session["username"] = user.username
            session["role"] = user.role
            log_activity("LOGIN", "Tài khoản", target=user.username, detail="Đăng nhập hệ thống thành công", user_obj=user)
            flash("Đăng nhập thành công.", "success")
            return redirect(url_for("dashboard"))
        log_activity("LOGIN_FAILED", "Tài khoản", target=username or "(trống)", detail="Đăng nhập thất bại (sai tên đăng nhập, mật khẩu hoặc tài khoản bị khóa)")
        flash("Tên đăng nhập hoặc mật khẩu chưa đúng.", "danger")
    return render_template("login.html")


@app.route("/logout")
def logout():
    actor = current_user()
    if actor or session.get("username"):
        log_activity("LOGOUT", "Tài khoản", target=session.get("username", ""), detail="Đăng xuất khỏi hệ thống", user_obj=actor)
    session.clear()
    flash("Bạn đã đăng xuất.", "info")
    return redirect(url_for("login"))


@app.route("/change-password", methods=["GET", "POST"])
@login_required
def change_password():
    user = db.session.get(User, session.get("user_id"))

    if not user or not user.active:
        session.clear()
        return redirect(url_for("login"))

    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not user.check_password(current_password):
            flash("Mật khẩu hiện tại không chính xác.", "danger")
        elif len(new_password) < 10:
            flash("Mật khẩu mới phải có ít nhất 10 ký tự.", "danger")
        elif new_password != confirm_password:
            flash("Mật khẩu xác nhận không khớp.", "danger")
        elif user.check_password(new_password):
            flash("Mật khẩu mới phải khác mật khẩu hiện tại.", "danger")
        else:
            user.set_password(new_password)
            db.session.commit()
            log_activity("UPDATE", "Tài khoản", target=user.username, detail="Tự đổi mật khẩu cá nhân", user_obj=user)
            flash("Đổi mật khẩu thành công.", "success")
            return redirect(url_for("dashboard"))

    return render_template("change_password.html")


def _normalize_vietnamese_text(raw_value):
    if isinstance(raw_value, bytes):
        text_val = raw_value.decode("utf-8", errors="replace")
    else:
        text_val = "" if raw_value is None else str(raw_value)
    text_val = text_val.replace("\ufffd", "").strip()
    return unicodedata.normalize("NFC", text_val)


@app.route("/users", methods=["GET", "POST"])
@admin_required
def users():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        display_name = _normalize_vietnamese_text(request.form.get("display_name", ""))
        password = request.form.get("password", "")
        role = request.form.get("role", "staff")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,80}", username):
            flash("Tên đăng nhập phải từ 3 ký tự, chỉ gồm chữ, số, dấu chấm, gạch ngang hoặc gạch dưới.", "danger")
        elif not display_name or len(password) < 10 or role not in ("admin", "staff"):
            flash("Vui lòng nhập tên hiển thị và mật khẩu tối thiểu 10 ký tự; chọn vai trò hợp lệ.", "danger")
        elif User.query.filter_by(username=username).first():
            flash("Tên đăng nhập đã tồn tại.", "danger")
        else:
            user = User(username=username, display_name=display_name, role=role, active=True)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            log_activity("CREATE", "Tài khoản", target=f"{username} ({display_name})", detail=f"Tạo tài khoản mới với vai trò {role}")
            flash("Đã tạo tài khoản. Người dùng có thể đăng nhập ngay.", "success")
            return redirect(url_for("users"))
    account_rows = User.query.order_by(User.id.asc()).all()
    return render_template("users.html", accounts=account_rows)


@app.route("/users/<int:user_id>/edit", methods=["POST"])
@admin_required
def edit_user(user_id):
    user = db.session.get(User, user_id)

    if not user:
        flash("Không tìm thấy tài khoản.", "danger")
        return redirect(url_for("users"))

    display_name = _normalize_vietnamese_text(request.form.get("display_name", ""))
    role = request.form.get("role", "")

    if not display_name or role not in ("admin", "staff"):
        flash("Thông tin tài khoản không hợp lệ.", "danger")
    else:
        old_display, old_role = user.display_name, user.role
        user.display_name = display_name
        user.role = role
        db.session.commit()
        log_activity(
            "UPDATE",
            "Tài khoản",
            target=user.username,
            detail=f"Cập nhật tài khoản: tên '{old_display}' -> '{display_name}', vai trò '{old_role}' -> '{role}'",
        )
        flash("Đã cập nhật tài khoản.", "success")

    return redirect(url_for("users"))


@app.route("/users/<int:user_id>/toggle", methods=["POST"])
@admin_required
def toggle_user(user_id):
    user = db.session.get(User, user_id)

    if not user:
        flash("Không tìm thấy tài khoản.", "danger")
    elif user.id == session.get("user_id"):
        flash("Không thể tự khóa tài khoản đang đăng nhập.", "danger")
    else:
        user.active = not user.active
        db.session.commit()
        log_activity(
            "UPDATE",
            "Tài khoản",
            target=user.username,
            detail="Mở khóa tài khoản" if user.active else "Khóa tài khoản",
        )
        flash(
            "Đã mở khóa tài khoản." if user.active else "Đã khóa tài khoản.",
            "success"
        )

    return redirect(url_for("users"))


@app.route("/users/<int:user_id>/reset-password", methods=["POST"])
@admin_required
def reset_user_password(user_id):
    user = db.session.get(User, user_id)

    if not user:
        flash("Không tìm thấy tài khoản.", "danger")
    else:
        new_password = request.form.get("new_password", "")

        if len(new_password) < 10:
            flash("Mật khẩu mới phải có ít nhất 10 ký tự.", "danger")
        else:
            user.set_password(new_password)
            db.session.commit()
            log_activity("UPDATE", "Tài khoản", target=user.username, detail="Quản trị viên cấp lại mật khẩu mới")
            flash("Đã cấp mật khẩu mới cho tài khoản.", "success")

    return redirect(url_for("users"))


@app.route("/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def delete_user(user_id):
    user = db.session.get(User, user_id)

    if not user:
        flash("Không tìm thấy tài khoản.", "danger")
    elif user.id == session.get("user_id"):
        flash("Không thể tự xóa tài khoản đang đăng nhập.", "danger")
    else:
        target_label = f"{user.username} ({user.display_name})"
        db.session.delete(user)
        db.session.commit()
        log_activity("DELETE", "Tài khoản", target=target_label, detail="Xóa tài khoản người dùng")
        flash("Đã xóa tài khoản.", "success")

    return redirect(url_for("users"))


# ============================================================
# SAO LUU & KHOI PHUC DU LIEU DUNG LUONG CAO
# ============================================================

BACKUP_STORAGE_DIR = os.path.join(BASE_DIR, "backups")
os.makedirs(BACKUP_STORAGE_DIR, exist_ok=True)


def _sha256_file(file_path):
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _database_stats():
    return {
        "students": Student.query.count(),
        "classes": Classroom.query.count(),
        "payments": TuitionPayment.query.count(),
        "attendances": Attendance.query.count(),
    }


def _list_saved_backups():
    items = []
    if not os.path.isdir(BACKUP_STORAGE_DIR):
        return items
    for fname in sorted(os.listdir(BACKUP_STORAGE_DIR), reverse=True):
        if not fname.endswith((".db.gz", ".dump", ".db")):
            continue
        fpath = os.path.join(BACKUP_STORAGE_DIR, fname)
        if not os.path.isfile(fpath):
            continue
        meta_path = fpath + ".json"
        meta = {}
        if os.path.isfile(meta_path):
            try:
                with open(meta_path, "r", encoding="utf-8") as mf:
                    meta = json.load(mf)
            except Exception:
                meta = {}
        stat = os.stat(fpath)
        items.append({
            "filename": fname,
            "size_bytes": stat.st_size,
            "size_mb": round(stat.st_size / (1024 * 1024), 2),
            "created_at": meta.get("created_at") or datetime.fromtimestamp(stat.st_mtime).strftime("%d/%m/%Y %H:%M:%S"),
            "created_by": meta.get("created_by", "system"),
            "sha256": meta.get("sha256", ""),
            "engine": meta.get("engine", "SQLite" if fname.endswith((".db.gz", ".db")) else "PostgreSQL"),
            "stats": meta.get("stats", {}),
        })
    return items


def _create_sqlite_compressed_backup(output_gz_path, prefix="sqlite_snap_"):
    """Sao lưu nhất quán SQLite (hỗ trợ cả WAL) sang file tạm rồi nén luồng .db.gz."""
    raw_fd, raw_db_path = tempfile.mkstemp(prefix=prefix, suffix=".db")
    os.close(raw_fd)
    try:
        db.session.commit()
        src = sqlite3.connect(TEST_DATABASE_PATH)
        dst = sqlite3.connect(raw_db_path)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()

        chk = sqlite3.connect(raw_db_path)
        try:
            res = chk.execute("PRAGMA integrity_check").fetchone()
            if not res or str(res[0]).lower() != "ok":
                raise RuntimeError("Cơ sở dữ liệu SQLite không vượt qua kiểm tra toàn vẹn.")
        finally:
            chk.close()

        with open(raw_db_path, "rb") as f_in, gzip.open(output_gz_path, "wb", compresslevel=6) as f_out:
            shutil.copyfileobj(f_in, f_out, length=1024 * 1024)
    finally:
        if os.path.isfile(raw_db_path):
            try:
                os.remove(raw_db_path)
            except OSError:
                pass


def _extract_and_verify_sqlite_backup(uploaded_path, is_gzipped=True):
    """Giải nén (nếu là .db.gz) và kiểm tra tính toàn vẹn SQLite trước khi dùng."""
    raw_fd, raw_db_path = tempfile.mkstemp(prefix="sqlite_verify_", suffix=".db")
    os.close(raw_fd)
    try:
        if is_gzipped:
            with gzip.open(uploaded_path, "rb") as f_in, open(raw_db_path, "wb") as f_out:
                shutil.copyfileobj(f_in, f_out, length=1024 * 1024)
        else:
            shutil.copyfile(uploaded_path, raw_db_path)

        with open(raw_db_path, "rb") as fh:
            header = fh.read(16)
        if header != b"SQLite format 3\x00":
            raise ValueError("Tệp không đúng định dạng cơ sở dữ liệu SQLite.")

        conn = sqlite3.connect(raw_db_path)
        try:
            res = conn.execute("PRAGMA integrity_check").fetchone()
            if not res or str(res[0]).lower() != "ok":
                raise ValueError("Tệp sao lưu SQLite bị lỗi cấu trúc (integrity_check thất bại).")
            tables = {
                row[0]
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            required_tables = {"user", "student", "classroom", "tuition_payment", "attendance"}
            if not required_tables.issubset(tables):
                raise ValueError("Tệp sao lưu thiếu các bảng dữ liệu cốt lõi của hệ thống.")
            stats = {
                "students": conn.execute("SELECT COUNT(*) FROM student").fetchone()[0],
                "classes": conn.execute("SELECT COUNT(*) FROM classroom").fetchone()[0],
                "payments": conn.execute("SELECT COUNT(*) FROM tuition_payment").fetchone()[0],
                "attendances": conn.execute("SELECT COUNT(*) FROM attendance").fetchone()[0],
            }
        finally:
            conn.close()

        return raw_db_path, stats
    except Exception:
        if os.path.isfile(raw_db_path):
            try:
                os.remove(raw_db_path)
            except OSError:
                pass
        raise


def _resolve_saved_backup_path(filename):
    safe_name = os.path.basename(filename or "")
    if not safe_name or safe_name != filename:
        return None
    if not safe_name.endswith((".db.gz", ".dump", ".db")):
        return None
    full_path = os.path.abspath(os.path.join(BACKUP_STORAGE_DIR, safe_name))
    if os.path.dirname(full_path) != os.path.abspath(BACKUP_STORAGE_DIR):
        return None
    return full_path


@app.route("/backups", methods=["GET", "POST"])
@admin_required
def backups():
    if request.method == "GET":
        session["backup_csrf_token"] = secrets.token_urlsafe(32)
        session["backup_diagnostics_csrf_token"] = secrets.token_urlsafe(32)
        session["backup_validate_csrf_token"] = secrets.token_urlsafe(32)
        session["backup_restore_csrf_token"] = secrets.token_urlsafe(32)
        session["backup_manage_csrf_token"] = secrets.token_urlsafe(32)

        database_uri = app.config.get("SQLALCHEMY_DATABASE_URI", "")
        try:
            db_url = make_url(database_uri)
            engine_label = "PostgreSQL" if db_url.drivername.startswith("postgresql") else "SQLite"
        except Exception:
            engine_label = "SQLite"

        db_size_bytes = os.path.getsize(TEST_DATABASE_PATH) if os.path.isfile(TEST_DATABASE_PATH) else 0
        return render_template(
            "backups.html",
            csrf_token=session["backup_csrf_token"],
            diagnostics_csrf_token=session["backup_diagnostics_csrf_token"],
            validate_csrf_token=session["backup_validate_csrf_token"],
            restore_csrf_token=session["backup_restore_csrf_token"],
            manage_csrf_token=session["backup_manage_csrf_token"],
            engine_label=engine_label,
            db_size_mb=round(db_size_bytes / (1024 * 1024), 2),
            max_backup_mb=MAX_BACKUP_MB,
            db_stats=_database_stats(),
            saved_backups=_list_saved_backups(),
        )

    submitted_token = request.form.get("csrf_token", "")
    session_token = session.get("backup_csrf_token", "")

    if (
        not submitted_token
        or not session_token
        or not secrets.compare_digest(submitted_token, session_token)
    ):
        flash("Yêu cầu không hợp lệ hoặc đã hết hạn. Vui lòng tải lại trang.", "danger")
        return redirect(url_for("backups"))

    session.pop("backup_csrf_token", None)

    database_uri = app.config.get("SQLALCHEMY_DATABASE_URI", "")

    try:
        db_url = make_url(database_uri)
    except Exception:
        flash("Không thể đọc cấu hình cơ sở dữ liệu để sao lưu.", "danger")
        return redirect(url_for("backups"))

    # Nhánh 1: Cơ sở dữ liệu SQLite cục bộ -> nén luồng .db.gz + lưu kho backups/
    if not db_url.drivername.startswith("postgresql"):
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        file_name = f"TrungTamSo1_Backup_{timestamp}.db.gz"
        saved_path = os.path.join(BACKUP_STORAGE_DIR, file_name)
        try:
            _create_sqlite_compressed_backup(saved_path)
            file_size = os.path.getsize(saved_path)
            sha256_hex = _sha256_file(saved_path)
            actor = current_user()
            meta = {
                "filename": file_name,
                "engine": "SQLite",
                "created_at": datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
                "created_by": actor.username if actor else session.get("username", "admin"),
                "size_bytes": file_size,
                "sha256": sha256_hex,
                "stats": _database_stats(),
            }
            with open(saved_path + ".json", "w", encoding="utf-8") as mf:
                json.dump(meta, mf, ensure_ascii=False, indent=2)

            log_activity(
                "BACKUP",
                "Sao lưu",
                target=file_name,
                detail=f"Sao lưu SQLite nén ({file_size} bytes, SHA-256: {sha256_hex[:12]}...)",
            )
            return send_file(
                saved_path,
                as_attachment=True,
                download_name=file_name,
                mimetype="application/gzip",
                conditional=True,
            )
        except Exception:
            app.logger.exception("Lỗi khi tạo bản sao lưu SQLite nén.")
            if os.path.isfile(saved_path):
                try:
                    os.remove(saved_path)
                except OSError:
                    pass
            flash("Không thể tạo bản sao lưu SQLite. Dữ liệu gốc không bị thay đổi.", "danger")
            return redirect(url_for("backups"))

    # Nhánh 2: Cơ sở dữ liệu PostgreSQL -> pg_dump nén mức cao nhất
    pg_dump = shutil.which("pg_dump")
    pg_restore = shutil.which("pg_restore")

    if not pg_dump or not pg_restore:
        flash("Máy chủ chưa có đầy đủ công cụ pg_dump và pg_restore.", "danger")
        return redirect(url_for("backups"))

    if not all([db_url.host, db_url.username, db_url.database]):
        flash("Thông tin kết nối PostgreSQL chưa đầy đủ.", "danger")
        return redirect(url_for("backups"))

    dump_path = None

    try:
        file_descriptor, dump_path = tempfile.mkstemp(
            prefix="trungtam_backup_",
            suffix=".dump"
        )
        os.close(file_descriptor)

        backup_env = os.environ.copy()
        backup_env["PGPASSWORD"] = db_url.password or ""
        backup_env["PGCONNECT_TIMEOUT"] = "15"

        sslmode = db_url.query.get("sslmode")
        if sslmode:
            backup_env["PGSSLMODE"] = str(sslmode)

        channel_binding = db_url.query.get("channel_binding")
        if channel_binding:
            backup_env["PGCHANNELBINDING"] = str(channel_binding)

        pg_dump_args = [
            pg_dump,
            "--no-password",
            "--format=custom",
            "--compress=9",
            "--no-owner",
            "--no-acl",
            "--host", db_url.host,
            "--username", db_url.username,
            "--dbname", db_url.database,
            "--file", dump_path,
        ]

        if db_url.port:
            pg_dump_args.extend(["--port", str(db_url.port)])

        dump_result = subprocess.run(
            pg_dump_args,
            env=backup_env,
            capture_output=True,
            text=True,
            timeout=900,
            check=False
        )

        if dump_result.returncode != 0:
            raise RuntimeError("pg_dump không hoàn thành thành công.")

        if not os.path.isfile(dump_path) or os.path.getsize(dump_path) <= 0:
            raise RuntimeError("File sao lưu không hợp lệ hoặc bị rỗng.")

        verify_result = subprocess.run(
            [pg_restore, "--list", dump_path],
            capture_output=True,
            text=True,
            timeout=180,
            check=False
        )

        if verify_result.returncode != 0 or not verify_result.stdout.strip():
            raise RuntimeError("Không thể xác minh cấu trúc file sao lưu.")

        file_name = "TrungTamHocTap_Backup_" + datetime.now().strftime(
            "%Y%m%d_%H%M%S"
        ) + ".dump"
        saved_path = os.path.join(BACKUP_STORAGE_DIR, file_name)
        shutil.move(dump_path, saved_path)
        dump_path = None

        file_size = os.path.getsize(saved_path)
        sha256_hex = _sha256_file(saved_path)
        actor = current_user()
        meta = {
            "filename": file_name,
            "engine": "PostgreSQL",
            "created_at": datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
            "created_by": actor.username if actor else session.get("username", "admin"),
            "size_bytes": file_size,
            "sha256": sha256_hex,
            "stats": _database_stats(),
        }
        with open(saved_path + ".json", "w", encoding="utf-8") as mf:
            json.dump(meta, mf, ensure_ascii=False, indent=2)

        log_activity("BACKUP", "Sao lưu", target=file_name, detail=f"Tạo bản sao lưu PostgreSQL ({file_size} bytes, SHA-256: {sha256_hex[:12]}...)")
        return send_file(
            saved_path,
            as_attachment=True,
            download_name=file_name,
            mimetype="application/octet-stream",
            conditional=True,
        )

    except subprocess.TimeoutExpired:
        flash("Quá thời gian chờ tạo bản sao lưu. Vui lòng thử lại.", "danger")
    except Exception:
        app.logger.exception("Lỗi khi tạo bản sao lưu PostgreSQL.")
        flash(
            "Không thể tạo bản sao lưu. Dữ liệu gốc không bị thay đổi.",
            "danger"
        )

    if dump_path and os.path.isfile(dump_path):
        try:
            os.remove(dump_path)
        except OSError:
            app.logger.warning("Không thể xóa file sao lưu tạm sau lỗi.")

    return redirect(url_for("backups"))


@app.route("/backups/download/<path:filename>")
@admin_required
def backup_download(filename):
    fpath = _resolve_saved_backup_path(filename)
    if not fpath or not os.path.isfile(fpath):
        flash("Không tìm thấy tệp sao lưu yêu cầu.", "danger")
        return redirect(url_for("backups"))
    mimetype = "application/gzip" if fpath.endswith(".gz") else "application/octet-stream"
    log_activity("EXPORT", "Sao lưu", target=os.path.basename(fpath), detail="Tải xuống bản sao lưu từ kho lưu trữ")
    return send_file(fpath, as_attachment=True, download_name=os.path.basename(fpath), mimetype=mimetype, conditional=True)


@app.route("/backups/delete/<path:filename>", methods=["POST"])
@admin_required
def backup_delete(filename):
    submitted_token = request.form.get("csrf_token", "")
    session_token = session.get("backup_manage_csrf_token", "")
    if (
        not submitted_token
        or not session_token
        or not secrets.compare_digest(submitted_token, session_token)
    ):
        flash("Yêu cầu không hợp lệ hoặc đã hết hạn. Vui lòng tải lại trang.", "danger")
        return redirect(url_for("backups"))

    fpath = _resolve_saved_backup_path(filename)
    if not fpath or not os.path.isfile(fpath):
        flash("Không tìm thấy tệp sao lưu cần xóa.", "danger")
        return redirect(url_for("backups"))

    try:
        os.remove(fpath)
        if os.path.isfile(fpath + ".json"):
            os.remove(fpath + ".json")
        log_activity("DELETE", "Sao lưu", target=os.path.basename(fpath), detail="Xóa bản sao lưu khỏi kho lưu trữ")
        flash(f"Đã xóa bản sao lưu {os.path.basename(fpath)}.", "success")
    except OSError:
        flash("Không thể xóa tệp sao lưu.", "danger")
    return redirect(url_for("backups"))


@app.route("/backups/diagnostics", methods=["POST"])
@admin_required
def backup_diagnostics():
    submitted_token = request.form.get("csrf_token", "")
    session_token = session.get("backup_diagnostics_csrf_token", "")

    if (
        not submitted_token
        or not session_token
        or not secrets.compare_digest(submitted_token, session_token)
    ):
        flash("Yêu cầu kiểm tra không hợp lệ. Vui lòng tải lại trang.", "danger")
        return redirect(url_for("backups"))

    session.pop("backup_diagnostics_csrf_token", None)

    results = []
    all_ok = True

    sqlite_ok = os.path.isfile(TEST_DATABASE_PATH)
    if sqlite_ok:
        try:
            chk = sqlite3.connect(TEST_DATABASE_PATH)
            try:
                res = chk.execute("PRAGMA integrity_check").fetchone()
                if res and str(res[0]).lower() == "ok":
                    results.append(f"SQLite ({sqlite3.sqlite_version}): OK | {TEST_DATABASE_PATH}")
                else:
                    results.append("SQLite: LỖI integrity_check.")
                    all_ok = False
            finally:
                chk.close()
        except Exception:
            results.append("SQLite: LỖI KẾT NỐI.")
            all_ok = False
    else:
        results.append("SQLite: Không sử dụng hoặc chưa tạo tệp.")

    for tool in ("pg_dump", "pg_restore"):
        tool_path = shutil.which(tool)

        if not tool_path:
            results.append(f"{tool}: Chưa cài đặt (không ảnh hưởng nếu dùng SQLite).")
            continue

        try:
            result = subprocess.run(
                [tool_path, "--version"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False
            )

            version = (result.stdout or result.stderr).strip()

            if result.returncode == 0 and version:
                results.append(f"{tool}: OK | {tool_path} | {version}")
            else:
                results.append(f"{tool}: TÌM THẤY nhưng không lấy được phiên bản.")
                all_ok = False

        except subprocess.TimeoutExpired:
            results.append(f"{tool}: QUÁ THỜI GIAN KIỂM TRA.")
            all_ok = False
        except Exception:
            app.logger.exception("Lỗi kiểm tra công cụ %s.", tool)
            results.append(f"{tool}: LỖI KHI KIỂM TRA.")
            all_ok = False

    message = "KẾT QUẢ KIỂM TRA: " + " || ".join(results)

    if all_ok:
        flash(message, "success")
    else:
        flash(message, "warning")

    return redirect(url_for("backups"))


@app.route("/backups/validate", methods=["POST"])
@admin_required
def backup_validate():
    submitted_token = request.form.get("csrf_token", "")
    session_token = session.get("backup_validate_csrf_token", "")

    if (
        not submitted_token
        or not session_token
        or not secrets.compare_digest(submitted_token, session_token)
    ):
        flash("Yêu cầu kiểm tra không hợp lệ. Vui lòng tải lại trang.", "danger")
        return redirect(url_for("backups"))

    session.pop("backup_validate_csrf_token", None)

    uploaded_file = request.files.get("backup_file")

    if not uploaded_file or not uploaded_file.filename:
        flash("Vui lòng chọn tệp sao lưu (.db.gz, .db hoặc .dump).", "warning")
        return redirect(url_for("backups"))

    lower_name = uploaded_file.filename.lower()
    if not lower_name.endswith((".dump", ".db.gz", ".db")):
        flash("Chỉ chấp nhận tệp có phần mở rộng .db.gz, .db hoặc .dump.", "danger")
        return redirect(url_for("backups"))

    temp_path = None
    extracted_path = None

    try:
        suffix = ".db.gz" if lower_name.endswith(".db.gz") else (".db" if lower_name.endswith(".db") else ".dump")
        fd, temp_path = tempfile.mkstemp(
            prefix="backup_validate_",
            suffix=suffix
        )
        os.close(fd)

        uploaded_file.save(temp_path)
        file_size = os.path.getsize(temp_path)

        if file_size <= 0:
            flash("Tệp sao lưu đang trống.", "danger")
            return redirect(url_for("backups"))

        if file_size > MAX_BACKUP_MB * 1024 * 1024:
            flash(f"Tệp vượt quá giới hạn {MAX_BACKUP_MB} MB.", "danger")
            return redirect(url_for("backups"))

        if suffix in (".db.gz", ".db"):
            extracted_path, stats = _extract_and_verify_sqlite_backup(
                temp_path, is_gzipped=(suffix == ".db.gz")
            )
            sha256_hex = _sha256_file(temp_path)
            flash(
                f"Tệp sao lưu SQLite hợp lệ ({file_size / (1024 * 1024):.2f} MB, SHA-256: {sha256_hex[:12]}...). "
                f"Dữ liệu bên trong: {stats['students']} học sinh, {stats['classes']} lớp, "
                f"{stats['payments']} bản ghi học phí, {stats['attendances']} lượt điểm danh. "
                "Chưa thực hiện khôi phục dữ liệu.",
                "success"
            )
            return redirect(url_for("backups"))

        pg_restore_path = shutil.which("pg_restore")

        if not pg_restore_path and os.name == "nt":
            candidate = r"C:\Program Files\PostgreSQL\18\bin\pg_restore.exe"
            if os.path.isfile(candidate):
                pg_restore_path = candidate

        if not pg_restore_path:
            flash("Không tìm thấy công cụ pg_restore.", "danger")
            return redirect(url_for("backups"))

        result = subprocess.run(
            [pg_restore_path, "--list", temp_path],
            capture_output=True,
            text=True,
            timeout=180,
            check=False
        )

        if result.returncode == 0 and result.stdout.strip():
            flash(
                f"Tệp sao lưu PostgreSQL hợp lệ về cấu trúc "
                f"({file_size / (1024 * 1024):.2f} MB). "
                "Chưa thực hiện khôi phục dữ liệu.",
                "success"
            )
        else:
            flash(
                "Không đọc được danh mục archive. "
                "Tệp có thể không hợp lệ hoặc đã bị hỏng.",
                "danger"
            )

    except subprocess.TimeoutExpired:
        flash("Kiểm tra tệp quá thời gian cho phép.", "warning")
    except (OSError, ValueError, gzip.BadGzipFile, sqlite3.DatabaseError) as exc:
        app.logger.exception("Lỗi khi kiểm tra tệp sao lưu.")
        flash(f"Tệp sao lưu không hợp lệ: {exc}", "danger")
    finally:
        for p in (temp_path, extracted_path):
            if p and os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    app.logger.warning("Không thể xóa tệp tạm kiểm tra sao lưu.")

    return redirect(url_for("backups"))


@app.route("/backups/restore", methods=["POST"])
@admin_required
def backup_restore():
    """Khôi phục an toàn cơ sở dữ liệu SQLite từ tệp .db.gz hoặc .db (luôn tạo bản dự phòng trước)."""
    submitted_token = request.form.get("csrf_token", "")
    session_token = session.get("backup_restore_csrf_token", "")

    if (
        not submitted_token
        or not session_token
        or not secrets.compare_digest(submitted_token, session_token)
    ):
        flash("Yêu cầu khôi phục không hợp lệ hoặc đã hết hạn. Vui lòng tải lại trang.", "danger")
        return redirect(url_for("backups"))

    session.pop("backup_restore_csrf_token", None)

    if request.form.get("confirm_text", "").strip() != "KHOI PHUC DU LIEU":
        flash("Xác nhận không hợp lệ. Vui lòng nhập chính xác KHOI PHUC DU LIEU.", "danger")
        return redirect(url_for("backups"))

    database_uri = app.config.get("SQLALCHEMY_DATABASE_URI", "")
    try:
        db_url = make_url(database_uri)
    except Exception:
        flash("Không thể đọc cấu hình cơ sở dữ liệu.", "danger")
        return redirect(url_for("backups"))

    if db_url.drivername.startswith("postgresql"):
        flash("Khôi phục trực tiếp qua web hiện áp dụng cho SQLite; với PostgreSQL hãy dùng pg_restore trên máy chủ.", "warning")
        return redirect(url_for("backups"))

    uploaded_file = request.files.get("backup_file")
    if not uploaded_file or not uploaded_file.filename:
        flash("Vui lòng chọn tệp sao lưu (.db.gz hoặc .db) để khôi phục.", "warning")
        return redirect(url_for("backups"))

    lower_name = uploaded_file.filename.lower()
    if not lower_name.endswith((".db.gz", ".db")):
        flash("Chỉ chấp nhận tệp .db.gz hoặc .db cho cơ sở dữ liệu SQLite.", "danger")
        return redirect(url_for("backups"))

    temp_upload = None
    verified_db = None

    try:
        suffix = ".db.gz" if lower_name.endswith(".db.gz") else ".db"
        fd, temp_upload = tempfile.mkstemp(prefix="restore_upload_", suffix=suffix)
        os.close(fd)
        uploaded_file.save(temp_upload)

        verified_db, stats = _extract_and_verify_sqlite_backup(
            temp_upload, is_gzipped=(suffix == ".db.gz")
        )

        # Tạo bản chụp dự phòng bắt buộc trước khi ghi đè dữ liệu hiện tại
        pre_name = f"pre_restore_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db.gz"
        pre_path = os.path.join(BACKUP_STORAGE_DIR, pre_name)
        _create_sqlite_compressed_backup(pre_path, prefix="pre_restore_snap_")

        # Đóng toàn bộ kết nối SQLAlchemy hiện hành trước khi khôi phục
        db.session.remove()
        db.engine.dispose()

        src_conn = sqlite3.connect(verified_db)
        dst_conn = sqlite3.connect(TEST_DATABASE_PATH)
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()

        log_activity(
            "RESTORE",
            "Sao lưu",
            target=secure_filename(uploaded_file.filename),
            detail=f"Khôi phục CSDL thành công ({stats['students']} HS, {stats['classes']} lớp; dự phòng tại {pre_name})",
        )
        flash(
            f"Đã khôi phục dữ liệu thành công ({stats['students']} học sinh, {stats['classes']} lớp, "
            f"{stats['payments']} bản ghi học phí). Bản dự phòng trước khi khôi phục được lưu tại: backups/{pre_name}",
            "success",
        )
    except (OSError, ValueError, gzip.BadGzipFile, sqlite3.DatabaseError) as exc:
        app.logger.exception("Lỗi khi khôi phục cơ sở dữ liệu SQLite.")
        flash(f"Không thể khôi phục dữ liệu (dữ liệu hiện tại được giữ nguyên): {exc}", "danger")
    finally:
        for p in (temp_upload, verified_db):
            if p and os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass

    return redirect(url_for("backups"))


def _is_deferred_admission(student, month_start):
    admission = student.admission_date
    return bool(
        admission
        and admission.year == month_start.year
        and admission.month == month_start.month
        and admission.day >= 26
    )


def _is_student_counted_in_month(student, payment, month_start):
    """Quyết định học sinh có nằm trong sĩ số tính học phí của tháng hay không.
    Ưu tiên dữ liệu học phí của tháng (payment); chỉ dùng default_tuition khi chưa có bản ghi tháng đó.
    """
    if student.status != "Đang học":
        return False

    next_month = date(
        month_start.year + (month_start.month == 12),
        1 if month_start.month == 12 else month_start.month + 1,
        1,
    )
    if student.admission_date and student.admission_date >= next_month:
        return False

    if payment is not None:
        amt = max(int(payment.amount or 0), 0)
        paid = max(int(payment.paid_amount or 0), 0)
        return (amt > 0) or (paid > 0)

    default_fee = int(student.classroom.default_tuition or 0) if student.classroom else 0
    return default_fee > 0


def _student_month_due(student, payment, month_start):
    """Mức phải thu chuẩn của 1 học sinh trong tháng:
    - Vào học từ ngày 26 trở đi trong tháng -> 0đ.
    - Đã có bản ghi TuitionPayment -> lấy đúng payment.amount (kể cả khi sửa tay 700.000 -> 500.000 hoặc 0).
    - Chưa có bản ghi TuitionPayment -> lấy học phí mặc định của lớp (default_tuition).
    """
    if _is_deferred_admission(student, month_start):
        return 0
    if payment is not None:
        return max(int(payment.amount or 0), 0)
    if student.classroom:
        return max(int(student.classroom.default_tuition or 0), 0)
    return 0


@app.route("/")
@login_required
def dashboard():
    """Tổng quan và biểu đồ biến động học sinh theo ngày, tuần, tháng."""
    today = date.today()
    current_month = today.strftime("%Y-%m")
    month_start = today.replace(day=1)
    next_month = date(today.year + (today.month == 12),
                      1 if today.month == 12 else today.month + 1, 1)

    active_records = Student.query.filter_by(status="Đang học").all()
    month_payments = TuitionPayment.query.filter_by(
        tuition_month=current_month
    ).all()
    payment_by_student = {
        payment.student_id: payment
        for payment in month_payments
    }

    eligible_students = [
        student
        for student in active_records
        if _is_student_counted_in_month(
            student, payment_by_student.get(student.id), month_start
        )
    ]

    stopped_students = Student.query.filter_by(status="Đã nghỉ").count()
    active_classes = Classroom.query.filter_by(status="Đang hoạt động").count()
    teacher_count = Teacher.query.filter_by(status="Đang dạy").count()

    due_total = 0
    paid_count = partial_count = unpaid_count = 0
    paid_total = 0

    for student in eligible_students:
        payment = payment_by_student.get(student.id)
        amount = _student_month_due(student, payment, month_start)
        paid = max(int(payment.paid_amount or 0), 0) if payment else 0
        due_total += amount
        paid_total += paid

        if amount > 0 and paid >= amount:
            paid_count += 1
        elif 0 < paid < amount:
            partial_count += 1
        elif amount > 0:
            unpaid_count += 1

    # HỌC SINH MỚI: TÍNH THEO NGÀY VÀO HỌC.
    new_students_month = Student.query.filter(
        Student.admission_date >= month_start,
        Student.admission_date < next_month
    ).count()

    # HỌC SINH NGHỈ: TÍNH THEO NGÀY NGHỈ VÀ TRẠNG THÁI.
    stopped_month = Student.query.filter(
        Student.status == "Đã nghỉ",
        Student.leave_date >= month_start,
        Student.leave_date < next_month
    ).count()

    old_debt_paid = db.session.query(
        db.func.count(db.distinct(TuitionPayment.student_id))
    ).filter(
        TuitionPayment.tuition_month < current_month,
        TuitionPayment.payment_date >= month_start,
        TuitionPayment.payment_date < next_month,
        TuitionPayment.paid_amount > 0
    ).scalar() or 0

    recent_students = Student.query.order_by(
        Student.created_at.desc()
    ).limit(6).all()

    grade_counts = {}
    subject_counts = {}

    for student in eligible_students:
        grade = student.grade or "Chưa phân khối"
        grade_counts[grade] = grade_counts.get(grade, 0) + 1

        subject = student.classroom.subject if student.classroom else "Chưa xếp lớp"
        subject_counts[subject] = subject_counts.get(subject, 0) + 1

    grades = sorted(grade_counts.items(), key=lambda x: str(x[0]))
    subjects = sorted(subject_counts.items(), key=lambda x: (-x[1], str(x[0])))

    # BIỂU ĐỒ BIẾN ĐỘNG SĨ SỐ.
    trend_period = request.args.get("trend_period", "day").lower()
    if trend_period not in ("day", "week", "month"):
        trend_period = "day"

    buckets = []

    if trend_period == "day":
        for day_num in range(1, (next_month - month_start).days + 1):
            bucket_date = date(today.year, today.month, day_num)
            buckets.append({
                "key": bucket_date,
                "label": bucket_date.strftime("%d/%m"),
                "new": 0,
                "stopped": 0
            })

        range_start = month_start
        range_end = next_month

    elif trend_period == "week":
        current_week_start = date.fromordinal(
            today.toordinal() - today.weekday()
        )
        range_start = date.fromordinal(
            current_week_start.toordinal() - 11 * 7
        )
        range_end = date.fromordinal(
            current_week_start.toordinal() + 7
        )

        for index in range(12):
            week_start = date.fromordinal(
                range_start.toordinal() + index * 7
            )
            week_end = date.fromordinal(
                week_start.toordinal() + 6
            )
            buckets.append({
                "key": week_start,
                "label": week_start.strftime("%d/%m") + "–" + week_end.strftime("%d/%m"),
                "new": 0,
                "stopped": 0
            })

    else:
        range_start = date(today.year, 1, 1)
        range_end = date(today.year + 1, 1, 1)

        for month_num in range(1, 13):
            buckets.append({
                "key": month_num,
                "label": f"T{month_num:02d}",
                "new": 0,
                "stopped": 0
            })

    new_records = Student.query.filter(
        Student.admission_date >= range_start,
        Student.admission_date < range_end
    ).all()

    stopped_records = Student.query.filter(
        Student.status == "Đã nghỉ",
        Student.leave_date >= range_start,
        Student.leave_date < range_end
    ).all()

    for student in new_records:
        event_date = student.admission_date

        if trend_period == "day":
            key = event_date
        elif trend_period == "week":
            key = date.fromordinal(
                event_date.toordinal() - event_date.weekday()
            )
        else:
            key = event_date.month

        for bucket in buckets:
            if bucket["key"] == key:
                bucket["new"] += 1
                break

    for student in stopped_records:
        event_date = student.leave_date

        if trend_period == "day":
            key = event_date
        elif trend_period == "week":
            key = date.fromordinal(
                event_date.toordinal() - event_date.weekday()
            )
        else:
            key = event_date.month

        for bucket in buckets:
            if bucket["key"] == key:
                bucket["stopped"] += 1
                break

    trend = [
        {
            "label": bucket["label"],
            "new": bucket["new"],
            "stopped": bucket["stopped"]
        }
        for bucket in buckets
    ]

    max_trend = max(
        [max(item["new"], item["stopped"]) for item in trend] or [0]
    ) or 1

    trend_title = {
        "day": "Biến động theo ngày trong tháng",
        "week": "Biến động theo 12 tuần gần nhất",
        "month": f"Biến động theo tháng năm {today.year}"
    }[trend_period]

    return render_template(
        "dashboard.html",
        active_students=len(eligible_students),
        stopped_students=stopped_students,
        paid_count=paid_count,
        paid_total=paid_total,
        due_total=due_total,
        current_month=current_month,
        recent_students=recent_students,
        active_classes=active_classes,
        teacher_count=teacher_count,
        unpaid_count=unpaid_count,
        partial_count=partial_count,
        new_students_month=new_students_month,
        stopped_month=stopped_month,
        old_debt_paid=old_debt_paid,
        grades=grades,
        subjects=subjects,
        trend=trend,
        max_trend=max_trend,
        trend_period=trend_period,
        trend_title=trend_title
    )


def next_student_code():
    """Sinh mã HS tăng dần, không phụ thuộc thứ tự bản ghi mới nhất."""
    codes = [row[0] for row in db.session.query(Student.student_code).all()]
    numbers = []
    for value in codes:
        digits = "".join(ch for ch in (value or "") if ch.isdigit())
        if digits:
            numbers.append(int(digits))
    return f"HS{max(numbers or [0]) + 1:04d}"


@app.route("/students/<int:student_id>/delete", methods=["POST"])
@login_required
def delete_student(student_id):
    student = db.session.get(Student, student_id)
    if not student:
        flash("Không tìm thấy học sinh cần xóa.", "danger")
        return redirect(url_for("students"))
    if student.payments or student.attendance_records:
        flash("Học sinh đã có dữ liệu học phí hoặc điểm danh. Hãy chuyển trạng thái Đã nghỉ thay vì xóa.", "danger")
        return redirect(url_for("students"))
    code, name = student.student_code, student.full_name
    db.session.delete(student)
    db.session.commit()
    log_activity("DELETE", "Học sinh", target=f"{code} - {name}", detail="Xóa hồ sơ học sinh")
    flash(f"Đã xóa hồ sơ {name}.", "success")
    return redirect(url_for("students"))


@app.route("/students/delete-all", methods=["POST"])
@login_required
def delete_all_students():
    """Xóa toàn bộ hồ sơ học sinh cùng học phí/điểm danh; luôn sao lưu trước."""
    user = current_user()
    if not user or user.role != "admin":
        flash("Chỉ quản trị viên mới được thực hiện thao tác xóa dữ liệu hàng loạt.", "danger")
        return redirect(url_for("students"))

    if request.form.get("confirm_text", "").strip() != "XOA TOAN BO":
        flash("Xác nhận không hợp lệ. Hãy nhập chính xác XOA TOAN BO.", "danger")
        return redirect(url_for("students"))

    database_path = TEST_DATABASE_PATH
    backup_dir = os.path.join(BASE_DIR, "backups")
    os.makedirs(backup_dir, exist_ok=True)
    backup_path = os.path.join(backup_dir, f"center_before_clear_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db")

    try:
        source = sqlite3.connect(database_path)
        destination = sqlite3.connect(backup_path)
        try:
            source.backup(destination)
        finally:
            destination.close()
            source.close()

        student_count = Student.query.count()
        payment_count = TuitionPayment.query.count()
        attendance_count = Attendance.query.count()
        notification_count = ZaloNotificationLog.query.filter(
            ZaloNotificationLog.attendance_id.in_(db.session.query(Attendance.id))
        ).count()

        ZaloNotificationLog.query.filter(
            ZaloNotificationLog.attendance_id.in_(db.session.query(Attendance.id))
        ).delete(synchronize_session=False)
        Attendance.query.delete(synchronize_session=False)
        TuitionPayment.query.delete(synchronize_session=False)
        Student.query.delete(synchronize_session=False)
        db.session.commit()

        log_activity(
            "DELETE",
            "Học sinh",
            target="TOÀN BỘ DỮ LIỆU HỌC SINH",
            detail=f"Xóa hàng loạt {student_count} HS, {payment_count} học phí, {attendance_count} điểm danh (đã sao lưu {os.path.basename(backup_path)})",
        )
        flash(
            f"Đã xóa {student_count} học sinh, {payment_count} bản ghi học phí, "
            f"{attendance_count} bản ghi điểm danh và {notification_count} nhật ký Zalo. "
            f"Đã sao lưu trước khi xóa tại: backups/{os.path.basename(backup_path)}",
            "success"
        )
    except Exception as exc:
        db.session.rollback()
        flash(f"Không thể hoàn tất xóa dữ liệu. Đã hủy giao dịch; kiểm tra bản sao lưu và nhật ký lỗi. Chi tiết: {exc}", "danger")
    return redirect(url_for("students"))


@app.route("/students")
@login_required
def students():
    q = request.args.get("q", "").strip()
    grade = request.args.get("grade", "").strip()
    status = request.args.get("status", "").strip()
    subject = request.args.get("subject", "").strip()
    teacher_code = request.args.get("teacher_code", "").strip()
    classroom_id = request.args.get("classroom_id", "").strip()
    campuses = request.args.getlist("campus")
    query = Student.query.outerjoin(Classroom, Student.classroom_id == Classroom.id)
    if q:
        like = f"%{q}%"
        query = query.filter(db.or_(Student.full_name.ilike(like), Student.student_code.ilike(like),
                                    Student.parent_phone.ilike(like), Student.student_phone.ilike(like),
                                    Classroom.code.ilike(like)))
    if grade:
        query = query.filter(Student.grade == grade)
    if status:
        query = query.filter(Student.status == status)
    if subject:
        query = query.filter(Classroom.subject == subject)
    if classroom_id:
        query = query.filter(Student.classroom_id == int(classroom_id))
    if campuses and "all" not in campuses:
        query = query.filter(Classroom.campus.in_(campuses))
    if teacher_code:
        teacher = Teacher.query.filter_by(code=teacher_code).first()
        if teacher:
            query = query.filter(Classroom.teacher_name == teacher.full_name)
        else:
            query = query.filter(db.literal(False))
    rows = query.order_by(
        db.func.cast(db.func.substr(Student.student_code, 3), db.Integer).asc(),
        Student.student_code.asc(),
        Student.id.asc()
    ).all()
    classrooms = Classroom.query.order_by(Classroom.code).all()
    subjects = SubjectCatalog.query.order_by(SubjectCatalog.name).all()
    teachers = Teacher.query.order_by(Teacher.code).all()
    return render_template("students.html", students=rows, q=q, grade=grade, status=status,
                           subject=subject, teacher_code=teacher_code, classroom_id=classroom_id,
                           campuses=campuses or ["all"], classrooms=classrooms,
                           subjects=subjects, teachers=teachers)


@app.route("/students/new", methods=["GET", "POST"])
@app.route("/students/<int:student_id>/edit", methods=["GET", "POST"])
@login_required
def student_form(student_id=None):
    student = db.session.get(Student, student_id) if student_id else None
    if student_id and not student:
        flash("Không tìm thấy học sinh.", "danger")
        return redirect(url_for("students"))
    classes = Classroom.query.order_by(Classroom.code).all()
    if request.method == "POST":
        code = student.student_code if student else next_student_code()
        name = request.form.get("full_name", "").strip()
        if not name:
            flash("Họ tên học sinh là bắt buộc.", "danger")
            return render_template("student_form.html", student=student, classes=classes)
        s = student or Student()
        s.student_code = code
        s.full_name = name
        s.grade = request.form.get("grade", "10")
        s.school = request.form.get("school", "").strip()
        s.student_phone = request.form.get("student_phone", "").strip()
        s.parent_phone = request.form.get("parent_phone", "").strip()
        s.classroom_id = int(request.form["classroom_id"]) if request.form.get("classroom_id") else None
        raw_date = request.form.get("admission_date", "")
        s.admission_date = date.fromisoformat(raw_date) if raw_date else date.today()
        s.status = request.form.get("status", "Đang học")
        if s.status == "Đã nghỉ":
            raw_leave = request.form.get("leave_date", "")
            s.leave_date = date.fromisoformat(raw_leave) if raw_leave else date.today()
        else:
            s.leave_date = None
        if not student:
            db.session.add(s)
        db.session.commit()
        cls_code = s.classroom.code if s.classroom else "Chưa xếp lớp"
        log_activity(
            "UPDATE" if student else "CREATE",
            "Học sinh",
            target=f"{s.student_code} - {s.full_name}",
            detail=f"Khối {s.grade}, lớp {cls_code}, trạng thái {s.status}",
        )
        flash("Lưu thành công.", "success")
        return redirect(url_for("students"))
    return render_template("student_form.html", student=student, classes=classes)


@app.route("/students/<int:student_id>/stop", methods=["POST"])
@login_required
def stop_student(student_id):
    student = db.session.get(Student, student_id)
    if student:
        student.status = "Đã nghỉ"
        student.leave_date = date.today()
        db.session.commit()
        log_activity(
            "UPDATE",
            "Học sinh",
            target=f"{student.student_code} - {student.full_name}",
            detail=f"Chuyển trạng thái Đã nghỉ (ngày {student.leave_date.strftime('%d/%m/%Y')})",
        )
        flash(f"Đã cập nhật trạng thái nghỉ cho {student.full_name}.", "success")
    return redirect(url_for("students"))


@app.route("/classes")
@login_required
def classes():
    query = Classroom.query
    subject = request.args.get("subject", "").strip()
    grade = request.args.get("grade", "").strip()
    teacher = request.args.get("teacher", "").strip()
    if subject:
        query = query.filter_by(subject=subject)
    if grade:
        query = query.filter_by(grade=grade)
    if teacher:
        query = query.filter_by(teacher_name=teacher)
    return render_template("classes.html", classrooms=query.order_by(Classroom.code).all(),
                           subjects=SubjectCatalog.query.order_by(SubjectCatalog.name).all(),
                           grades=GradeCatalog.query.order_by(GradeCatalog.name).all(),
                           teachers=Teacher.query.order_by(Teacher.full_name).all(),
                           selected_subject=subject, selected_grade=grade, selected_teacher=teacher)


@app.route("/classes/new", methods=["GET", "POST"])
@app.route("/classes/<int:class_id>/edit", methods=["GET", "POST"])
@login_required
def class_form(class_id=None):
    obj = db.session.get(Classroom, class_id) if class_id else None
    if class_id and not obj:
        flash("Không tìm thấy lớp.", "danger")
        return redirect(url_for("classes"))
    subjects = SubjectCatalog.query.order_by(SubjectCatalog.name).all()
    grades = GradeCatalog.query.order_by(GradeCatalog.name).all()
    teachers_list = Teacher.query.order_by(Teacher.full_name).all()
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        name = request.form.get("name", "").strip()
        subject = request.form.get("subject", "").strip()
        grade = request.form.get("grade", "").strip()
        teacher_id = request.form.get("teacher_id", "").strip()
        teacher = db.session.get(Teacher, int(teacher_id)) if teacher_id.isdigit() else None
        duplicate = Classroom.query.filter_by(code=code).first()
        if (not code or not name or not teacher or
            not any(x.name == subject for x in subjects) or
            not any(x.name == grade for x in grades) or
            teacher.subject != subject or teacher.status != "Đang dạy" or
            (duplicate and (not obj or duplicate.id != obj.id))):
            flash("Dữ liệu lớp không hợp lệ, mã bị trùng hoặc giáo viên không phù hợp môn dạy.", "danger")
        else:
            row = obj or Classroom()
            row.code, row.name, row.subject, row.grade = code, name, subject, grade
            row.teacher_name = teacher.full_name
            row.campus = request.form.get("campus", "Cơ sở 1").strip()
            row.room = request.form.get("room", "").strip()
            row.status = request.form.get("status", "Đang hoạt động")
            raw_tuition = request.form.get("default_tuition", "").replace(".", "").replace(",", "").strip()
            if raw_tuition != "":
                try:
                    val_tuition = int(Decimal(raw_tuition))
                    if val_tuition >= 0:
                        row.default_tuition = val_tuition
                except (InvalidOperation, ValueError):
                    pass
            if not obj:
                db.session.add(row)
                db.session.flush()
            else:
                StudySchedule.query.filter_by(classroom_id=row.id).update({
                    "class_name": row.name, "subject": row.subject, "teacher_name": row.teacher_name
                })
                cur_month = date.today().strftime("%Y-%m")
                for st in Student.query.filter_by(classroom_id=row.id, status="Đang học").all():
                    pm = TuitionPayment.query.filter_by(student_id=st.id, tuition_month=cur_month).first()
                    if not pm:
                        db.session.add(TuitionPayment(
                            student_id=st.id,
                            tuition_month=cur_month,
                            amount=row.default_tuition,
                            paid_amount=0,
                            status="Chưa đóng",
                        ))
                    elif int(pm.paid_amount or 0) == 0:
                        pm.amount = row.default_tuition
            db.session.commit()
            log_activity(
                "UPDATE" if obj else "CREATE",
                "Lớp học",
                target=f"{row.code} - {row.name}",
                detail=f"Môn {row.subject}, khối {row.grade}, GV {row.teacher_name}, học phí chuẩn {row.default_tuition:,}đ",
            )
            flash("Đã lưu lớp học.", "success")
            return redirect(url_for("classes"))
    return render_template("class_form.html", classroom=obj, subjects=subjects, grades=grades, teachers=teachers_list)


@app.route("/classes/<int:class_id>/delete", methods=["POST"])
@login_required
def class_delete(class_id):
    row = db.session.get(Classroom, class_id)
    if row:
        if Student.query.filter_by(classroom_id=row.id).first():
            flash("Lớp đã có học sinh, không thể xóa. Hãy chuyển trạng thái lớp.", "danger")
        else:
            target_label = f"{row.code} - {row.name}"
            db.session.delete(row)
            db.session.commit()
            log_activity("DELETE", "Lớp học", target=target_label, detail="Xóa lớp học")
            flash("Đã xóa lớp.", "success")
    return redirect(url_for("classes"))


@app.route("/catalog/<kind>", methods=["GET", "POST"])
@login_required
def catalog(kind):
    if kind not in ("subjects", "grades"):
        return "Không tìm thấy danh mục", 404
    model = SubjectCatalog if kind == "subjects" else GradeCatalog
    label = "Môn học" if kind == "subjects" else "Khối học"
    edit_id = request.args.get("edit", type=int)
    editing = db.session.get(model, edit_id) if edit_id else None
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        name = request.form.get("name", "").strip()
        row_id = request.form.get("row_id", type=int)
        obj = db.session.get(model, row_id) if row_id else None
        duplicate = model.query.filter(db.or_(model.code == code, model.name == name)).first()
        if not code or not name or (row_id and not obj) or (duplicate and (not obj or duplicate.id != obj.id)):
            flash("Mã/tên không hợp lệ hoặc đã tồn tại.", "danger")
        else:
            old_name = obj.name if obj else None
            if old_name and old_name != name:
                if kind == "subjects":
                    Teacher.query.filter_by(subject=old_name).update({"subject": name})
                    Classroom.query.filter_by(subject=old_name).update({"subject": name})
                    StudySchedule.query.filter_by(subject=old_name).update({"subject": name})
                else:
                    Classroom.query.filter_by(grade=old_name).update({"grade": name})
                    Student.query.filter_by(grade=old_name).update({"grade": name})
            row = obj or model()
            row.code, row.name = code, name
            if not obj:
                db.session.add(row)
            db.session.commit()
            log_activity(
                "UPDATE" if obj else "CREATE",
                "Danh mục",
                target=f"{label}: {code} - {name}",
                detail=f"Lưu danh mục {label.lower()}",
            )
            flash("Đã lưu danh mục.", "success")
            return redirect(url_for("catalog", kind=kind))
    return render_template("catalog.html", kind=kind, label=label, rows=model.query.order_by(model.code).all(), editing=editing)


@app.route("/catalog/<kind>/<int:row_id>/delete", methods=["POST"])
@login_required
def catalog_delete(kind, row_id):
    if kind not in ("subjects", "grades"):
        return "Không tìm thấy", 404
    model = SubjectCatalog if kind == "subjects" else GradeCatalog
    label = "Môn học" if kind == "subjects" else "Khối học"
    row = db.session.get(model, row_id)
    if row:
        if kind == "subjects":
            in_use = (Teacher.query.filter_by(subject=row.name).first() or
                      Classroom.query.filter_by(subject=row.name).first() or
                      StudySchedule.query.filter_by(subject=row.name).first())
        else:
            in_use = (Classroom.query.filter_by(grade=row.name).first() or
                      Student.query.filter_by(grade=row.name).first())
        if in_use:
            flash("Danh mục đang được sử dụng nên không thể xóa.", "danger")
        else:
            target_label = f"{label}: {row.code} - {row.name}"
            db.session.delete(row)
            db.session.commit()
            log_activity("DELETE", "Danh mục", target=target_label, detail=f"Xóa danh mục {label.lower()}")
            flash("Đã xóa danh mục.", "success")
    return redirect(url_for("catalog", kind=kind))


@app.route("/teachers")
@login_required
def teachers():
    q = request.args.get("q", "").strip()
    status = request.args.get("status", "").strip()
    query = Teacher.query
    if q:
        like = f"%{q}%"
        query = query.filter(db.or_(Teacher.code.ilike(like), Teacher.full_name.ilike(like),
                                    Teacher.subject.ilike(like), Teacher.phone.ilike(like)))
    if status:
        query = query.filter_by(status=status)
    rows = query.order_by(Teacher.full_name.asc()).all()
    total_count = Teacher.query.count()
    active_count = Teacher.query.filter_by(status="Đang dạy").count()
    stopped_count = Teacher.query.filter_by(status="Tạm ngưng").count()
    return render_template("teachers.html", teachers=rows, q=q, status=status,
                           total_count=total_count, active_count=active_count,
                           stopped_count=stopped_count)


@app.route("/teachers/new", methods=["GET", "POST"])
@app.route("/teachers/<int:teacher_id>/edit", methods=["GET", "POST"])
@login_required
def teacher_form(teacher_id=None):
    teacher = db.session.get(Teacher, teacher_id) if teacher_id else None
    if teacher_id and not teacher:
        flash("Không tìm thấy giáo viên.", "danger")
        return redirect(url_for("teachers"))
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        name = request.form.get("full_name", "").strip()
        subject = request.form.get("subject", "").strip()
        if not code or not name or not SubjectCatalog.query.filter_by(name=subject).first():
            flash("Vui lòng nhập mã giáo viên, họ tên và môn dạy.", "danger")
            return render_template("teacher_form.html", teacher=teacher, subjects=SubjectCatalog.query.order_by(SubjectCatalog.name).all())
        duplicate = Teacher.query.filter_by(code=code).first()
        if duplicate and (not teacher or duplicate.id != teacher.id):
            flash("Mã giáo viên đã tồn tại. Vui lòng nhập mã khác.", "danger")
            return render_template("teacher_form.html", teacher=teacher, subjects=SubjectCatalog.query.order_by(SubjectCatalog.name).all())
        obj = teacher or Teacher()
        obj.code = code
        obj.full_name = name
        obj.subject = subject
        obj.phone = request.form.get("phone", "").strip()
        obj.status = request.form.get("status", "Đang dạy")
        if obj.status not in ("Đang dạy", "Tạm ngưng"):
            obj.status = "Đang dạy"
        obj.note = request.form.get("note", "").strip()
        if not teacher:
            db.session.add(obj)
        db.session.commit()
        log_activity(
            "UPDATE" if teacher else "CREATE",
            "Giáo viên",
            target=f"{obj.code} - {obj.full_name}",
            detail=f"Môn {obj.subject}, trạng thái {obj.status}",
        )
        flash("Đã lưu thành công.", "success")
        return redirect(url_for("teachers"))
    return render_template("teacher_form.html", teacher=teacher, subjects=SubjectCatalog.query.order_by(SubjectCatalog.name).all())


@app.route("/teachers/<int:teacher_id>/delete", methods=["POST"])
@login_required
def teacher_delete(teacher_id):
    teacher = db.session.get(Teacher, teacher_id)
    if teacher:
        target_label = f"{teacher.code} - {teacher.full_name}"
        db.session.delete(teacher)
        db.session.commit()
        log_activity("DELETE", "Giáo viên", target=target_label, detail="Xóa hồ sơ giáo viên")
        flash(f"Đã xóa giáo viên {teacher.full_name}.", "success")
    else:
        flash("Không tìm thấy giáo viên cần xóa.", "danger")
    return redirect(url_for("teachers"))


WEEKDAYS = ["Thứ 2", "Thứ 3", "Thứ 4", "Thứ 5", "Thứ 6", "Thứ 7", "Chủ nhật"]


@app.route("/schedules")
@login_required
def schedules():
    selected_day = request.args.get("weekday", "").strip()
    selected_subject = request.args.get("subject", "").strip()
    selected_campus = request.args.get("campus", "").strip()
    selected_teacher = request.args.get("teacher", "").strip()
    keyword = request.args.get("q", "").strip()

    query = (
        ScheduleSession.query
        .join(StudySchedule, ScheduleSession.schedule_id == StudySchedule.id)
        .outerjoin(Classroom, StudySchedule.classroom_id == Classroom.id)
    )
    if selected_day in WEEKDAYS:
        query = query.filter(ScheduleSession.weekday == selected_day)
    if selected_subject:
        query = query.filter(StudySchedule.subject == selected_subject)
    if selected_campus in ["Cơ sở 1", "Cơ sở 2", "Cơ sở 3"]:
        query = query.filter(ScheduleSession.campus == selected_campus)
    if selected_teacher:
        query = query.filter(StudySchedule.teacher_name == selected_teacher)
    if keyword:
        like = f"%{keyword}%"
        query = query.filter(db.or_(
            StudySchedule.class_name.ilike(like),
            StudySchedule.teacher_name.ilike(like),
            ScheduleSession.room.ilike(like),
            StudySchedule.subject.ilike(like),
            Classroom.code.ilike(like),
            Classroom.grade.ilike(like),
        ))

    rows = query.order_by(
        ScheduleSession.weekday_order,
        ScheduleSession.start_time,
        StudySchedule.class_name,
    ).all()

    # Gom lịch học tổng hợp theo Giáo viên -> Lớp (Khối 12, 11, 10...) -> Các buổi học
    teacher_map = {}
    for sess in rows:
        sched = sess.schedule
        t_name = (sched.teacher_name or "Chưa phân công").strip()
        cls_obj = sched.classroom
        cls_code = cls_obj.code if cls_obj and cls_obj.code else ""
        cls_name = cls_obj.name if cls_obj and cls_obj.name else (sched.class_name or "")
        grade_val = (cls_obj.grade if cls_obj and cls_obj.grade else "").strip()
        campus_val = (sess.campus or (cls_obj.campus if cls_obj else "") or "").strip()
        room_val = (sess.room or (cls_obj.room if cls_obj else "") or "").strip()

        t_bucket = teacher_map.setdefault(t_name, {
            "teacher_name": t_name,
            "total_sessions": 0,
            "classes": {},
        })
        t_bucket["total_sessions"] += 1

        c_key = f"{sched.id}"
        c_bucket = t_bucket["classes"].setdefault(c_key, {
            "schedule_id": sched.id,
            "class_id": cls_obj.id if cls_obj else None,
            "class_code": cls_code,
            "class_name": cls_name,
            "grade": grade_val,
            "subject": sched.subject or (cls_obj.subject if cls_obj else ""),
            "sessions": [],
        })
        c_bucket["sessions"].append({
            "id": sess.id,
            "weekday": sess.weekday,
            "weekday_order": sess.weekday_order,
            "start_time": sess.start_time,
            "end_time": sess.end_time,
            "campus": campus_val,
            "room": room_val,
            "note": sess.note or "",
        })

    grade_rank = {"12": 0, "Khối 12": 0, "11": 1, "Khối 11": 1, "10": 2, "Khối 10": 2}
    teacher_summaries = []
    for t_name in sorted(teacher_map.keys(), key=str.casefold):
        t_info = teacher_map[t_name]
        cls_list = list(t_info["classes"].values())
        for c_item in cls_list:
            c_item["sessions"].sort(key=lambda s: (s["weekday_order"], s["start_time"], s["end_time"]))
        cls_list.sort(key=lambda c_item: (
            grade_rank.get(c_item["grade"], 99),
            c_item["grade"],
            c_item["class_code"] or c_item["class_name"],
        ))
        teacher_summaries.append({
            "teacher_name": t_info["teacher_name"],
            "total_sessions": t_info["total_sessions"],
            "class_count": len(cls_list),
            "classes": cls_list,
        })

    all_teachers = [
        r[0] for r in db.session.query(StudySchedule.teacher_name)
        .filter(StudySchedule.teacher_name.isnot(None), StudySchedule.teacher_name != "")
        .distinct().order_by(StudySchedule.teacher_name).all()
    ]
    subjects = [
        r[0] for r in db.session.query(StudySchedule.subject)
        .filter(StudySchedule.subject.isnot(None), StudySchedule.subject != "")
        .distinct().order_by(StudySchedule.subject).all()
    ]
    campuses = ["Cơ sở 1", "Cơ sở 2", "Cơ sở 3"]

    active_teacher_focus = selected_teacher
    if not active_teacher_focus and keyword and len(teacher_summaries) == 1:
        active_teacher_focus = teacher_summaries[0]["teacher_name"]

    return render_template(
        "schedules.html",
        schedules=rows,
        weekdays=WEEKDAYS,
        subjects=subjects,
        campuses=campuses,
        teachers=all_teachers,
        teacher_summaries=teacher_summaries,
        active_teacher_focus=active_teacher_focus,
        selected_day=selected_day,
        selected_subject=selected_subject,
        selected_campus=selected_campus,
        selected_teacher=selected_teacher,
        keyword=keyword,
    )


@app.route("/schedules/new", methods=["GET", "POST"])
@app.route("/schedules/<int:schedule_id>/edit", methods=["GET", "POST"])
@login_required
def schedule_form(schedule_id=None):
    schedule = db.session.get(StudySchedule, schedule_id) if schedule_id else None
    if schedule_id and not schedule:
        flash("Không tìm thấy lịch học.", "danger")
        return redirect(url_for("schedules"))
    classrooms = Classroom.query.filter_by(status="Đang hoạt động").order_by(Classroom.code).all()
    subjects = SubjectCatalog.query.order_by(SubjectCatalog.name).all()
    teachers = Teacher.query.filter_by(status="Đang dạy").order_by(Teacher.full_name).all()
    sessions = schedule.sessions if schedule else []
    if request.method == "POST":
        classroom_id = request.form.get("classroom_id", type=int)
        classroom = db.session.get(Classroom, classroom_id) if classroom_id else None
        subject = request.form.get("subject", "").strip()
        teacher_id = request.form.get("teacher_id", type=int)
        teacher = db.session.get(Teacher, teacher_id) if teacher_id else None
        days = request.form.getlist("weekday[]")
        starts = request.form.getlist("start_time[]")
        ends = request.form.getlist("end_time[]")
        campuses = request.form.getlist("campus[]")
        rooms = request.form.getlist("room[]")
        notes = request.form.getlist("session_note[]")
        valid_catalog = (classroom and classroom.status == "Đang hoạt động" and
                         any(x.name == subject for x in subjects) and teacher and
                         teacher.status == "Đang dạy" and teacher.subject == subject and
                         classroom.subject == subject)
        valid_sessions = bool(days) and len(days) == len(starts) == len(ends) == len(campuses) == len(rooms) == len(notes)
        errors = []
        if not valid_catalog:
            errors.append("Vui lòng chọn lớp, môn học và giáo viên hợp lệ từ danh mục; giáo viên phải phù hợp môn và môn phải khớp với lớp.")
        if not valid_sessions:
            errors.append("Vui lòng khai báo ít nhất một buổi học đầy đủ.")
        parsed = []
        seen = set()
        day_order = {day: i + 1 for i, day in enumerate(WEEKDAYS)}
        if valid_sessions:
            for i, day in enumerate(days):
                st, en = starts[i], ends[i]
                campus = campuses[i].strip() or "Cơ sở 1"
                room = rooms[i].strip()
                note = notes[i].strip()
                if day not in WEEKDAYS or not st or not en or st >= en:
                    errors.append(f"Buổi {i+1}: thứ hoặc khung giờ không hợp lệ.")
                    continue
                key = (day, st, en, campus, room)
                if key in seen:
                    errors.append(f"Buổi {i+1}: bị khai báo trùng trong cùng lớp.")
                for prior in parsed:
                    if prior[0] == day and prior[2] < en and prior[3] > st:
                        errors.append(f"Buổi {i+1}: trùng khung giờ với một buổi khác cùng lớp trong {day}.")
                        break
                seen.add(key)
                parsed.append((day, day_order[day], st, en, campus, room, note))
        if errors:
            for error in errors:
                flash(error, "danger")
            return render_template("schedule_form.html", schedule=schedule, sessions=sessions,
                                   weekdays=WEEKDAYS, classrooms=classrooms, subjects=subjects, teachers=teachers,
                                   selected_classroom_id=classroom_id, selected_subject=subject, selected_teacher_id=teacher_id)

        obj = schedule or StudySchedule()
        obj.classroom_id = classroom.id
        obj.class_name = classroom.name
        obj.subject = subject
        obj.teacher_name = teacher.full_name
        obj.note = ""
        first = parsed[0]
        obj.weekday, obj.start_time, obj.end_time = first[0], first[2], first[3]
        obj.campus, obj.room = first[4], first[5]
        if not schedule:
            db.session.add(obj)
            db.session.flush()
        else:
            ScheduleSession.query.filter_by(schedule_id=obj.id).delete(synchronize_session=False)
        conflicts = []
        for day, order, st, en, campus, room, note in parsed:
            overlapping = ScheduleSession.query.join(StudySchedule).filter(
                ScheduleSession.weekday == day,
                ScheduleSession.start_time < en,
                ScheduleSession.end_time > st,
                StudySchedule.id != obj.id,
                db.or_(StudySchedule.teacher_name == teacher.full_name,
                       db.and_(ScheduleSession.campus == campus,
                               ScheduleSession.room == room, ScheduleSession.room != ""))
            ).all()
            if overlapping:
                conflicts.append(f"{day} {st}-{en}")
            db.session.add(ScheduleSession(schedule_id=obj.id, weekday=day, weekday_order=order,
                                           start_time=st, end_time=en, campus=campus, room=room, note=note))
        db.session.commit()
        log_activity(
            "UPDATE" if schedule else "CREATE",
            "Lịch học",
            target=f"{classroom.code} - {classroom.name}",
            detail=f"Lưu lịch học ({len(parsed)} buổi/tuần), GV {teacher.full_name}",
        )
        if conflicts:
            flash("Đã lưu lịch. Lưu ý có khung giờ cần kiểm tra trùng giáo viên/phòng: " + ", ".join(conflicts), "warning")
        else:
            flash("Đã lưu lịch học và các buổi trong tuần thành công.", "success")
        return redirect(url_for("schedules"))
    return render_template("schedule_form.html", schedule=schedule, sessions=sessions,
                           weekdays=WEEKDAYS, classrooms=classrooms, subjects=subjects, teachers=teachers,
                           selected_classroom_id=schedule.classroom_id if schedule else None,
                           selected_subject=schedule.subject if schedule else "",
                           selected_teacher_id=next((t.id for t in teachers if schedule and t.full_name == schedule.teacher_name), None))


@app.route("/schedules/<int:schedule_id>/delete", methods=["POST"])
@login_required
def schedule_delete(schedule_id):
    schedule = db.session.get(StudySchedule, schedule_id)
    if schedule:
        target_label = f"{schedule.class_name} ({schedule.subject})"
        db.session.delete(schedule)
        db.session.commit()
        log_activity("DELETE", "Lịch học", target=target_label, detail="Xóa lịch học và các buổi trực thuộc")
        flash("Đã xóa lịch lớp và toàn bộ buổi học trực thuộc.", "success")
    else:
        flash("Không tìm thấy lịch học cần xóa.", "danger")
    return redirect(url_for("schedules"))


@app.route("/tuition", methods=["GET", "POST"])
@login_required
def tuition():
    month = request.values.get("month", date.today().strftime("%Y-%m"))
    q = request.values.get("q", "").strip()
    grade = request.values.get("grade", "").strip()
    subject = request.values.get("subject", "").strip()
    teacher = request.values.get("teacher", "").strip()
    class_q = request.values.get("class_q", "").strip()
    try:
        month_start = date.fromisoformat(month + "-01")
    except ValueError:
        month_start = date.today().replace(day=1)
        month = month_start.strftime("%Y-%m")

    query = Student.query.join(Classroom, Student.classroom_id == Classroom.id, isouter=True).filter(Student.status == "Đang học")
    if q:
        like = f"%{q}%"
        query = query.filter(db.or_(Student.full_name.ilike(like), Student.student_code.ilike(like)))
    if grade:
        query = query.filter(db.or_(Student.grade == grade, Classroom.grade == grade))
    if subject:
        query = query.filter(Classroom.subject == subject)
    if teacher:
        query = query.filter(Classroom.teacher_name == teacher)
    if class_q:
        query = query.filter(Classroom.code.ilike(f"%{class_q}%"))
    students_list = query.order_by(
        db.func.cast(db.func.substr(Student.student_code, 3), db.Integer).asc(),
        Student.student_code.asc(), Student.id.asc()
    ).all()

    if request.method == "POST":
        action = request.form.get("action", "save_one").strip()

        if action == "set_class_default":
            target_class_code = request.form.get("target_class_code", "").strip()
            default_raw = request.form.get("default_amount", "0").replace(".", "").replace(",", "").strip()
            try:
                default_val = int(Decimal(default_raw or "0"))
                if default_val < 0:
                    raise ValueError("Mức học phí mặc định không được âm.")
            except (InvalidOperation, ValueError) as exc:
                flash(str(exc) if str(exc) else "Mức học phí không hợp lệ.", "danger")
                return redirect(url_for("tuition", month=month, q=q, grade=grade, subject=subject,
                                        teacher=teacher, class_q=class_q))

            classroom = Classroom.query.filter(db.func.lower(Classroom.code) == target_class_code.lower()).first()
            if not classroom:
                flash("Vui lòng chọn đúng Mã lớp để gán mức học phí mặc định.", "danger")
                return redirect(url_for("tuition", month=month, q=q, grade=grade, subject=subject,
                                        teacher=teacher, class_q=class_q))

            classroom.default_tuition = default_val
            class_students = Student.query.filter_by(classroom_id=classroom.id, status="Đang học").all()
            updated_count = 0
            for st in class_students:
                pm = TuitionPayment.query.filter_by(student_id=st.id, tuition_month=month).first()
                if not pm:
                    pm = TuitionPayment(student_id=st.id, tuition_month=month, amount=default_val, paid_amount=0, status="Chưa đóng")
                    db.session.add(pm)
                    updated_count += 1
                elif int(pm.paid_amount or 0) == 0:
                    pm.amount = default_val
                    updated_count += 1
            db.session.commit()
            log_activity(
                "UPDATE",
                "Học phí",
                target=f"Lớp {classroom.code}",
                detail=f"Đặt mức phải thu chuẩn kỳ {month} là {default_val:,}đ (cập nhật {updated_count} HS chưa đóng)",
            )
            flash(f"Đã đặt mức phải thu chuẩn lớp {classroom.code} là {default_val:,}đ (cập nhật {updated_count} học sinh chưa đóng).".replace(",", "."), "success")
            return redirect(url_for("tuition", month=month, q=q, grade=grade, subject=subject,
                                    teacher=teacher, class_q=class_q or classroom.code))

        student_id = int(request.form["student_id"])
        student = db.session.get(Student, student_id)
        if not student:
            flash("Không tìm thấy học sinh.", "danger")
            return redirect(url_for("tuition", month=month))

        class_default = int(student.classroom.default_tuition or 0) if student.classroom else 0
        amount_raw = request.form.get("amount", "").replace(".", "").replace(",", "").strip()
        paid_raw = request.form.get("paid_amount", "").replace(".", "").replace(",", "").strip()
        raw_pay_date = request.form.get("payment_date", "").strip()

        payment = TuitionPayment.query.filter_by(student_id=student_id, tuition_month=month).first()
        old_paid = int(payment.paid_amount or 0) if payment else 0
        old_status = payment.status if payment else "Chưa đóng"

        try:
            amount = int(Decimal(amount_raw)) if amount_raw != "" else class_default
            if paid_raw == "" and amount > 0:
                paid_amount = amount
            else:
                paid_amount = int(Decimal(paid_raw or "0"))
            # Neu giam muc phai thu (VD 700.000 -> 500.000) cho dong da dong du muc cu, tu dong dieu chinh paid_amount theo muc moi.
            if old_status == "Đã đóng" and paid_amount == old_paid and amount < paid_amount:
                paid_amount = amount
            if amount < 0 or paid_amount < 0 or (amount > 0 and paid_amount > amount):
                raise ValueError("Số tiền đã thu phải từ 0 đến số tiền phải thu.")
        except (InvalidOperation, ValueError) as exc:
            flash(str(exc) if str(exc) else "Số tiền không hợp lệ.", "danger")
            return redirect(url_for("tuition", month=month, q=q, grade=grade, subject=subject,
                                    teacher=teacher, class_q=class_q))

        if not payment:
            payment = TuitionPayment(student_id=student_id, tuition_month=month)
            db.session.add(payment)
        payment.amount = amount
        deferred = _is_deferred_admission(student, month_start)
        if deferred:
            paid_amount = 0
            payment.status = "Chưa vào"
            payment.payment_date = None
        else:
            payment.status = "Đã đóng" if paid_amount >= amount and amount > 0 else "Chưa đóng"
            payment.payment_date = (date.fromisoformat(raw_pay_date)
                                    if raw_pay_date and paid_amount > 0
                                    else (date.today() if paid_amount > 0 else None))
        payment.paid_amount = paid_amount
        payment.recorded_by = session.get("username", "unknown")
        db.session.commit()

        log_activity(
            "SAVE",
            "Học phí",
            target=f"{student.student_code} - {student.full_name}",
            detail=f"Kỳ {month}: phải thu {amount:,}đ, đã thu {old_paid:,}đ -> {paid_amount:,}đ ({old_status} -> {payment.status})",
        )

        if payment.status == "Đã đóng":
            flash(f"Đã thu đủ {paid_amount:,}đ cho {student.student_code} - {student.full_name}.".replace(",", "."), "success")
        elif paid_amount > 0:
            flash(f"Đã ghi nhận thu một phần {paid_amount:,}đ/{amount:,}đ cho {student.student_code} - {student.full_name}.".replace(",", "."), "info")
        else:
            flash(f"Đã cập nhật {student.student_code} - {student.full_name} về trạng thái Chưa đóng.", "info")
        return redirect(url_for("tuition", month=month, q=q, grade=grade, subject=subject,
                                teacher=teacher, class_q=class_q))

    payment_map = {p.student_id: p for p in TuitionPayment.query.filter_by(tuition_month=month).all()}
    due_map = {
        s.id: _student_month_due(s, payment_map.get(s.id), month_start)
        for s in students_list
    }
    total_due = sum(due_map.values())
    classrooms = Classroom.query.filter_by(status="Đang hoạt động").order_by(Classroom.code).all()
    grades = [x[0] for x in db.session.query(Classroom.grade).filter(Classroom.grade.isnot(None)).distinct().order_by(Classroom.grade).all() if x[0]]
    subjects = [x[0] for x in db.session.query(Classroom.subject).filter(Classroom.subject.isnot(None)).distinct().order_by(Classroom.subject).all() if x[0]]
    teachers = [x[0] for x in db.session.query(Classroom.teacher_name).filter(Classroom.teacher_name.isnot(None), Classroom.teacher_name != "").distinct().order_by(Classroom.teacher_name).all()]
    return render_template("tuition.html", students=students_list, payment_map=payment_map,
                           due_map=due_map, total_due=total_due, month=month, q=q,
                           grade=grade, subject=subject, teacher=teacher, class_q=class_q,
                           classrooms=classrooms, grades=grades, subjects=subjects, teachers=teachers)


def _zalo_phone(phone):
    digits = re.sub(r"\D", "", phone or "")
    if digits.startswith("0"):
        digits = "84" + digits[1:]
    return digits


def _send_absence_zalo(attendance):
    """Zalo sender; disabled in isolated test mode."""
    if app.config.get("ZALO_TEST_MODE", False):
        app.logger.info(
            "ZALO TEST MODE: simulated; no API call. attendance_id=%s status=%s",
            attendance.id,
            attendance.status,
        )
        return "test mode: simulated; no Zalo message sent"

    if not app.config.get("ZALO_LIVE_SEND_ENABLED", False):
        return "Zalo sending disabled"

    token = os.environ.get("ZALO_ACCESS_TOKEN", "").strip()
    template_id = os.environ.get("ZALO_ATTENDANCE_TEMPLATE_ID", "").strip()
    if not token or not template_id:
        return "chưa cấu hình Zalo (thiếu ZALO_ACCESS_TOKEN hoặc ZALO_ATTENDANCE_TEMPLATE_ID)"
    student = attendance.student
    phone = _zalo_phone(student.parent_phone)
    if not phone:
        return "không có số điện thoại phụ huynh"
    previous = ZaloNotificationLog.query.filter_by(
        attendance_id=attendance.id, attendance_status=attendance.status,
        phone=phone, send_status="Đã tiếp nhận"
    ).first()
    if previous:
        return "đã gửi trước đó"

    classroom = student.classroom
    values = {
        "student_name": student.full_name,
        "student_code": student.student_code,
        "class_name": classroom.name if classroom else "Chưa xếp lớp",
        "class_code": classroom.code if classroom else "",
        "attendance_date": attendance.attendance_date.strftime("%d/%m/%Y"),
        "attendance_status": attendance.status,
        "center_name": os.environ.get("CENTER_NAME", "Trung tâm"),
    }
    try:
        field_map = json.loads(os.environ.get("ZALO_ATTENDANCE_TEMPLATE_FIELDS", "{}"))
        template_data = {key: values.get(value, value) for key, value in field_map.items()}
        if not template_data:
            template_data = {
                "student_name": values["student_name"],
                "class_name": values["class_name"],
                "attendance_date": values["attendance_date"],
                "attendance_status": values["attendance_status"],
                "center_name": values["center_name"],
            }
        response = requests.post(
            "https://business.openapi.zalo.me/message/template",
            headers={"access_token": token, "Content-Type": "application/json"},
            json={"phone": phone, "template_id": template_id, "template_data": template_data},
            timeout=12,
        )
        payload = response.json() if response.content else {}
        accepted = response.ok and payload.get("error", 0) == 0
        data = payload.get("data", {}) if isinstance(payload.get("data"), dict) else {}
        db.session.add(ZaloNotificationLog(
            attendance_id=attendance.id, phone=phone, attendance_status=attendance.status,
            send_status="Đã tiếp nhận" if accepted else "Gửi thất bại",
            message_id=str(data.get("message_id", "")),
            response_text=json.dumps(payload, ensure_ascii=False)[:4000],
        ))
        db.session.commit()
        return "đã gửi yêu cầu Zalo" if accepted else "Zalo từ chối yêu cầu gửi"
    except (requests.RequestException, ValueError, TypeError) as exc:
        db.session.add(ZaloNotificationLog(
            attendance_id=attendance.id, phone=phone,
            attendance_status=attendance.status, send_status="Gửi thất bại",
            response_text=str(exc)[:4000],
        ))
        db.session.commit()
        return "lỗi kết nối Zalo"


@app.route("/attendance")
@login_required
def attendance():
    selected_date = request.args.get("date", date.today().isoformat())
    try:
        day = date.fromisoformat(selected_date)
    except ValueError:
        day = date.today()
        selected_date = day.isoformat()
    class_id = request.args.get("class_id", type=int)
    classes_list = Classroom.query.order_by(Classroom.code).all()
    students_query = Student.query.filter_by(status="Đang học")
    if class_id:
        students_query = students_query.filter_by(classroom_id=class_id)
    student_rows = students_query.order_by(
        db.func.cast(db.func.substr(Student.student_code, 3), db.Integer).asc(),
        Student.student_code.asc(),
        Student.id.asc()
    ).all()
    records = {a.student_id: a for a in Attendance.query.filter_by(attendance_date=day).all()}
    return render_template("attendance.html", selected_date=selected_date, classrooms=classes_list,
                           class_id=class_id, students=student_rows, records=records)


@app.route("/attendance/save", methods=["POST"])
@login_required
def attendance_save():
    day = date.fromisoformat(request.form.get("attendance_date", date.today().isoformat()))
    class_id = request.form.get("class_id", type=int)
    absent_notifications = []
    total_saved = 0
    for key, value in request.form.items():
        if key.startswith("status_"):
            student_id = int(key.split("_", 1)[1])
            record = Attendance.query.filter_by(student_id=student_id, attendance_date=day).first()
            if not record:
                record = Attendance(student_id=student_id, attendance_date=day)
                db.session.add(record)
                db.session.flush()
            record.status = value
            record.note = request.form.get(f"note_{student_id}", "").strip()
            record.recorded_by = session.get("username", "unknown")
            total_saved += 1
            if value in ("Vắng", "Vắng không phép"):
                absent_notifications.append(record)
    db.session.commit()

    classroom = db.session.get(Classroom, class_id) if class_id else None
    target_label = f"Ngày {day.strftime('%d/%m/%Y')}" + (f" · Lớp {classroom.code}" if classroom else "")
    log_activity(
        "SAVE",
        "Điểm danh",
        target=target_label,
        detail=f"Lưu điểm danh {total_saved} học sinh ({len(absent_notifications)} trường hợp vắng/vắng không phép)",
    )

    if app.config.get("ZALO_LIVE_SEND_ENABLED", False):
        send_results = [_send_absence_zalo(item) for item in absent_notifications]
        if absent_notifications:
            sent = sum(1 for result in send_results if result == "đã gửi yêu cầu Zalo")
            skipped = sum(1 for result in send_results if result not in ("đã gửi yêu cầu Zalo", "đã gửi trước đó"))
            if sent:
                flash(f"Đã lưu điểm danh. Đã gửi {sent} yêu cầu thông báo Zalo cho phụ huynh.", "success")
            elif skipped:
                flash("Đã lưu điểm danh. Thông báo Zalo chưa gửi: " + "; ".join(dict.fromkeys(send_results)) + ".", "info")
            else:
                flash("Đã lưu điểm danh. Các thông báo Zalo đã được gửi trước đó.", "info")
        else:
            flash("Đã lưu điểm danh.", "success")
    else:
        flash("Đã lưu điểm danh.", "success")
    return redirect(url_for("attendance", date=day.isoformat(), class_id=class_id or ""))


@app.route("/reports")
@login_required
def reports():
    """Báo cáo học phí theo lớp; kỳ học phí tách biệt với khoảng ngày thu tiền."""
    today = date.today()
    period = request.args.get("period", "month").lower()
    if period not in ("week", "month", "year"):
        period = "month"

    month = request.args.get("tuition_month", request.args.get("month", today.strftime("%Y-%m")))
    try:
        tuition_start = date.fromisoformat(month + "-01")
    except (TypeError, ValueError):
        tuition_start = today.replace(day=1)
        month = tuition_start.strftime("%Y-%m")
    tuition_end = date(tuition_start.year + (tuition_start.month == 12),
                       1 if tuition_start.month == 12 else tuition_start.month + 1, 1)

    ref_raw = request.args.get("ref_date", today.isoformat())
    try:
        ref_date = date.fromisoformat(ref_raw)
    except (TypeError, ValueError):
        ref_date = today
    if period == "week":
        default_start = ref_date.fromordinal(ref_date.toordinal() - ref_date.weekday())
        default_end = default_start.fromordinal(default_start.toordinal() + 6)
    elif period == "year":
        default_start, default_end = date(ref_date.year, 1, 1), date(ref_date.year, 12, 31)
    else:
        default_start = ref_date.replace(day=1)
        next_month = date(ref_date.year + (ref_date.month == 12),
                          1 if ref_date.month == 12 else ref_date.month + 1, 1)
        default_end = date.fromordinal(next_month.toordinal() - 1)

    try:
        start_date = date.fromisoformat(request.args.get("start_date", default_start.isoformat()))
        end_date = date.fromisoformat(request.args.get("end_date", default_end.isoformat()))
    except (TypeError, ValueError):
        start_date, end_date = default_start, default_end
    if end_date < start_date:
        start_date, end_date = end_date, start_date

    active_students_report = Student.query.filter(
        Student.status == "Đang học",
        db.or_(
            Student.admission_date.is_(None),
            Student.admission_date < tuition_end,
        ),
    ).all()
    month_payment_rows = TuitionPayment.query.filter_by(
        tuition_month=month
    ).all()
    month_payment_map = {
        p.student_id: p for p in month_payment_rows
    }
    eligible = [
        student
        for student in active_students_report
        if _is_student_counted_in_month(
            student, month_payment_map.get(student.id), tuition_start
        )
    ]

    paid_rows = TuitionPayment.query.filter(
        TuitionPayment.tuition_month == month,
        TuitionPayment.status == "Đã đóng",
        TuitionPayment.payment_date >= start_date,
        TuitionPayment.payment_date <= end_date
    ).all()
    paid_ids = {p.student_id for p in paid_rows}

    grouped = {}
    for student in eligible:
        if not student.classroom_id:
            continue
        row = grouped.setdefault(student.classroom_id, {
            "classroom": student.classroom, "roster": 0, "paid": 0
        })
        row["roster"] += 1
        if student.id in paid_ids:
            row["paid"] += 1

    report_rows = []
    for row in grouped.values():
        roster = row["roster"]
        paid_count = min(row["paid"], roster)
        report_rows.append({
            "classroom": row["classroom"],
            "roster": roster,
            "paid": paid_count,
            "unpaid": max(roster - paid_count, 0),
            "rate": (paid_count / roster * 100) if roster else 0
        })
    grade_order = {
        "12": 0,
        "Khối 12": 0,
        "11": 1,
        "Khối 11": 1,
        "10": 2,
        "Khối 10": 2,
        "IELTS": 3,
        "PRE-IELTS": 4,
        "ĐGNL": 5
    }

    subject_order = {
        "Toán": 0,
        "Lý": 1,
        "Hóa": 2,
        "Sinh": 3,
        "Văn": 4,
        "Anh": 5
    }

    report_rows.sort(key=lambda r: (
        grade_order.get(str(r["classroom"].grade or "").strip(), 99),
        subject_order.get(str(r["classroom"].subject or "").strip(), 99),
        str(r["classroom"].code or "")
    ))
    roster_count = sum(r["roster"] for r in report_rows)
    paid_count = sum(r["paid"] for r in report_rows)
    unpaid_count = max(roster_count - paid_count, 0)
    payment_amounts = {p.student_id: p.paid_amount or 0 for p in paid_rows}
    paid_total = sum(payment_amounts.values())
    overall_rate = paid_count / roster_count * 100 if roster_count else 0

    return render_template(
        "reports.html", month=month, period=period, ref_date=ref_date,
        start_date=start_date, end_date=end_date, report_rows=report_rows,
        roster_count=roster_count, paid_count=paid_count,
        unpaid_count=unpaid_count, paid_total=paid_total,
        overall_rate=overall_rate, report_start=start_date, report_end=end_date
    )


@app.route("/money-report")
@login_required
def money_report():
    month = request.args.get("month") or date.today().strftime("%Y-%m")
    try:
        month_start = date.fromisoformat(month + "-01")
    except ValueError:
        month_start = date.today().replace(day=1)
        month = month_start.strftime("%Y-%m")
    grade = (request.args.get("grade") or "").strip()
    subject = (request.args.get("subject") or "").strip()
    teacher = (request.args.get("teacher") or "").strip()
    class_q = (request.args.get("class_q") or "").strip().lower()
    only_unpaid = request.args.get("only_unpaid") == "1"

    classes_all = Classroom.query.order_by(Classroom.code.asc()).all()
    filtered_classes = []
    for c in classes_all:
        if grade and (c.grade or "") != grade:
            continue
        if subject and (c.subject or "") != subject:
            continue
        if teacher and (c.teacher_name or "") != teacher:
            continue
        if class_q and class_q not in (c.code or "").lower() and class_q not in (c.name or "").lower():
            continue
        filtered_classes.append(c)

    class_ids = [c.id for c in filtered_classes]
    students_q = Student.query.filter(
        Student.classroom_id.in_(class_ids),
        Student.status == "Đang học",
    ).order_by(Student.student_code.asc()).all() if class_ids else []

    student_ids = [s.id for s in students_q]
    payments = TuitionPayment.query.filter(
        TuitionPayment.student_id.in_(student_ids),
        TuitionPayment.tuition_month == month,
    ).all() if student_ids else []
    payment_map = {p.student_id: p for p in payments}

    class_rows = []
    unpaid_students = []
    totals = {
        "total_students": 0,
        "paid_students": 0,
        "paid_amount": 0,
        "unpaid_students": 0,
        "unpaid_amount": 0,
    }

    for c in filtered_classes:
        c_students = [s for s in students_q if s.classroom_id == c.id]
        tier_counts = {}
        paid_cnt = 0
        paid_sum = 0
        unpaid_cnt = 0
        unpaid_sum = 0

        for s in c_students:
            p = payment_map.get(s.id)
            deferred = _is_deferred_admission(s, month_start)
            p_paid = int((p.paid_amount if p and p.paid_amount else 0) or 0)
            expected_amt = _student_month_due(s, p, month_start)

            is_paid = (p_paid > 0) or (p is not None and p.status == "Đã đóng")
            if is_paid:
                paid_cnt += 1
                actual_paid = p_paid if p_paid > 0 else expected_amt
                paid_sum += actual_paid
                tier_counts[actual_paid] = tier_counts.get(actual_paid, 0) + 1
            elif not deferred and expected_amt > 0:
                unpaid_cnt += 1
                unpaid_sum += expected_amt
                unpaid_students.append({
                    "student_code": s.student_code,
                    "full_name": s.full_name,
                    "class_code": c.code,
                    "class_name": c.name,
                    "teacher_name": c.teacher_name,
                    "expected_amount": expected_amt,
                })

        if only_unpaid and unpaid_cnt == 0:
            continue

        tiers_sorted = [
            {
                "amount": amt,
                "count": cnt,
                "subtotal": amt * cnt,
            }
            for amt, cnt in sorted(tier_counts.items(), key=lambda item: item[0], reverse=True)
        ]

        row_dict = {
            "classroom": c,
            "total_count": len(c_students),
            "paid_count": paid_cnt,
            "paid_amount": paid_sum,
            "unpaid_count": unpaid_cnt,
            "unpaid_amount": unpaid_sum,
            "tiers": tiers_sorted,
        }
        class_rows.append(row_dict)

        totals["total_students"] += len(c_students)
        totals["paid_students"] += paid_cnt
        totals["paid_amount"] += paid_sum
        totals["unpaid_students"] += unpaid_cnt
        totals["unpaid_amount"] += unpaid_sum

    grades = sorted({c.grade for c in classes_all if c.grade})
    subjects = sorted({c.subject for c in classes_all if c.subject})
    teachers = sorted({c.teacher_name for c in classes_all if c.teacher_name})

    return render_template(
        "money_report.html",
        month=month,
        grade=grade,
        subject=subject,
        teacher=teacher,
        class_q=class_q,
        only_unpaid=only_unpaid,
        grades=grades,
        subjects=subjects,
        teachers=teachers,
        classrooms=classes_all,
        class_rows=class_rows,
        unpaid_students=unpaid_students,
        totals=totals,
    )


@app.route("/student-movement-report")
@login_required
def student_movement_report():
    """Báo cáo học sinh mới/nghỉ độc lập hoàn toàn với báo cáo học phí."""
    today = date.today()
    period = request.args.get("period", "month").lower()
    if period not in ("week", "month", "year"):
        period = "month"
    ref_raw = request.args.get("ref_date", today.isoformat())
    try:
        ref_date = date.fromisoformat(ref_raw)
    except (TypeError, ValueError):
        ref_date = today

    if period == "week":
        start_default = date.fromordinal(ref_date.toordinal() - ref_date.weekday())
        end_default = date.fromordinal(start_default.toordinal() + 6)
    elif period == "year":
        start_default, end_default = date(ref_date.year, 1, 1), date(ref_date.year, 12, 31)
    else:
        start_default = ref_date.replace(day=1)
        next_month = date(ref_date.year + (ref_date.month == 12),
                          1 if ref_date.month == 12 else ref_date.month + 1, 1)
        end_default = date.fromordinal(next_month.toordinal() - 1)

    try:
        start_date = date.fromisoformat(request.args.get("start_date", start_default.isoformat()))
        end_date = date.fromisoformat(request.args.get("end_date", end_default.isoformat()))
    except (TypeError, ValueError):
        start_date, end_date = start_default, end_default
    if end_date < start_date:
        start_date, end_date = end_date, start_date

    new_query = Student.query.filter(Student.admission_date >= start_date,
                                     Student.admission_date <= end_date)
    stopped_query = Student.query.filter(Student.status == "Đã nghỉ",
                                         Student.leave_date >= start_date,
                                         Student.leave_date <= end_date)
    new_students = new_query.order_by(Student.admission_date.desc(), Student.full_name).all()
    stopped_students = stopped_query.order_by(Student.leave_date.desc(), Student.full_name).all()

    return render_template(
        "student_movement_report.html", period=period, ref_date=ref_date,
        start_date=start_date, end_date=end_date,
        new_students=new_students, stopped_students=stopped_students,
        new_count=len(new_students), stopped_count=len(stopped_students)
    )


@app.route("/student-movement-report/export")
@login_required
def student_movement_report_export():
    """Xuất Excel báo cáo biến động học sinh; không truy vấn hay phụ thuộc học phí."""
    today = date.today()
    period = request.args.get("period", "month").lower()
    if period not in ("week", "month", "year"):
        period = "month"
    ref_raw = request.args.get("ref_date", today.isoformat())
    try:
        ref_date = date.fromisoformat(ref_raw)
    except (TypeError, ValueError):
        ref_date = today
    if period == "week":
        start_default = date.fromordinal(ref_date.toordinal() - ref_date.weekday())
        end_default = date.fromordinal(start_default.toordinal() + 6)
    elif period == "year":
        start_default, end_default = date(ref_date.year, 1, 1), date(ref_date.year, 12, 31)
    else:
        start_default = ref_date.replace(day=1)
        next_month = date(ref_date.year + (ref_date.month == 12),
                          1 if ref_date.month == 12 else ref_date.month + 1, 1)
        end_default = date.fromordinal(next_month.toordinal() - 1)
    try:
        start_date = date.fromisoformat(request.args.get("start_date", start_default.isoformat()))
        end_date = date.fromisoformat(request.args.get("end_date", end_default.isoformat()))
    except (TypeError, ValueError):
        start_date, end_date = start_default, end_default
    if end_date < start_date:
        start_date, end_date = end_date, start_date

    new_students = Student.query.filter(
        Student.admission_date >= start_date, Student.admission_date <= end_date
    ).order_by(Student.admission_date, Student.full_name).all()
    stopped_students = Student.query.filter(
        Student.status == "Đã nghỉ", Student.leave_date >= start_date,
        Student.leave_date <= end_date
    ).order_by(Student.leave_date, Student.full_name).all()

    wb = Workbook()
    ws = wb.active
    ws.title = "Tong hop"
    ws.append(["BÁO CÁO BIẾN ĐỘNG HỌC SINH"])
    ws.append(["Từ ngày", start_date, "Đến ngày", end_date])
    ws.append(["Học sinh mới", len(new_students), "Học sinh đã nghỉ", len(stopped_students)])
    for name, records, date_label in [
        ("Hoc sinh moi", new_students, "Ngày vào học"),
        ("Hoc sinh da nghi", stopped_students, "Ngày nghỉ")
    ]:
        sh = wb.create_sheet(name)
        sh.append(["STT", "Mã học sinh", "Họ và tên", "Khối", "Mã lớp", "Giáo viên",
                   "SĐT học sinh", "SĐT phụ huynh", date_label])
        for idx, obj in enumerate(records, 1):
            sh.append([idx, obj.student_code, obj.full_name, obj.grade,
                       obj.classroom.code if obj.classroom else "",
                       obj.classroom.teacher_name if obj.classroom else "",
                       obj.student_phone or "", obj.parent_phone or "",
                       obj.admission_date if date_label == "Ngày vào học" else obj.leave_date])
        from openpyxl.styles import Font, PatternFill, Alignment
        from openpyxl.utils import get_column_letter
        for cell in sh[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="2458AD")
            cell.alignment = Alignment(horizontal="center")
        for col, width in enumerate([8, 17, 28, 12, 18, 24, 20, 20, 17], 1):
            sh.column_dimensions[get_column_letter(col)].width = width
        for row in sh.iter_rows(min_row=2, min_col=9, max_col=9):
            row[0].number_format = "dd/mm/yyyy"
        sh.freeze_panes = "A2"
        sh.auto_filter.ref = sh.dimensions
    stream = BytesIO()
    wb.save(stream)
    stream.seek(0)
    log_activity("EXPORT", "Báo cáo", target="Biến động học sinh", detail=f"Xuất Excel biến động HS từ {start_date} đến {end_date}")
    return send_file(stream, as_attachment=True,
                     download_name=f"TrungTamSo1_BaoCaoBienDongHocSinh_{start_date}_{end_date}.xlsx",
                     mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


# Excel: mẫu học sinh đồng bộ đầy đủ với Form Thêm/Sửa học sinh.
EXCEL_MAP = {
    "subjects": (SubjectCatalog, ["code", "name"], ["Mã môn", "Tên môn"]),
    "grades": (GradeCatalog, ["code", "name"], ["Mã khối", "Tên khối"]),
    "teachers": (Teacher, ["code", "full_name", "subject", "status"], ["Mã giáo viên", "Họ tên giáo viên", "Môn dạy", "Trạng thái"]),
    "classes": (Classroom, ["code", "name", "teacher_name", "subject", "grade"], ["Mã lớp", "Tên lớp", "Giáo viên", "Môn học", "Khối"]),
    "students": (Student, [], ["Mã học sinh", "Họ và tên", "Khối", "Mã lớp", "Trường", "SĐT học sinh", "SĐT phụ huynh", "Ngày vào học", "Trạng thái", "Ngày nghỉ"]),
}


def _excel_text(value):
    """Chuẩn hóa ô Excel thành chuỗi, giữ nguyên số điện thoại dạng text."""
    if value is None:
        return ""
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value).strip()


def _excel_phone(value):
    value = _excel_text(value)
    digits = re.sub(r"\D", "", value)
    if digits == value and len(digits) == 9:
        return "0" + digits
    return value


def _excel_date(value, field_name, row_number):
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    raw = _excel_text(value)
    for fmt in ("%d/%m/%Y", "%Y-%m-%d", "%d-%m-%Y", "%m/%d/%Y"):
        try:
            return datetime.strptime(raw, fmt).date()
        except ValueError:
            pass
    raise ValueError(f"Dòng {row_number}: {field_name} không đúng định dạng ngày. Dùng dd/mm/yyyy.")


@app.route("/excel")
@login_required
def excel_page():
    return render_template("excel.html", datasets=EXCEL_MAP)


@app.route("/excel/export/<kind>")
@login_required
def excel_export(kind):
    if kind not in EXCEL_MAP:
        return "Danh mục không hợp lệ", 404
    model, fields, headers = EXCEL_MAP[kind]
    wb = Workbook()
    ws = wb.active
    ws.title = "Du lieu"
    ws.append(headers)
    if kind == "students":
        for obj in Student.query.order_by(Student.id).all():
            ws.append([
                obj.student_code or "", obj.full_name or "", obj.grade or "",
                obj.classroom.code if obj.classroom else "", obj.school or "",
                obj.student_phone or "", obj.parent_phone or "",
                obj.admission_date, obj.status or "Đang học", obj.leave_date,
            ])
        for row in ws.iter_rows(min_row=2, min_col=8, max_col=8):
            row[0].number_format = "dd/mm/yyyy"
        for row in ws.iter_rows(min_row=2, min_col=10, max_col=10):
            row[0].number_format = "dd/mm/yyyy"
        ws.column_dimensions["A"].width = 18
        ws.column_dimensions["B"].width = 30
        ws.column_dimensions["C"].width = 14
        ws.column_dimensions["D"].width = 20
        for col in "EFG": ws.column_dimensions[col].width = 22
        ws.column_dimensions["H"].width = 18
        ws.column_dimensions["I"].width = 18
        ws.column_dimensions["J"].width = 18
        guide = wb.create_sheet("Huong dan")
        guide.append(["HƯỚNG DẪN NHẬP DANH SÁCH HỌC SINH"])
        guide.append(["1. Giữ nguyên tên và thứ tự 10 cột trong sheet Du lieu."])
        guide.append(["2. Mã học sinh có thể để trống; hệ thống tự cấp mã khi nhập."])
        guide.append(["3. Họ và tên, Khối là bắt buộc. Khối phải có trong Danh mục khối."])
        guide.append(["4. Mã lớp phải trùng chính xác Mã lớp đã khai báo; để trống nếu chưa xếp lớp."])
        guide.append(["5. Điện thoại nên định dạng Text để giữ số 0 ở đầu."])
        guide.append(["6. Ngày vào học / Ngày nghỉ dùng dd/mm/yyyy; Ngày vào học để trống sẽ lấy ngày hiện tại."])
        guide.append(["7. Trạng thái chỉ nhận: Đang học hoặc Đã nghỉ. Ngày nghỉ có thể để trống."])
        guide.append(["8. Mã học sinh đã tồn tại hoặc bị lặp trong tệp sẽ bị từ chối; dữ liệu cũ không bị ghi đè."])
        guide.column_dimensions["A"].width = 115
    else:
        for obj in model.query.order_by(model.id).all():
            ws.append([getattr(obj, field, "") for field in fields])
        from openpyxl.utils import get_column_letter
        for i in range(1, len(fields)+1):
            ws.column_dimensions[get_column_letter(i)].width = 25
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions
    from openpyxl.styles import Font, PatternFill, Alignment
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="2458AD")
        cell.alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[1].height = 28
    stream = BytesIO()
    wb.save(stream)
    stream.seek(0)
    log_activity("EXPORT", "Excel", target=kind, detail=f"Xuất dữ liệu Excel phân mục '{kind}'")
    return send_file(stream, as_attachment=True, download_name=f"TrungTamSo1_{kind}.xlsx", mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


@app.route("/excel/import/<kind>", methods=["POST"])
@login_required
def excel_import(kind):
    if kind not in EXCEL_MAP:
        return "Danh mục không hợp lệ", 404
    if current_user().role != "admin":
        flash("Chỉ quản trị viên được nhập dữ liệu Excel.", "danger")
        return redirect(url_for("excel_page"))
    upload = request.files.get("file")
    if not upload or not upload.filename.lower().endswith(".xlsx"):
        flash("Vui lòng chọn tệp .xlsx hợp lệ.", "danger")
        return redirect(url_for("excel_page"))
    if upload.content_length and upload.content_length > 5*1024*1024:
        flash("Tệp vượt quá 5 MB.", "danger")
        return redirect(url_for("excel_page"))
    model, fields, headers = EXCEL_MAP[kind]
    try:
        content = upload.read(5*1024*1024+1)
        if len(content) > 5*1024*1024:
            raise ValueError("Tệp vượt quá 5 MB")
        wb = load_workbook(BytesIO(content), read_only=True, data_only=True)
        ws = wb["Du lieu"] if "Du lieu" in wb.sheetnames else wb.active
        rows = ws.iter_rows(values_only=True)
        header = next(rows, None)
        if not header or [str(x or "").strip() for x in header[:len(headers)]] != headers:
            raise ValueError("Tiêu đề cột không đúng mẫu. Hãy tải tệp mẫu bằng nút Xuất Excel.")

        count = 0
        if kind == "students":
            grades = {str(o.name).strip() for o in GradeCatalog.query.all()}
            classrooms = {str(o.code).strip().casefold(): o for o in Classroom.query.all()}
            existing_codes = {str(x[0]).strip().casefold() for x in db.session.query(Student.student_code).all()}
            numeric_codes = []
            for code in existing_codes:
                digits = "".join(ch for ch in code if ch.isdigit())
                if digits: numeric_codes.append(int(digits))
            next_code_number = max(numeric_codes or [0]) + 1
            pending_codes = set()
            pending_students = []
            for number, row in enumerate(rows, 2):
                if number > 5001:
                    raise ValueError("Tối đa 5.000 dòng mỗi lần nhập")
                values = list(row[:10]) if row else []
                values += [None] * (10 - len(values))
                if not any(v not in (None, "") for v in values):
                    continue
                code = _excel_text(values[0])
                name = _excel_text(values[1])
                grade = _excel_text(values[2])
                class_code = _excel_text(values[3])
                school = _excel_text(values[4])
                student_phone = _excel_phone(values[5])
                parent_phone = _excel_phone(values[6])
                admission_date = _excel_date(values[7], "Ngày vào học", number) or date.today()
                status = _excel_text(values[8]) or "Đang học"
                leave_date = _excel_date(values[9], "Ngày nghỉ", number)
                if not name:
                    raise ValueError(f"Dòng {number}: thiếu Họ và tên")
                if not grade:
                    raise ValueError(f"Dòng {number}: thiếu Khối")
                if grades and grade not in grades:
                    raise ValueError(f"Dòng {number}: khối '{grade}' chưa được khai báo trong Danh mục khối")
                if status not in ("Đang học", "Đã nghỉ"):
                    raise ValueError(f"Dòng {number}: Trạng thái chỉ nhận 'Đang học' hoặc 'Đã nghỉ'")
                if status == "Đã nghỉ" and not leave_date:
                    leave_date = date.today()
                if status == "Đang học":
                    leave_date = None
                classroom = None
                if class_code:
                    classroom = classrooms.get(class_code.casefold())
                    if not classroom:
                        raise ValueError(f"Dòng {number}: không tìm thấy Mã lớp '{class_code}'")
                    if classroom.grade and classroom.grade != grade:
                        raise ValueError(f"Dòng {number}: Khối '{grade}' không khớp khối của lớp '{class_code}'")
                if not code:
                    while True:
                        code = f"HS{next_code_number:04d}"
                        next_code_number += 1
                        if code.casefold() not in existing_codes and code.casefold() not in pending_codes:
                            break
                key = code.casefold()
                if key in existing_codes or key in pending_codes:
                    raise ValueError(f"Dòng {number}: Mã học sinh '{code}' đã tồn tại hoặc bị lặp trong tệp")
                pending_codes.add(key)
                pending_students.append(Student(
                    student_code=code, full_name=name, grade=grade, school=school,
                    student_phone=student_phone, parent_phone=parent_phone,
                    classroom_id=classroom.id if classroom else None,
                    admission_date=admission_date, status=status, leave_date=leave_date,
                ))
            db.session.add_all(pending_students)
            count = len(pending_students)
        else:
            existing = {str(getattr(o, fields[0])).casefold() for o in model.query.all()}
            subjects = {o.name for o in SubjectCatalog.query.all()}
            grades = {o.name for o in GradeCatalog.query.all()}
            teachers = {o.full_name for o in Teacher.query.all()}
            for number, row in enumerate(rows, 2):
                if number > 5001:
                    raise ValueError("Tối đa 5.000 dòng mỗi lần nhập")
                values = [_excel_text(v) for v in row[:len(fields)]]
                if not any(values): continue
                if len(values) != len(fields) or not values[0] or not values[1]:
                    raise ValueError(f"Dòng {number}: thiếu mã hoặc tên")
                if values[0].casefold() in existing:
                    raise ValueError(f"Dòng {number}: mã {values[0]} đã tồn tại hoặc trùng trong tệp")
                data = dict(zip(fields, values))
                if kind == "teachers" and data["subject"] not in subjects: raise ValueError(f"Dòng {number}: môn dạy chưa khai báo")
                if kind == "teachers" and data["status"] not in ("Đang dạy", "Tạm ngưng"): raise ValueError(f"Dòng {number}: trạng thái không hợp lệ")
                if kind == "classes" and (data["subject"] not in subjects or data["grade"] not in grades or (data["teacher_name"] and data["teacher_name"] not in teachers)): raise ValueError(f"Dòng {number}: môn, khối hoặc giáo viên chưa khai báo")
                if kind == "subjects": subjects.add(data["name"])
                if kind == "grades": grades.add(data["name"])
                if kind == "teachers": teachers.add(data["full_name"])
                db.session.add(model(**data))
                existing.add(values[0].casefold())
                count += 1
        db.session.commit()
        log_activity("IMPORT", "Excel", target=kind, detail=f"Nhập thành công {count} dòng từ tệp '{upload.filename}'")
        flash(f"Đã nhập thành công {count} dòng. Không ghi đè bản ghi cũ.", "success")
    except Exception as exc:
        db.session.rollback()
        flash(f"Không thể nhập Excel: {exc}", "danger")
    return redirect(url_for("excel_page"))


@app.route("/health")
def health():
    try:
        db.session.execute(text("SELECT 1"))
        database_status = "connected"
        database_engine = db.engine.dialect.name
    except Exception:
        db.session.rollback()
        database_status = "error"
        database_engine = "unknown"
    return {"status": "ok" if database_status == "connected" else "error",
            "database": database_engine, "database_status": database_status,
            "time": datetime.now().isoformat(timespec="seconds")}


# ============================================================
# DIEM DANH THEO BUOI HOC - ROUTE RIENG, KHONG THAY ROUTE CU
# ============================================================

def _can_access_session_meeting(meeting, user):
    if user is None:
        return False

    return user.role in ("admin", "staff")


def _session_attendance_date():
    raw = (request.args.get("date") or "").strip()
    if raw:
        try:
            return datetime.strptime(raw, "%Y-%m-%d").date()
        except ValueError:
            pass
    return date.today()


@app.route("/session-attendance")
@login_required
def session_attendance_list():
    user = current_user()
    selected_date = _session_attendance_date()

    meetings = ClassMeeting.query.filter_by(
        meeting_date=selected_date
    ).order_by(
        ClassMeeting.start_time,
        ClassMeeting.class_name_snapshot
    ).all()

    meetings = [
        meeting for meeting in meetings
        if meeting.status not in ("Đã hủy", "Đã huỷ", "Hủy")
        and _can_access_session_meeting(meeting, user)
    ]

    return render_template(
        "session_attendance_list.html",
        meetings=meetings,
        selected_date=selected_date,
    )


@app.route("/session-attendance/<int:meeting_id>")
@login_required
def session_attendance_detail(meeting_id):
    user = current_user()
    meeting = db.session.get(ClassMeeting, meeting_id)

    if meeting is None:
        flash("Không tìm thấy buổi học.", "error")
        return redirect(url_for("session_attendance_list"))

    if not _can_access_session_meeting(meeting, user):
        flash("Bạn không có quyền xem buổi học này.", "error")
        return redirect(url_for("session_attendance_list"))

    roster = ClassMeetingStudent.query.filter_by(
        meeting_id=meeting.id
    ).order_by(
        ClassMeetingStudent.student_name_snapshot,
        ClassMeetingStudent.student_code_snapshot
    ).all()

    roster_ids = [item.id for item in roster]
    attendance_rows = []
    if roster_ids:
        attendance_rows = SessionAttendance.query.filter(
            SessionAttendance.meeting_student_id.in_(roster_ids)
        ).all()

    attendance_by_roster = {
        row.meeting_student_id: row for row in attendance_rows
    }

    csrf_token = secrets.token_urlsafe(32)
    csrf_tokens = session.get("session_attendance_csrf_tokens", {})
    csrf_tokens[csrf_token] = meeting.id

    while len(csrf_tokens) > 20:
        csrf_tokens.pop(next(iter(csrf_tokens)))

    session["session_attendance_csrf_tokens"] = csrf_tokens

    return render_template(
        "session_attendance_detail.html",
        csrf_token=csrf_token,
        meeting=meeting,
        roster=roster,
        attendance_by_roster=attendance_by_roster,
        allowed_statuses=[
            "Có mặt", "Đi trễ", "Vắng có phép", "Vắng không phép"
        ],
    )


@app.route(
    "/session-attendance/<int:meeting_id>/save",
    methods=["POST"]
)
@login_required
def session_attendance_save(meeting_id):
    user = current_user()
    submitted_token = request.form.get("csrf_token", "")
    csrf_tokens = session.get("session_attendance_csrf_tokens", {})
    token_meeting_id = (
        csrf_tokens.pop(submitted_token, None)
        if submitted_token else None
    )
    session["session_attendance_csrf_tokens"] = csrf_tokens

    if token_meeting_id != meeting_id:
        flash("Phien diem danh khong hop le hoac da het han. Vui long tai lai trang.", "error")
        return redirect(url_for("session_attendance_list"))

    meeting = db.session.get(ClassMeeting, meeting_id)

    if meeting is None:
        flash("Không tìm thấy buổi học.", "error")
        return redirect(url_for("session_attendance_list"))

    if not _can_access_session_meeting(meeting, user):
        flash("Bạn không có quyền điểm danh buổi học này.", "error")
        return redirect(url_for("session_attendance_list"))

    if meeting.status in ("Đã hủy", "Đã huỷ", "Hủy"):
        flash("Buổi học đã bị hủy, không thể điểm danh.", "error")
        return redirect(url_for(
            "session_attendance_detail", meeting_id=meeting.id
        ))

    roster = ClassMeetingStudent.query.filter_by(
        meeting_id=meeting.id
    ).order_by(ClassMeetingStudent.id).all()

    allowed = {"Có mặt", "Đi trễ", "Vắng có phép", "Vắng không phép"}
    submitted = []

    for item in roster:
        raw_status = request.form.get(f"status_{item.id}", "")
        if raw_status not in allowed:
            flash(
                "Dữ liệu điểm danh không hợp lệ. Vui lòng kiểm tra lại.",
                "error"
            )
            return redirect(url_for(
                "session_attendance_detail", meeting_id=meeting.id
            ))

        note = (request.form.get(f"note_{item.id}", "") or "").strip()[:250]
        submitted.append((item.id, raw_status, note))

    try:
        for roster_id, status, note in submitted:
            record_session_attendance(
                meeting_student_id=roster_id,
                status=status,
                note=note,
                user=user,
                reason="Lưu điểm danh trên màn hình buổi học",
                commit=False,
            )

        db.session.commit()
        log_activity(
            "SAVE",
            "Điểm danh buổi học",
            target=f"{meeting.class_name_snapshot} ({meeting.meeting_date.strftime('%d/%m/%Y')} {meeting.start_time})",
            detail=f"Lưu điểm danh buổi học ({len(submitted)} học sinh)",
            user_obj=user,
        )
        flash("Đã lưu điểm danh buổi học.", "success")
    except Exception:
        db.session.rollback()
        app.logger.exception("Loi luu diem danh theo buoi hoc")
        flash(
            "Có lỗi khi lưu điểm danh. Vui lòng kiểm tra dữ liệu trước khi thử lại.",
            "error"
        )

    return redirect(url_for(
        "session_attendance_detail", meeting_id=meeting.id
    ))


def _session_report_filters():
    """Đọc và chuẩn hóa bộ lọc báo cáo điểm danh."""
    today = date.today()

    raw_start = (request.args.get("start_date") or "").strip()
    raw_end = (request.args.get("end_date") or "").strip()

    try:
        start_date = date.fromisoformat(raw_start) if raw_start else today.replace(day=1)
    except ValueError:
        start_date = today.replace(day=1)

    try:
        end_date = date.fromisoformat(raw_end) if raw_end else today
    except ValueError:
        end_date = today

    if start_date > end_date:
        start_date, end_date = end_date, start_date

    raw_class_id = (request.args.get("class_id") or "").strip()
    try:
        class_id = int(raw_class_id) if raw_class_id else None
        if class_id is not None and class_id <= 0:
            class_id = None
    except ValueError:
        class_id = None

    actor = (request.args.get("actor") or "").strip()

    return {
        "start_date": start_date,
        "end_date": end_date,
        "class_id": class_id,
        "actor": actor,
    }


def _build_session_attendance_report():
    """Đọc dữ liệu báo cáo điểm danh trực tiếp từ bảng Attendance."""
    filters = _session_report_filters()

    start_date = filters["start_date"]
    end_date = filters["end_date"]
    class_id = filters["class_id"]
    actor = filters["actor"]

    query = (
        db.session.query(Attendance, Student, Classroom)
        .join(Student, Student.id == Attendance.student_id)
        .outerjoin(Classroom, Classroom.id == Student.classroom_id)
        .filter(
            Attendance.attendance_date >= start_date,
            Attendance.attendance_date <= end_date,
        )
    )

    if class_id:
        query = query.filter(Student.classroom_id == class_id)

    if actor:
        query = query.filter(Attendance.recorded_by == actor)

    rows = query.order_by(
        Attendance.attendance_date.desc(),
        Classroom.code.asc(),
        db.func.cast(db.func.substr(Student.student_code, 3), db.Integer).asc(),
        Student.student_code.asc(),
        Attendance.id.desc(),
    ).all()

    detail_rows = []
    present = 0
    late = 0
    excused = 0
    unexcused = 0
    unrecorded = 0

    for att, student, classroom in rows:
        raw_status = (att.status or "").strip()

        if raw_status in ("Có", "Có mặt"):
            norm_status = "Có mặt"
            present += 1
        elif raw_status == "Đi trễ":
            norm_status = "Đi trễ"
            late += 1
        elif raw_status == "Vắng có phép":
            norm_status = "Vắng có phép"
            excused += 1
        elif raw_status in ("Vắng", "Vắng không phép"):
            norm_status = "Vắng không phép"
            unexcused += 1
        elif not raw_status:
            norm_status = "Chưa điểm danh"
            unrecorded += 1
        else:
            norm_status = raw_status
            present += 1

        recorder_name = att.recorded_by or ""
        class_code = classroom.code if classroom else ""
        class_name = classroom.name if classroom else "Chưa xếp lớp"

        detail_rows.append({
            "meeting_id": att.id,
            "meeting_date": att.attendance_date,
            "date": att.attendance_date,
            "start_time": "",
            "end_time": "",
            "class_id": classroom.id if classroom else None,
            "class_code": class_code,
            "class_name": class_name,
            "subject": classroom.subject if classroom else "",
            "teacher": classroom.teacher_name if classroom else "",
            "student_code": student.student_code or "",
            "student_name": student.full_name or "",
            "status": norm_status,
            "raw_status": raw_status,
            "note": att.note or "",
            "recorder": recorder_name,
            "recorded_at": None,
        })

    total = len(detail_rows)
    recorded = present + late + excused + unexcused
    attendance_rate = (
        round((present + late) * 100 / recorded, 2)
        if recorded else 0
    )

    class_options = (
        db.session.query(Classroom.id, Classroom.name)
        .join(Student, Student.classroom_id == Classroom.id)
        .join(Attendance, Attendance.student_id == Student.id)
        .filter(
            Attendance.attendance_date >= start_date,
            Attendance.attendance_date <= end_date,
        )
        .distinct()
        .order_by(Classroom.name.asc())
        .all()
    )

    actor_rows = (
        db.session.query(Attendance.recorded_by)
        .join(Student, Student.id == Attendance.student_id)
        .filter(
            Attendance.attendance_date >= start_date,
            Attendance.attendance_date <= end_date,
            Attendance.recorded_by.isnot(None),
            Attendance.recorded_by != "",
        )
    )
    if class_id:
        actor_rows = actor_rows.filter(Student.classroom_id == class_id)

    actor_options = sorted(
        {r[0].strip() for r in actor_rows.distinct().all() if r[0] and r[0].strip()},
        key=str.casefold,
    )

    return {
        "start_date": start_date,
        "end_date": end_date,
        "class_id": class_id,
        "actor": actor,
        "class_options": class_options,
        "actor_options": actor_options,
        "counts": {
            "total": total,
            "present": present,
            "late": late,
            "excused": excused,
            "unexcused": unexcused,
            "unrecorded": unrecorded,
        },
        "total_meetings": len({
            (r["date"], r["class_id"]) for r in detail_rows
        }),
        "total": total,
        "present": present,
        "late": late,
        "excused": excused,
        "unexcused": unexcused,
        "unrecorded": unrecorded,
        "recorded": recorded,
        "attendance_rate": attendance_rate,
        "detail_rows": detail_rows,
        "audit_details": [],
    }


@app.route("/session-attendance/reports")
@login_required
def session_attendance_reports():
    user = current_user()

    if not user or user.role not in ("admin", "staff"):
        flash("Bạn không có quyền xem báo cáo điểm danh.", "error")
        return redirect(url_for("dashboard"))

    report = _build_session_attendance_report()

    return render_template(
        "session_attendance_reports.html",
        **report,
    )


@app.route("/session-attendance/reports/export")
@login_required
def session_attendance_reports_export():
    user = current_user()

    if not user or user.role not in ("admin", "staff"):
        flash("Bạn không có quyền xuất báo cáo điểm danh.", "error")
        return redirect(url_for("dashboard"))

    report = _build_session_attendance_report()

    workbook = Workbook()

    summary = workbook.active
    summary.title = "Tong hop"

    summary.append(["BAO CAO TONG HOP DIEM DANH"])
    summary.append(["Tu ngay", report["start_date"].isoformat()])
    summary.append(["Den ngay", report["end_date"].isoformat()])
    summary.append(["So buoi hoc", report["total_meetings"]])
    summary.append(["Tong luot hoc sinh", report["total"]])
    summary.append(["Co mat", report["present"]])
    summary.append(["Di tre", report["late"]])
    summary.append(["Vang co phep", report["excused"]])
    summary.append(["Vang khong phep", report["unexcused"]])
    summary.append(["Chua diem danh", report["unrecorded"]])
    summary.append(["Da ghi nhan", report["recorded"]])
    summary.append(["Ty le co mat/di tre (%)", report["attendance_rate"]])

    detail = workbook.create_sheet("Chi tiet")

    detail.append([
        "Ngay hoc",
        "Gio bat dau",
        "Gio ket thuc",
        "Ma lop",
        "Ten lop",
        "Mon hoc",
        "Giao vien",
        "Ma hoc sinh",
        "Ten hoc sinh",
        "Trang thai",
        "Ghi chu",
        "Nhan vien diem danh",
        "Thoi diem ghi nhan",
    ])

    for row in report["detail_rows"]:
        detail.append([
            row["meeting_date"].isoformat(),
            row["start_time"],
            row["end_time"],
            row["class_code"],
            row["class_name"],
            row["subject"],
            row["teacher"],
            row["student_code"],
            row["student_name"],
            row["status"],
            row["note"],
            row["recorder"],
            (
                row["recorded_at"].strftime("%d/%m/%Y %H:%M:%S")
                if row["recorded_at"] else ""
            ),
        ])

    history = workbook.create_sheet("Lich su sua")

    history.append([
        "Ngay hoc",
        "Gio hoc",
        "Lop",
        "Ma hoc sinh",
        "Ten hoc sinh",
        "Trang thai cu",
        "Trang thai moi",
        "Ghi chu cu",
        "Ghi chu moi",
        "Nguoi chinh sua",
        "Ly do",
        "Thoi diem chinh sua",
    ])

    for row in report["audit_details"]:
        history.append([
            row["meeting_date"].isoformat(),
            row["start_time"],
            row["class_name"],
            row["student_code"],
            row["student_name"],
            row["old_status"],
            row["new_status"],
            row["old_note"],
            row["new_note"],
            row["changed_by"],
            row["reason"],
            (
                row["changed_at"].strftime("%d/%m/%Y %H:%M:%S")
                if row["changed_at"] else ""
            ),
        ])

    for sheet in workbook.worksheets:
        sheet.freeze_panes = "A2"
        sheet.auto_filter.ref = sheet.dimensions

        for column_cells in sheet.columns:
            max_length = 0
            column_letter = column_cells[0].column_letter

            for cell in column_cells:
                value = str(cell.value or "")
                max_length = max(max_length, len(value))

            sheet.column_dimensions[column_letter].width = min(
                max(max_length + 2, 12),
                40,
            )

    output = BytesIO()
    workbook.save(output)
    output.seek(0)

    filename = (
        "bao_cao_diem_danh_"
        + report["start_date"].strftime("%Y%m%d")
        + "_"
        + report["end_date"].strftime("%Y%m%d")
        + ".xlsx"
    )

    log_activity("EXPORT", "Báo cáo", target="Báo cáo điểm danh buổi học", detail=f"Xuất Excel {filename}", user_obj=user)
    return send_file(
        output,
        as_attachment=True,
        download_name=filename,
        mimetype=(
            "application/vnd.openxmlformats-officedocument."
            "spreadsheetml.sheet"
        ),
    )


@app.route("/activity-logs")
@admin_required
def activity_logs():
    q = request.args.get("q", "").strip()
    username = request.args.get("username", "").strip()
    module = request.args.get("module", "").strip()
    action = request.args.get("action", "").strip()
    date_from = request.args.get("date_from", "").strip()
    date_to = request.args.get("date_to", "").strip()

    query = SystemActivityLog.query
    if username:
        query = query.filter(SystemActivityLog.username == username)
    if module:
        query = query.filter(SystemActivityLog.module == module)
    if action:
        query = query.filter(SystemActivityLog.action == action)
    if date_from:
        try:
            d_from = datetime.combine(date.fromisoformat(date_from), datetime.min.time())
            query = query.filter(SystemActivityLog.created_at >= d_from)
        except ValueError:
            pass
    if date_to:
        try:
            d_to = datetime.combine(date.fromisoformat(date_to), datetime.max.time())
            query = query.filter(SystemActivityLog.created_at <= d_to)
        except ValueError:
            pass
    if q:
        like = f"%{q}%"
        query = query.filter(db.or_(
            SystemActivityLog.username.ilike(like),
            SystemActivityLog.display_name.ilike(like),
            SystemActivityLog.target.ilike(like),
            SystemActivityLog.detail.ilike(like),
            SystemActivityLog.ip_address.ilike(like),
        ))

    logs = query.order_by(SystemActivityLog.created_at.desc(), SystemActivityLog.id.desc()).limit(300).all()
    usernames = [r[0] for r in db.session.query(SystemActivityLog.username).distinct().order_by(SystemActivityLog.username).all() if r[0]]
    modules = [r[0] for r in db.session.query(SystemActivityLog.module).distinct().order_by(SystemActivityLog.module).all() if r[0]]
    actions = [r[0] for r in db.session.query(SystemActivityLog.action).distinct().order_by(SystemActivityLog.action).all() if r[0]]

    return render_template(
        "activity_logs.html",
        logs=logs,
        q=q,
        username=username,
        module=module,
        action=action,
        date_from=date_from,
        date_to=date_to,
        usernames=usernames,
        modules=modules,
        actions=actions,
    )


def init_database():
    os.makedirs(os.path.join(BASE_DIR, "data"), exist_ok=True)
    with app.app_context():
        db.create_all()
        # Bổ sung khóa liên kết lớp cho CSDL V3.3 cũ (SQLite không tự thêm cột qua create_all).
        from sqlalchemy import inspect, text
        tuition_columns = {c["name"] for c in inspect(db.engine).get_columns("tuition_payment")}
        if "paid_amount" not in tuition_columns:
            db.session.execute(text("ALTER TABLE tuition_payment ADD COLUMN paid_amount INTEGER NOT NULL DEFAULT 0"))
            db.session.execute(text("UPDATE tuition_payment SET paid_amount = CASE WHEN status = 'Đã đóng' THEN amount ELSE 0 END"))
            db.session.commit()
        classroom_columns = {c["name"] for c in inspect(db.engine).get_columns("classroom")}
        if "default_tuition" not in classroom_columns:
            db.session.execute(text("ALTER TABLE classroom ADD COLUMN default_tuition INTEGER NOT NULL DEFAULT 0"))
            db.session.commit()
        columns = {c["name"] for c in inspect(db.engine).get_columns("study_schedule")}
        if "classroom_id" not in columns:
            db.session.execute(text("ALTER TABLE study_schedule ADD COLUMN classroom_id INTEGER"))
            db.session.commit()
        # Chuyển mỗi lịch đơn V3.3 thành một buổi học; kiểm tra tồn tại để chạy lặp an toàn.
        for old in StudySchedule.query.order_by(StudySchedule.id).all():
            if not ScheduleSession.query.filter_by(schedule_id=old.id).first():
                day_order = {day: i + 1 for i, day in enumerate(WEEKDAYS)}
                db.session.add(ScheduleSession(schedule_id=old.id, weekday=old.weekday,
                    weekday_order=day_order.get(old.weekday, 8), start_time=old.start_time,
                    end_time=old.end_time, campus=old.campus or "Cơ sở 1", room=old.room or "", note=old.note or ""))
                match = Classroom.query.filter(db.or_(Classroom.name == old.class_name, Classroom.code == old.class_name)).first()
                if match and not old.classroom_id:
                    old.classroom_id = match.id
        db.session.commit()
        # Bổ sung danh mục từ dữ liệu hiện hữu, không ghi đè hồ sơ.
        for value in sorted({x[0] for x in db.session.query(Classroom.subject).all()} |
                            {x[0] for x in db.session.query(Teacher.subject).all()}):
            if value and not SubjectCatalog.query.filter_by(name=value).first():
                db.session.add(SubjectCatalog(code="MON" + str(SubjectCatalog.query.count() + 1).zfill(3), name=value))
                db.session.flush()
        for value in sorted({x[0] for x in db.session.query(Classroom.grade).all()} |
                            {x[0] for x in db.session.query(Student.grade).all()}):
            if value and not GradeCatalog.query.filter_by(name=value).first():
                db.session.add(GradeCatalog(code="KHOI" + str(GradeCatalog.query.count() + 1).zfill(3), name=value))
                db.session.flush()
        db.session.commit()
        if not User.query.filter_by(username="admin").first():
            admin = User(username="admin", display_name="Quản trị viên", role="admin")
            admin.set_password(os.environ.get("INITIAL_ADMIN_PASSWORD", "ChangeMe123!"))
            db.session.add(admin)
            db.session.commit()
        if Classroom.query.count() == 0:
            db.session.add_all([
                Classroom(code="12T-NC-CTHANH", name="Toán 12 nâng cao", subject="Toán", grade="12",
                          teacher_name="Giáo viên mẫu", schedule="Thứ 3, Thứ 5 · 18:00–19:30",
                          campus="Cơ sở 1", room="P.01"),
                Classroom(code="11A-CB", name="Anh 11 cơ bản", subject="Anh", grade="11",
                          teacher_name="Giáo viên mẫu", schedule="Thứ 2, Thứ 6 · 19:30–21:00",
                          campus="Cơ sở 2", room="P.02")
            ])
            db.session.commit()

init_database()
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)