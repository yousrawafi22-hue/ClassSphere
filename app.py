
# =========================================================
# EDUBRIDGE SMART MVP — ClassSphere + EduBridge
# Fichier unique : app.py
# =========================================================

# =========================================================
# IMPORTS
# =========================================================
import streamlit as st
import pandas as pd
import numpy as np
import random
import smtplib
import os
import re
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime, timedelta
from pymongo import MongoClient
from bson.objectid import ObjectId
import bcrypt
import folium
from streamlit_folium import st_folium

# =========================================================
# CONFIGURATION
# =========================================================
APP_NAME = "ClassSphere"
SCHOOL_NAME = "oran"

MONGO_URI = "mongodb+srv://yousraouafi5_db_user:b9AZZB0yaMRHQdME@classsphere.1fdpivi.mongodb.net/?retryWrites=true&w=majority"
DATABASE_NAME = "yousraouafi5_db_user"

ADMIN_EMAIL = "ouafiyousraps@gmail.com"
ADMIN_PASSWORD = "adminsara2027"

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 587
SMTP_USERNAME = "ouafiyousraps@gmail.com"
SMTP_PASSWORD = "1678198951"
SMTP_FROM = "ouafiyousraps@gmail.com"

UPLOAD_DIR = "uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)

LEVELS = ["ابتدائي", "متوسط", "ثانوي"]

# =========================================================
# DATABASE (MongoDB Atlas)
# =========================================================
client = MongoClient(MONGO_URI)
db = client[DATABASE_NAME]

users_col = db["users"]
schools_col = db["schools"]
classrooms_col = db["classrooms"]
lessons_col = db["lessons"]
exams_col = db["exams"]
submissions_col = db["exam_submissions"]
attendance_col = db["attendance"]
messages_col = db["messages"]
innovations_col = db["innovations"]
verify_codes_col = db["verification_codes"]
activity_col = db["activity"]

# =========================================================
# INDEX
# =========================================================
try:
    users_col.create_index("email", unique=True)
    schools_col.create_index("code", unique=True)
    users_col.create_index("role")
    users_col.create_index("school_id")
except Exception as e:
    print(f"[INDEX WARN] {e}")

# =========================================================
# SECURITY
# =========================================================
def hash_password(p: str) -> str:
    return bcrypt.hashpw(p.encode(), bcrypt.gensalt()).decode()

def verify_password(p: str, h: str) -> bool:
    try:
        return bcrypt.checkpw(p.encode(), h.encode())
    except Exception:
        return False

def gen_code() -> str:
    return str(random.randint(100000, 999999))

def log_activity(user_id, action: str):
    try:
        activity_col.insert_one({
            "user_id": user_id,
            "action": action,
            "at": datetime.utcnow(),
        })
    except Exception:
        pass

# =========================================================
# EMAIL
# =========================================================
def send_email(to: str, subject: str, body_html: str) -> bool:
    try:
        msg = MIMEMultipart("alternative")
        msg["From"] = SMTP_FROM
        msg["To"] = to
        msg["Subject"] = subject
        msg.attach(MIMEText(body_html, "html", "utf-8"))
        server = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20)
        server.starttls()
        server.login(SMTP_USERNAME, SMTP_PASSWORD)
        server.sendmail(SMTP_FROM, to, msg.as_string())
        server.quit()
        return True
    except Exception as e:
        print(f"[MAIL ERROR] {e}")
        return False

def send_verification_code(to: str, code: str) -> bool:
    body = f"""
    <div dir="rtl" style="font-family: Tahoma; padding:16px;">
    <h2>مرحباً بك في {APP_NAME}</h2>
    <p>رمز التحقق الخاص بك هو:</p>
    <h1 style="color:#1e40af; letter-spacing:6px;">{code}</h1>
    <p>صالح لمدة 15 دقيقة.</p>
    <p style="color:#888; font-size:12px;">إذا لم تطلب هذا الرمز فتجاهل الرسالة.</p>
    </div>
    """
    return send_email(to, f"{APP_NAME} — رمز التحقق", body)

# =========================================================
# AUTHENTIFICATION
# =========================================================
def find_user_by_email(email: str):
    return users_col.find_one({"email": email.lower().strip()})

def create_user(email, password, full_name, role, school_id=None,
                level=None, subject=None, extra=None, pending=True):
    email = email.lower().strip()
    if find_user_by_email(email):
        return None, "البريد مستعمل مسبقاً"
    doc = {
        "email": email,
        "password_hash": hash_password(password),
        "full_name": full_name,
        "role": role,
        "school_id": school_id,
        "level": level,
        "subject": subject,
        "extra": extra or {},
        "status": "pending" if pending else "active",
        "email_verified": False,
        "created_at": datetime.utcnow(),
    }
    res = users_col.insert_one(doc)
    doc["_id"] = res.inserted_id
    return doc, None

def login(email, password):
    u = find_user_by_email(email)
    if not u:
        return None, "بيانات خاطئة"
    if not verify_password(password, u["password_hash"]):
        return None, "بيانات خاطئة"
    if u["status"] == "pending":
        return None, "الحساب في انتظار موافقة مدير المؤسسة"
    if u["status"] == "disabled":
        return None, "الحساب معطّل"
    log_activity(u["_id"], "login")
    return u, None

def issue_verification(email: str) -> str:
    code = gen_code()
    verify_codes_col.insert_one({
        "email": email.lower().strip(),
        "code": code,
        "expires_at": datetime.utcnow() + timedelta(minutes=15),
        "used": False,
    })
    send_verification_code(email, code)
    return code

def verify_code(email: str, code: str) -> bool:
    rec = verify_codes_col.find_one({
        "email": email.lower().strip(),
        "code": code,
        "used": False,
        "expires_at": {"$gt": datetime.utcnow()},
    })
    if not rec:
        return False
    verify_codes_col.update_one({"_id": rec["_id"]}, {"$set": {"used": True}})
    users_col.update_one({"email": email.lower().strip()},
                         {"$set": {"email_verified": True}})
    return True

def ensure_admin():
    """Crée le compte admin principal s'il n'existe pas"""
    if not find_user_by_email(ADMIN_EMAIL):
        create_user(
            ADMIN_EMAIL, ADMIN_PASSWORD,
            "مسؤول النظام", "admin",
            pending=False, extra={"is_super_admin": True}
        )
        users_col.update_one(
            {"email": ADMIN_EMAIL.lower()},
            {"$set": {"email_verified": True, "status": "active"}}
        )

def ensure_demo_school():
    """Crée une école de démonstration si aucune n'existe"""
    if schools_col.count_documents({}) == 0:
        school_id = schools_col.insert_one({
            "name": "مؤسسة تجريبية - وهران",
            "wilaya": "وهران",
            "level": "متوسط",
            "code": "DEMO-ORAN-001",
            "lat": 35.6971,
            "lng": -0.6308,
            "created_at": datetime.utcnow(),
        }).inserted_id
        # Créer un directeur de démo
        if not find_user_by_email("director@demo.dz"):
            create_user(
                "director@demo.dz", "director123456",
                "مدير المؤسسة التجريبية", "director",
                school_id=school_id, pending=False
            )
            users_col.update_one(
                {"email": "director@demo.dz"},
                {"$set": {"email_verified": True, "status": "active"}}
            )
        # Créer un enseignant de démo
        if not find_user_by_email("teacher@demo.dz"):
            create_user(
                "teacher@demo.dz", "teacher123456",
                "أستاذ تجريبي", "teacher",
                school_id=school_id, subject="رياضيات", pending=False
            )
            users_col.update_one(
                {"email": "teacher@demo.dz"},
                {"$set": {"email_verified": True, "status": "active"}}
            )
        # Créer un élève de démo
        if not find_user_by_email("student@demo.dz"):
            create_user(
                "student@demo.dz", "student123456",
                "تلميذ تجريبي", "student",
                school_id=school_id, level="متوسط", pending=False
            )
            users_col.update_one(
                {"email": "student@demo.dz"},
                {"$set": {"email_verified": True, "status": "active"}}
            )

# Initialisation au démarrage
ensure_admin()
ensure_demo_school()
# =========================================================
# MODELS — USERS
# =========================================================
def list_pending_users(school_id):
    return list(users_col.find({
        "school_id": school_id,
        "status": "pending",
    }))

def approve_user(user_id):
    users_col.update_one({"_id": user_id}, {"$set": {"status": "active"}})

def reject_user(user_id):
    users_col.update_one({"_id": user_id}, {"$set": {"status": "disabled"}})

def disable_user(user_id):
    users_col.update_one({"_id": user_id}, {"$set": {"status": "disabled"}})

def reactivate_user(user_id):
    users_col.update_one({"_id": user_id}, {"$set": {"status": "active"}})

def list_school_users(school_id, role=None):
    q = {"school_id": school_id}
    if role:
        q["role"] = role
    return list(users_col.find(q))

def link_parent_child(parent_id, student_id):
    users_col.update_one(
        {"_id": parent_id},
        {"$addToSet": {"extra.children": student_id}}
    )

def get_user_by_id(user_id):
    try:
        return users_col.find_one({"_id": ObjectId(user_id)})
    except Exception:
        return None

# =========================================================
# MODELS — SCHOOLS
# =========================================================
def create_school(name, wilaya, level, code, lat=None, lng=None):
    doc = {
        "name": name, "wilaya": wilaya, "level": level, "code": code,
        "lat": lat, "lng": lng,
        "created_at": datetime.utcnow(),
    }
    return schools_col.insert_one(doc).inserted_id

def list_schools(wilaya=None, level=None):
    q = {}
    if wilaya:
        q["wilaya"] = wilaya
    if level:
        q["level"] = level
    return list(schools_col.find(q))

def get_school(school_id):
    try:
        return schools_col.find_one({"_id": ObjectId(school_id)})
    except Exception:
        return schools_col.find_one({"_id": school_id})

# =========================================================
# MODELS — CLASSROOMS
# =========================================================
def create_classroom(school_id, name, level, teacher_id=None):
    doc = {
        "school_id": school_id,
        "name": name,
        "level": level,
        "teacher_id": teacher_id,
        "students": [],
        "created_at": datetime.utcnow(),
    }
    return classrooms_col.insert_one(doc).inserted_id

def list_classrooms(school_id):
    return list(classrooms_col.find({"school_id": school_id}))

def add_student_to_class(classroom_id, student_id):
    classrooms_col.update_one(
        {"_id": classroom_id},
        {"$addToSet": {"students": student_id}}
    )

def remove_student_from_class(classroom_id, student_id):
    classrooms_col.update_one(
        {"_id": classroom_id},
        {"$pull": {"students": student_id}}
    )

def get_student_classrooms(student_id):
    return list(classrooms_col.find({"students": student_id}))

# =========================================================
# MODELS — LESSONS
# =========================================================
def create_lesson(teacher_id, classroom_id, subject, title, content,
                  file_path=None, video_url=None):
    doc = {
        "teacher_id": teacher_id,
        "classroom_id": classroom_id,
        "subject": subject,
        "title": title,
        "content": content,
        "file_path": file_path,
        "video_url": video_url,
        "created_at": datetime.utcnow(),
    }
    return lessons_col.insert_one(doc).inserted_id

def list_lessons(classroom_id):
    return list(lessons_col.find({"classroom_id": classroom_id})
                .sort("created_at", -1))

def list_teacher_lessons(teacher_id):
    return list(lessons_col.find({"teacher_id": teacher_id})
                .sort("created_at", -1))

# =========================================================
# MODELS — EXAMS
# =========================================================
def create_exam(teacher_id, classroom_id, subject, title,
                duration_min, questions, published=True):
    doc = {
        "teacher_id": teacher_id,
        "classroom_id": classroom_id,
        "subject": subject,
        "title": title,
        "duration_min": duration_min,
        "questions": questions,
        "published": published,
        "created_at": datetime.utcnow(),
    }
    return exams_col.insert_one(doc).inserted_id

def list_classroom_exams(classroom_id, published_only=True):
    q = {"classroom_id": classroom_id}
    if published_only:
        q["published"] = True
    return list(exams_col.find(q).sort("created_at", -1))

def submit_exam(exam_id, student_id, answers):
    exam = exams_col.find_one({"_id": exam_id})
    if not exam:
        return None
    auto_score = 0
    total_auto = 0
    for i, q in enumerate(exam["questions"]):
        if q.get("type") == "mcq":
            pts = q.get("points", 1)
            total_auto += pts
            if i < len(answers) and answers[i] == q.get("correct_index"):
                auto_score += pts
    doc = {
        "exam_id": exam_id,
        "student_id": student_id,
        "answers": answers,
        "auto_score": auto_score,
        "total_auto": total_auto,
        "manual_score": None,
        "manual_done": False,
        "submitted_at": datetime.utcnow(),
    }
    return submissions_col.insert_one(doc).inserted_id

def grade_manual(submission_id, score):
    submissions_col.update_one(
        {"_id": submission_id},
        {"$set": {"manual_score": score, "manual_done": True}}
    )

def list_submissions(exam_id):
    return list(submissions_col.find({"exam_id": exam_id}))

def list_pending_manual():
    return list(submissions_col.find({"manual_done": False}))

def student_results(student_id):
    return list(submissions_col.find({"student_id": student_id})
                .sort("submitted_at", -1))

# =========================================================
# MODELS — ATTENDANCE
# =========================================================
def mark_attendance(student_id, classroom_id, status, date_str):
    existing = attendance_col.find_one({
        "student_id": student_id,
        "date": date_str,
    })
    if existing:
        attendance_col.update_one(
            {"_id": existing["_id"]},
            {"$set": {"status": status}}
        )
        return existing["_id"]
    doc = {
        "student_id": student_id,
        "classroom_id": classroom_id,
        "status": status,
        "date": date_str,
        "created_at": datetime.utcnow(),
    }
    return attendance_col.insert_one(doc).inserted_id

def student_attendance(student_id):
    return list(attendance_col.find({"student_id": student_id})
                .sort("date", -1))

def classroom_attendance(classroom_id, date_str=None):
    q = {"classroom_id": classroom_id}
    if date_str:
        q["date"] = date_str
    return list(attendance_col.find(q))

# =========================================================
# MODELS — MESSAGES
# =========================================================
def send_message(from_id, to_id, subject, body):
    doc = {
        "from_id": from_id,
        "to_id": to_id,
        "subject": subject,
        "body": body,
        "read": False,
        "created_at": datetime.utcnow(),
    }
    return messages_col.insert_one(doc).inserted_id

def list_inbox(user_id):
    return list(messages_col.find({"to_id": user_id})
                .sort("created_at", -1))

def list_sent(user_id):
    return list(messages_col.find({"from_id": user_id})
                .sort("created_at", -1))

def mark_message_read(message_id):
    messages_col.update_one({"_id": message_id}, {"$set": {"read": True}})

# =========================================================
# MODELS — INNOVATION
# =========================================================
def create_innovation(author_id, title, problem, solution,
                      subject=None, level=None, wilaya=None):
    doc = {
        "author_id": author_id,
        "title": title,
        "problem": problem,
        "solution": solution,
        "subject": subject,
        "level": level,
        "wilaya": wilaya,
        "contributors": [author_id],
        "evidence": [],
        "schools_tested": [],
        "status": "draft",
        "created_at": datetime.utcnow(),
        "reviews": [],
    }
    return innovations_col.insert_one(doc).inserted_id

def list_innovations(status=None, subject=None, wilaya=None):
    q = {}
    if status:
        q["status"] = status
    if subject:
        q["subject"] = subject
    if wilaya:
        q["wilaya"] = wilaya
    return list(innovations_col.find(q).sort("created_at", -1))

def update_innovation_status(innovation_id, new_status):
    innovations_col.update_one(
        {"_id": innovation_id},
        {"$set": {"status": new_status}}
    )

def add_innovation_review(innovation_id, reviewer_id, rating, note):
    innovations_col.update_one(
        {"_id": innovation_id},
        {"$push": {"reviews": {
            "reviewer_id": reviewer_id,
            "rating": rating,
            "note": note,
            "at": datetime.utcnow(),
        }}}
    )

# =========================================================
# MODELS — REPORTS / STATS
# =========================================================
def school_stats(school_id):
    return {
        "students": users_col.count_documents({"school_id": school_id, "role": "student"}),
        "teachers": users_col.count_documents({"school_id": school_id, "role": "teacher"}),
        "staff": users_col.count_documents({"school_id": school_id, "role": "staff"}),
        "classrooms": classrooms_col.count_documents({"school_id": school_id}),
        "lessons": lessons_col.count_documents({}),
        "pending": users_col.count_documents({"school_id": school_id, "status": "pending"}),
    }

def wilaya_stats(wilaya):
    schools = list(schools_col.find({"wilaya": wilaya}))
    school_ids = [s["_id"] for s in schools]
    return {
        "schools": len(schools),
        "students": users_col.count_documents({
            "school_id": {"$in": school_ids}, "role": "student"
        }),
        "teachers": users_col.count_documents({
            "school_id": {"$in": school_ids}, "role": "teacher"
        }),
        "list": schools,
    }

def national_stats():
    return {
        "schools": schools_col.count_documents({}),
        "students": users_col.count_documents({"role": "student"}),
        "teachers": users_col.count_documents({"role": "teacher"}),
        "innovations": innovations_col.count_documents({}),
        "approved_innovations": innovations_col.count_documents({"status": "approved"}),
        "pending": users_col.count_documents({"status": "pending"}),
    }

# =========================================================
# HELPERS — FILES
# =========================================================
ALLOWED_EXT = {".pdf", ".png", ".jpg", ".jpeg", ".docx", ".pptx",
               ".xlsx", ".txt", ".mp4", ".mp3", ".zip"}

def save_upload(file_bytes, original_name, owner_id):
    from pathlib import Path
    ext = Path(original_name).suffix.lower()
    if ext not in ALLOWED_EXT:
        raise ValueError("نوع الملف غير مسموح")
    folder = os.path.join(UPLOAD_DIR, str(owner_id))
    os.makedirs(folder, exist_ok=True)
    safe = f"{len(os.listdir(folder)):04d}{ext}"
    path = os.path.join(folder, safe)
    with open(path, "wb") as f:
        f.write(file_bytes)
    return path

def valid_email(e):
    return bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", e or ""))

def valid_password(p):
    if len(p) < 8:
        return False, "كلمة المرور قصيرة جداً (8 أحرف على الأقل)"
    if not any(c.isdigit() for c in p):
        return False, "يجب أن تحتوي كلمة المرور على رقم"
    return True, ""
# =========================================================
# UI — AUTHENTIFICATION
# =========================================================
def render_auth():
    st.markdown(f"# 🎓 {APP_NAME}")
    st.caption("منصة تعليمية وإدارية ذكية")
    tabs = st.tabs(["🔐 تسجيل الدخول", "📝 إنشاء حساب", "✅ تفعيل البريد"])

    # ---- LOGIN ----
    with tabs[0]:
        email = st.text_input("البريد الإلكتروني", key="login_email")
        pwd = st.text_input("كلمة المرور", type="password", key="login_pwd")
        if st.button("دخول", key="btn_login"):
            u, err = login(email, pwd)
            if err:
                st.error(err)
            else:
                st.session_state["user"] = u
                st.success("تم الدخول بنجاح")
                st.rerun()

        st.markdown("---")
        st.subheader("نسيت كلمة المرور؟")
        fp_email = st.text_input("بريدك الإلكتروني", key="fp_email")
        if st.button("إرسال رمز إعادة التعيين", key="btn_fp"):
            u = find_user_by_email(fp_email)
            if u:
                issue_verification(fp_email)
                st.success("تم إرسال الرمز إلى بريدك")
            else:
                st.error("البريد غير موجود")

    # ---- SIGNUP ----
    with tabs[1]:
        full_name = st.text_input("الاسم الكامل", key="su_name")
        email = st.text_input("البريد الإلكتروني", key="su_email")
        pwd = st.text_input("كلمة المرور", type="password", key="su_pwd")
        role = st.selectbox(
            "الدور",
            ["teacher", "student", "staff", "director", "inspector", "parent"],
            key="su_role"
        )
        level = st.selectbox("المستوى", LEVELS, key="su_level")
        subject = st.text_input("المادة (للأستاذ)", key="su_subject")

        # قائمة المؤسسات
        schools = list_schools()
        school_options = {"— اختر مؤسسة —": None}
        for s in schools:
            school_options[f"{s['name']} ({s['wilaya']})"] = s["_id"]
        school_label = st.selectbox("المؤسسة", list(school_options.keys()), key="su_school")
        school_id = school_options[school_label]

        if st.button("تسجيل", key="btn_signup"):
            if not valid_email(email):
                st.error("بريد غير صالح")
            elif not valid_password(pwd)[0]:
                st.error(valid_password(pwd)[1])
            elif role in ("teacher", "student", "staff") and not school_id:
                st.error("يجب اختيار المؤسسة")
            else:
                u, err = create_user(
                    email, pwd, full_name, role,
                    school_id=school_id, level=level,
                    subject=subject, pending=True
                )
                if err:
                    st.error(err)
                else:
                    issue_verification(email)
                    st.success("تم إنشاء الحساب. تحقق من بريدك للحصول على الرمز.")
                    st.session_state["pending_email"] = email

    # ---- VERIFY ----
    with tabs[2]:
        v_email = st.text_input("البريد الإلكتروني", key="v_email")
        v_code = st.text_input("رمز التحقق", key="v_code")
        if st.button("تأكيد", key="btn_verify"):
            if verify_code(v_email, v_code):
                st.success("تم تفعيل البريد. حسابك في انتظار موافقة المدير.")
            else:
                st.error("رمز غير صحيح أو منتهي")

# =========================================================
# UI — DIRECTOR (مدير المؤسسة)
# =========================================================
def render_director(user):
    st.title("🏫 فضاء مدير المؤسسة")
    school_id = user["school_id"]
    school = get_school(school_id)
    if school:
        st.info(f"📍 {school['name']} — {school['wilaya']}")

    tabs = st.tabs(["📥 الطلبات المعلّقة", "👥 المستخدمون",
                    "🏛️ الأقسام", "📊 إحصائيات"])

    # ---- Pending ----
    with tabs[0]:
        pending = list_pending_users(school_id)
        if not pending:
            st.info("لا توجد طلبات معلّقة")
        for p in pending:
            st.markdown(f"**{p['full_name']}** — `{p['role']}` — {p['email']}")
            c1, c2 = st.columns(2)
            if c1.button("✅ موافقة", key=f"ok_{p['_id']}"):
                approve_user(p["_id"])
                st.success("تمت الموافقة")
                st.rerun()
            if c2.button("❌ رفض", key=f"no_{p['_id']}"):
                reject_user(p["_id"])
                st.error("تم الرفض")
                st.rerun()

    # ---- Users ----
    with tabs[1]:
        role_filter = st.selectbox("تصفية حسب الدور",
                                   ["الكل", "teacher", "student", "staff"])
        users = list_school_users(
            school_id,
            role=None if role_filter == "الكل" else role_filter
        )
        st.write(f"عدد المستخدمين: {len(users)}")
        for u in users:
            st.write(f"- {u['full_name']} | `{u['role']}` | {u['status']}")

    # ---- Classrooms ----
    with tabs[2]:
        cls = list_classrooms(school_id)
        for c in cls:
            st.write(f"- {c['name']} ({c['level']}) — {len(c.get('students', []))} تلميذ")
        st.divider()
        st.subheader("➕ إضافة قسم جديد")
        name = st.text_input("اسم القسم", key="new_class_name")
        level = st.selectbox("المستوى", ["1", "2", "3", "4", "5"], key="new_class_level")
        if st.button("إضافة", key="btn_add_class"):
            if name:
                create_classroom(school_id, name, level)
                st.success("تم إنشاء القسم")
                st.rerun()

        st.divider()
        st.subheader("👨‍🎓 إضافة تلميذ إلى قسم")
        if cls:
            cls_names = {c["name"]: c for c in cls}
            cname = st.selectbox("القسم", list(cls_names.keys()), key="add_stu_class")
            cid = cls_names[cname]["_id"]
            students = list_school_users(school_id, role="student")
            if students:
                stu_names = {s["full_name"]: s for s in students}
                sname = st.selectbox("التلميذ", list(stu_names.keys()), key="add_stu_name")
                sid = stu_names[sname]["_id"]
                if st.button("إضافة", key="btn_add_stu"):
                    add_student_to_class(cid, sid)
                    st.success("تمت الإضافة")
                    st.rerun()
            else:
                st.warning("لا يوجد تلاميذ مسجّلون")

    # ---- Stats ----
    with tabs[3]:
        stats = school_stats(school_id)
        c1, c2, c3 = st.columns(3)
        c1.metric("التلاميذ", stats["students"])
        c2.metric("الأساتذة", stats["teachers"])
        c3.metric("الموظفون", stats["staff"])
        c4, c5, c6 = st.columns(3)
        c4.metric("الأقسام", stats["classrooms"])
        c5.metric("الدروس", stats["lessons"])
        c6.metric("قيد الانتظار", stats["pending"])

# =========================================================
# UI — TEACHER (الأستاذ)
# =========================================================
def render_teacher(user):
    st.title("👨‍🏫 فضاء الأستاذ")
    school_id = user["school_id"]
    classrooms = list_classrooms(school_id)
    if not classrooms:
        st.warning("لا توجد أقسام بعد. تواصل مع المدير.")
        return
    cmap = {c["name"]: c for c in classrooms}

    tabs = st.tabs(["📚 الدروس", "📝 الاختبارات", "✏️ التصحيح",
                    "🕒 الحضور", "📊 نتائج"])

    # ---- Lessons ----
    with tabs[0]:
        st.subheader("نشر درس جديد")
        cname = st.selectbox("القسم", list(cmap.keys()), key="lesson_cls")
        cid = cmap[cname]["_id"]
        title = st.text_input("عنوان الدرس", key="lesson_title")
        subject = st.text_input("المادة", value=user.get("subject") or "", key="lesson_subject")
        content = st.text_area("محتوى الدرس", key="lesson_content")
        video = st.text_input("رابط فيديو (اختياري)", key="lesson_video")
        file = st.file_uploader("ملف مرفق", key="lesson_file")
        if st.button("نشر الدرس", key="btn_publish_lesson"):
            if title and content:
                fpath = None
                if file:
                    try:
                        fpath = save_upload(file.getvalue(), file.name, str(user["_id"]))
                    except Exception as e:
                        st.error(f"خطأ في الملف: {e}")
                create_lesson(user["_id"], cid, subject, title, content,
                              fpath, video or None)
                st.success("تم نشر الدرس")
                st.rerun()
            else:
                st.warning("العنوان والمحتوى مطلوبان")

        st.divider()
        st.subheader("📖 دروس القسم")
        for l in list_lessons(cid):
            with st.expander(f"📘 {l['title']} — {l['subject']}"):
                st.write(l["content"])
                if l.get("video_url"):
                    st.video(l["video_url"])
                if l.get("file_path") and os.path.exists(l["file_path"]):
                    with open(l["file_path"], "rb") as f:
                        st.download_button(
                            "تحميل الملف", f.read(),
                            file_name=os.path.basename(l["file_path"]),
                            key=f"dl_{l['_id']}"
                        )

    # ---- Exams ----
    with tabs[1]:
        st.subheader("إنشاء اختبار")
        cname = st.selectbox("القسم", list(cmap.keys()), key="ex_cls")
        cid = cmap[cname]["_id"]
        title = st.text_input("عنوان الاختبار", key="ex_title")
        subject = st.text_input("المادة", value=user.get("subject") or "", key="ex_subj")
        duration = st.number_input("المدة (دقيقة)", 5, 180, 30, key="ex_dur")
        n = st.number_input("عدد الأسئلة الموضوعية", 1, 20, 3, key="ex_n")

        questions = []
        for i in range(int(n)):
            st.markdown(f"**سؤال {i+1}**")
            qtext = st.text_input(f"نص السؤال {i+1}", key=f"q_{i}")
            opts = [st.text_input(f"خيار {j+1}", key=f"o_{i}_{j}") for j in range(4)]
            correct = st.number_input(
                f"رقم الإجابة الصحيحة (1-4)", 1, 4, 1, key=f"c_{i}"
            ) - 1
            questions.append({
                "type": "mcq",
                "text": qtext,
                "options": opts,
                "correct_index": correct,
                "points": 1,
            })

        if st.button("نشر الاختبار", key="btn_publish_exam"):
            if title:
                create_exam(user["_id"], cid, subject, title,
                            int(duration), questions, published=True)
                st.success("تم نشر الاختبار")
                st.rerun()
            else:
                st.warning("العنوان مطلوب")

        st.divider()
        st.subheader("📋 اختبارات القسم")
        for e in list_classroom_exams(cid):
            st.write(f"- **{e['title']}** ({e['subject']}) — {e['duration_min']} دقيقة")

    # ---- Manual grading ----
    with tabs[2]:
        st.subheader("التصحيح اليدوي")
        pending = list_pending_manual()
        if not pending:
            st.info("لا توجد تسليمات تحتاج تصحيحاً")
        for s in pending:
            stu = get_user_by_id(s["student_id"])
            stu_name = stu["full_name"] if stu else "—"
            st.markdown(f"**تلميذ:** {stu_name} | آلي: {s['auto_score']}")
            score = st.number_input(
                "النقطة اليدوية", 0.0, 20.0, 0.0,
                key=f"ms_{s['_id']}"
            )
            if st.button("حفظ", key=f"sb_{s['_id']}"):
                grade_manual(s["_id"], score)
                st.success("تم الحفظ")
                st.rerun()

    # ---- Attendance ----
    with tabs[3]:
        st.subheader("تسجيل الحضور")
        cname = st.selectbox("القسم", list(cmap.keys()), key="att_cls")
        cid = cmap[cname]["_id"]
        date_str = st.date_input("التاريخ", key="att_date")
        cls = cmap[cname]
        students = [get_user_by_id(sid) for sid in cls.get("students", [])]
        students = [s for s in students if s]
        if not students:
            st.info("لا يوجد تلاميذ في القسم")
        else:
            statuses = {}
            for s in students:
                statuses[s["_id"]] = st.selectbox(
                    f"{s['full_name']}",
                    ["present", "absent", "late"],
                    key=f"att_{s['_id']}"
                )
            if st.button("حفظ الحضور", key="btn_save_att"):
                for sid, status in statuses.items():
                    mark_attendance(sid, cid, status, str(date_str))
                st.success("تم حفظ الحضور")

    # ---- Results ----
    with tabs[4]:
        st.subheader("📊 نتائج التلاميذ")
        cname = st.selectbox("القسم", list(cmap.keys()), key="res_cls")
        cid = cmap[cname]["_id"]
        cls = cmap[cname]
        for sid in cls.get("students", []):
            stu = get_user_by_id(sid)
            if not stu:
                continue
            results = student_results(sid)
            st.markdown(f"**{stu['full_name']}** — {len(results)} اختبار")
            for r in results:
                exam = exams_col.find_one({"_id": r["exam_id"]})
                exam_title = exam["title"] if exam else "—"
                st.write(
                    f"  - {exam_title} | آلي: {r['auto_score']}/{r['total_auto']} "
                    f"| يدوي: {r.get('manual_score') or '—'}"
                )

# =========================================================
# UI — STUDENT (التلميذ)
# =========================================================
def render_student(user):
    st.title("🎒 فضاء التلميذ")
    classrooms = get_student_classrooms(user["_id"])
    classroom_ids = [c["_id"] for c in classrooms]

    tabs = st.tabs(["📚 الدروس", "📝 الاختبارات", "📊 نتائجي", "🕒 الحضور"])

    # ---- Lessons ----
    with tabs[0]:
        if not classrooms:
            st.info("لم يتم تسجيلك في أي قسم بعد.")
        for c in classrooms:
            st.subheader(f"قسم: {c['name']}")
            for l in list_lessons(c["_id"]):
                with st.expander(f"📘 {l['title']} — {l['subject']}"):
                    st.write(l["content"])
                    if l.get("video_url"):
                        st.video(l["video_url"])
                    if l.get("file_path") and os.path.exists(l["file_path"]):
                        with open(l["file_path"], "rb") as f:
                            st.download_button(
                                "تحميل الملف", f.read(),
                                file_name=os.path.basename(l["file_path"]),
                                key=f"sdl_{l['_id']}"
                            )

    # ---- Exams ----
    with tabs[1]:
        if not classroom_ids:
            st.info("لا توجد اختبارات")
        exams = []
        for cid in classroom_ids:
            exams.extend(list_classroom_exams(cid))

        for e in exams:
            st.subheader(f"📝 {e['title']} — {e['duration_min']} دقيقة")
            already = submissions_col.find_one({
                "exam_id": e["_id"], "student_id": user["_id"]
            })
            if already:
                st.success(f"✅ تم التسليم | آلي: {already['auto_score']}/{already['total_auto']}")
                continue
            answers = []
            for i, q in enumerate(e["questions"]):
                st.markdown(f"**{i+1}. {q['text']}**")
                choice = st.radio(
                    "اختر", range(len(q["options"])),
                    format_func=lambda j, opts=q["options"]: opts[j],
                    key=f"ans_{e['_id']}_{i}"
                )
                answers.append(choice)
            if st.button("تسليم", key=f"sub_{e['_id']}"):
                submit_exam(e["_id"], user["_id"], answers)
                st.success("تم التسليم")
                st.rerun()

    # ---- Results ----
    with tabs[2]:
        results = student_results(user["_id"])
        if not results:
            st.info("لا توجد نتائج بعد")
        for r in results:
            exam = exams_col.find_one({"_id": r["exam_id"]})
            title = exam["title"] if exam else "—"
            st.write(
                f"- **{title}** | آلي: {r['auto_score']}/{r['total_auto']} "
                f"| يدوي: {r.get('manual_score') or '—'}"
            )

    # ---- Attendance ----
    with tabs[3]:
        att = student_attendance(user["_id"])
        if not att:
            st.info("لا توجد سجلات حضور")
        for a in att:
            st.write(f"- {a['date']}: {a['status']}")

# =========================================================
# UI — PARENT (الولي)
# =========================================================
def render_parent(user):
    st.title("👨‍👩‍👧 فضاء الولي")
    children_ids = user.get("extra", {}).get("children", [])
    if not children_ids:
        st.info("لم يتم ربط أي ابن بحسابك. تواصل مع الإدارة.")
        return

    children = [get_user_by_id(cid) for cid in children_ids]
    children = [c for c in children if c]
    names = {c["full_name"]: c for c in children}
    name = st.selectbox("اختر الابن", list(names.keys()), key="parent_child")
    child = names[name]

    tabs = st.tabs(["📊 النتائج", "🕒 الحضور", "📚 الدروس", "✉️ مراسلة"])

    # ---- Results ----
    with tabs[0]:
        results = student_results(child["_id"])
        if not results:
            st.info("لا توجد نتائج")
        for r in results:
            exam = exams_col.find_one({"_id": r["exam_id"]})
            title = exam["title"] if exam else "—"
            st.write(
                f"- **{title}** | آلي: {r['auto_score']}/{r['total_auto']} "
                f"| يدوي: {r.get('manual_score') or '—'}"
            )

    # ---- Attendance ----
    with tabs[1]:
        att = student_attendance(child["_id"])
        if not att:
            st.info("لا توجد سجلات حضور")
        for a in att:
            st.write(f"- {a['date']}: {a['status']}")

    # ---- Lessons ----
    with tabs[2]:
        cls = get_student_classrooms(child["_id"])
        for c in cls:
            st.subheader(f"قسم: {c['name']}")
            for l in list_lessons(c["_id"]):
                st.write(f"- {l['title']} ({l['subject']})")

    # ---- Messages ----
    with tabs[3]:
        st.subheader("مراسلة الإدارة أو الأستاذ")
        teachers = list_school_users(user["school_id"], role="teacher")
        if teachers:
            t_names = {t["full_name"]: t for t in teachers}
            tname = st.selectbox("إلى", list(t_names.keys()), key="msg_to")
            subject = st.text_input("الموضوع", key="msg_subject")
            body = st.text_area("الرسالة", key="msg_body")
            if st.button("إرسال", key="btn_send_msg"):
                send_message(user["_id"], t_names[tname]["_id"], subject, body)
                st.success("تم الإرسال")
        else:
            st.warning("لا يوجد أساتذة")
# =========================================================
# UI — INSPECTOR (المفتش)
# =========================================================
def render_inspector(user):
    st.title("🔍 فضاء المفتش")
    schools = list_schools()
    if not schools:
        st.info("لا توجد مؤسسات")
        return

    smap = {f"{s['name']} ({s['wilaya']})": s for s in schools}
    label = st.selectbox("اختر مؤسسة", list(smap.keys()), key="insp_school")
    school = smap[label]
    school_id = school["_id"]

    tabs = st.tabs(["📊 مؤشرات", "👥 المستخدمون",
                    "📝 ملاحظاتي", "📚 موارد تربوية"])

    # ---- Indicators ----
    with tabs[0]:
        stats = school_stats(school_id)
        c1, c2, c3 = st.columns(3)
        c1.metric("التلاميذ", stats["students"])
        c2.metric("الأساتذة", stats["teachers"])
        c3.metric("الأقسام", stats["classrooms"])

    # ---- Users ----
    with tabs[1]:
        teachers = list_school_users(school_id, role="teacher")
        st.write(f"عدد الأساتذة: {len(teachers)}")
        for t in teachers:
            st.write(f"- {t['full_name']} | {t.get('subject') or '—'}")

    # ---- Notes ----
    with tabs[2]:
        st.subheader("إضافة ملاحظة / توصية")
        note = st.text_area("نص الملاحظة", key="insp_note")
        if st.button("حفظ الملاحظة", key="btn_save_note"):
            if note:
                db["inspector_notes"].insert_one({
                    "inspector_id": user["_id"],
                    "school_id": school_id,
                    "note": note,
                    "at": datetime.utcnow(),
                })
                st.success("تم الحفظ")
        st.divider()
        st.subheader("ملاحظاتي السابقة")
        notes = list(db["inspector_notes"].find({
            "inspector_id": user["_id"], "school_id": school_id
        }).sort("at", -1))
        for n in notes:
            st.write(f"- {n['at'].strftime('%Y-%m-%d')}: {n['note']}")

    # ---- Resources ----
    with tabs[3]:
        st.subheader("مشاركة مورد تربوي")
        title = st.text_input("عنوان المورد", key="insp_res_title")
        body = st.text_area("الوصف / الرابط", key="insp_res_body")
        if st.button("نشر المورد", key="btn_res_publish"):
            if title:
                db["resources"].insert_one({
                    "author_id": user["_id"],
                    "title": title,
                    "body": body,
                    "at": datetime.utcnow(),
                })
                st.success("تم النشر")
        st.divider()
        st.subheader("موارد المفتشين")
        for r in db["resources"].find().sort("at", -1).limit(20):
            st.write(f"- **{r['title']}**")

# =========================================================
# UI — STAFF (الموظف الإداري)
# =========================================================
def render_staff(user):
    st.title("💼 فضاء الموظف الإداري")

    tabs = st.tabs(["📋 مهامي", "🕒 حضوري", "📄 وثائقي", "✉️ طلباتي"])

    # ---- Tasks ----
    with tabs[0]:
        st.subheader("المهام المسندة إليك")
        tasks = list(db["staff_tasks"].find({"staff_id": user["_id"]})
                     .sort("at", -1))
        if not tasks:
            st.info("لا توجد مهام")
        for t in tasks:
            st.write(f"- {t['title']} | الحالة: {t['status']}")

    # ---- Attendance ----
    with tabs[1]:
        att = student_attendance(user["_id"])
        if not att:
            st.info("لا توجد سجلات")
        for a in att:
            st.write(f"- {a['date']}: {a['status']}")

    # ---- Documents ----
    with tabs[2]:
        st.subheader("الوثائق")
        file = st.file_uploader("رفع وثيقة", key="staff_doc")
        if file and st.button("حفظ", key="btn_save_doc"):
            try:
                path = save_upload(file.getvalue(), file.name, str(user["_id"]))
                db["staff_documents"].insert_one({
                    "staff_id": user["_id"],
                    "filename": file.name,
                    "path": path,
                    "at": datetime.utcnow(),
                })
                st.success("تم الحفظ")
            except Exception as e:
                st.error(str(e))
        st.divider()
        docs = list(db["staff_documents"].find({"staff_id": user["_id"]}))
        for d in docs:
            st.write(f"- {d['filename']}")

    # ---- Requests ----
    with tabs[3]:
        st.subheader("إرسال طلب إداري")
        subject = st.text_input("موضوع الطلب", key="req_subject")
        body = st.text_area("التفاصيل", key="req_body")
        if st.button("إرسال", key="btn_send_req"):
            if subject:
                send_message(user["_id"], user["school_id"], subject, body)
                st.success("تم الإرسال")

# =========================================================
# UI — INNOVATION (مرصد الابتكار التربوي)
# =========================================================
def render_innovation(user):
    st.title("💡 المرصد التربوي للابتكار")
    st.caption("منصة لتسجيل التجارب التربوية المبتكرة ومشاركتها")

    tabs = st.tabs(["➕ تجربة جديدة", "📚 التجارب", "🔍 بحث"])

    # ---- New ----
    with tabs[0]:
        title = st.text_input("عنوان التجربة", key="in_title")
        problem = st.text_area("المشكلة التعليمية", key="in_problem")
        solution = st.text_area("الحل المقترح", key="in_solution")
        subject = st.text_input("المادة", key="in_subject")
        level = st.selectbox("المستوى", LEVELS, key="in_level")
        wilaya = st.text_input("الولاية", key="in_wilaya")
        if st.button("حفظ التجربة", key="btn_save_in"):
            if title and problem and solution:
                create_innovation(
                    user["_id"], title, problem, solution,
                    subject, level, wilaya
                )
                st.success("تم حفظ التجربة")
                st.rerun()
            else:
                st.warning("العنوان والمشكلة والحل مطلوبة")

    # ---- List ----
    with tabs[1]:
        status_filter = st.selectbox(
            "الحالة",
            ["الكل", "draft", "testing", "success", "approved"],
            key="in_status"
        )
        status = None if status_filter == "الكل" else status_filter
        innovs = list_innovations(status=status)
        if not innovs:
            st.info("لا توجد تجارب")
        for inn in innovs:
            with st.expander(f"💡 {inn['title']} — {inn['status']}"):
                st.write(f"**المشكلة:** {inn['problem']}")
                st.write(f"**الحل:** {inn['solution']}")
                if inn.get("subject"):
                    st.write(f"**المادة:** {inn['subject']}")
                if inn.get("wilaya"):
                    st.write(f"**الولاية:** {inn['wilaya']}")
                st.caption(f"عدد المراجعات: {len(inn.get('reviews', []))}")

                # Status update for owner / innovation role
                if inn["author_id"] == user["_id"] or user["role"] == "innovation":
                    new_status = st.selectbox(
                        "تحديث الحالة",
                        ["draft", "testing", "success", "approved"],
                        index=["draft", "testing", "success", "approved"].index(inn["status"]),
                        key=f"st_{inn['_id']}"
                    )
                    if st.button("تحديث", key=f"upd_{inn['_id']}"):
                        update_innovation_status(inn["_id"], new_status)
                        st.success("تم التحديث")
                        st.rerun()

                # Review
                rating = st.slider("تقييم", 1, 5, 4, key=f"rt_{inn['_id']}")
                note = st.text_input("ملاحظة", key=f"nt_{inn['_id']}")
                if st.button("إضافة مراجعة", key=f"rv_{inn['_id']}"):
                    add_innovation_review(inn["_id"], user["_id"], rating, note)
                    st.success("تمت الإضافة")
                    st.rerun()

    # ---- Search ----
    with tabs[2]:
        q_subject = st.text_input("المادة", key="srch_subject")
        q_wilaya = st.text_input("الولاية", key="srch_wilaya")
        results = list_innovations(
            subject=q_subject or None,
            wilaya=q_wilaya or None,
        )
        st.write(f"عدد النتائج: {len(results)}")
        for r in results[:20]:
            st.write(f"- **{r['title']}** ({r['status']})")

# =========================================================
# UI — DIRECTORATE (مديرية التربية للولاية)
# =========================================================
def render_directorate(user):
    st.title("🏛️ مديرية التربية للولاية")
    wilaya = st.text_input("الولاية", value="وهران", key="dir_wilaya")
    stats = wilaya_stats(wilaya)

    c1, c2, c3 = st.columns(3)
    c1.metric("المؤسسات", stats["schools"])
    c2.metric("التلاميذ", stats["students"])
    c3.metric("الأساتذة", stats["teachers"])

    st.divider()
    st.subheader("📋 قائمة المؤسسات")
    if not stats["list"]:
        st.info("لا توجد مؤسسات في هذه الولاية")
    for s in stats["list"]:
        with st.expander(f"🏫 {s['name']} — {s['code']}"):
            ss = school_stats(s["_id"])
            cc1, cc2, cc3 = st.columns(3)
            cc1.metric("التلاميذ", ss["students"])
            cc2.metric("الأساتذة", ss["teachers"])
            cc3.metric("الأقسام", ss["classrooms"])

# =========================================================
# UI — MINISTRY (الوزارة + خريطة)
# =========================================================
def render_ministry(user):
    st.title("🇩🇿 لوحة الوزارة الوطنية (تجريبية)")
    stats = national_stats()

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("المؤسسات", stats["schools"])
    c2.metric("التلاميذ", stats["students"])
    c3.metric("الأساتذة", stats["teachers"])
    c4.metric("الابتكارات", stats["innovations"])

    st.divider()
    st.subheader("🗺️ خريطة المؤسسات")
    schools = list_schools()
    if not schools:
        st.info("لا توجد مؤسسات")
    else:
        # خريطة folium
        m = folium.Map(location=[28.0, 2.0], zoom_start=5)
        for s in schools:
            if s.get("lat") and s.get("lng"):
                folium.Marker(
                    [s["lat"], s["lng"]],
                    popup=f"{s['name']} - {s['wilaya']}",
                    icon=folium.Icon(color="blue", icon="info-sign")
                ).add_to(m)
        st_folium(m, width=700, height=450)

    st.divider()
    st.subheader("📋 المؤسسات المسجّلة")
    for s in schools:
        st.write(f"- 🏫 {s['name']} | {s['wilaya']} | {s['level']}")

    st.divider()
    st.subheader("💡 الابتكارات المعتمدة")
    approved = list_innovations(status="approved")
    if not approved:
        st.info("لا توجد ابتكارات معتمدة")
    for a in approved[:10]:
        st.write(f"- **{a['title']}** — {a.get('wilaya') or '—'}")

# =========================================================
# UI — ADMIN (المسؤول)
# =========================================================
def render_admin(user):
    st.title("👑 لوحة المسؤول")

    tabs = st.tabs(["📊 إحصائيات", "🏫 المؤسسات", "👥 المستخدمون",
                    "⚠️ الطلبات المعلّقة"])

    with tabs[0]:
        stats = national_stats()
        c1, c2, c3 = st.columns(3)
        c1.metric("المؤسسات", stats["schools"])
        c2.metric("التلاميذ", stats["students"])
        c3.metric("الأساتذة", stats["teachers"])
        c4, c5, c6 = st.columns(3)
        c4.metric("الابتكارات", stats["innovations"])
        c5.metric("المعتمدة", stats["approved_innovations"])
        c6.metric("قيد الانتظار", stats["pending"])

    with tabs[1]:
        st.subheader("إضافة مؤسسة")
        name = st.text_input("اسم المؤسسة", key="adm_school_name")
        wilaya = st.text_input("الولاية", key="adm_school_wilaya")
        level = st.selectbox("المستوى", LEVELS, key="adm_school_level")
        code = st.text_input("الرمز", key="adm_school_code")
        lat = st.number_input("خط العرض", value=35.6971, key="adm_lat")
        lng = st.number_input("خط الطول", value=-0.6308, key="adm_lng")
        if st.button("إضافة", key="btn_add_school"):
            if name and code:
                try:
                    create_school(name, wilaya, level, code, lat, lng)
                    st.success("تمت الإضافة")
                    st.rerun()
                except Exception as e:
                    st.error(f"خطأ: {e}")

        st.divider()
        st.subheader("المؤسسات الحالية")
        for s in list_schools():
            st.write(f"- {s['name']} | {s['wilaya']} | `{s['code']}`")

    with tabs[2]:
        st.subheader("كل المستخدمين")
        role_filter = st.selectbox(
            "تصفية", ["الكل", "teacher", "student", "director",
                     "inspector", "staff", "parent"], key="adm_user_filter"
        )
        q = {} if role_filter == "الكل" else {"role": role_filter}
        users = list(users_col.find(q).limit(100))
        for u in users:
            st.write(f"- {u['full_name']} | {u['role']} | {u['email']} | {u['status']}")

    with tabs[3]:
        st.subheader("الطلبات المعلّقة (كل المؤسسات)")
        pending = list(users_col.find({"status": "pending"}))
        if not pending:
            st.info("لا توجد طلبات")
        for p in pending:
            st.write(f"- {p['full_name']} | {p['role']} | {p['email']}")

# =========================================================
# MAIN — نقطة الدخول + Sidebar + Routing
# =========================================================
def main():
    st.set_page_config(
        page_title=APP_NAME,
        page_icon="🎓",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    # CSS RTL
    st.markdown("""
    <style>
    * { direction: rtl; text-align: right; }
    .stApp { background: #f5f7fa; }
    .sidebar-content { direction: rtl; }
    </style>
    """, unsafe_allow_html=True)

    # إذا لم يكن مسجلاً
    if "user" not in st.session_state or not st.session_state["user"]:
        render_auth()
        return

    user = st.session_state["user"]

    # Sidebar
    with st.sidebar:
        st.markdown(f"## 🎓 {APP_NAME}")
        st.markdown(f"**{user['full_name']}**")
        st.caption(f"الدور: `{user['role']}`")
        st.divider()

        # القائمة حسب الدور
        menu_options = []

        if user["role"] == "admin":
            menu_options = [
                "👑 لوحة المسؤول",
                "🏛️ مديرية التربية",
                "🇩🇿 الوزارة",
                "💡 الابتكار",
            ]
        elif user["role"] == "ministry":
            menu_options = [
                "🇩🇿 الوزارة",
                "🏛️ مديرية التربية",
                "💡 الابتكار",
            ]
        elif user["role"] == "directorate":
            menu_options = [
                "🏛️ مديرية التربية",
                "🇩🇿 الوزارة",
            ]
        elif user["role"] == "director":
            menu_options = [
                "🏫 مدير المؤسسة",
                "💡 الابتكار",
            ]
        elif user["role"] == "teacher":
            menu_options = [
                "👨‍🏫 الأستاذ",
                "💡 الابتكار",
            ]
        elif user["role"] == "student":
            menu_options = ["🎒 التلميذ"]
        elif user["role"] == "parent":
            menu_options = ["👨‍👩‍👧 الولي"]
        elif user["role"] == "inspector":
            menu_options = [
                "🔍 المفتش",
                "🏛️ مديرية التربية",
                "💡 الابتكار",
            ]
        elif user["role"] == "staff":
            menu_options = ["💼 الموظف الإداري"]
        elif user["role"] == "innovation":
            menu_options = [
                "💡 الابتكار",
                "🇩🇿 الوزارة",
            ]
        else:
            menu_options = ["🏠 الرئيسية"]

        menu = st.radio("القائمة", menu_options, key="main_menu")

        st.divider()
        if st.button("🚪 تسجيل الخروج", key="btn_logout"):
            st.session_state["user"] = None
            st.rerun()

    # Routing
    if menu == "🏫 مدير المؤسسة":
        render_director(user)
    elif menu == "👨‍🏫 الأستاذ":
        render_teacher(user)
    elif menu == "🎒 التلميذ":
        render_student(user)
    elif menu == "👨‍👩‍👧 الولي":
        render_parent(user)
    elif menu == "🔍 المفتش":
        render_inspector(user)
    elif menu == "💼 الموظف الإداري":
        render_staff(user)
    elif menu == "💡 الابتكار":
        render_innovation(user)
    elif menu == "🏛️ مديرية التربية":
        render_directorate(user)
    elif menu == "🇩🇿 الوزارة":
        render_ministry(user)
    elif menu == "👑 لوحة المسؤول":
        render_admin(user)
    else:
        st.title(f"مرحباً {user['full_name']}")
        st.info("اختر من القائمة الجانبية")


# =========================================================
# RUN
# =========================================================
if __name__ == "__main__":
    main()
