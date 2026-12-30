"""College Management System: Flask + SQLite."""
import os
import re
import secrets
import sqlite3
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)
app.config["DATABASE"] = os.path.join(BASE_DIR, "db.sqlite")
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

DEPARTMENTS = ["CSE", "ISE", "ECE", "EEE", "ME", "CV"]
SEMESTERS = list(range(1, 9))
PER_PAGE = 8


# ---------------- Database ----------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_error):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role          TEXT NOT NULL CHECK (role IN ('admin', 'student'))
        );
        CREATE TABLE IF NOT EXISTS students (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            usn        TEXT NOT NULL UNIQUE,
            name       TEXT NOT NULL,
            department TEXT NOT NULL,
            semester   INTEGER NOT NULL CHECK (semester BETWEEN 1 AND 8),
            email      TEXT,
            phone      TEXT
        );
    """)

    for username, password, role in [("admin", "admin123", "admin"),
                                     ("student", "student123", "student")]:
        db.execute("INSERT OR IGNORE INTO users (username, password_hash, role) "
                   "VALUES (?, ?, ?)",
                   (username, generate_password_hash(password), role))

    if db.execute("SELECT COUNT(*) FROM students").fetchone()[0] == 0:
        names = ["Aarav Patil", "Ananya Kulkarni", "Rohan Desai", "Sneha Joshi",
                 "Vikram Shetty", "Priya Naik", "Kiran Hegde", "Meghana Rao",
                 "Arjun Gowda", "Divya Bhat", "Nikhil Kamat", "Pooja Hiremath",
                 "Rahul Jadhav", "Shruti Pawar", "Suresh Angadi", "Kavya Murthy",
                 "Manoj Kumbar", "Aishwarya Mane", "Tejas Chavan", "Bhavana Sutar"]
        for i, name in enumerate(names):
            dept = DEPARTMENTS[i % len(DEPARTMENTS)]
            db.execute(
                "INSERT INTO students (usn, name, department, semester, email, phone) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (f"1XX23{dept}{i + 1:03d}", name, dept, (i * 3) % 8 + 1,
                 f"{name.split()[0].lower()}@example.edu", f"90000{i + 1:05d}"))
    db.commit()


# ---------------- Security ----------------
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if session.get("role") != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        expected = session.get("csrf", "")
        if not expected or not secrets.compare_digest(sent.encode(), expected.encode()):
            abort(400, "Form expired. Refresh the page and try again.")


# ---------------- Helpers ----------------
def read_student_form():
    data = {f: request.form.get(f, "").strip()
            for f in ("usn", "name", "department", "semester", "email", "phone")}
    data["usn"] = data["usn"].upper()
    errors = []
    if not re.fullmatch(r"[A-Z0-9]{5,15}", data["usn"]):
        errors.append("USN must be 5-15 letters or digits.")
    if not re.fullmatch(r"[A-Za-z][A-Za-z .'-]{1,59}", data["name"]):
        errors.append("Enter a valid name (2-60 characters).")
    if data["department"] not in DEPARTMENTS:
        errors.append("Choose a valid department.")
    if data["semester"] not in [str(s) for s in SEMESTERS]:
        errors.append("Choose a semester from 1 to 8.")
    if data["email"] and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", data["email"]):
        errors.append("Enter a valid email address.")
    if data["phone"] and not re.fullmatch(r"[0-9]{10}", data["phone"]):
        errors.append("Phone number must be 10 digits.")
    return data, errors


def get_student_or_404(student_id):
    student = get_db().execute("SELECT * FROM students WHERE id = ?",
                               (student_id,)).fetchone()
    if student is None:
        abort(404)
    return student


# ---------------- Routes ----------------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = get_db().execute(
            "SELECT * FROM users WHERE username = ?",
            (request.form.get("username", "").strip(),)).fetchone()
        if user and check_password_hash(user["password_hash"],
                                        request.form.get("password", "")):
            session.clear()
            session["user"], session["role"] = user["username"], user["role"]
            flash(f"Welcome, {user['username']}!", "success")
            return redirect(url_for("home"))
        flash("Invalid username or password.", "danger")
    elif "user" in session:
        return redirect(url_for("home"))
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


@app.route("/home")
@login_required
def home():
    total = get_db().execute("SELECT COUNT(*) FROM students").fetchone()[0]
    return render_template("home.html", total=total)


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM students").fetchone()[0]
    by_dept = dict(db.execute(
        "SELECT department, COUNT(*) FROM students GROUP BY department").fetchall())
    by_sem = dict(db.execute(
        "SELECT semester, COUNT(*) FROM students GROUP BY semester").fetchall())
    return render_template(
        "dashboard.html", total=total,
        active_depts=len(by_dept), active_sems=len(by_sem),
        dept_labels=DEPARTMENTS,
        dept_values=[by_dept.get(d, 0) for d in DEPARTMENTS],
        sem_labels=[f"Sem {s}" for s in SEMESTERS],
        sem_values=[by_sem.get(s, 0) for s in SEMESTERS])


@app.route("/students")
@login_required
def view_students():
    q = request.args.get("q", "").strip()
    department = request.args.get("department", "")
    semester = request.args.get("semester", type=int)
    page = max(request.args.get("page", 1, type=int), 1)

    where, params = [], []
    if q:
        safe = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        where.append("(name LIKE ? ESCAPE '\\' OR usn LIKE ? ESCAPE '\\')")
        params += [f"%{safe}%", f"%{safe}%"]
    if department in DEPARTMENTS:
        where.append("department = ?")
        params.append(department)
    if semester in SEMESTERS:
        where.append("semester = ?")
        params.append(semester)
    clause = (" WHERE " + " AND ".join(where)) if where else ""

    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM students" + clause, params).fetchone()[0]
    pages = max((total + PER_PAGE - 1) // PER_PAGE, 1)
    page = min(page, pages)
    offset = (page - 1) * PER_PAGE
    students = db.execute(
        "SELECT * FROM students" + clause + " ORDER BY usn LIMIT ? OFFSET ?",
        params + [PER_PAGE, offset]).fetchall()

    return render_template("view.html", students=students, q=q,
                           department=department, semester=semester,
                           departments=DEPARTMENTS, semesters=SEMESTERS,
                           page=page, pages=pages, total=total, offset=offset)


@app.route("/students/add", methods=["GET", "POST"])
@admin_required
def add_student():
    data = {}
    if request.method == "POST":
        data, errors = read_student_form()
        if not errors:
            try:
                db = get_db()
                db.execute(
                    "INSERT INTO students (usn, name, department, semester, email, phone) "
                    "VALUES (:usn, :name, :department, :semester, :email, :phone)", data)
                db.commit()
                flash(f"Student {data['usn']} added.", "success")
                return redirect(url_for("view_students"))
            except sqlite3.IntegrityError:
                errors.append("A student with this USN already exists.")
        for error in errors:
            flash(error, "danger")
    return render_template("add.html", student=data,
                           departments=DEPARTMENTS, semesters=SEMESTERS)


@app.route("/students/<int:student_id>/update", methods=["GET", "POST"])
@admin_required
def update_student(student_id):
    student = dict(get_student_or_404(student_id))
    if request.method == "POST":
        data, errors = read_student_form()
        if not errors:
            try:
                db = get_db()
                db.execute(
                    "UPDATE students SET usn=:usn, name=:name, department=:department, "
                    "semester=:semester, email=:email, phone=:phone WHERE id=:id",
                    {**data, "id": student_id})
                db.commit()
                flash(f"Student {data['usn']} updated.", "success")
                return redirect(url_for("view_students"))
            except sqlite3.IntegrityError:
                errors.append("A student with this USN already exists.")
        for error in errors:
            flash(error, "danger")
        student.update(data)
    return render_template("update.html", student=student,
                           departments=DEPARTMENTS, semesters=SEMESTERS)


@app.route("/students/<int:student_id>/delete", methods=["GET", "POST"])
@admin_required
def delete_student(student_id):
    student = get_student_or_404(student_id)
    if request.method == "POST":
        db = get_db()
        db.execute("DELETE FROM students WHERE id = ?", (student_id,))
        db.commit()
        flash(f"Student {student['usn']} deleted.", "info")
        return redirect(url_for("view_students"))
    return render_template("delete.html", student=student)


with app.app_context():
    init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")