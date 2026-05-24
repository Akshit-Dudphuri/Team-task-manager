import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from datetime import date, datetime
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse


ROOT = Path(__file__).parent
PUBLIC = ROOT / "public"
DB_PATH = Path(os.environ.get("DATABASE_PATH", ROOT / "team_task_manager.db"))
TOKEN_TTL_SECONDS = 60 * 60 * 24 * 7
VALID_ROLES = {"Admin", "Member"}
VALID_STATUSES = {"Todo", "In Progress", "Done"}


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    with get_db() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL CHECK(role IN ('Admin', 'Member')),
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                owner_id INTEGER NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(owner_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS project_members (
                project_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                PRIMARY KEY(project_id, user_id),
                FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                assignee_id INTEGER,
                status TEXT NOT NULL DEFAULT 'Todo' CHECK(status IN ('Todo', 'In Progress', 'Done')),
                due_date TEXT,
                created_by INTEGER NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE,
                FOREIGN KEY(assignee_id) REFERENCES users(id) ON DELETE SET NULL,
                FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE CASCADE
            );
            """
        )


def json_response(handler, status, payload):
    body = json.dumps(payload).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def read_json(handler):
    length = int(handler.headers.get("Content-Length", "0"))
    if length == 0:
        return {}
    try:
        return json.loads(handler.rfile.read(length).decode("utf-8"))
    except json.JSONDecodeError:
        raise ValueError("Request body must be valid JSON.")


def hash_password(password, salt):
    return hashlib.sha256(f"{salt}:{password}".encode("utf-8")).hexdigest()


def clean_text(value):
    return str(value or "").strip()


def require_fields(data, fields):
    missing = [field for field in fields if not clean_text(data.get(field))]
    if missing:
        raise ValueError(f"Missing required field(s): {', '.join(missing)}.")


def parse_due_date(value):
    if not value:
        return None
    try:
        datetime.strptime(value, "%Y-%m-%d")
    except ValueError:
        raise ValueError("Due date must use YYYY-MM-DD format.")
    return value


def row_to_user(row):
    return {"id": row["id"], "name": row["name"], "email": row["email"], "role": row["role"]}


def row_to_project(row):
    return {
        "id": row["id"],
        "name": row["name"],
        "description": row["description"],
        "ownerId": row["owner_id"],
        "createdAt": row["created_at"],
        "memberCount": row["member_count"],
        "taskCount": row["task_count"],
    }


def row_to_task(row):
    return {
        "id": row["id"],
        "projectId": row["project_id"],
        "projectName": row["project_name"],
        "title": row["title"],
        "description": row["description"],
        "assigneeId": row["assignee_id"],
        "assigneeName": row["assignee_name"],
        "status": row["status"],
        "dueDate": row["due_date"],
        "createdBy": row["created_by"],
        "createdAt": row["created_at"],
        "updatedAt": row["updated_at"],
    }


def is_admin(user):
    return user["role"] == "Admin"


def current_user(handler):
    header = handler.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    token = header.removeprefix("Bearer ").strip()
    now = int(time.time())
    with get_db() as db:
        row = db.execute(
            """
            SELECT u.id, u.name, u.email, u.role
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token = ? AND s.expires_at > ?
            """,
            (token, now),
        ).fetchone()
    return row_to_user(row) if row else None


def require_user(handler):
    user = current_user(handler)
    if not user:
        json_response(handler, HTTPStatus.UNAUTHORIZED, {"error": "Authentication required."})
        return None
    return user


def require_admin(handler, user):
    if not is_admin(user):
        json_response(handler, HTTPStatus.FORBIDDEN, {"error": "Admin access required."})
        return False
    return True


def member_can_access_project(db, project_id, user):
    if is_admin(user):
        return True
    row = db.execute(
        "SELECT 1 FROM project_members WHERE project_id = ? AND user_id = ?",
        (project_id, user["id"]),
    ).fetchone()
    return bool(row)


def ensure_project_member(db, project_id, user_id):
    row = db.execute("SELECT 1 FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        raise ValueError("Selected user does not exist.")
    project = db.execute("SELECT 1 FROM projects WHERE id = ?", (project_id,)).fetchone()
    if not project:
        raise ValueError("Project does not exist.")
    db.execute(
        "INSERT OR IGNORE INTO project_members (project_id, user_id) VALUES (?, ?)",
        (project_id, user_id),
    )


class AppHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(PUBLIC), **kwargs)

    def log_message(self, format, *args):
        return

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/"):
            self.route_api("GET", parsed.path, parse_qs(parsed.query))
            return
        if parsed.path == "/":
            self.path = "/index.html"
        return super().do_GET()

    def do_POST(self):
        parsed = urlparse(self.path)
        self.route_api("POST", parsed.path, parse_qs(parsed.query))

    def do_PATCH(self):
        parsed = urlparse(self.path)
        self.route_api("PATCH", parsed.path, parse_qs(parsed.query))

    def route_api(self, method, path, query):
        try:
            if method == "POST" and path == "/api/signup":
                return self.signup()
            if method == "POST" and path == "/api/login":
                return self.login()

            user = require_user(self)
            if not user:
                return

            if method == "GET" and path == "/api/me":
                return json_response(self, HTTPStatus.OK, {"user": user})
            if method == "GET" and path == "/api/users":
                return self.users(user)
            if method == "GET" and path == "/api/dashboard":
                return self.dashboard(user)
            if method == "GET" and path == "/api/projects":
                return self.projects(user)
            if method == "POST" and path == "/api/projects":
                return self.create_project(user)
            if method == "GET" and path == "/api/tasks":
                return self.tasks(user)
            if method == "POST" and path == "/api/tasks":
                return self.create_task(user)

            parts = [part for part in path.split("/") if part]
            if len(parts) == 4 and parts[:2] == ["api", "projects"] and parts[3] == "members":
                return self.add_member(user, int(parts[2]))
            if len(parts) == 3 and parts[:2] == ["api", "tasks"] and method == "PATCH":
                return self.update_task(user, int(parts[2]))

            json_response(self, HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})
        except ValueError as exc:
            json_response(self, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except sqlite3.IntegrityError as exc:
            message = "Database constraint failed."
            if "UNIQUE" in str(exc):
                message = "That record already exists."
            json_response(self, HTTPStatus.CONFLICT, {"error": message})

    def signup(self):
        data = read_json(self)
        require_fields(data, ["name", "email", "password", "role"])
        role = clean_text(data["role"])
        password = clean_text(data["password"])
        if role not in VALID_ROLES:
            raise ValueError("Role must be Admin or Member.")
        if len(password) < 6:
            raise ValueError("Password must be at least 6 characters.")
        email = clean_text(data["email"]).lower()
        salt = secrets.token_hex(16)
        with get_db() as db:
            cursor = db.execute(
                "INSERT INTO users (name, email, role, password_hash, salt) VALUES (?, ?, ?, ?, ?)",
                (clean_text(data["name"]), email, role, hash_password(password, salt), salt),
            )
            user_id = cursor.lastrowid
            token = secrets.token_urlsafe(32)
            db.execute(
                "INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)",
                (token, user_id, int(time.time()) + TOKEN_TTL_SECONDS),
            )
            user = db.execute("SELECT id, name, email, role FROM users WHERE id = ?", (user_id,)).fetchone()
        json_response(self, HTTPStatus.CREATED, {"token": token, "user": row_to_user(user)})

    def login(self):
        data = read_json(self)
        require_fields(data, ["email", "password"])
        email = clean_text(data["email"]).lower()
        password = clean_text(data["password"])
        with get_db() as db:
            row = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            if not row or not hmac.compare_digest(row["password_hash"], hash_password(password, row["salt"])):
                return json_response(self, HTTPStatus.UNAUTHORIZED, {"error": "Invalid email or password."})
            token = secrets.token_urlsafe(32)
            db.execute(
                "INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)",
                (token, row["id"], int(time.time()) + TOKEN_TTL_SECONDS),
            )
            user = row_to_user(row)
        json_response(self, HTTPStatus.OK, {"token": token, "user": user})

    def users(self, user):
        with get_db() as db:
            rows = db.execute("SELECT id, name, email, role FROM users ORDER BY name").fetchall()
        json_response(self, HTTPStatus.OK, {"users": [row_to_user(row) for row in rows]})

    def dashboard(self, user):
        with get_db() as db:
            project_filter = "" if is_admin(user) else "WHERE pm.user_id = ?"
            params = () if is_admin(user) else (user["id"],)
            projects = db.execute(
                f"""
                SELECT COUNT(DISTINCT p.id) AS count
                FROM projects p
                LEFT JOIN project_members pm ON pm.project_id = p.id
                {project_filter}
                """,
                params,
            ).fetchone()["count"]

            task_where = "" if is_admin(user) else "WHERE t.assignee_id = ?"
            task_params = () if is_admin(user) else (user["id"],)
            status_rows = db.execute(
                f"SELECT status, COUNT(*) AS count FROM tasks t {task_where} GROUP BY status",
                task_params,
            ).fetchall()
            status_counts = {status: 0 for status in VALID_STATUSES}
            for row in status_rows:
                status_counts[row["status"]] = row["count"]

            overdue = db.execute(
                f"""
                SELECT COUNT(*) AS count FROM tasks t
                {task_where + (' AND' if task_where else 'WHERE')} t.status != 'Done'
                AND t.due_date IS NOT NULL AND t.due_date < ?
                """,
                (*task_params, date.today().isoformat()),
            ).fetchone()["count"]
            recent = self.task_rows(db, user, "ORDER BY t.updated_at DESC LIMIT 8")

        json_response(
            self,
            HTTPStatus.OK,
            {
                "summary": {
                    "projects": projects,
                    "tasks": sum(status_counts.values()),
                    "todo": status_counts["Todo"],
                    "inProgress": status_counts["In Progress"],
                    "done": status_counts["Done"],
                    "overdue": overdue,
                },
                "recentTasks": [row_to_task(row) for row in recent],
            },
        )

    def project_rows(self, db, user):
        where = "" if is_admin(user) else "WHERE p.id IN (SELECT project_id FROM project_members WHERE user_id = ?)"
        params = () if is_admin(user) else (user["id"],)
        return db.execute(
            f"""
            SELECT p.*, COUNT(DISTINCT pm.user_id) AS member_count, COUNT(DISTINCT t.id) AS task_count
            FROM projects p
            LEFT JOIN project_members pm ON pm.project_id = p.id
            LEFT JOIN tasks t ON t.project_id = p.id
            {where}
            GROUP BY p.id
            ORDER BY p.created_at DESC
            """,
            params,
        ).fetchall()

    def projects(self, user):
        with get_db() as db:
            projects = [row_to_project(row) for row in self.project_rows(db, user)]
        json_response(self, HTTPStatus.OK, {"projects": projects})

    def create_project(self, user):
        if not require_admin(self, user):
            return
        data = read_json(self)
        require_fields(data, ["name"])
        with get_db() as db:
            cursor = db.execute(
                "INSERT INTO projects (name, description, owner_id) VALUES (?, ?, ?)",
                (clean_text(data["name"]), clean_text(data.get("description")), user["id"]),
            )
            ensure_project_member(db, cursor.lastrowid, user["id"])
        json_response(self, HTTPStatus.CREATED, {"message": "Project created."})

    def add_member(self, user, project_id):
        if not require_admin(self, user):
            return
        data = read_json(self)
        user_id = int(data.get("userId", 0))
        with get_db() as db:
            ensure_project_member(db, project_id, user_id)
        json_response(self, HTTPStatus.CREATED, {"message": "Member added."})

    def task_rows(self, db, user, suffix="ORDER BY t.created_at DESC"):
        where = "" if is_admin(user) else "WHERE t.assignee_id = ?"
        params = () if is_admin(user) else (user["id"],)
        return db.execute(
            f"""
            SELECT t.*, p.name AS project_name, u.name AS assignee_name
            FROM tasks t
            JOIN projects p ON p.id = t.project_id
            LEFT JOIN users u ON u.id = t.assignee_id
            {where}
            {suffix}
            """,
            params,
        ).fetchall()

    def tasks(self, user):
        with get_db() as db:
            rows = self.task_rows(db, user)
        json_response(self, HTTPStatus.OK, {"tasks": [row_to_task(row) for row in rows]})

    def create_task(self, user):
        if not require_admin(self, user):
            return
        data = read_json(self)
        require_fields(data, ["projectId", "title"])
        project_id = int(data["projectId"])
        assignee_id = int(data["assigneeId"]) if data.get("assigneeId") else None
        due_date = parse_due_date(data.get("dueDate"))
        status = clean_text(data.get("status")) or "Todo"
        if status not in VALID_STATUSES:
            raise ValueError("Invalid task status.")
        with get_db() as db:
            project = db.execute("SELECT 1 FROM projects WHERE id = ?", (project_id,)).fetchone()
            if not project:
                raise ValueError("Project does not exist.")
            if assignee_id:
                ensure_project_member(db, project_id, assignee_id)
            db.execute(
                """
                INSERT INTO tasks (project_id, title, description, assignee_id, status, due_date, created_by)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    project_id,
                    clean_text(data["title"]),
                    clean_text(data.get("description")),
                    assignee_id,
                    status,
                    due_date,
                    user["id"],
                ),
            )
        json_response(self, HTTPStatus.CREATED, {"message": "Task created."})

    def update_task(self, user, task_id):
        data = read_json(self)
        with get_db() as db:
            task = db.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
            if not task:
                return json_response(self, HTTPStatus.NOT_FOUND, {"error": "Task not found."})
            if not is_admin(user) and task["assignee_id"] != user["id"]:
                return json_response(self, HTTPStatus.FORBIDDEN, {"error": "You can only update your assigned tasks."})

            status = clean_text(data.get("status")) if "status" in data else task["status"]
            if status not in VALID_STATUSES:
                raise ValueError("Invalid task status.")

            if is_admin(user):
                title = clean_text(data.get("title")) if "title" in data else task["title"]
                if not title:
                    raise ValueError("Task title is required.")
                assignee_id = int(data["assigneeId"]) if data.get("assigneeId") else task["assignee_id"]
                due_date = parse_due_date(data.get("dueDate")) if "dueDate" in data else task["due_date"]
                if assignee_id:
                    ensure_project_member(db, task["project_id"], assignee_id)
                db.execute(
                    """
                    UPDATE tasks
                    SET title = ?, description = ?, assignee_id = ?, status = ?, due_date = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                    """,
                    (
                        title,
                        clean_text(data.get("description")) if "description" in data else task["description"],
                        assignee_id,
                        status,
                        due_date,
                        task_id,
                    ),
                )
            else:
                db.execute(
                    "UPDATE tasks SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                    (status, task_id),
                )
        json_response(self, HTTPStatus.OK, {"message": "Task updated."})


def main():
    init_db()
    port = int(os.environ.get("PORT", "8000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), AppHandler)
    print(f"Team Task Manager running on http://localhost:{port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
