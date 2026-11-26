# pip install -r requirements.txt
# Ishga tushirish: uvicorn main:app --reload --port 8000
import asyncio
import hashlib
import hmac
import os
import re
import sqlite3
import secrets
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

import cv2, numpy as np
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from ultralytics import YOLO
from insightface.app import FaceAnalysis

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(Path(__file__).with_name(".env"))

ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
ADMIN_DISPLAY_NAME = os.getenv("ADMIN_DISPLAY_NAME") or ADMIN_USERNAME
if not ADMIN_USERNAME or not ADMIN_PASSWORD:
    raise RuntimeError(
        "Login sozlanmagan. backend/.env faylida ADMIN_USERNAME va "
        "ADMIN_PASSWORD ni kiriting (.env.example namunasidan foydalaning)."
    )

SESSION_TTL_SECONDS = 8 * 60 * 60
SESSION_COOKIE = "neon_admin_session"
USER_DATABASE = Path(__file__).with_name("users.sqlite3")
PASSWORD_ITERATIONS = 600_000
MAX_AVATAR_BYTES = 5 * 1024 * 1024
MAX_AVATAR_PIXELS = 20_000_000
sessions: dict[str, tuple[float, int]] = {}
login_failures: dict[str, list[float]] = {}
auth_lock = threading.Lock()
camera_frames: dict[str, tuple[float, bytes]] = {}
camera_frames_lock = threading.Lock()
CAMERA_FRAME_INTERVAL_SECONDS = 0.4


def hash_password(password: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    salt = salt or secrets.token_bytes(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    return salt, password_hash


@contextmanager
def open_user_database() -> Iterator[sqlite3.Connection]:
    connection = sqlite3.connect(USER_DATABASE)
    connection.row_factory = sqlite3.Row
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def ensure_user_database() -> None:
    with open_user_database() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                display_name TEXT NOT NULL,
                password_salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                is_admin INTEGER NOT NULL DEFAULT 0,
                avatar BLOB,
                created_at REAL NOT NULL
            )
            """
        )
        salt, password_hash = hash_password(ADMIN_PASSWORD)
        admin = connection.execute(
            "SELECT id FROM users WHERE is_admin = 1 ORDER BY id LIMIT 1"
        ).fetchone()
        if admin:
            connection.execute(
                """
                UPDATE users
                SET username = ?, display_name = ?, password_salt = ?, password_hash = ?
                WHERE id = ?
                """,
                (ADMIN_USERNAME, ADMIN_DISPLAY_NAME, salt, password_hash, admin["id"]),
            )
        else:
            connection.execute(
                """
                INSERT INTO users
                    (username, display_name, password_salt, password_hash, is_admin, created_at)
                VALUES (?, ?, ?, ?, 1, ?)
                """,
                (ADMIN_USERNAME, ADMIN_DISPLAY_NAME, salt, password_hash, time.time()),
            )


ensure_user_database()


def public_user(user: sqlite3.Row) -> dict[str, object]:
    return {
        "id": user["id"],
        "username": user["username"],
        "display_name": user["display_name"],
        "is_admin": bool(user["is_admin"]),
        "avatar_url": f"/users/{user['id']}/avatar" if user["avatar"] else None,
    }


# Kameralar: id -> RTSP (yoki 0 = veb-kamera, yoki video fayl yo'li)
CAMERAS = {
    "CAM-1": "rtsp://user:pass@192.168.1.10/stream1",
    "CAM-2": "rtsp://user:pass@192.168.1.11/stream1",
    "CAM-3": 0,
}

app = FastAPI(title="Neon Twin API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500",
        "http://127.0.0.1:8000",
        "http://localhost:8000",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

yolo = YOLO("yolov8n.pt")
faces = FaceAnalysis(name="buffalo_l", providers=["CPUExecutionProvider"])
faces.prepare(ctx_id=0, det_size=(640, 640))

known = {}   # ism -> embedding
state = {"counts": {k: 0 for k in CAMERAS}, "alerts": []}  # alerts: topilgan shaxslar


class LoginRequest(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=1024)


def require_authenticated(request: Request) -> sqlite3.Row:
    token = request.cookies.get(SESSION_COOKIE)
    now = time.time()
    with auth_lock:
        session = sessions.get(token) if token else None
        if not session or session[0] <= now:
            if token:
                sessions.pop(token, None)
            raise HTTPException(status_code=401, detail="Login talab qilinadi")
        user_id = session[1]
    with open_user_database() as connection:
        user = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        raise HTTPException(status_code=401, detail="Login talab qilinadi")
    return user


def require_admin(user: sqlite3.Row = Depends(require_authenticated)) -> sqlite3.Row:
    if not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Administrator huquqi kerak")
    return user


def valid_session(token: str | None) -> bool:
    now = time.time()
    with auth_lock:
        session = sessions.get(token) if token else None
        if not session or session[0] <= now:
            if token:
                sessions.pop(token, None)
            return False
        return True


@app.get("/", include_in_schema=False)
def home() -> FileResponse:
    return FileResponse(PROJECT_ROOT / "index.html")


@app.post("/auth/login")
def login(credentials: LoginRequest, request: Request) -> JSONResponse:
    client_ip = request.client.host if request.client else "unknown"
    now = time.time()
    with auth_lock:
        recent_failures = [
            attempt for attempt in login_failures.get(client_ip, [])
            if now - attempt < 900
        ]
        login_failures[client_ip] = recent_failures
        if len(recent_failures) >= 5:
            raise HTTPException(
                status_code=429,
                detail="Juda ko'p urinish. 15 daqiqadan keyin qayta urinib ko'ring.",
            )

    with open_user_database() as connection:
        user = connection.execute(
            "SELECT * FROM users WHERE username = ?", (credentials.username.strip(),)
        ).fetchone()
    salt = user["password_salt"] if user else bytes(16)
    submitted_hash = hashlib.pbkdf2_hmac(
        "sha256", credentials.password.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    password_ok = hmac.compare_digest(
        submitted_hash, user["password_hash"] if user else bytes(32)
    )
    if not user or not password_ok:
        with auth_lock:
            login_failures.setdefault(client_ip, []).append(now)
        raise HTTPException(status_code=401, detail="Login yoki parol noto'g'ri")

    token = secrets.token_urlsafe(32)
    with auth_lock:
        login_failures.pop(client_ip, None)
        sessions[token] = (now + SESSION_TTL_SECONDS, user["id"])

    response = JSONResponse({"ok": True, "user": public_user(user)})
    response.set_cookie(
        SESSION_COOKIE,
        token,
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="strict",
        max_age=SESSION_TTL_SECONDS,
        path="/",
    )
    return response


@app.get("/auth/me")
def auth_status(user: sqlite3.Row = Depends(require_authenticated)) -> dict[str, object]:
    return {"authenticated": True, "user": public_user(user)}


@app.get("/users")
def list_users(_: sqlite3.Row = Depends(require_admin)) -> dict[str, list[dict[str, object]]]:
    with open_user_database() as connection:
        users = connection.execute("SELECT * FROM users ORDER BY created_at, id").fetchall()
    return {"users": [public_user(user) for user in users]}


@app.post("/users")
async def create_user(
    username: str = Form(..., max_length=64),
    display_name: str = Form(..., max_length=100),
    password: str = Form(..., min_length=10, max_length=1024),
    avatar: UploadFile | None = File(default=None),
    _: sqlite3.Row = Depends(require_admin),
) -> dict[str, object]:
    username = username.strip()
    display_name = display_name.strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]{3,64}", username):
        raise HTTPException(
            status_code=422,
            detail="Login 3–64 belgi bo‘lishi va faqat harf, raqam, nuqta, chiziqcha ishlatishi kerak",
        )
    if not display_name:
        raise HTTPException(status_code=422, detail="Ism kiritilishi shart")

    avatar_bytes = None
    if avatar and avatar.filename:
        if avatar.content_type not in {"image/jpeg", "image/png", "image/webp"}:
            raise HTTPException(status_code=415, detail="JPG, PNG yoki WebP rasm tanlang")
        contents = await avatar.read(MAX_AVATAR_BYTES + 1)
        if len(contents) > MAX_AVATAR_BYTES:
            raise HTTPException(status_code=413, detail="Rasm hajmi 5 MB dan oshmasligi kerak")
        try:
            image = cv2.imdecode(np.frombuffer(contents, np.uint8), cv2.IMREAD_COLOR)
            if image is None or image.shape[0] * image.shape[1] > MAX_AVATAR_PIXELS:
                raise HTTPException(
                    status_code=422, detail="Rasm fayli yaroqsiz yoki o‘lchami juda katta"
                )
            height, width = image.shape[:2]
            scale = min(1.0, 512 / max(height, width))
            if scale < 1:
                image = cv2.resize(
                    image,
                    (max(1, int(width * scale)), max(1, int(height * scale))),
                )
            encoded, jpeg = cv2.imencode(
                ".jpg", image, [cv2.IMWRITE_JPEG_QUALITY, 85]
            )
            if not encoded:
                raise HTTPException(status_code=422, detail="Rasmni qayta ishlashda xatolik")
        except cv2.error as error:
            raise HTTPException(status_code=422, detail="Rasm faylini o‘qib bo‘lmadi") from error
        avatar_bytes = jpeg.tobytes()

    salt, password_hash = hash_password(password)
    try:
        with open_user_database() as connection:
            cursor = connection.execute(
                """
                INSERT INTO users
                    (username, display_name, password_salt, password_hash, is_admin, avatar, created_at)
                VALUES (?, ?, ?, ?, 0, ?, ?)
                """,
                (username, display_name, salt, password_hash, avatar_bytes, time.time()),
            )
            user = connection.execute(
                "SELECT * FROM users WHERE id = ?", (cursor.lastrowid,)
            ).fetchone()
    except sqlite3.IntegrityError as error:
        raise HTTPException(status_code=409, detail="Bu login allaqachon ishlatilmoqda") from error
    return public_user(user)


@app.get("/users/{user_id}/avatar")
def get_user_avatar(
    user_id: int,
    _: sqlite3.Row = Depends(require_authenticated),
) -> Response:
    with open_user_database() as connection:
        user = connection.execute(
            "SELECT avatar FROM users WHERE id = ?", (user_id,)
        ).fetchone()
    if not user or not user["avatar"]:
        raise HTTPException(status_code=404, detail="Foydalanuvchi rasmi topilmadi")
    return Response(
        content=user["avatar"],
        media_type="image/jpeg",
        headers={"Cache-Control": "private, no-store"},
    )


@app.post("/auth/logout")
def logout(request: Request) -> JSONResponse:
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        with auth_lock:
            sessions.pop(token, None)
    response = JSONResponse({"ok": True})
    response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, samesite="strict")
    return response


def cosine(a, b):
    return float(np.dot(a, b) / (np.linalg.norm(a) * np.linalg.norm(b)))


def worker(cam_id, src):
    cap = cv2.VideoCapture(src)
    n = 0
    last_frame_time = 0.0
    while True:
        ok, frame = cap.read()
        if not ok:
            time.sleep(1); cap.open(src); continue
        now = time.monotonic()
        if now - last_frame_time >= CAMERA_FRAME_INTERVAL_SECONDS:
            display_frame = frame
            height, width = frame.shape[:2]
            if width > 960:
                display_frame = cv2.resize(
                    frame, (960, max(1, int(height * 960 / width)))
                )
            encoded, jpeg = cv2.imencode(
                ".jpg", display_frame, [cv2.IMWRITE_JPEG_QUALITY, 78]
            )
            if encoded:
                with camera_frames_lock:
                    camera_frames[cam_id] = (now, jpeg.tobytes())
                last_frame_time = now
        n += 1
        if n % 10:           # har 10-kadrni tahlil qilamiz (CPU tejash)
            continue
        # 1) odam sanash (COCO class 0 = person)
        res = yolo(frame, classes=[0], verbose=False)[0]
        state["counts"][cam_id] = len(res.boxes)
        # 2) yuzni tanish
        for f in faces.get(frame):
            for name, emb in known.items():
                if cosine(f.normed_embedding, emb) > 0.45:
                    state["alerts"].append({"cam": cam_id, "name": name, "t": time.time()})


for cid, src in CAMERAS.items():
    threading.Thread(target=worker, args=(cid, src), daemon=True).start()


@app.post("/faces")
async def add_face(
    name: str = Form(...),
    file: UploadFile = File(...),
    _: sqlite3.Row = Depends(require_authenticated),
):
    """Shaxs rasmini bazaga qo'shish."""
    img = cv2.imdecode(np.frombuffer(await file.read(), np.uint8), cv2.IMREAD_COLOR)
    found = faces.get(img)
    if not found:
        return {"ok": False, "error": "Yuz topilmadi"}
    known[name] = found[0].normed_embedding
    return {"ok": True, "name": name}


@app.get("/cameras")
def cameras(_: sqlite3.Row = Depends(require_authenticated)):
    now = time.monotonic()
    with camera_frames_lock:
        statuses = {
            camera_id: bool(
                camera_frames.get(camera_id)
                and now - camera_frames[camera_id][0] <= 5
            )
            for camera_id in CAMERAS
        }
    return {
        "cameras": list(CAMERAS),
        "counts": state["counts"],
        "status": statuses,
    }


@app.get("/cameras/{camera_id}/stream")
def camera_stream(
    camera_id: str,
    request: Request,
    _: sqlite3.Row = Depends(require_authenticated),
) -> StreamingResponse:
    if camera_id not in CAMERAS:
        raise HTTPException(status_code=404, detail="Kamera topilmadi")

    placeholder = np.zeros((360, 640, 3), dtype=np.uint8)
    cv2.putText(
        placeholder,
        "NO SIGNAL",
        (205, 190),
        cv2.FONT_HERSHEY_SIMPLEX,
        1.1,
        (120, 150, 170),
        2,
        cv2.LINE_AA,
    )
    _, placeholder_jpeg = cv2.imencode(".jpg", placeholder)
    boundary = b"--frame\r\n"

    def frames():
        token = request.cookies.get(SESSION_COOKIE)
        last_frame_time = 0.0
        yield (
            boundary
            + b"Content-Type: image/jpeg\r\n\r\n"
            + placeholder_jpeg.tobytes()
            + b"\r\n"
        )
        while valid_session(token):
            with camera_frames_lock:
                camera_frame = camera_frames.get(camera_id)
            if camera_frame and camera_frame[0] != last_frame_time:
                last_frame_time, jpeg = camera_frame
                yield (
                    boundary
                    + b"Content-Type: image/jpeg\r\n\r\n"
                    + jpeg
                    + b"\r\n"
                )
            time.sleep(CAMERA_FRAME_INTERVAL_SECONDS)

    return StreamingResponse(
        frames(),
        media_type="multipart/x-mixed-replace; boundary=frame",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )


@app.websocket("/ws")
async def ws(sock: WebSocket):
    """Frontend har soniyada sonlar va aniqlangan shaxslarni oladi."""
    if not valid_session(sock.cookies.get(SESSION_COOKIE)):
        await sock.close(code=4401, reason="Login talab qilinadi")
        return
    await sock.accept()
    while True:
        alerts, state["alerts"] = state["alerts"], []
        await sock.send_json({"counts": state["counts"], "alerts": alerts})
        await asyncio.sleep(1)


app.mount("/assets", StaticFiles(directory=PROJECT_ROOT / "assets"), name="assets")
