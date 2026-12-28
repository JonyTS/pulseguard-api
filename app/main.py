from fastapi import FastAPI,HTTPException
import psycopg
from pydantic import BaseModel
from app.db import get_db_connection
app = FastAPI(title="PulseGuard API")
class UserCreate(BaseModel):
    email: str
    password: str

class ServiceCreate(BaseModel):
    user_id: int
    name: str
    url: str
    check_interval_seconds: int= 60  # Intervalo de verificación en segundos

@app.get("/health")
def health_check():
    return {"status": "ok", "service": "pulseguard-api"}

@app.get("/status/{service_name}")
def get_service_status(service_name: str):
    return {"service": service_name, "message": "Monitoreo pendiente"}

@app.get("/db-check")
def db_check():
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1;")
            result = cur.fetchone()[0]
    return {"database": "connected", "result": result}

@app.post("/users", status_code=201)
def create_user(user: UserCreate):
    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO users (email, password_hash) VALUES (%s, %s) RETURNING id, email;",
                    (user.email, user.password),
                )
                new_user = cur.fetchone()
    except psycopg.errors.UniqueViolation:
        raise HTTPException(status_code=409, detail="El correo ya está registrado")
    return {"id": new_user[0], "email": new_user[1]}

@app.post("/services", status_code=201)
def create_service(service: ServiceCreate):
    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO monitored_services (user_id, name, url, check_interval_seconds)
                    VALUES (%s, %s, %s, %s)
                    RETURNING id, name, url, check_interval_seconds;
                    """,
                    (service.user_id, service.name, service.url, service.check_interval_seconds),
                )
                new_service = cur.fetchone()
    except psycopg.errors.ForeignKeyViolation:
        raise HTTPException(status_code=404, detail="El usuario no existe")
    except psycopg.errors.CheckViolation:
        raise HTTPException(status_code=400, detail="El intervalo mínimo es de 30 segundos")
    return {
        "id": new_service[0],
        "name": new_service[1],
        "url": new_service[2],
        "check_interval_seconds": new_service[3],
    }

@app.get("/services")
def list_services():
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, name, url, check_interval_seconds, is_active FROM monitored_services;"
            )
            rows = cur.fetchall()
    services = []
    for row in rows:
        services.append({
            "id": row[0],
            "name": row[1],
            "url": row[2],
            "check_interval_seconds": row[3],
            "is_active": row[4],
        })
    return services