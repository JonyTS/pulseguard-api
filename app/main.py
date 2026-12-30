from fastapi import FastAPI,HTTPException,Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import psycopg
from app.security import hash_password,verify_password,create_access_token
from pydantic import BaseModel
from app.db import get_db_connection
app = FastAPI(title="PulseGuard API")
from app.security import (
    hash_password,
    verify_password,
    create_access_token,
    decode_access_token,
)
security_scheme = HTTPBearer()

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security_scheme),
):
    payload = decode_access_token(credentials.credentials)
    if payload is None:
        raise HTTPException(status_code=401, detail="Token inválido o expirado")
    return payload

@app.get("/me")
def read_me(current_user: dict = Depends(get_current_user)):
    return {"user_id": current_user["sub"], "email": current_user["email"]}

  
class UserCreate(BaseModel):
    email: str
    password: str

class UserLogin(BaseModel):
    email: str
    password: str

class ServiceCreate(BaseModel):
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
    hashed_pw = hash_password(user.password)
    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO users (email, password_hash) VALUES (%s, %s) RETURNING id, email;",
                    (user.email, hashed_pw),
                )
                new_user = cur.fetchone()
    except psycopg.errors.UniqueViolation:
        raise HTTPException(status_code=409, detail="El correo ya está registrado")
    return {"id": new_user[0], "email": new_user[1]}

@app.post("/services", status_code=201)
def create_service(
    service: ServiceCreate,
    current_user: dict = Depends(get_current_user),
):
    user_id = int(current_user["sub"])
    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO monitored_services (user_id, name, url, check_interval_seconds)
                    VALUES (%s, %s, %s, %s)
                    RETURNING id, name, url, check_interval_seconds;
                    """,
                    (user_id, service.name, service.url, service.check_interval_seconds),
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
def list_services(current_user: dict = Depends(get_current_user)):
    user_id = int(current_user["sub"])
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, name, url, check_interval_seconds, is_active FROM monitored_services WHERE user_id = %s;",
                (user_id,),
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

@app.post("/login")
def login(credentials: UserLogin):
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, email, password_hash FROM users WHERE email = %s;",
                (credentials.email,),
            )
            row = cur.fetchone()

    if not row or not verify_password(credentials.password, row[2]):
        raise HTTPException(status_code=401, detail="Credenciales inválidas")

    token = create_access_token({"sub": str(row[0]), "email": row[1]})
    return {"access_token": token, "token_type": "bearer"}

@app.delete("/services/{service_id}")
def delete_service(
    service_id: int,
    current_user: dict = Depends(get_current_user),
):
    user_id = int(current_user["sub"])
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "DELETE FROM monitored_services WHERE id = %s AND user_id = %s RETURNING id;",
                (service_id, user_id),
            )
            deleted = cur.fetchone()

    if not deleted:
        raise HTTPException(status_code=404, detail="Servicio no encontrado")

    return {"detail": "Servicio eliminado", "id": deleted[0]}