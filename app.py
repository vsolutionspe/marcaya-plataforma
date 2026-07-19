"""
============================================================
 MARCAYA - VENCORE SOLUTIONS  (version 4 - panel de administrador)
------------------------------------------------------------
 1. El cliente entra con su email y contraseña (Supabase Auth).
 2. Sube uno o varios archivos con numeros (csv / txt).
 3. Cada archivo entra a una fila unica que respeta el limite
    de conexiones simultaneas de Steve, y queda en su Historial.
 4. Cuando termina, descuenta su saldo y puede descargar el ZIP.
 5. El administrador (ADMIN_EMAILS) gestiona clientes, saldos,
    limites y usuarios demo desde /admin.

 VARIABLES DE ENTORNO necesarias:
   STEVE_USER, STEVE_PASS, FLASK_SECRET_KEY
   SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY, SUPABASE_SERVICE_KEY
   ADMIN_EMAILS (correos separados por coma, ej. "tu@correo.com")
   STEVE_MAX_CONEXIONES (opcional, default 5)
   MP_ACCESS_TOKEN (Mercado Pago; vacio = pagos desactivados)
   APP_URL (opcional; URL publica para retornos y webhook de MP)
   MIN_RECARGA (opcional, default 10 soles)
============================================================
"""

import os, secrets
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
from pathlib import Path
from datetime import datetime, timezone, timedelta
from flask import Flask, request, redirect, session, send_file, render_template_string, flash, g, has_app_context
import requests, io, zipfile, re

# ===================== CONFIGURACION =====================
STEVE_USER   = os.environ["STEVE_USER"]
STEVE_PASS   = os.environ["STEVE_PASS"]
# URL del proveedor de datos: se configura por variable de entorno (no se publica).
STEVE_URL    = os.environ.get("DATA_API_URL", "")
BATCH        = 100     # numeros por llamada a Steve (maximo 100)

# Valor por defecto solo para la pantalla de acceso (antes de iniciar sesion).
# Los limites reales de cada cliente (numeros/archivo, cola, precio) viven en
# la tabla perfiles y se editan desde el panel de administrador.
DEFAULT_MAX_NUMEROS = 10000
CAT_MAX_NUMEROS     = 50_000   # tope de numeros unicos por archivo en "Categorizar base"

# Limites con los que nace un CLIENTE NUEVO (seguros para Render Starter: 512 MB / 0.5 CPU).
# Con la fila (FILA_WORKERS) el server nunca se satura; estos topes solo evitan bases
# gigantes en memoria y que un cliente acapare la cola. Se pueden editar por cliente en /admin.
NUEVO_MAX_NUMEROS = 15_000
NUEVO_MAX_COLA    = 5

# Correos con acceso al panel de administrador (separados por coma).
ADMIN_EMAILS = {e.strip().lower() for e in os.environ.get("ADMIN_EMAILS", "").split(",") if e.strip()}

# Conexiones SIMULTANEAS a Steve (Steve permite hasta 10). Lo usa el medidor,
# que consulta en paralelo. Cada trabajo de cliente consulta 1 a la vez.
STEVE_MAX_CONEXIONES = int(os.environ.get("STEVE_MAX_CONEXIONES", "10"))

# Cuantos trabajos corren A LA VEZ en la fila (independiente de Steve). En Render
# gratis conviene poco por la memoria limitada; al subir de plan, sube FILA_WORKERS
# (variable de entorno). Como cada trabajo consulta Steve de a 1, este numero = las
# consultas simultaneas de clientes, asi que mantenlo <= 10 (limite de Steve).
FILA_WORKERS = int(os.environ.get("FILA_WORKERS", "3"))

SUPABASE_URL    = os.environ["SUPABASE_URL"]
SUPABASE_ANON   = os.environ["SUPABASE_PUBLISHABLE_KEY"]
SUPABASE_SECRET = os.environ["SUPABASE_SERVICE_KEY"]

# ----- MERCADO PAGO (recarga de saldo) -----
# El Access Token va en variables de entorno (sandbox o produccion).
# Mientras este vacio, la pagina de recarga avisa que los pagos no estan activos.
MP_ACCESS_TOKEN = os.environ.get("MP_ACCESS_TOKEN", "")
# URL publica de la plataforma (para los retornos y el webhook de Mercado Pago).
APP_URL      = os.environ.get("APP_URL", "https://vsolutions-plataforma.onrender.com").rstrip("/")
MONEDA       = "PEN"   # soles peruanos
MIN_RECARGA  = float(os.environ.get("MIN_RECARGA", "10"))   # recarga minima en soles

SALIDAS_DIR = Path("salidas")
SALIDAS_DIR.mkdir(exist_ok=True)
# ========================================================

app = Flask(__name__)
app.secret_key = os.environ["FLASK_SECRET_KEY"]

# ----- BLINDAJE DE SEGURIDAD -----
# Cookies de sesion: solo por HTTPS, no accesibles desde JavaScript, y no se envian
# en peticiones que vienen desde otros sitios (mitiga robo de sesion y CSRF).
# Limite de tamano de archivo subido (protege el servidor de subidas gigantes).
app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=50 * 1024 * 1024,   # 50 MB por subida
    SEND_FILE_MAX_AGE_DEFAULT=86400,       # el navegador cachea CSS/logo 1 día (navegación más ágil)
)

@app.errorhandler(413)
def _archivo_muy_grande(e):
    flash("El archivo es muy grande (máximo 50 MB). Divídelo en partes más pequeñas.")
    return redirect("/")

# Cabeceras de seguridad: endurecen el navegador en cada respuesta.
@app.after_request
def _cabeceras_seguridad(resp):
    resp.headers["X-Frame-Options"] = "DENY"                    # nadie te mete en un iframe (anti clickjacking)
    resp.headers["X-Content-Type-Options"] = "nosniff"         # el navegador no adivina tipos de archivo
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"  # forzar HTTPS
    return resp

def _hora_peru(iso):
    """Convierte una fecha ISO (guardada en UTC) a hora de Peru (UTC-5). Formato dd/mm HH:MM."""
    if not iso:
        return "—"
    try:
        dt = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone(timedelta(hours=-5))).strftime("%d/%m %H:%M")
    except Exception:
        return str(iso)[:16].replace("T", " ")
app.jinja_env.filters["hora_peru"] = _hora_peru

# FILA UNICA: todos los trabajos pasan por aqui. El ThreadPoolExecutor solo
# corre FILA_WORKERS trabajos a la vez; el resto espera turno automaticamente.
fila = ThreadPoolExecutor(max_workers=FILA_WORKERS)


# ---------- FRENO ANTI FUERZA BRUTA EN EL LOGIN ----------
# Tras varios intentos fallidos desde la misma IP, se bloquea un rato. Evita que
# alguien pruebe miles de contrasenas. Vive en memoria (1 sola instancia en Render).
LOGIN_MAX_INTENTOS = 5     # fallos permitidos antes de bloquear
LOGIN_BLOQUEO_MIN  = 15    # minutos de bloqueo
_login_intentos = {}       # ip -> {"fallos": n, "hasta": datetime|None, "visto": datetime}
_login_lock = Lock()

def _ip_cliente():
    """IP real del visitante (Render va detras de un proxy, asi que se lee X-Forwarded-For)."""
    reenviada = request.headers.get("X-Forwarded-For", "")
    if reenviada:
        return reenviada.split(",")[0].strip()
    return request.remote_addr or "desconocida"

def _login_segundos_bloqueo(ip):
    """Segundos que faltan para poder reintentar (0 si no esta bloqueado)."""
    ahora = datetime.now(timezone.utc)
    with _login_lock:
        reg = _login_intentos.get(ip)
        if not reg or not reg.get("hasta"):
            return 0
        if reg["hasta"] <= ahora:
            reg["hasta"] = None
            reg["fallos"] = 0
            return 0
        return int((reg["hasta"] - ahora).total_seconds())

def _login_registrar_fallo(ip):
    """Suma un fallo. Devuelve True si con este fallo la IP quedo bloqueada."""
    ahora = datetime.now(timezone.utc)
    with _login_lock:
        # limpieza: soltar IPs sin actividad en la ultima hora (no crecer en memoria)
        for k in [k for k, v in _login_intentos.items()
                  if (ahora - v["visto"]).total_seconds() > 3600]:
            _login_intentos.pop(k, None)
        reg = _login_intentos.setdefault(ip, {"fallos": 0, "hasta": None, "visto": ahora})
        reg["visto"] = ahora
        reg["fallos"] += 1
        if reg["fallos"] >= LOGIN_MAX_INTENTOS:
            reg["hasta"] = ahora + timedelta(minutes=LOGIN_BLOQUEO_MIN)
            reg["fallos"] = 0
            return True
    return False

def _login_limpiar(ip):
    with _login_lock:
        _login_intentos.pop(ip, None)


# ---------- SUPABASE (login, saldo, trabajos) ----------

def _headers_servicio(json=False):
    h = {"apikey": SUPABASE_SECRET, "Authorization": f"Bearer {SUPABASE_SECRET}"}
    if json:
        h["Content-Type"] = "application/json"
    return h

def supabase_login(email, password):
    """Verifica email/password contra Supabase Auth. Devuelve (id, email) o None."""
    r = requests.post(
        f"{SUPABASE_URL}/auth/v1/token?grant_type=password",
        headers={"apikey": SUPABASE_ANON, "Content-Type": "application/json"},
        json={"email": email, "password": password},
        timeout=20,
    )
    if r.status_code != 200:
        return None
    data = r.json()
    return data["user"]["id"], data["user"]["email"]

def obtener_perfil(user_id):
    # Cache por petición: evita repetir la consulta a Supabase varias veces
    # en una misma carga de página (más rápido).
    cache = None
    if has_app_context():
        cache = getattr(g, "_perfiles", None)
        if cache is None:
            cache = {}
            g._perfiles = cache
        if user_id in cache:
            return cache[user_id]
    r = requests.get(
        f"{SUPABASE_URL}/rest/v1/perfiles",
        params={"id": f"eq.{user_id}", "select": "*"},
        headers=_headers_servicio(), timeout=20,
    )
    r.raise_for_status()
    filas = r.json()
    perfil = filas[0] if filas else None
    if cache is not None:
        cache[user_id] = perfil
    return perfil

def obtener_saldo(user_id):
    perfil = obtener_perfil(user_id)
    return float(perfil["saldo"]) if perfil else 0.0

def actualizar_perfil(user_id, **campos):
    r = requests.patch(
        f"{SUPABASE_URL}/rest/v1/perfiles",
        params={"id": f"eq.{user_id}"},
        headers={**_headers_servicio(json=True), "Prefer": "return=minimal"},
        json=campos, timeout=20,
    )
    r.raise_for_status()
    # Invalidar el cache para que una lectura posterior traiga el dato nuevo.
    if has_app_context():
        cache = getattr(g, "_perfiles", None)
        if cache is not None:
            cache.pop(user_id, None)

def fijar_saldo(user_id, nuevo_saldo):
    actualizar_perfil(user_id, saldo=nuevo_saldo)

def reembolsar_saldo(user_id, monto):
    """Devuelve 'monto' al saldo (cuando un trabajo falla)."""
    fijar_saldo(user_id, round(obtener_saldo(user_id) + monto, 4))

def listar_perfiles():
    r = requests.get(
        f"{SUPABASE_URL}/rest/v1/perfiles",
        params={"select": "*", "order": "created_at.desc"},
        headers=_headers_servicio(), timeout=20,
    )
    r.raise_for_status()
    return r.json()

def crear_cliente_supabase(email, password):
    """Crea el usuario en Supabase Auth. El trigger crea su perfil con saldo 0 automaticamente."""
    r = requests.post(
        f"{SUPABASE_URL}/auth/v1/admin/users",
        headers={**_headers_servicio(json=True)},
        json={"email": email, "password": password, "email_confirm": True},
        timeout=20,
    )
    r.raise_for_status()
    return r.json()["id"]

def cambiar_password_supabase(user_id, password):
    """Cambia la contrasena de un cliente. NO se puede LEER la contrasena actual
    (Supabase la guarda encriptada); solo se puede reemplazar por una nueva."""
    r = requests.put(
        f"{SUPABASE_URL}/auth/v1/admin/users/{user_id}",
        headers={**_headers_servicio(json=True)},
        json={"password": password},
        timeout=20,
    )
    r.raise_for_status()

def eliminar_cliente_supabase(user_id):
    # borrar primero sus datos (si no, las llaves foraneas bloquean el borrado del usuario -> 500)
    for tabla, col in (("trabajos", "user_id"), ("recargas", "user_id"), ("perfiles", "id")):
        try:
            requests.delete(
                f"{SUPABASE_URL}/rest/v1/{tabla}",
                params={col: f"eq.{user_id}"},
                headers={**_headers_servicio(), "Prefer": "return=minimal"},
                timeout=20,
            )
        except Exception:
            pass
    r = requests.delete(
        f"{SUPABASE_URL}/auth/v1/admin/users/{user_id}",
        headers=_headers_servicio(), timeout=20,
    )
    r.raise_for_status()


# ---------- MERCADO PAGO (recargas) ----------

def mp_crear_preferencia(user_id, monto):
    """Crea una preferencia de pago (Checkout Pro) y devuelve la URL a la que enviar al cliente."""
    referencia = f"{user_id}|{int(datetime.now(timezone.utc).timestamp())}"
    r = requests.post(
        "https://api.mercadopago.com/checkout/preferences",
        headers={"Authorization": f"Bearer {MP_ACCESS_TOKEN}", "Content-Type": "application/json"},
        json={
            "items": [{
                "title": "Recarga de saldo - Vencore Solutions",
                "quantity": 1,
                "unit_price": monto,
                "currency_id": MONEDA,
            }],
            "external_reference": referencia,
            "back_urls": {
                "success": f"{APP_URL}/recarga/resultado",
                "failure": f"{APP_URL}/recarga/resultado",
                "pending": f"{APP_URL}/recarga/resultado",
            },
            "auto_return": "approved",
            "notification_url": f"{APP_URL}/webhook/mercadopago",
        },
        timeout=20,
    )
    r.raise_for_status()
    return r.json()["init_point"]

def mp_consultar_pago(payment_id):
    """Consulta el pago REAL contra la API de Mercado Pago (nunca confiar en el frontend)."""
    r = requests.get(
        f"https://api.mercadopago.com/v1/payments/{payment_id}",
        headers={"Authorization": f"Bearer {MP_ACCESS_TOKEN}"},
        timeout=20,
    )
    if r.status_code != 200:
        return None
    return r.json()

def recarga_ya_acreditada(payment_id):
    """Idempotencia: True si este pago ya fue acreditado antes."""
    r = requests.get(
        f"{SUPABASE_URL}/rest/v1/recargas",
        params={"payment_id": f"eq.{payment_id}", "select": "id"},
        headers=_headers_servicio(), timeout=20,
    )
    r.raise_for_status()
    return len(r.json()) > 0

def registrar_recarga(user_id, payment_id, monto, estado):
    requests.post(
        f"{SUPABASE_URL}/rest/v1/recargas",
        headers={**_headers_servicio(json=True), "Prefer": "return=minimal"},
        json={"user_id": user_id, "payment_id": str(payment_id), "monto": monto, "estado": estado},
        timeout=20,
    ).raise_for_status()

def listar_recargas(user_id):
    r = requests.get(
        f"{SUPABASE_URL}/rest/v1/recargas",
        params={"user_id": f"eq.{user_id}", "select": "*", "order": "creado_en.desc", "limit": "30"},
        headers=_headers_servicio(), timeout=20,
    )
    r.raise_for_status()
    return r.json()


# ---------- CREDITOS DE STEVE (medidor con alerta) ----------

def obtener_creditos_steve():
    """Devuelve dict {restantes, umbral} o None si la tabla no existe aun."""
    try:
        r = requests.get(
            f"{SUPABASE_URL}/rest/v1/creditos_steve",
            params={"id": "eq.1", "select": "restantes,umbral"},
            headers=_headers_servicio(), timeout=15,
        )
        r.raise_for_status()
        filas = r.json()
        return filas[0] if filas else None
    except Exception:
        return None

def fijar_creditos_steve(restantes=None, umbral=None):
    campos = {}
    if restantes is not None: campos["restantes"] = restantes
    if umbral is not None: campos["umbral"] = umbral
    if not campos:
        return
    requests.patch(
        f"{SUPABASE_URL}/rest/v1/creditos_steve",
        params={"id": "eq.1"},
        headers={**_headers_servicio(json=True), "Prefer": "return=minimal"},
        json=campos, timeout=15,
    ).raise_for_status()

# Saldo REAL informado por Steve: su API devuelve "userbalance" en cada respuesta JSON.
# Lo guardamos aqui y se usa en vez del estimado -> ya no hay que sincronizar a mano.
_steve_saldo_real = {"valor": None}
_steve_saldo_lock = Lock()

def _guardar_saldo_real_steve(datos):
    """Extrae 'userbalance' de una respuesta de Steve (lista de items o dict) si viene."""
    try:
        valor = None
        if isinstance(datos, dict):
            valor = datos.get("userbalance")
        elif isinstance(datos, list):
            for item in datos:                      # el ultimo que lo traiga es el mas fresco
                if isinstance(item, dict) and item.get("userbalance") is not None:
                    valor = item["userbalance"]
        if valor is None:
            return
        with _steve_saldo_lock:
            _steve_saldo_real["valor"] = float(valor)
    except Exception:
        pass

def _tomar_saldo_real_steve():
    with _steve_saldo_lock:
        return _steve_saldo_real["valor"]

def descontar_creditos_steve(cantidad):
    """Actualiza los creditos tras consultar a Steve. Si Steve informo el saldo REAL
    (userbalance), se usa ese; si no, se cae al estimado restando lo consumido."""
    try:
        real = _tomar_saldo_real_steve()
        if real is not None:
            fijar_creditos_steve(restantes=max(0, real))
            return
        actual = obtener_creditos_steve()
        if actual is not None:
            fijar_creditos_steve(restantes=max(0, float(actual["restantes"]) - cantidad))
    except Exception:
        pass

def creditos_alcanzan(n):
    """True si (segun el estimado) hay creditos de Steve para consultar n numeros.
    Si la tabla no existe o no esta configurada, NO bloquea (devuelve True)."""
    try:
        c = obtener_creditos_steve()
        if not c:
            return True
        return float(c.get("restantes") or 0) >= n
    except Exception:
        return True


# ---------- BIBLIOTECA DE SEMILLAS (base del robot) ----------

def listar_semillas():
    r = requests.get(
        f"{SUPABASE_URL}/rest/v1/semillas",
        params={"select": "*", "order": "operador.asc,rendimiento.desc"},
        headers=_headers_servicio(), timeout=20,
    )
    r.raise_for_status()
    return r.json()

def agregar_semilla(numero, operador, rendimiento, nota=""):
    requests.post(
        f"{SUPABASE_URL}/rest/v1/semillas",
        headers={**_headers_servicio(json=True), "Prefer": "return=minimal"},
        json={"numero": numero, "operador": operador,
              "rendimiento": rendimiento, "nota": nota},
        timeout=20,
    ).raise_for_status()

def eliminar_semilla(semilla_id):
    requests.delete(
        f"{SUPABASE_URL}/rest/v1/semillas",
        params={"id": f"eq.{semilla_id}"},
        headers=_headers_servicio(), timeout=20,
    ).raise_for_status()

def actualizar_semilla(semilla_id, rendimiento):
    """Ajusta el rendimiento medido de una semilla (lo usa el auto-aprendizaje)."""
    requests.patch(
        f"{SUPABASE_URL}/rest/v1/semillas",
        params={"id": f"eq.{semilla_id}"},
        headers={**_headers_servicio(json=True), "Prefer": "return=minimal"},
        json={"rendimiento": rendimiento},
        timeout=20,
    ).raise_for_status()


def crear_trabajo(user_id, total_numeros, nombre_archivo):
    r = requests.post(
        f"{SUPABASE_URL}/rest/v1/trabajos",
        headers={**_headers_servicio(json=True), "Prefer": "return=representation"},
        json={
            "user_id": user_id, "total_numeros": total_numeros,
            "nombre_archivo": nombre_archivo, "estado": "en_cola",
        },
        timeout=20,
    )
    r.raise_for_status()
    return r.json()[0]["id"]

def actualizar_trabajo(job_id, **campos):
    r = requests.patch(
        f"{SUPABASE_URL}/rest/v1/trabajos",
        params={"id": f"eq.{job_id}"},
        headers={**_headers_servicio(json=True), "Prefer": "return=minimal"},
        json=campos, timeout=20,
    )
    r.raise_for_status()

def listar_trabajos(user_id):
    r = requests.get(
        f"{SUPABASE_URL}/rest/v1/trabajos",
        params={"user_id": f"eq.{user_id}", "select": "*", "order": "creado_en.desc", "limit": "50"},
        headers=_headers_servicio(), timeout=20,
    )
    r.raise_for_status()
    return r.json()

def contar_en_cola(user_id):
    """Cuenta los trabajos del cliente que estan esperando o procesandose."""
    r = requests.get(
        f"{SUPABASE_URL}/rest/v1/trabajos",
        params={"user_id": f"eq.{user_id}", "estado": "in.(en_cola,procesando)", "select": "id"},
        headers=_headers_servicio(), timeout=20,
    )
    r.raise_for_status()
    return len(r.json())

def resumen_trabajos_todos():
    """Devuelve un dict {user_id: {en_cola, procesando, completado, fallido, activo, ultimo}}
    con el resumen de trabajos de TODOS los clientes, en una sola consulta.
    'activo' = tiene bases en cola o procesandose ahora mismo."""
    resumen = {}
    try:
        r = requests.get(
            f"{SUPABASE_URL}/rest/v1/trabajos",
            params={"select": "user_id,estado,creado_en", "order": "creado_en.desc", "limit": "1000"},
            headers=_headers_servicio(), timeout=20,
        )
        r.raise_for_status()
        for t in r.json():
            uid = t["user_id"]
            d = resumen.setdefault(uid, {"en_cola": 0, "procesando": 0,
                                         "completado": 0, "fallido": 0, "ultimo": None})
            estado = t.get("estado")
            if estado in d:
                d[estado] += 1
            if d["ultimo"] is None:
                d["ultimo"] = t.get("creado_en")
        for d in resumen.values():
            d["activo"] = (d["en_cola"] + d["procesando"]) > 0
    except Exception:
        pass
    return resumen

def obtener_trabajo(job_id, user_id):
    r = requests.get(
        f"{SUPABASE_URL}/rest/v1/trabajos",
        params={"id": f"eq.{job_id}", "user_id": f"eq.{user_id}", "select": "*"},
        headers=_headers_servicio(), timeout=20,
    )
    r.raise_for_status()
    filas = r.json()
    return filas[0] if filas else None


# ---------- LOGICA (el "motor", igual que el Excel) ----------

def es_movil_valido(s):
    return len(s) == 9 and s.isdigit() and s[0] in "67"

def _numeros_de_xlsx(raw_bytes):
    """Extrae moviles espanoles validos de un Excel (.xlsx), mire donde mire la columna."""
    import openpyxl
    nums, vistos = [], set()
    wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), read_only=True, data_only=True)
    try:
        for hoja in wb.worksheets:
            for fila in hoja.iter_rows(values_only=True):
                for celda in fila:
                    if celda is None:
                        continue
                    t = _tel_norm(_celda(celda))
                    if es_movil_valido(t) and t not in vistos:
                        vistos.add(t)
                        nums.append(t)
    finally:
        wb.close()
    return nums

def leer_numeros(raw_bytes, nombre=""):
    """Extrae moviles espanoles validos, sin duplicados. Acepta .csv/.txt y .xlsx
    (los .xlsx son ZIP por dentro: empiezan con 'PK')."""
    es_excel = nombre.lower().endswith((".xlsx", ".xlsm")) or raw_bytes[:2] == b"PK"
    if es_excel:
        try:
            return _numeros_de_xlsx(raw_bytes)
        except Exception:
            return []
    texto = raw_bytes.decode("utf-8", errors="ignore")
    tokens = re.split(r'[\s,;|"]+', texto)
    nums, vistos = [], set()
    for t in tokens:
        t = t.strip()
        if es_movil_valido(t) and t not in vistos:
            vistos.add(t)
            nums.append(t)
    return nums

def consultar_steve(nums):
    """Devuelve dict numero -> operador consultando la API de Steve en lotes."""
    mapa = {}
    for i in range(0, len(nums), BATCH):
        lote = nums[i:i + BATCH]
        msisdn = ",".join("34" + n for n in lote)
        r = requests.post(STEVE_URL, data={
            "user": STEVE_USER, "pass": STEVE_PASS,
            "msisdn": msisdn, "format": "json"
        }, timeout=180)
        texto = r.text.strip()
        if texto.startswith("FAIL"):
            raise RuntimeError("El servicio de datos respondio: " + texto)
        datos = r.json()
        _guardar_saldo_real_steve(datos)   # Steve informa el saldo real en cada respuesta
        for item in datos:
            m = item.get("msisdn", "")
            n = m[2:] if m.startswith("34") else m
            mapa[n] = item.get("operatorname") or "DESCONOCIDO"
    return mapa

def _carpeta_raiz(tipo):
    """Nombre unico de la carpeta raiz del ZIP: todo el contenido va DENTRO de ella,
    asi al descomprimir se crea UNA sola carpeta ordenada (y no decenas sueltas)."""
    return "Marcaya_" + tipo + "_" + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")


def construir_zip(numeros, mapa):
    """Arma un ZIP: una carpeta/CSV por operador + un COMBINADO.csv, todo dentro de una carpeta raiz."""
    grupos = {}
    for n in numeros:
        op = mapa.get(n, "DESCONOCIDO")
        grupos.setdefault(op, []).append(n)

    raiz = _carpeta_raiz("clasificado")
    sello = datetime.now(timezone.utc).strftime("%m%d_%H%M")   # sello corto, para no chocar al copiar
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        combinado = "numero;operador\n" + "\n".join(
            f"{n};{mapa.get(n, 'DESCONOCIDO')}" for n in numeros)
        z.writestr(f"{raiz}/COMBINADO_{sello}.csv", combinado)
        for op, lst in grupos.items():
            safe = re.sub(r'[\\/:*?"<>|]', "", op).strip() or "OPERADOR"
            cuerpo = "numero;operador\n" + "\n".join(f"{n};{op}" for n in lst)
            z.writestr(f"{raiz}/{safe}/{safe}_{sello}.csv", cuerpo)
    buf.seek(0)
    return grupos, buf


# ---------- CATEGORIZAR BASE COMPLETA (conserva todas las columnas del cliente) ----------

def _celda(c):
    if c is None:
        return ""
    if isinstance(c, float) and c.is_integer():
        return str(int(c))
    return str(c).strip()

def _tel_norm(s):
    s = str(s).strip().replace(" ", "")
    return s[:-2] if s.endswith(".0") else s

def _es_movil_txt(s):
    s = _tel_norm(s)
    return len(s) == 9 and s.isdigit() and s[0] in "67"

def leer_tabla(path, ext):
    """Lee CSV/TXT o XLSX y devuelve lista de filas (cada fila = lista de celdas texto)."""
    filas = []
    if ext in (".csv", ".txt"):
        import csv as _csv
        with open(path, encoding="utf-8", errors="ignore", newline="") as f:
            muestra = f.read(8192)
            f.seek(0)
            delim = ";" if muestra.count(";") >= muestra.count(",") else ","
            for row in _csv.reader(f, delimiter=delim):
                filas.append([c.strip() for c in row])
    else:
        from openpyxl import load_workbook
        wb = load_workbook(path, read_only=True, data_only=True)
        ws = wb.active
        for row in ws.iter_rows(values_only=True):
            filas.append([_celda(c) for c in row])
        wb.close()
    return [f for f in filas if any(x for x in f)]

def detectar_columna_telefono(filas):
    """Devuelve el índice de la columna con más móviles válidos, o None."""
    muestra = filas[:500]
    ncols = max((len(f) for f in muestra), default=0)
    conteo = [0] * ncols
    for f in muestra:
        for i in range(min(len(f), ncols)):
            if _es_movil_txt(f[i]):
                conteo[i] += 1
    if not conteo or max(conteo) == 0:
        return None
    return conteo.index(max(conteo))

def _separar_header(filas, col):
    """Devuelve (header o None, filas_de_datos). Hay header si la 1a fila no trae móvil en esa columna."""
    if not filas:
        return None, []
    primera = filas[0]
    hay_header = not (col < len(primera) and _es_movil_txt(primera[col]))
    if hay_header:
        return primera, filas[1:]
    return None, filas

def numeros_unicos_tabla(filas, col):
    _, datos = _separar_header(filas, col)
    unicos, vistos = [], set()
    for f in datos:
        if col < len(f):
            tel = _tel_norm(f[col])
            if _es_movil_txt(tel) and tel not in vistos:
                vistos.add(tel)
                unicos.append(tel)
    return unicos

def construir_zip_categorizado(filas, col, mapa):
    """Base completa + columna operador, y un CSV ViciDial (números únicos)."""
    import csv as _csv
    header, datos = _separar_header(filas, col)
    sio = io.StringIO()
    w = _csv.writer(sio, delimiter=";")
    if header is not None:
        w.writerow(header + ["operador"])
    vici = {}
    for f in datos:
        if col >= len(f):
            continue
        tel = _tel_norm(f[col])
        if not _es_movil_txt(tel):
            continue
        op = mapa.get(tel, "DESCONOCIDO")
        w.writerow(f + [op])
        if tel not in vici:
            vici[tel] = op
    enriquecida = sio.getvalue()
    vicidial = "numero;operador\n" + "\n".join(f"{n};{o}" for n, o in vici.items())
    raiz = _carpeta_raiz("categorizado")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(f"{raiz}/base_categorizada.csv", enriquecida)
        z.writestr(f"{raiz}/vicidial.csv", vicidial)
    buf.seek(0)
    return buf


# ---------- GENERADOR DE NUMEROS (basado en la macro GenerarArchivosTanque) ----------

MAX_GENERAR_TOTAL = 200_000  # tope de numeros totales por generacion (protege el servidor)

def leer_bases(texto):
    """Extrae numeros base validos (movil ES) del texto, sin duplicados, en orden."""
    tokens = re.split(r'[\s,;|"]+', texto or "")
    bases, vistos = [], set()
    for t in tokens:
        t = t.strip()
        if es_movil_valido(t) and t not in vistos:
            vistos.add(t)
            bases.append(t)
    return bases

def generar_zip(bases, numeros_por_archivo, archivos_por_base):
    """Por cada base genera 'archivos_por_base' archivos de numeros correlativos.
    Replica la idea de la macro: nombre = ultimos4+letra, carpeta por base."""
    from datetime import datetime as _dt
    ts = _dt.now().strftime("%m%d_%H%M")
    raiz = _carpeta_raiz("correlativos")
    contador_prefijos = {}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for base in bases:
            ult4 = base[-4:]
            idx = contador_prefijos.get(ult4, 0)
            contador_prefijos[ult4] = idx + 1
            letra = chr(65 + idx) if idx < 26 else chr(65 + idx % 26)
            prefijo = ult4 + letra
            carpeta = f"base_{base}_{ts}"
            actual = int(base)
            for archivo in range(1, archivos_por_base + 1):
                numeros = range(actual, actual + numeros_por_archivo)
                cuerpo = "numeros\n" + "\n".join(str(n) for n in numeros)
                z.writestr(f"{raiz}/{carpeta}/{prefijo}_{archivo}_{ts}.csv", cuerpo)
                actual += numeros_por_archivo
    buf.seek(0)
    return buf


# ---------- MEDIDOR DE RENDIMIENTO (evaluar semillas antes de vender el "robot") ----------

MEDIDOR_MAX_TOTAL = 600   # tope de numeros por medicion (protege creditos y tiempo)

def simplificar_operador(op):
    """Convierte el nombre tecnico de Steve al nombre comercial simple."""
    o = str(op).upper()
    if "ORANGE" in o: return "Orange"
    if "XFERA" in o or "YOIGO" in o: return "Yoigo"
    if "MAS MOVIL" in o or "MASMOVIL" in o: return "MasMovil"
    if "DIGI" in o: return "Digi"
    if "MOVISTAR" in o or "TELEFONICA" in o: return "Movistar"
    if "VODAFONE" in o: return "Vodafone"
    if "SIMYO" in o: return "Simyo"
    if "PEPEPHONE" in o: return "Pepephone"
    if "PEPEMOBILE" in o: return "Pepemobile"
    if "FINETWORK" in o: return "Finetwork"
    if "EUSKALTEL" in o: return "Euskaltel"
    return str(op).title()

def generar_candidatos(bases, n_por_semilla):
    """Genera 'n_por_semilla' numeros correlativos desde cada semilla, sin duplicados."""
    nums, vistos = [], set()
    for base in bases:
        actual = int(base)
        for _ in range(n_por_semilla):
            s = str(actual)
            if len(s) == 9 and s[0] in "67" and s not in vistos:
                vistos.add(s)
                nums.append(s)
            actual += 1
    return nums

def generar_por_semilla(bases, n_por_semilla):
    """Devuelve (seed_map, unicos): candidatos por semilla + lista unica para consultar."""
    seed_map = {}
    vistos_global, unicos = set(), []
    for base in bases:
        actual = int(base)
        lista = []
        for _ in range(n_por_semilla):
            s = str(actual)
            actual += 1
            if len(s) == 9 and s[0] in "67":
                lista.append(s)
                if s not in vistos_global:
                    vistos_global.add(s)
                    unicos.append(s)
        seed_map[base] = lista
    return seed_map, unicos

def consultar_steve_paralelo(nums):
    """Como consultar_steve pero en paralelo (para el medidor, rapido)."""
    from concurrent.futures import ThreadPoolExecutor
    lotes = [nums[i:i + BATCH] for i in range(0, len(nums), BATCH)]
    def _un_lote(lote):
        r = requests.post(STEVE_URL, data={
            "user": STEVE_USER, "pass": STEVE_PASS,
            "msisdn": ",".join("34" + n for n in lote), "format": "json",
        }, timeout=120)
        t = r.text.strip()
        if t.startswith("FAIL"):
            raise RuntimeError("El servicio de datos respondio: " + t)
        datos = r.json()
        _guardar_saldo_real_steve(datos)   # Steve informa el saldo real en cada respuesta
        out = {}
        for item in datos:
            m = item.get("msisdn", "")
            k = m[2:] if m.startswith("34") else m
            out[k] = item.get("operatorname") or "DESCONOCIDO"
        return out
    mapa = {}
    with ThreadPoolExecutor(max_workers=STEVE_MAX_CONEXIONES) as ex:
        for res in ex.map(_un_lote, lotes):
            mapa.update(res)
    return mapa


# ---------- PROCESAMIENTO EN SEGUNDO PLANO (corre dentro de la fila unica) ----------

def guardar_salida(job_id, data):
    """Sube el ZIP de salida a Supabase Storage (bucket 'salidas') para que PERSISTA
    aunque Render reinicie (el disco de Render gratis es efimero y borra los archivos)."""
    r = requests.post(
        f"{SUPABASE_URL}/storage/v1/object/salidas/{job_id}.zip",
        headers={"apikey": SUPABASE_SECRET, "Authorization": f"Bearer {SUPABASE_SECRET}",
                 "Content-Type": "application/zip", "x-upsert": "true"},
        data=data, timeout=180,
    )
    r.raise_for_status()

def leer_salida(job_id):
    """Baja el ZIP desde Supabase Storage. Devuelve bytes, o None si no existe."""
    r = requests.get(
        f"{SUPABASE_URL}/storage/v1/object/salidas/{job_id}.zip",
        headers={"apikey": SUPABASE_SECRET, "Authorization": f"Bearer {SUPABASE_SECRET}"},
        timeout=180,
    )
    return r.content if r.status_code == 200 else None

def _zona_de(numero, tam=None):
    """Clave de zona en el cache. El tamano de zona = el sonar del cliente.
    Las zonas de tamanos distintos NO se pueden mezclar (la zona 5 de tam 16 no es
    la misma que la zona 5 de tam 4), por eso cada tamano lleva su propio prefijo.
    El tamano por defecto conserva el formato viejo -> no se pierde el cache ya pagado."""
    tam = max(1, int(tam or ZONA_TAM))
    if tam == ZONA_TAM:
        return str(int(numero) // tam)
    return f"t{tam}_{int(numero) // tam}"

def cache_zonas_leer(zonas):
    """Devuelve {zona: operador} de las zonas cacheadas y AUN VIGENTES (no vencidas).
    Si la tabla no existe o falla, devuelve {} (la clasificacion sigue normal)."""
    zonas = list(set(zonas))
    if not zonas:
        return {}
    limite = (datetime.now(timezone.utc) - timedelta(days=CACHE_ZONA_DIAS)).isoformat()
    out = {}
    try:
        for i in range(0, len(zonas), 150):
            chunk = zonas[i:i + 150]
            r = requests.get(
                f"{SUPABASE_URL}/rest/v1/cache_zonas",
                params={"zona": f"in.({','.join(chunk)})", "actualizado": f"gte.{limite}",
                        "select": "zona,operador"},
                headers=_headers_servicio(), timeout=30,
            )
            if r.status_code < 300:
                for x in r.json():
                    out[x["zona"]] = x["operador"]
    except Exception:
        pass
    return out

def cache_zonas_guardar(mapa_zonas):
    """Guarda/actualiza {clave_de_zona: operador}. Silencioso si falla."""
    try:
        filas = []
        ahora = datetime.now(timezone.utc).isoformat()
        for z, op in mapa_zonas.items():
            filas.append({"zona": z, "operador": op, "actualizado": ahora})
        for i in range(0, len(filas), 500):
            requests.post(
                f"{SUPABASE_URL}/rest/v1/cache_zonas?on_conflict=zona",
                headers={**_headers_servicio(json=True), "Prefer": "resolution=merge-duplicates,return=minimal"},
                json=filas[i:i + 500], timeout=30,
            )
    except Exception:
        pass

def clasificar_sonar(numeros, ratio=None):
    """Clasifica una base. El SONAR DEL CLIENTE manda: la zona es de su tamano, se consulta
    1 numero por zona y se asume el resto.
      ratio = 1  -> consulta CADA numero (precision total, sin suposiciones)
      ratio = 16 -> consulta 1 de cada 16 (barato, menos preciso)
    Antes revisa el CACHE: las zonas ya vistas salen GRATIS. Devuelve (mapa, n_consultados)."""
    ratio = max(1, int(ratio or SONAR_RATIO))
    if not SONAR_ACTIVO:
        return consultar_steve(numeros), len(numeros)
    nums = sorted(set(str(n) for n in numeros), key=lambda x: int(x))
    # 1) cada numero cae en su zona; el 1o de cada zona es el representante a consultar
    representante = {}
    for n in nums:
        representante.setdefault(_zona_de(n, ratio), n)
    # 2) el cache resuelve gratis las zonas ya vistas
    cache = cache_zonas_leer(list(representante.keys()))
    # 3) consultar en Steve SOLO las zonas nuevas (1 numero por zona)
    faltan = {z: rep for z, rep in representante.items() if z not in cache}
    if faltan:
        mapa_f = consultar_steve(list(faltan.values()))
        nuevas = {z: simplificar_operador(mapa_f.get(rep, "DESCONOCIDO"))
                  for z, rep in faltan.items()}
        cache.update(nuevas)
        cache_zonas_guardar(nuevas)
    # 4) cada numero toma el operador de SU zona (no la del inicio del bloque)
    mapa = {n: cache.get(_zona_de(n, ratio), "DESCONOCIDO") for n in nums}
    return mapa, len(faltan)

def procesar_trabajo(job_id, user_id, numeros, costo):
    """El saldo YA se desconto al encolar. Si el trabajo falla, se reembolsa."""
    with app.app_context():
        mapa = {}
        try:
            actualizar_trabajo(job_id, estado="procesando")
            ratio = sonar_ratio_de(obtener_perfil(user_id))
            mapa, n_consultados = clasificar_sonar(numeros, ratio)   # sonar: barato en correlativos
            descontar_creditos_steve(n_consultados)
            _, zip_buf = construir_zip(numeros, mapa)
            guardar_salida(job_id, zip_buf.getvalue())
            actualizar_trabajo(job_id, estado="completado",
                                completado_en=datetime.now(timezone.utc).isoformat())
        except Exception as e:
            try:
                reembolsar_saldo(user_id, costo)
            except Exception:
                pass
            actualizar_trabajo(job_id, estado="fallido", error=str(e))
        try:
            aprender_semillas(mapa)   # cada base clasificada alimenta la biblioteca
        except Exception:
            pass

def procesar_categorizar(job_id, user_id, path, ext, col, costo):
    """Categoriza la base completa: lee, consulta Steve, cruza operador por número, arma ZIP."""
    with app.app_context():
        mapa = {}
        try:
            actualizar_trabajo(job_id, estado="procesando")
            filas = leer_tabla(path, ext)
            unicos = numeros_unicos_tabla(filas, col)
            # Sonar fino (1 de 10): mas preciso que el clasificador normal, pero sin consultar
            # cada numero -> baja el costo ~10x y deja de ser una herramienta que da perdida.
            mapa, n_consultados = clasificar_sonar(unicos, SONAR_RATIO_CATEGORIZAR)
            descontar_creditos_steve(n_consultados)
            zip_buf = construir_zip_categorizado(filas, col, mapa)
            guardar_salida(job_id, zip_buf.getvalue())
            actualizar_trabajo(job_id, estado="completado",
                                completado_en=datetime.now(timezone.utc).isoformat())
        except Exception as e:
            try:
                reembolsar_saldo(user_id, costo)
            except Exception:
                pass
            actualizar_trabajo(job_id, estado="fallido", error=str(e))
        try:
            aprender_semillas(mapa)   # cada base categorizada alimenta la biblioteca
        except Exception:
            pass


# ---------- ROBOT (genera números de los operadores pedidos, usando la biblioteca de semillas) ----------
# Es la herramienta estrella: el cliente elige operador(es) + cantidad y el robot
# genera correlativos desde las mejores semillas, los consulta en Steve, se queda con
# los que coinciden y repite hasta juntar la cantidad. Cobra SOLO por lo entregado.

ROBOT_TANDA          = 500      # numeros que genera+consulta por vuelta (multiplo comodo de BATCH=100)
ROBOT_MAX_ENTREGA    = 50_000   # tope de numeros que puede pedir un cliente en un solo robot (Render gratis)
ROBOT_UMBRAL_SEMILLA = 0.25     # si una semilla rinde menos que esto, el robot salta a la siguiente
ROBOT_MUESTRA_MIN    = 300      # numeros minimos consultados de una semilla antes de juzgar su rendimiento
ROBOT_FACTOR_FRENO   = 6        # freno global: consulta como maximo este multiplo de la cantidad pedida

# --- BLINDAJE ANTI-PERDIDA DEL ROBOT ---
COSTO_STEVE_NUM   = 0.0025   # costo aprox por consulta a Steve, en soles (estimado con holgura)
PRECIO_PISO_ROBOT = 0.0004   # el robot NUNCA cobra menos que esto por numero (con sonar el costo es ~0.0002)
ROBOT_FRENO_GASTO = 0.7      # nunca gastar en Steve mas de este % de lo reservado (freno de perdida)

# --- SONAR: metodo por defecto. Genera correlativos y consulta SOLO 1 de cada N,
# asumiendo que su bloque es del mismo operador (baja el costo a ~1/N). Ajustable. ---
SONAR_ACTIVO = True
SONAR_RATIO  = 16   # consulta 1 de cada 16 correlativos (mas margen; sigue siendo razonable en calidad)
SONAR_RATIO_CATEGORIZAR = 10   # Categorizar usa un sonar mas fino (1 de 10): mas preciso, un poco mas caro

# Cache de zonas: recuerda "zona -> operador" para NO reconsultar zonas ya vistas (el costo baja con el uso).
CACHE_ZONA_DIAS = 21   # reconsulta zonas mas viejas que esto (por si alguien porto de operador -> frescura)
ZONA_TAM        = 16   # cuantos numeros consecutivos forman una "zona"

# --- BOVEDA (inventario ya clasificado): se usa como RESPALDO cuando el sonar no completa el pedido ---
INVENTARIO_RATIO  = 0.85   # (ya no se usa como primer paso; queda por compatibilidad)

# Precio por numero ENTREGADO. PLANO: se cobra el precio_por_numero del cliente,
# sin importar cuantos operadores pida (con inventario+sonar el costo casi no cambia).
# Si algun dia quieres cobrar mas por 1 operador, pon {1: 1.8, 2: 1.3} aqui.
ROBOT_MULT_PRECIO = {}

def precio_robot(precio_base, n_operadores):
    """Precio por numero entregado segun cuantos operadores se piden (mas barato mientras mas piden)."""
    return round(precio_base * ROBOT_MULT_PRECIO.get(n_operadores, 1.0), 5)

def sonar_ratio_de(perfil):
    """Ratio de sonar de un cliente (consulta 1 de cada N). sonar=1 => consulta CADA
    numero (precision total). Si el cliente no tiene uno propio (0/None), usa el global."""
    try:
        r = int((perfil or {}).get("sonar_ratio") or 0)
        return r if r >= 1 else SONAR_RATIO
    except Exception:
        return SONAR_RATIO

def precio_base_robot(perfil):
    """Precio por numero del Generador Inteligente para un cliente. Si tiene un
    'precio_robot' propio (se cobra mas por el ahorro de trabajo), se usa ese;
    si no, cae al precio_por_numero normal."""
    try:
        pr = float((perfil or {}).get("precio_robot") or 0)
        if pr > 0:
            return pr
    except Exception:
        pass
    return float(perfil["precio_por_numero"])

# --- AUTO-APRENDIZAJE: cada base que pasa por Steve alimenta y corrige la biblioteca de semillas ---
# La idea del dueño: que la plataforma aprenda sola con el uso y no dependa de nadie.
APRENDER_VENTANA     = 10_000   # agrupa numeros por "zona" (los primeros 5 digitos) para medir rendimiento
APRENDER_MIN_MUESTRA = 25       # minimo de numeros en una zona para confiar en la medicion
APRENDER_UMBRAL      = 0.55     # el operador debe dominar al menos esto en la zona para nacer/actualizar semilla

def aprender_semillas(mapa):
    """Recibe {numero: operador} de cualquier consulta a Steve, agrupa por zona y,
    donde un operador domina con muestra suficiente, crea o corrige una semilla sola.
    Es secundario: nunca debe romper el trabajo (se llama envuelto en try/except)."""
    if not mapa:
        return 0
    zonas = {}   # base_zona (str) -> {operador: conteo}
    for num, op_raw in mapa.items():
        try:
            base = (int(num) // APRENDER_VENTANA) * APRENDER_VENTANA
        except (ValueError, TypeError):
            continue
        s = str(base)
        if len(s) != 9 or s[0] not in "67":
            continue
        op = simplificar_operador(op_raw)
        if op.upper() in ("DESCONOCIDO", "DESCONOCIDA"):
            continue
        zonas.setdefault(s, {})
        zonas[s][op] = zonas[s].get(op, 0) + 1

    # semillas AUTO ya existentes, indexadas por (numero, operador) para no duplicar
    existentes = {}
    for x in listar_semillas():
        existentes[(str(x["numero"]), simplificar_operador(x["operador"]))] = x

    guardadas = 0
    for base, conteo in zonas.items():
        total = sum(conteo.values())
        if total < APRENDER_MIN_MUESTRA:
            continue
        op, n = max(conteo.items(), key=lambda kv: kv[1])
        rend = round(n / total * 100)
        if rend < APRENDER_UMBRAL * 100:
            continue
        clave = (base, op)
        try:
            if clave in existentes:
                actualizar_semilla(existentes[clave]["id"], rend)   # se auto-corrige con el dato fresco
            else:
                agregar_semilla(base, op, rend, nota="auto")         # nace una semilla nueva
            guardadas += 1
        except Exception:
            pass
    return guardadas

def _correlativos_desde(cursor, cantidad, vistos):
    """Genera hasta 'cantidad' moviles validos correlativos desde 'cursor', saltando los ya vistos.
    Devuelve (lista_nueva, cursor_final). Se detiene al salir del rango de moviles ES (6/7, 9 digitos)."""
    nums = []
    while len(nums) < cantidad and cursor <= 799_999_999:
        s = str(cursor)
        cursor += 1
        if len(s) == 9 and s[0] in "67" and s not in vistos:
            nums.append(s)
    return nums, cursor

def _zip_robot(entregados, operadores, cantidad, consultados, detalle):
    """ZIP del robot: COMBINADO.csv + una carpeta/CSV por operador + RESUMEN.txt."""
    grupos = {}
    for n, op in entregados.items():
        grupos.setdefault(op, []).append(n)
    raiz = _carpeta_raiz("generador")
    sello = datetime.now(timezone.utc).strftime("%m%d_%H%M")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        combinado = "numero;operador\n" + "\n".join(f"{n};{op}" for n, op in entregados.items())
        z.writestr(f"{raiz}/COMBINADO_{sello}.csv", combinado)
        for op, lst in grupos.items():
            safe = re.sub(r'[\\/:*?"<>|]', "", op).strip() or "OPERADOR"
            z.writestr(f"{raiz}/{safe}/{safe}_{sello}.csv", "numero;operador\n" + "\n".join(f"{n};{op}" for n in lst))
        # RESUMEN para el cliente: SOLO lo que le sirve. Sin proveedor, sin metodo, sin semillas.
        resumen = [
            "RESUMEN DE TU PEDIDO", "====================",
            f"Operador(es) solicitado(s): {', '.join(operadores)}",
            f"Cantidad solicitada: {cantidad:,}",
            f"Cantidad entregada:  {len(entregados):,}",
            "", "Detalle por operador:",
        ] + [f"  - {op}: {len(lst):,}" for op, lst in grupos.items()]
        if len(entregados) < cantidad:
            resumen += ["",
                        "NOTA: se entrego menos de lo solicitado.",
                        "Solo se cobro por los numeros entregados; el resto se devolvio a tu saldo."]
        z.writestr(f"{raiz}/RESUMEN.txt", "\n".join(resumen) + "\n")
    buf.seek(0)
    return buf

def tomar_de_inventario(operador, n):
    """Reserva hasta n numeros de 'operador' del inventario (usado=false) y los marca usado=true.
    Los marca ANTES de devolverlos para no venderlos dos veces. Devuelve la lista tomada."""
    n = int(n)
    if n <= 0:
        return []
    def _pull(limite):
        r = requests.get(
            f"{SUPABASE_URL}/rest/v1/inventario",
            params={"operador": f"eq.{operador}", "usado": "is.false",
                    "select": "numero", "limit": str(limite)},
            headers=_headers_servicio(), timeout=30,
        )
        r.raise_for_status()
        return [str(x["numero"]) for x in r.json()]
    # NO se reutiliza: cada numero se vende una sola vez (evita datos viejos de operador).
    # Si el inventario no alcanza, se entrega lo que hay y el sonar genera el resto fresco.
    nums = _pull(n)
    for i in range(0, len(nums), 500):
        chunk = nums[i:i + 500]
        requests.patch(
            f"{SUPABASE_URL}/rest/v1/inventario",
            params={"numero": f"in.({','.join(chunk)})"},
            headers={**_headers_servicio(json=True), "Prefer": "return=minimal"},
            json={"usado": True}, timeout=30,
        )
    return nums

def devolver_inventario(nums):
    """Vuelve a marcar numeros como disponibles (usado=false) — si un trabajo fallo."""
    for i in range(0, len(nums or []), 500):
        chunk = nums[i:i + 500]
        try:
            requests.patch(
                f"{SUPABASE_URL}/rest/v1/inventario",
                params={"numero": f"in.({','.join(chunk)})"},
                headers={**_headers_servicio(json=True), "Prefer": "return=minimal"},
                json={"usado": False}, timeout=30,
            )
        except Exception:
            pass

def contar_inventario(operador):
    """Cuantos numeros disponibles (usado=false) hay de un operador."""
    r = requests.get(
        f"{SUPABASE_URL}/rest/v1/inventario",
        params={"operador": f"eq.{operador}", "usado": "is.false", "select": "numero"},
        headers={**_headers_servicio(), "Prefer": "count=exact", "Range": "0-0"}, timeout=30,
    )
    try:
        return int(r.headers.get("content-range", "*/0").split("/")[-1])
    except Exception:
        return 0

def procesar_robot(job_id, user_id, operadores, cantidad, precio, reservado, cuotas=None):
    """Motor del robot. El saldo maximo (cantidad*precio) YA se reservo al encolar.
    Al terminar cobra por lo ENTREGADO y devuelve la diferencia. Si falla, devuelve todo.
    'cuotas' opcional: {operador: cantidad_exacta}. Si viene, cada operador se llena hasta su
    cupo y lo demas se descarta (aunque el descarte igual alimenta la biblioteca de semillas)."""
    with app.app_context():
        reembolsado = False
        entregados = {}          # numero -> operador comercial, sin duplicados, en orden de hallazgo
        entregados_por_op = {}   # operador -> cuantos van (para respetar cuotas en modo exacto)
        inv_tomados = []         # numeros tomados del inventario (para devolverlos si el trabajo falla)
        vistos = set()           # numeros ya generados (para no repetir entre semillas)
        consultados_total = 0
        # freno global por cantidad Y freno de perdida por gasto (lo que ocurra primero):
        # el gasto en Steve nunca supera ROBOT_FRENO_GASTO de lo reservado -> jamas se pierde.
        tope_por_gasto = int((reservado * ROBOT_FRENO_GASTO) / COSTO_STEVE_NUM) if COSTO_STEVE_NUM else cantidad * ROBOT_FACTOR_FRENO
        tope_consulta = min(cantidad * ROBOT_FACTOR_FRENO, tope_por_gasto)
        detalle = []
        aprendido = {}           # todo lo consultado, para retroalimentar la biblioteca al final
        ratio = sonar_ratio_de(obtener_perfil(user_id))   # sonar propio del cliente (o el global)
        try:
            actualizar_trabajo(job_id, estado="procesando")
            objetivo = set(operadores)
            # si piden 2+ operadores sin cantidades exactas, repartir parejo entre ellos
            # (evita resultados desbalanceados como 999 de un operador y 1 del otro)
            if cuotas is None and len(operadores) >= 2:
                base_c = cantidad // len(operadores)
                resto_c = cantidad % len(operadores)
                cuotas = {op: base_c + (1 if i < resto_c else 0)
                          for i, op in enumerate(operadores)}
            objetivo_por_op = dict(cuotas) if cuotas is not None else {operadores[0]: cantidad}
            # === PASO 1: generar con el SONAR (barato: consulta 1 de cada N correlativos) ===
            # semillas de los operadores pedidos, mejor rendimiento primero
            semillas = [s for s in listar_semillas()
                        if simplificar_operador(s["operador"]) in objetivo]
            semillas.sort(key=lambda s: (s.get("rendimiento") or 0), reverse=True)

            for s in semillas:
                if len(entregados) >= cantidad or consultados_total >= tope_consulta:
                    break
                cursor = int(s["numero"])
                consult_semilla, acierto_semilla = 0, 0
                op_semilla = simplificar_operador(s["operador"])
                # si el operador de esta semilla ya llego a su cupo, no gastar consultas en el
                if cuotas is not None and entregados_por_op.get(op_semilla, 0) >= cuotas.get(op_semilla, 0):
                    continue
                while len(entregados) < cantidad and consultados_total < tope_consulta:
                    faltan = cantidad - len(entregados)
                    n_tanda = min(ROBOT_TANDA, max(BATCH, faltan))
                    lote, cursor = _correlativos_desde(cursor, n_tanda, vistos)
                    if not lote:
                        break   # semilla agotada (llego al fin del rango)
                    vistos.update(lote)
                    if SONAR_ACTIVO and len(lote) >= ratio:
                        # SONAR: consulta 1 de cada N y asume que su bloque es del mismo operador
                        muestras = lote[::ratio]
                        mapa_m = consultar_steve(muestras)
                        descontar_creditos_steve(len(muestras))
                        aprendido.update(mapa_m)
                        consultados_total += len(muestras)
                        consult_semilla += len(muestras)
                        mapa = {n: mapa_m.get(muestras[j // ratio], "DESCONOCIDO")
                                for j, n in enumerate(lote)}
                    else:
                        mapa = consultar_steve(lote)
                        descontar_creditos_steve(len(lote))
                        aprendido.update(mapa)
                        consultados_total += len(lote)
                        consult_semilla += len(lote)
                    for n in lote:
                        op = simplificar_operador(mapa.get(n, "DESCONOCIDO"))
                        if op in objetivo and n not in entregados:
                            # si este operador ya llego a su cupo (exacto o reparto parejo), se descarta
                            if cuotas is not None and entregados_por_op.get(op, 0) >= cuotas.get(op, 0):
                                continue
                            entregados[n] = op
                            entregados_por_op[op] = entregados_por_op.get(op, 0) + 1
                            acierto_semilla += 1
                            if len(entregados) >= cantidad:
                                break
                    # ¿esta semilla rinde poco? -> saltar a la siguiente (decision del dueño)
                    if consult_semilla >= ROBOT_MUESTRA_MIN:
                        r = acierto_semilla / consult_semilla
                        if r < ROBOT_UMBRAL_SEMILLA:
                            detalle.append(f"{s['numero']} ({op_semilla}): {acierto_semilla}/{consult_semilla} "
                                           f"= {r:.0%}, baja -> se salto")
                            break
                if consult_semilla and (not detalle or not detalle[-1].startswith(str(s['numero']))):
                    detalle.append(f"{s['numero']} ({op_semilla}): aporto {acierto_semilla} de {consult_semilla} consultados")

            # === PASO 2 (BOVEDA): si el sonar no completo, tapar el hueco con el inventario ===
            if len(entregados) < cantidad:
                for op in operadores:
                    falta = objetivo_por_op.get(op, 0) - entregados_por_op.get(op, 0)
                    if falta <= 0:
                        continue
                    nums_inv = tomar_de_inventario(op, falta)
                    inv_tomados.extend(nums_inv)
                    for n in nums_inv:
                        if n not in entregados:
                            entregados[n] = op
                            entregados_por_op[op] = entregados_por_op.get(op, 0) + 1

            # ---- cobrar por lo entregado y devolver la diferencia ----
            entregados_n = len(entregados)
            cobro = round(entregados_n * precio, 4)
            devolver = round(reservado - cobro, 4)
            zip_buf = _zip_robot(entregados, operadores, cantidad, consultados_total, detalle)
            guardar_salida(job_id, zip_buf.getvalue())
            if devolver > 0:
                reembolsar_saldo(user_id, devolver)
            reembolsado = True
            nombre = f"🤖 {entregados_n:,}/{cantidad:,} · {'+'.join(operadores)}"
            actualizar_trabajo(job_id, estado="completado", nombre_archivo=nombre,
                               total_numeros=entregados_n,
                               completado_en=datetime.now(timezone.utc).isoformat())
        except Exception as e:
            if not reembolsado:
                try:
                    reembolsar_saldo(user_id, reservado)
                except Exception:
                    pass
            try:
                devolver_inventario(inv_tomados)   # el trabajo fallo -> liberar el inventario reservado
            except Exception:
                pass
            actualizar_trabajo(job_id, estado="fallido", error=str(e))
        # retroalimentacion (secundaria, jamas debe romper el trabajo ya entregado)
        try:
            aprender_semillas(aprendido)
        except Exception:
            pass


# ---------- PAGINAS ----------

PAGINA = """
<!doctype html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{% if vista == "historial" and hay_pendientes %}<meta http-equiv="refresh" content="6">{% endif %}
<title>MARCAYA — Clasificador de operadores</title>
<meta name="description" content="Bases de números clasificadas por operador, listas para marcar. Crea, clasifica y filtra en un solo paso.">
<meta property="og:title" content="MARCAYA — Clasificador de operadores">
<meta property="og:description" content="Bases de números clasificadas por operador, listas para marcar. Crea, clasifica y filtra en un solo paso.">
<meta property="og:image" content="/static/logo.png">
<meta property="og:type" content="website">
<meta name="twitter:card" content="summary">
<meta name="twitter:title" content="MARCAYA — Clasificador de operadores">
<link rel="icon" type="image/png" href="/static/logo.png">
<link rel="stylesheet" href="/static/design-system.css">
<style>
  html{ color-scheme: dark; }
  input:-webkit-autofill, input:-webkit-autofill:hover,
  input:-webkit-autofill:focus, input:-webkit-autofill:active{
    -webkit-text-fill-color: var(--text-primary) !important;
    -webkit-box-shadow: 0 0 0px 1000px var(--bg-panel) inset !important;
    box-shadow: 0 0 0px 1000px var(--bg-panel) inset !important;
    caret-color: var(--text-primary);
    transition: background-color 99999s ease-in-out 0s;
  }
  body{ margin:0; }
  @keyframes aparecer{ from{ opacity:0; transform:translateY(8px); } to{ opacity:1; transform:translateY(0); } }
  .barra{ background:var(--bg-panel); border-bottom:1px solid var(--border-subtle); padding:14px 28px;
          display:flex; justify-content:space-between; align-items:center; }
  .barra .marca{ display:flex; align-items:center; gap:12px; }
  .barra .marca img{ height:38px; width:38px; border-radius:9px; }
  .barra .marca b{ color:var(--text-primary); font-size:16px; letter-spacing:1.5px; }
  .barra .nav{ display:flex; gap:22px; align-items:center; }
  .barra a{ color:var(--text-primary); font-size:13px; text-decoration:none; font-weight:700;
            opacity:.78; transition:opacity .15s ease, color .15s ease; }
  .barra a:hover{ opacity:1; color:var(--accent-red); }
  /* Menu desplegable "Herramientas" */
  .dropdown{ position:relative; }
  .dropdown > .disparador{ cursor:pointer; display:inline-flex; align-items:center; gap:5px;
                           color:var(--text-primary); font-size:13px; font-weight:700; opacity:.78;
                           transition:opacity .15s ease, color .15s ease; user-select:none; }
  .dropdown > .disparador:hover, .dropdown.abierto > .disparador{ opacity:1; color:var(--accent-red); }
  .dropdown-menu{ position:absolute; top:calc(100% + 8px); right:0; min-width:210px; background:var(--bg-elevated);
                  border:1px solid var(--border-subtle); border-radius:var(--radius-lg);
                  box-shadow:var(--shadow-lg); padding:8px; display:none; z-index:50; }
  .dropdown.abierto .dropdown-menu{ display:block; animation:aparecer .15s ease both; }
  /* Opciones tipo boton */
  .dropdown-menu a{ display:flex; align-items:center; gap:9px; padding:11px 13px; border-radius:8px;
                    opacity:1; font-weight:600; white-space:nowrap; margin-bottom:6px;
                    background:var(--bg-panel); border:1px solid var(--border-subtle);
                    color:var(--text-primary); transition:background .15s ease, border-color .15s ease, transform .1s ease; }
  .dropdown-menu a:last-child{ margin-bottom:0; }
  .dropdown-menu a:hover{ background:var(--bg-hover); border-color:var(--accent-red); transform:translateY(-1px); }
  .dropdown-menu a.proximo{ opacity:.4; cursor:default; }
  .dropdown-menu a.proximo:hover{ background:var(--bg-panel); border-color:var(--border-subtle); transform:none; }
  .dropdown-menu a.bloqueado{ opacity:.55; }
  .dropdown-menu a.bloqueado:hover{ opacity:.8; background:var(--bg-hover); }
  .pagina{ max-width:640px; margin:48px auto; padding:0 20px; animation:aparecer .28s ease both; }
  .pagina.acceso{ max-width:380px; }
  .pagina.ancha{ max-width:920px; }
  h1{ font-size:20px; margin:0 0 6px; color:var(--text-primary); font-weight:700; }
  p.sub{ margin:0 0 18px; color:var(--text-secondary); font-size:14px; line-height:1.5; }
  p.sub a{ color:var(--accent-red); }
  .saldo{ background:var(--bg-elevated); border:1px solid var(--border-subtle); color:var(--text-primary);
          padding:9px 14px; border-radius:var(--radius-md); font-size:14px; margin-bottom:18px;
          display:flex; align-items:center; justify-content:space-between; }
  .saldo .etiqueta{ color:var(--text-secondary); font-size:11px; text-transform:uppercase; letter-spacing:.05em; }
  .saldo .monto{ font-size:20px; font-weight:500; color:var(--text-primary); }
  .saldo.bajo{ background:var(--warning-muted); border-color:var(--warning); }
  .saldo.bajo .monto{ color:var(--warning); }
  .recarga-link{ margin-left:10px; font-size:12px; font-weight:600; color:var(--warning);
                 text-decoration:none; border-bottom:1px solid var(--warning); }
  .vacio{ text-align:center; padding:40px 20px; }
  .vacio-icono{ font-size:42px; margin-bottom:12px; opacity:.85; }
  .vacio-texto{ color:var(--text-secondary); font-size:14px; margin:0 0 18px; }
  .dz-lista{ margin:12px 0 0; font-size:12px; color:var(--accent-red); word-break:break-word; }
  .dropzone.listo{ border-color:var(--success); background:var(--success-muted); }
  .dropzone.listo .dz-lista{ color:var(--success); font-weight:600; }
  .alerta{ background:var(--error-muted); border:1px solid var(--error); color:var(--error);
           padding:12px 14px; border-radius:var(--radius-md); font-size:14px; margin-bottom:18px; }
  .alerta.info{ background:var(--accent-red-muted); border-color:var(--accent-red); color:var(--accent-red); }
  .pie{ text-align:center; color:var(--text-tertiary); font-size:12px; margin-top:28px; }
  .pie b{ color:var(--text-secondary); }
  /* Boton de descargar: pastilla compacta en azul claro */
  .descarga{ display:inline-block; background:rgba(47,111,238,0.16); color:#7AA7FF;
             border:1px solid rgba(47,111,238,0.45); font-weight:600; font-size:12px;
             text-decoration:none; padding:5px 14px; border-radius:999px;
             transition:background .15s ease, transform .15s ease; }
  .descarga:hover{ background:rgba(47,111,238,0.30); color:#A9C5FF; transform:translateY(-1px); }
  /* Animacion suave en botones */
  .btn{ transition:background-color .15s ease, box-shadow .15s ease, transform .12s ease; }
  .btn:hover{ transform:translateY(-1px); }
  .btn:active{ transform:translateY(0); }

  /* Fondo tecnologico animado (solo pantalla de acceso, 100% CSS) */
  .fondo-tech{ position:relative; overflow:hidden; min-height:calc(100vh - 67px); }
  .fondo-tech::before{
    content:""; position:absolute; inset:-40%; z-index:0; pointer-events:none;
    background-image:
      radial-gradient(rgba(59,130,246,0.13) 1.3px, transparent 1.4px);
    background-size:30px 30px;
    -webkit-mask-image:radial-gradient(circle at 50% 40%, #000 0%, transparent 70%);
            mask-image:radial-gradient(circle at 50% 40%, #000 0%, transparent 70%);
    animation:rejilla 22s linear infinite;
  }
  .fondo-tech .login-card{ position:relative; z-index:1; }
  @keyframes rejilla{ from{ transform:translate(0,0); } to{ transform:translate(30px,30px); } }
  @media (prefers-reduced-motion: reduce){
    .fondo-tech::before{ animation:none; }
  }
</style></head><body>
{% if autorizado %}
<div class="barra">
  <div class="marca"><img src="/static/logo.png" alt="Marcaya"><b>MARCAYA</b></div>
  <div class="nav">
    <a href="/">Subir archivo</a>
    <a href="/historial">Historial</a>
    <div class="dropdown" id="dropdown-herramientas">
      <span class="disparador">🔧 Herramientas ▾</span>
      <div class="dropdown-menu">
        {% if funcs.robot %}
          <a href="/herramientas/robot">🤖 Generador Inteligente</a>
        {% else %}
          <a href="/herramientas/robot" class="bloqueado">🤖 Generador Inteligente 🔒</a>
        {% endif %}
        {% if funcs.categorizar %}
          <a href="/herramientas/categorizar">📇 Categorizar base</a>
        {% else %}
          <a href="/herramientas/categorizar" class="bloqueado">📇 Categorizar base 🔒</a>
        {% endif %}
        {% if funcs.generador %}
          <a href="/herramientas/generador">🔢 Generador</a>
        {% else %}
          <a href="/herramientas/generador" class="bloqueado">🔢 Generador 🔒</a>
        {% endif %}
        <a class="proximo">🧩 Combinador (pronto)</a>
      </div>
    </div>
    <a href="/recargar">Recargar saldo</a>
    {% if es_admin %}<a href="/admin">Admin</a>{% endif %}
    <a href="/salir">Salir</a>
  </div>
  <script>
    (function(){
      var dd = document.getElementById('dropdown-herramientas');
      if (!dd) return;
      var disp = dd.querySelector('.disparador');
      disp.addEventListener('click', function(e){ e.stopPropagation(); dd.classList.toggle('abierto'); });
      document.addEventListener('click', function(){ dd.classList.remove('abierto'); });
    })();
  </script>
</div>
{% endif %}

{% if not autorizado %}
<div class="login-container fondo-tech">
  <div class="login-card">
    {% with mensajes = get_flashed_messages() %}
      {% if mensajes %}<div class="alerta">{{ mensajes[0] }}</div>{% endif %}
    {% endwith %}
    <div class="login-emblema"><img src="/static/logo.png" alt="Marcaya"></div>
    <div class="login-nombre">MARCAYA</div>
    <p class="login-subtitle">Ingresa con tu cuenta para usar la plataforma.</p>
    <form method="post" action="/entrar" class="login-form">
      <input type="email" name="email" placeholder="Correo" required>
      <input type="password" name="password" placeholder="Contraseña" required>
      <button type="submit" class="btn btn-primary">Entrar</button>
    </form>
    <div class="login-footer">Powered by <b>Vencore Solutions</b></div>
  </div>
</div>

{% else %}
<div class="pagina{{ ' ancha' if vista == 'historial' else '' }}">
  {% with mensajes = get_flashed_messages(with_categories=true) %}
    {% if mensajes %}{% for cat, m in mensajes %}<div class="alerta {{ 'info' if cat == 'info' else '' }}">{{ m }}</div>{% endfor %}{% endif %}
  {% endwith %}

  {% if vista == "historial" %}
    <h1>Tu historial</h1>
    <p class="sub">Estado de tus archivos.{% if hay_pendientes %} Esta página se actualiza sola mientras haya trabajos en curso.{% endif %}</p>
    <div class="saldo{{ ' bajo' if saldo < 5 else '' }}">
      <span class="etiqueta">Saldo disponible</span>
      <span><span class="monto">S/ {{ "%.2f"|format(saldo) }}</span>{% if saldo < 5 %} <a href="/recargar" class="recarga-link">Recarga aquí</a>{% endif %}</span>
    </div>
    {% if trabajos %}
    <div class="table-container">
    <table>
      <tr><th style="width:30%">Archivo</th><th>Números</th><th>Estado</th><th style="white-space:nowrap">Inicio</th><th style="white-space:nowrap">Fin</th><th></th></tr>
      {% for t in trabajos %}
      <tr>
        <td>{{ t.nombre_archivo or "-" }}</td>
        <td>{{ t.total_numeros }}</td>
        <td>
          {% set badge = {"en_cola":"badge-warning","procesando":"badge-processing","completado":"badge-success","fallido":"badge-warning"}[t.estado] %}
          {% set etiqueta = {"en_cola":"en cola","procesando":"procesando","completado":"completado","fallido":"incompleto"}[t.estado] %}
          <span class="badge {{ badge }}">{{ etiqueta }}</span>
        </td>
        <td style="white-space:nowrap">{{ t.creado_en | hora_peru }}</td>
        <td style="white-space:nowrap">{{ t.completado_en | hora_peru }}</td>
        <td>
          {% if t.estado == "completado" %}
            <a class="descarga" href="/trabajos/{{ t.id }}/descargar">Descargar</a>
          {% elif t.estado == "fallido" %}
            <span style="color:var(--text-tertiary)">vuelve a intentarlo</span>
          {% elif t.estado == "en_cola" %}
            <span style="color:var(--text-tertiary)">esperando turno…</span>
          {% else %}
            <span style="color:var(--text-tertiary)">procesando…</span>
          {% endif %}
        </td>
      </tr>
      {% endfor %}
    </table>
    </div>
    {% else %}
      <div class="vacio">
        <div class="vacio-icono">📂</div>
        <p class="vacio-texto">Todavía no has subido ninguna base.</p>
        <a class="btn btn-primary" href="/" style="display:inline-flex; text-decoration:none;">Sube tu primera base →</a>
      </div>
    {% endif %}

  {% elif vista == "subir" %}
    <h1>Sube tu base de números</h1>
    <p class="sub">Arrastra o elige tus archivos <b>.csv, .txt o .xlsx</b> (máx. {{ max_numeros }} números c/u). Puedes seleccionar varios a la vez: entran a la fila y se procesan uno por uno; míralos en el <a href="/historial">Historial</a>.</p>
    <div class="saldo{{ ' bajo' if saldo < 5 else '' }}">
      <span class="etiqueta">Saldo disponible</span>
      <span><span class="monto">S/ {{ "%.2f"|format(saldo) }}</span>{% if saldo < 5 %} <a href="/recargar" class="recarga-link">Recarga aquí</a>{% endif %}</span>
    </div>
    <form method="post" action="/procesar" enctype="multipart/form-data">
      <div class="dropzone" id="dropzone">
        <div class="dropzone-icon">⬆</div>
        <p class="dropzone-title">Arrastra tus archivos aquí</p>
        <p class="dropzone-subtitle">o haz clic para seleccionarlos</p>
        <p class="dz-lista" id="dzLista"></p>
        <input type="file" name="archivo" id="fileInput" accept=".csv,.txt,.xlsx,.xlsm" multiple required style="display:none">
      </div>
      <button type="submit" class="btn btn-primary" style="width:100%; padding:12px; margin-top:4px;">Subir y procesar</button>
    </form>
    <script>
      var dz = document.getElementById('dropzone');
      var input = document.getElementById('fileInput');
      var lista = document.getElementById('dzLista');
      if (dz) {
        dz.addEventListener('click', function(){ input.click(); });
        ['dragover','dragenter'].forEach(function(ev){
          dz.addEventListener(ev, function(e){ e.preventDefault(); dz.classList.add('active'); });
        });
        ['dragleave','dragend'].forEach(function(ev){
          dz.addEventListener(ev, function(e){ e.preventDefault(); dz.classList.remove('active'); });
        });
        dz.addEventListener('drop', function(e){
          e.preventDefault(); dz.classList.remove('active');
          input.files = e.dataTransfer.files; mostrar();
        });
        input.addEventListener('change', mostrar);
        function mostrar(){
          var n = input.files.length;
          if (!n){ lista.textContent = ''; dz.classList.remove('listo'); return; }
          var nombres = Array.prototype.map.call(input.files, function(f){ return f.name; });
          lista.textContent = '✓ ' + n + ' archivo(s) listo(s): ' + nombres.join(', ');
          dz.classList.add('listo');
        }
      }
    </script>

  {% elif vista == "categorizar" %}
    <h1>📇 Categorizar base completa</h1>
    <p class="sub">Sube la base de tu cliente (<b>.csv</b> o <b>.xlsx</b>) con todas sus columnas. Te la devolvemos <b>igualita</b>, con una columna <b>operador</b> agregada al lado. No borramos ni movemos nada.</p>
    <form method="post" action="/herramientas/categorizar" enctype="multipart/form-data">
      <div class="dropzone" id="dropzone">
        <div class="dropzone-icon">⬆</div>
        <p class="dropzone-title">Arrastra tu archivo aquí</p>
        <p class="dropzone-subtitle">o haz clic para seleccionarlo (.csv o .xlsx)</p>
        <p class="dz-lista" id="dzLista"></p>
        <input type="file" name="archivo" id="fileInput" accept=".csv,.txt,.xlsx" required style="display:none">
      </div>
      <button type="submit" class="btn btn-primary" style="width:100%; padding:12px; margin-top:4px;">Analizar archivo →</button>
    </form>
    <script>
      var dz=document.getElementById('dropzone'),input=document.getElementById('fileInput'),lista=document.getElementById('dzLista');
      if(dz){
        dz.addEventListener('click',function(){input.click();});
        ['dragover','dragenter'].forEach(function(ev){dz.addEventListener(ev,function(e){e.preventDefault();dz.classList.add('active');});});
        ['dragleave','dragend'].forEach(function(ev){dz.addEventListener(ev,function(e){e.preventDefault();dz.classList.remove('active');});});
        dz.addEventListener('drop',function(e){e.preventDefault();dz.classList.remove('active');input.files=e.dataTransfer.files;m();});
        input.addEventListener('change',m);
        function m(){var n=input.files.length;if(!n){lista.textContent='';dz.classList.remove('listo');return;}lista.textContent='✓ '+input.files[0].name;dz.classList.add('listo');}
      }
    </script>

  {% elif vista == "categorizar_confirmar" %}
    <h1>Confirma la columna del teléfono</h1>
    <p class="sub">Analicé <b>{{ nombre }}</b>. Detecté el teléfono en la <b>columna resaltada</b>. Si es correcta, confirma; si no, elige la correcta.</p>
    <form method="post" action="/herramientas/categorizar/confirmar" class="card">
      <input type="hidden" name="token" value="{{ token }}">
      <input type="hidden" name="ext" value="{{ ext }}">
      <input type="hidden" name="nombre" value="{{ nombre }}">
      <label style="display:block; font-size:12px; color:var(--text-secondary); text-transform:uppercase; letter-spacing:.05em; margin-bottom:8px;">¿Cuál columna tiene el teléfono?</label>
      <div style="display:flex; flex-direction:column; gap:6px; margin-bottom:16px;">
        {% for i, ej in columnas %}
        <label style="display:flex; align-items:center; gap:10px; padding:8px 10px; border-radius:8px; cursor:pointer; background:{{ 'var(--accent-red-muted)' if i == col else 'var(--bg-panel)' }}; border:1px solid {{ 'var(--accent-red)' if i == col else 'var(--border-subtle)' }};">
          <input type="radio" name="col" value="{{ i }}" {{ 'checked' if i == col else '' }}>
          <span style="font-size:13px;">Columna {{ i + 1 }} <span style="color:var(--text-tertiary)">— ej: {{ ej[:30] or '(vacío)' }}</span></span>
        </label>
        {% endfor %}
      </div>
      <div class="saldo" style="margin-bottom:14px;">
        <span class="etiqueta">Números únicos: {{ unicos }} · Costo: S/ {{ "%.2f"|format(costo) }}</span>
        <span class="monto">Saldo: S/ {{ "%.2f"|format(saldo) }}</span>
      </div>
      {% if saldo < costo %}
        <div class="alerta">Saldo insuficiente para esta base. <a href="/recargar">Recarga aquí</a>.</div>
      {% else %}
        <button type="submit" class="btn btn-primary" style="width:100%; padding:12px;">Procesar base ({{ unicos }} números · S/ {{ "%.2f"|format(costo) }})</button>
      {% endif %}
    </form>
    <p class="sub" style="margin-top:12px;"><a href="/herramientas/categorizar">← Subir otro archivo</a></p>

  {% elif vista == "recargar" %}
    <h1>Recargar saldo</h1>
    <p class="sub">Tu saldo se descuenta automáticamente por cada número procesado. Recarga cuando quieras.</p>
    <div class="saldo"><span class="etiqueta">Saldo disponible</span><span class="monto">S/ {{ "%.2f"|format(saldo) }}</span></div>

    {% if not mp_activo %}
      <div class="alerta">Los pagos en línea todavía no están activos. Estamos terminando de habilitarlos.</div>
    {% endif %}

    <form method="post" action="/recargar" class="card" style="margin-bottom:24px;">
      <label style="display:block; font-size:12px; color:var(--text-secondary); text-transform:uppercase; letter-spacing:.05em; margin-bottom:8px;">Monto a recargar (S/)</label>
      <input type="number" id="monto" name="monto" min="{{ min_recarga }}" step="0.01" placeholder="Mínimo S/ {{ min_recarga|int }}" required
             style="width:100%; margin-bottom:12px;">
      <div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:12px;">
        {% for v in [30, 100, 300, 500] %}
          <button type="button" class="btn btn-secondary monto-rapido" data-monto="{{ v }}">S/ {{ v }}</button>
        {% endfor %}
      </div>
      <p id="lookups" style="font-size:13px; color:var(--text-secondary); margin:0 0 16px;"></p>
      <button type="submit" class="btn btn-primary" style="width:100%; padding:12px;" {{ "disabled" if not mp_activo else "" }}>Recargar</button>
    </form>
    <script>
      var precio = {{ precio }};
      var inputMonto = document.getElementById('monto');
      var lookupsP = document.getElementById('lookups');
      function calcular(){
        var m = parseFloat(inputMonto.value || '0');
        if (m > 0 && precio > 0){
          var n = Math.floor(m / precio);
          lookupsP.textContent = 'Con S/ ' + m.toFixed(2) + ' puedes procesar ' + n.toLocaleString('es-PE') + ' números.';
        } else { lookupsP.textContent = ''; }
      }
      inputMonto.addEventListener('input', calcular);
      Array.prototype.forEach.call(document.querySelectorAll('.monto-rapido'), function(b){
        b.addEventListener('click', function(){ inputMonto.value = b.getAttribute('data-monto'); calcular(); });
      });
    </script>

    <h2 style="font-size:15px; color:var(--text-primary); margin:0 0 12px;">Tus recargas</h2>
    {% if recargas %}
    <div class="table-container">
    <table>
      <tr><th>Fecha</th><th>Monto</th><th>Estado</th></tr>
      {% for rg in recargas %}
      <tr>
        <td>{{ rg.creado_en | hora_peru }}</td>
        <td>S/ {{ "%.2f"|format(rg.monto) }}</td>
        <td><span class="badge badge-success">{{ rg.estado }}</span></td>
      </tr>
      {% endfor %}
    </table>
    </div>
    {% else %}
      <p class="sub">Todavía no tienes recargas.</p>
    {% endif %}

  {% elif vista == "recarga_resultado" %}
    {% if estado_pago == "approved" %}
      <h1>¡Recarga exitosa!</h1>
      <p class="sub">Tu pago fue aprobado y tu saldo se acreditó.</p>
      <div class="saldo"><span class="etiqueta">Saldo disponible</span><span class="monto">S/ {{ "%.2f"|format(saldo) }}</span></div>
      <a class="btn btn-primary" href="/" style="display:inline-flex; text-decoration:none; margin-top:8px;">Ir a procesar números</a>
    {% elif estado_pago == "pending" or estado_pago == "in_process" %}
      <h1>Pago en revisión</h1>
      <p class="sub">Tu pago está siendo procesado. En cuanto se apruebe, tu saldo se acreditará automáticamente. Puedes revisar el estado en <a href="/recargar">Recargar saldo</a>.</p>
    {% else %}
      <h1>El pago no se completó</h1>
      <p class="sub">No se realizó ningún cobro. Puedes intentarlo de nuevo desde <a href="/recargar">Recargar saldo</a>.</p>
    {% endif %}

  {% elif vista == "generador" %}
    <h1>🔢 Generador de números</h1>
    <p class="sub">A partir de uno o varios <b>números base</b>, genera archivos con números correlativos (consecutivos). Pega tus números base abajo (uno por línea), elige cuántos por archivo y cuántos archivos por base, y descarga el ZIP.</p>
    <form method="post" action="/herramientas/generador" class="card" style="margin-bottom:18px;">
      <label style="display:block; font-size:12px; color:var(--text-secondary); text-transform:uppercase; letter-spacing:.05em; margin-bottom:6px;">Números base (móviles españoles, 9 dígitos, empiezan en 6 o 7)</label>
      <textarea name="bases" rows="4" placeholder="612345678&#10;698765432" required
                style="width:100%; padding:11px 13px; border:1px solid var(--border-subtle); border-radius:var(--radius-md); background:var(--bg-panel); color:var(--text-primary); font-size:14px; margin-bottom:14px; font-family:var(--font-mono);"></textarea>
      <div style="display:flex; gap:12px; flex-wrap:wrap; margin-bottom:14px;">
        <div style="flex:1; min-width:160px;">
          <label style="display:block; font-size:12px; color:var(--text-secondary); margin-bottom:6px;">Números por archivo</label>
          <input type="number" name="numeros_por_archivo" value="3000" min="100" max="50000" style="width:100%;">
        </div>
        <div style="flex:1; min-width:160px;">
          <label style="display:block; font-size:12px; color:var(--text-secondary); margin-bottom:6px;">Archivos por base</label>
          <input type="number" name="archivos_por_base" value="50" min="1" max="200" style="width:100%;">
        </div>
      </div>
      <p id="g-estimado" style="font-size:13px; color:var(--text-secondary); margin:0 0 14px;"></p>
      <button type="submit" class="btn btn-primary" style="width:100%; padding:12px;">Generar y descargar ZIP</button>
    </form>
    <script>
      var tb = document.querySelector('textarea[name=bases]');
      var npa = document.querySelector('input[name=numeros_por_archivo]');
      var apb = document.querySelector('input[name=archivos_por_base]');
      var est = document.getElementById('g-estimado');
      function estimar(){
        var nbases = (tb.value.match(/[0-9]{9}/g) || []).length;
        var total = nbases * (parseInt(npa.value||0)) * (parseInt(apb.value||0));
        if (total > 0){
          est.textContent = 'Generará ~' + total.toLocaleString('es-PE') + ' números en ' + (nbases*(parseInt(apb.value||0))).toLocaleString('es-PE') + ' archivos.';
          est.style.color = total > 1000000 ? 'var(--warning)' : 'var(--text-secondary)';
          if (total > 1000000) est.textContent += ' (máximo 1,000,000 — reduce los valores)';
        } else { est.textContent = ''; }
      }
      [tb, npa, apb].forEach(function(e){ e.addEventListener('input', estimar); });
    </script>

  {% elif vista == "robot" %}
    <h1>🤖 Generador Inteligente</h1>
    <p class="sub">Elige el/los <b>operador(es)</b> y <b>cuántos números</b> quieres. El Generador Inteligente los crea y clasifica solo, y te entrega un ZIP listo para marcar. <b>Solo pagas por los números entregados.</b></p>
    {% if not operadores %}
      <div class="alerta info">Todavía no hay operadores disponibles. Estamos preparando las semillas — escríbenos.</div>
    {% else %}
    <form method="post" action="/herramientas/robot/lanzar" class="card"
          onsubmit="return confirm('¿Lanzar el Generador Inteligente? Se reserva el costo máximo y, al terminar, solo se cobra por los números entregados (lo demás se devuelve a tu saldo).');">
      <label style="display:block; font-size:12px; color:var(--text-secondary); text-transform:uppercase; letter-spacing:.05em; margin-bottom:8px;">¿Qué operador(es) quieres?</label>
      <div style="display:flex; flex-wrap:wrap; gap:8px; margin-bottom:8px;">
        {% for op in operadores %}
        <label style="display:inline-flex; align-items:center; gap:8px; padding:9px 13px; border-radius:999px; cursor:pointer; background:var(--bg-panel); border:1px solid var(--border-subtle); font-size:13px;">
          <input type="checkbox" name="operadores" value="{{ op }}"> {{ op }}
        </label>
        {% endfor %}
      </div>
      <p class="sub" style="font-size:12px; margin-bottom:14px;">💡 El precio por número es el mismo, elijas uno o varios operadores.</p>

      <label class="switch-row" style="margin:2px 0 12px;">
        <span class="switch-label">🎯 Cantidad exacta por operador</span>
        <span class="switch"><input type="checkbox" id="r-exacto" name="exacto" value="on"><span class="slider"></span></span>
      </label>

      <!-- MODO NORMAL: una cantidad total, mezcla al azar (mas barato) -->
      <div id="r-total-wrap">
        <label style="display:block; font-size:12px; color:var(--text-secondary); text-transform:uppercase; letter-spacing:.05em; margin-bottom:6px;">¿Cuántos números quieres?</label>
        <input type="number" name="cantidad" id="r-cant" min="1" max="{{ max_entrega }}" value="1000"
               style="width:100%; margin-bottom:14px;">
      </div>

      <!-- MODO EXACTO: una cantidad por operador -->
      <div id="r-cuotas" style="display:none; margin-bottom:14px;">
        <label style="display:block; font-size:12px; color:var(--text-secondary); text-transform:uppercase; letter-spacing:.05em; margin-bottom:8px;">¿Cuántos de cada operador?</label>
        {% for op in operadores %}
        <div class="cuota-row" data-op="{{ op }}" style="display:none; align-items:center; justify-content:space-between; gap:12px; margin-bottom:8px;">
          <span style="font-size:14px;">{{ op }}</span>
          <input type="number" name="cant_{{ op }}" class="r-cuota" min="0" value="0" style="width:160px;">
        </div>
        {% endfor %}
        <p class="sub" style="font-size:12px; margin-top:6px;">Marca arriba los operadores y escribe cuántos quieres de cada uno.</p>
      </div>

      <div class="saldo" style="margin-bottom:6px;">
        <span class="etiqueta">Precio por número: <b id="r-punit" style="color:var(--text-primary);">—</b></span>
        <span class="monto">Saldo: S/ {{ "%.2f"|format(saldo) }}</span>
      </div>
      <div class="saldo" style="margin-bottom:14px;">
        <span class="etiqueta">Costo máximo (si entrega todo): <b id="r-costo" style="color:var(--text-primary);">—</b></span>
      </div>
      <button type="submit" class="btn btn-primary" style="width:100%; padding:12px;">🤖 Lanzar</button>
    </form>
    <p class="sub" style="margin-top:12px; font-size:12px;">El Generador Inteligente puede tardar (según cantidad y rendimiento). Míralo en el <a href="/historial">Historial</a>; ahí descargarás el ZIP cuando termine. <b>Solo se cobra por lo entregado</b>: lo reservado que no se use vuelve a tu saldo.</p>
    <script>
      var precioBase = {{ precio }};
      var mult = {{ mult_precio|tojson }};
      var rc = document.getElementById('r-cant');
      var rcosto = document.getElementById('r-costo');
      var rpunit = document.getElementById('r-punit');
      var rexacto = document.getElementById('r-exacto');
      var rtotalWrap = document.getElementById('r-total-wrap');
      var rcuotas = document.getElementById('r-cuotas');
      var checks = document.querySelectorAll('input[name=operadores]');
      var cuotaRows = document.querySelectorAll('.cuota-row');
      var cuotaInputs = document.querySelectorAll('.r-cuota');

      function opsChecked(){
        var arr = []; checks.forEach(function(c){ if(c.checked) arr.push(c.value); });
        return arr;
      }
      function syncCuotaRows(){
        var on = rexacto.checked;
        var sel = opsChecked();
        cuotaRows.forEach(function(row){
          var show = on && sel.indexOf(row.getAttribute('data-op')) !== -1;
          row.style.display = show ? 'flex' : 'none';
        });
      }
      function precioUnit(){
        var n = opsChecked().length;
        if (n === 0) return null;
        var m = mult[n] !== undefined ? mult[n] : 1.0;
        return precioBase * m;
      }
      function totalNums(){
        if (rexacto.checked){
          var t = 0, sel = opsChecked();
          cuotaInputs.forEach(function(inp){
            var op = inp.closest('.cuota-row').getAttribute('data-op');
            if (sel.indexOf(op) !== -1) t += (parseInt(inp.value||0) || 0);
          });
          return t;
        }
        return parseInt(rc.value||0) || 0;
      }
      function rcalc(){
        var pu = precioUnit();
        var c = totalNums();
        rpunit.textContent = pu ? 'S/ ' + pu.toFixed(4) : '(elige operador)';
        rcosto.textContent = (pu && c>0) ? 'S/ ' + (c*pu).toFixed(2) : '—';
      }
      function toggleModo(){
        if (rexacto.checked){
          rtotalWrap.style.display = 'none';
          rcuotas.style.display = 'block';
          rc.removeAttribute('name');            // en modo exacto no se envia la cantidad total
        } else {
          rtotalWrap.style.display = 'block';
          rcuotas.style.display = 'none';
          rc.setAttribute('name','cantidad');
        }
        syncCuotaRows();
        rcalc();
      }
      rexacto.addEventListener('change', toggleModo);
      rc.addEventListener('input', rcalc);
      checks.forEach(function(c){ c.addEventListener('change', function(){ syncCuotaRows(); rcalc(); }); });
      cuotaInputs.forEach(function(inp){ inp.addEventListener('input', rcalc); });
      toggleModo();
    </script>
    {% endif %}

  {% endif %}
  <div class="pie">
    {% if autorizado %}<div style="margin-bottom:6px;">
      <a href="/legal/terminos" style="color:var(--text-secondary); text-decoration:none;">Términos</a> ·
      <a href="/legal/privacidad" style="color:var(--text-secondary); text-decoration:none;">Privacidad</a> ·
      <a href="/legal/aviso" style="color:var(--text-secondary); text-decoration:none;">Aviso legal</a>
    </div>{% endif %}
    Powered by <b>Vencore Solutions</b>
  </div>
</div>
{% endif %}
</body></html>
"""

def _es_admin():
    return session.get("email", "").lower() in ADMIN_EMAILS

def _tiene_funcion(clave):
    """True si el cliente tiene activada la función (el admin siempre la tiene)."""
    if _es_admin():
        return True
    if "user_id" not in session:
        return False
    perfil = obtener_perfil(session["user_id"])
    return bool(perfil and perfil.get(clave))

@app.context_processor
def inyectar_funciones():
    """Deja disponibles en TODAS las plantillas qué herramientas ve el usuario."""
    return {"funcs": {
        "generador": _tiene_funcion("func_generador"),
        "categorizar": _tiene_funcion("func_categorizar"),
        "robot": _tiene_funcion("func_robot"),
    }}

@app.route("/")
def inicio():
    autorizado = "user_id" in session
    perfil = obtener_perfil(session["user_id"]) if autorizado else None
    saldo = float(perfil["saldo"]) if perfil else 0
    max_numeros = perfil["max_numeros"] if perfil else DEFAULT_MAX_NUMEROS
    return render_template_string(PAGINA, autorizado=autorizado, vista="subir", es_admin=_es_admin(),
                                   saldo=saldo, max_numeros=max_numeros)

@app.route("/historial")
def historial():
    if "user_id" not in session:
        return redirect("/")
    saldo = obtener_saldo(session["user_id"])
    trabajos = listar_trabajos(session["user_id"])
    hay_pendientes = any(t["estado"] in ("en_cola", "procesando") for t in trabajos)
    return render_template_string(PAGINA, autorizado=True, vista="historial", hay_pendientes=hay_pendientes,
                                   es_admin=_es_admin(), saldo=saldo, trabajos=trabajos)

@app.route("/entrar", methods=["POST"])
def entrar():
    ip = _ip_cliente()
    email = request.form.get("email", "").strip()
    espera = _login_segundos_bloqueo(ip)
    if espera:
        # queda en los Logs de Render: se puede ver quien insiste y desde que IP
        print(f"[SEGURIDAD] Intento de acceso desde IP BLOQUEADA {ip} "
              f"(correo: {email or 'sin correo'}) — faltan {espera}s", flush=True)
        flash(f"Demasiados intentos fallidos. Vuelve a intentarlo en {espera // 60 + 1} minuto(s).")
        return redirect("/")
    password = request.form.get("password", "")
    resultado = supabase_login(email, password)
    if not resultado:
        if _login_registrar_fallo(ip):
            print(f"[SEGURIDAD] IP {ip} BLOQUEADA {LOGIN_BLOQUEO_MIN} min tras "
                  f"{LOGIN_MAX_INTENTOS} intentos fallidos (ultimo correo: {email or 'sin correo'})",
                  flush=True)
        flash("Correo o contraseña incorrectos.")
        return redirect("/")
    _login_limpiar(ip)   # acceso correcto -> borrar el historial de fallos de esa IP
    user_id, user_email = resultado

    perfil = obtener_perfil(user_id)
    if perfil and perfil.get("es_demo") and perfil.get("demo_expira"):
        expira = datetime.fromisoformat(perfil["demo_expira"].replace("Z", "+00:00"))
        if datetime.now(timezone.utc) >= expira:
            flash("Esta cuenta de demostración ya expiró.")
            return redirect("/")

    session["user_id"] = user_id
    session["email"] = user_email
    return redirect("/")

@app.route("/procesar", methods=["POST"])
def procesar():
    if "user_id" not in session:
        return redirect("/")
    archivos = request.files.getlist("archivo")
    if not archivos:
        flash("No se recibió ningún archivo.")
        return redirect("/")

    user_id = session["user_id"]
    perfil = obtener_perfil(user_id)
    saldo_disponible = float(perfil["saldo"])
    max_numeros = perfil["max_numeros"]
    max_cola = perfil["max_cola"]
    precio = float(perfil["precio_por_numero"])
    en_cola = contar_en_cola(user_id)
    encolados, avisos = 0, []

    for f in archivos:
        if en_cola >= max_cola:
            avisos.append(f"{f.filename}: alcanzaste el máximo de {max_cola} archivos en cola. Espera a que terminen o mejora tu plan.")
            continue

        numeros = leer_numeros(f.read(), f.filename or "")
        if not numeros:
            avisos.append(f"{f.filename}: no se encontraron móviles españoles válidos.")
            continue
        if len(numeros) > max_numeros:
            avisos.append(f"{f.filename}: tiene {len(numeros)} números, el máximo es {max_numeros}.")
            continue

        costo = round(len(numeros) * precio, 4)
        if saldo_disponible < costo:
            avisos.append(f"{f.filename}: saldo insuficiente (necesitas ${costo:.2f}).")
            continue
        if not creditos_alcanzan(len(numeros) // SONAR_RATIO + 1):   # sonar consulta ~1/N
            avisos.append(f"{f.filename}: no hay créditos suficientes ahora mismo. Inténtalo más tarde.")
            continue

        # Reservamos el saldo al encolar (se reembolsa si el trabajo falla).
        saldo_disponible = round(saldo_disponible - costo, 4)
        fijar_saldo(user_id, saldo_disponible)
        job_id = crear_trabajo(user_id, len(numeros), f.filename)
        fila.submit(procesar_trabajo, job_id, user_id, numeros, costo)
        en_cola += 1
        encolados += 1

    if encolados:
        flash(f"{encolados} archivo(s) en la fila. Revisa el Historial para ver el avance.")
    for aviso in avisos:
        flash(aviso)
    return redirect("/historial")

@app.route("/trabajos/<job_id>/descargar")
def descargar_trabajo(job_id):
    if "user_id" not in session:
        return redirect("/")
    # defensa extra: solo IDs con formato válido (bloquea cualquier intento de path traversal)
    if not re.fullmatch(r"[A-Za-z0-9\-]{1,64}", job_id or ""):
        return redirect("/historial")
    trabajo = obtener_trabajo(job_id, session["user_id"])
    if not trabajo or trabajo["estado"] != "completado":
        flash("Ese archivo no está disponible para descargar.")
        return redirect("/historial")
    data = leer_salida(job_id)
    if data is None:
        flash("El archivo ya no está disponible. Vuelve a procesarlo.")
        return redirect("/historial")
    # nombre con marca de tiempo para que cada descarga sea unica y no se repita/sobrescriba
    base = re.sub(r"\.[^.]+$", "", trabajo.get("nombre_archivo") or "base")   # quita la extension
    base = re.sub(r"[^A-Za-z0-9_\-]+", "_", base)[:40].strip("_") or "base"
    sello = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    nombre_descarga = f"{base}_clasificado_{sello}.zip"
    return send_file(io.BytesIO(data), mimetype="application/zip", as_attachment=True, download_name=nombre_descarga)

# ---------- PANEL DE ADMINISTRADOR ----------

PAGINA_ADMIN = """
<!doctype html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MARCAYA — Admin</title>
<link rel="icon" type="image/png" href="/static/logo.png">
<link rel="stylesheet" href="/static/design-system.css">
<style>
  body{ margin:0; }
  .barra{ background:var(--bg-panel); border-bottom:1px solid var(--border-subtle); padding:14px 28px;
          display:flex; justify-content:space-between; align-items:center; }
  .barra .marca{ display:flex; align-items:center; gap:12px; }
  .barra .marca img{ height:38px; width:38px; border-radius:9px; }
  .barra .marca b{ color:var(--text-primary); font-size:16px; }
  .barra .nav{ display:flex; gap:20px; align-items:center; }
  .barra a{ color:var(--text-secondary); font-size:13px; text-decoration:none; font-weight:700; }
  .barra a:hover{ color:var(--text-primary); }
  .pagina{ max-width:1080px; margin:36px auto; padding:0 20px; }
  h1{ font-size:20px; color:var(--text-primary); margin:0 0 18px; }
  h2{ font-size:15px; color:var(--text-primary); margin:0 0 14px; }
  .alerta{ background:var(--error-muted); border:1px solid var(--error); color:var(--error);
           padding:12px 14px; border-radius:var(--radius-md); font-size:14px; margin-bottom:18px; }
  .seccion{ margin-bottom:34px; }
  .fila-form{ display:flex; gap:10px; flex-wrap:wrap; align-items:end; }
  .fila-form .campo{ display:flex; flex-direction:column; gap:4px; }
  .fila-form label{ font-size:11px; color:var(--text-secondary); text-transform:uppercase; letter-spacing:.05em; }
  .fila-form input{ padding:9px 11px; width:160px; }
  .fila-form .btn{ padding:9px 16px; font-size:13px; }
  td input{ width:90px; padding:6px 8px; font-size:13px; }
  td form{ display:inline-flex; gap:6px; align-items:center; }
  .medidor-bajo{ border-color:var(--warning); box-shadow:0 0 0 1px var(--warning) inset; }
  /* --- Tarjetas de cliente (reemplazan la tabla apretada) --- */
  .cli-card{ background:var(--bg-panel); border:1px solid var(--border-subtle); border-radius:12px;
             padding:16px 18px; margin-bottom:14px; }
  .cli-top{ display:flex; flex-wrap:wrap; gap:14px 22px; align-items:center; justify-content:space-between;
            padding-bottom:14px; margin-bottom:16px; border-bottom:1px solid var(--border-subtle); }
  .cli-mail{ font-size:14px; font-weight:600; color:var(--text-primary); word-break:break-all; }
  .cli-estado{ font-size:12px; color:var(--text-secondary); }
  .cli-saldo-wrap{ display:flex; align-items:center; gap:10px; }
  .cli-grid{ display:grid; grid-template-columns:1.5fr 1fr 1fr; gap:22px; }
  @media(max-width:880px){ .cli-grid{ grid-template-columns:1fr; } }
  .cli-col h4{ font-size:10px; text-transform:uppercase; letter-spacing:.06em; color:var(--text-tertiary);
               margin:0 0 10px; font-weight:700; }
  .lim-grid{ display:grid; grid-template-columns:1fr 1fr; gap:9px 12px; }
  .lim-grid label{ display:flex; flex-direction:column; gap:3px; font-size:10px; text-transform:uppercase;
                   letter-spacing:.04em; color:var(--text-tertiary); }
  .lim-grid input{ width:100%; padding:7px 9px; font-size:13px; }
  .cli-acciones input{ width:100%; }
  .cli-acciones .btn{ white-space:nowrap; }
  .pie{ text-align:center; color:var(--text-tertiary); font-size:12px; margin-top:28px; }
</style></head><body>
<div class="barra">
  <div class="marca"><img src="/static/logo.png" alt="Marcaya"><b>MARCAYA — Admin</b></div>
  <div class="nav"><a href="/herramientas/medidor">📊 Medidor</a><a href="/herramientas/semillas">🌱 Semillas</a><a href="/">Plataforma</a><a href="/salir">Salir</a></div>
</div>
<div class="pagina">
  {% with mensajes = get_flashed_messages() %}
    {% if mensajes %}{% for m in mensajes %}<div class="alerta">{{ m }}</div>{% endfor %}{% endif %}
  {% endwith %}

  {% if creditos %}
  <div class="seccion card {{ 'medidor-bajo' if creditos.restantes|float < creditos.umbral|float else '' }}">
    <h2>Créditos de Steve (proveedor)</h2>
    <div style="display:flex; align-items:baseline; gap:10px; margin-bottom:6px;">
      <span style="font-size:28px; font-weight:700; color:{{ 'var(--warning)' if creditos.restantes|float < creditos.umbral|float else 'var(--text-primary)' }};">{{ "{:,.0f}".format(creditos.restantes|float) }}</span>
      <span class="text-secondary" style="font-size:13px;">lookups restantes (estimado)</span>
    </div>
    {% if creditos.restantes|float < creditos.umbral|float %}
      <p style="color:var(--warning); font-size:13px; margin:0 0 12px;">⚠️ Créditos bajos. Recarga con el proveedor de datos antes de que se agoten.</p>
    {% endif %}
    <form method="post" action="/admin/creditos" class="fila-form">
      <div class="campo"><label>Sincronizar (poner el nº real de Steve)</label><input type="number" name="restantes" placeholder="ej. 100000"></div>
      <div class="campo"><label>Avisar cuando baje de</label><input type="number" name="umbral" value="{{ creditos.umbral|int }}"></div>
      <button type="submit" class="btn btn-secondary">Guardar</button>
    </form>
    <p class="text-secondary" style="margin:10px 0 0; font-size:12px;">Este número se <b>actualiza solo</b> con el saldo real que Steve informa en cada consulta. Solo usa "Sincronizar" si acabas de recargar y aún no has procesado nada (ahí todavía no se refresca).</p>
  </div>
  {% endif %}

  <div class="seccion card">
    <h2>Crear cliente nuevo</h2>
    <form method="post" action="/admin/clientes" class="fila-form">
      <div class="campo"><label>Correo</label><input type="email" name="email" required></div>
      <div class="campo"><label>Contraseña</label><input type="text" name="password" required></div>
      <div class="campo"><label>Saldo inicial</label><input type="number" step="0.01" name="saldo" value="0"></div>
      <button type="submit" class="btn btn-primary">Crear cliente</button>
    </form>
    <p class="text-secondary" style="margin:10px 0 0; font-size:12px;">
      Nace con <b>{{ nuevo_max_numeros }} números/archivo</b> y <b>{{ nuevo_max_cola }} archivos en cola</b>
      (límites seguros para el servidor). Luego ajusta precio, sonar y herramientas en su tarjeta.</p>
  </div>

  <div class="seccion card">
    <h2>Demo desechable</h2>
    <p class="text-secondary" style="margin:0 0 12px; font-size:13px;">
      Crea un usuario y contraseña al azar con saldo de regalo, que se desactiva solo a las 24 horas.</p>
    <form method="post" action="/admin/demo">
      <button type="submit" class="btn btn-primary">Crear demo</button>
    </form>
  </div>

  <div class="seccion">
    <h2>Clientes ({{ clientes|length }})</h2>
    {% for c in clientes %}
    {% set tr = trabajos_resumen.get(c.id) %}
    <div class="cli-card">
      <div class="cli-top">
        <div class="cli-mail">{{ c.email }}{% if c.es_demo %} <span class="badge badge-warning">demo</span>{% endif %}</div>
        <div class="cli-estado">
          {% if tr and tr.activo %}<span class="badge badge-warning">🟢 activo</span>{% else %}<span style="color:var(--text-tertiary);">⚪ inactivo</span>{% endif %}
          &nbsp;·&nbsp;
          {% if tr %}
            {% if tr.procesando %}⚙️ {{ tr.procesando }} procesando · {% endif %}{% if tr.en_cola %}⏳ {{ tr.en_cola }} en cola · {% endif %}✅ {{ tr.completado }} listas{% if tr.fallido %} · ❌ {{ tr.fallido }}{% endif %}
          {% else %}sin bases aún{% endif %}
          {% if c.es_demo and c.demo_expira %}<br><span style="color:var(--text-tertiary);">demo expira {{ c.demo_expira[:16].replace("T"," ") }}</span>{% endif %}
        </div>
        <div class="cli-saldo-wrap">
          <form method="post" action="/admin/clientes/{{ c.id }}/saldo">
            <input type="number" step="0.01" name="monto" placeholder="+/- monto" style="width:110px;">
            <button type="submit" class="btn btn-secondary">Aplicar</button>
          </form>
          <span style="font-size:13px; color:var(--text-secondary);">actual: <b style="color:var(--text-primary);">S/ {{ "%.2f"|format(c.saldo) }}</b></span>
        </div>
      </div>

      <div class="cli-grid">
        <div class="cli-col">
          <h4>Límites y precios</h4>
          <form method="post" action="/admin/clientes/{{ c.id }}/limites">
            <div class="lim-grid">
              <label>Núm/archivo<input type="number" name="max_numeros" value="{{ c.max_numeros }}"></label>
              <label>Cola<input type="number" name="max_cola" value="{{ c.max_cola }}"></label>
              <label>Precio S/<input type="number" step="0.0001" name="precio_por_numero" value="{{ c.precio_por_numero }}"></label>
              <label title="Precio por número SOLO del Generador Inteligente. Vacío = usa el precio normal.">Precio Generador<input type="number" step="0.0001" name="precio_robot" value="{{ c.precio_robot if c.precio_robot else '' }}" placeholder="=normal"></label>
              <label title="Consulta 1 de cada N. Más alto = más barato y menos preciso. Vacío = global (16).">Sonar 1 de<input type="number" name="sonar_ratio" value="{{ c.sonar_ratio if c.sonar_ratio else '' }}" placeholder="16"></label>
            </div>
            <button type="submit" class="btn btn-secondary" style="margin-top:10px;">Guardar</button>
          </form>
        </div>

        <div class="cli-col">
          <h4>Herramientas</h4>
          <form method="post" action="/admin/clientes/{{ c.id }}/funciones" style="display:flex; flex-direction:column; gap:6px;">
            <label class="switch-row"><span class="switch-label">🤖 Generador Inteligente</span><span class="switch"><input type="checkbox" name="func_robot" onchange="this.form.submit()" {{ "checked" if c.func_robot else "" }}><span class="slider"></span></span></label>
            <label class="switch-row"><span class="switch-label">📇 Categorizar</span><span class="switch"><input type="checkbox" name="func_categorizar" onchange="this.form.submit()" {{ "checked" if c.func_categorizar else "" }}><span class="slider"></span></span></label>
            <label class="switch-row"><span class="switch-label">🔢 Generador</span><span class="switch"><input type="checkbox" name="func_generador" onchange="this.form.submit()" {{ "checked" if c.func_generador else "" }}><span class="slider"></span></span></label>
          </form>
        </div>

        <div class="cli-col cli-acciones">
          <h4>Acciones</h4>
          <form method="post" action="/admin/clientes/{{ c.id }}/password" style="margin-bottom:8px; display:flex; flex-direction:column; gap:6px;"
                onsubmit="return confirm('¿Cambiar la contraseña de {{ c.email }}? La anterior dejará de servir. Apunta la nueva.');">
            <input type="text" name="password" placeholder="nueva contraseña" required>
            <button type="submit" class="btn btn-secondary">Cambiar clave</button>
          </form>
          <form method="post" action="/admin/clientes/{{ c.id }}/eliminar"
                onsubmit="return confirm('¿Eliminar a {{ c.email }}? Esto borra su cuenta y su historial.');">
            <button type="submit" class="btn btn-ghost" style="color:var(--error);">Eliminar cliente</button>
          </form>
        </div>
      </div>
    </div>
    {% endfor %}
  </div>
  <div class="pie">Powered by <b>Vencore Solutions</b></div>
</div>
</body></html>
"""

def limpiar_demos_expirados():
    """Borra las cuentas demo cuya fecha de expiracion ya paso (se llama al abrir el panel)."""
    ahora = datetime.now(timezone.utc)
    for p in listar_perfiles():
        if p.get("es_demo") and p.get("demo_expira"):
            try:
                expira = datetime.fromisoformat(p["demo_expira"].replace("Z", "+00:00"))
                if expira < ahora:
                    eliminar_cliente_supabase(p["id"])
            except Exception:
                pass

@app.route("/admin")
def admin():
    if "user_id" not in session or not _es_admin():
        return redirect("/")
    try:
        limpiar_demos_expirados()
    except Exception:
        pass
    return render_template_string(PAGINA_ADMIN, clientes=listar_perfiles(),
                                   creditos=obtener_creditos_steve(),
                                   trabajos_resumen=resumen_trabajos_todos(),
                                   nuevo_max_numeros=f"{NUEVO_MAX_NUMEROS:,}",
                                   nuevo_max_cola=NUEVO_MAX_COLA)

@app.route("/admin/creditos", methods=["POST"])
def admin_creditos():
    if "user_id" not in session or not _es_admin():
        return redirect("/")
    try:
        restantes = request.form.get("restantes")
        umbral = request.form.get("umbral")
        fijar_creditos_steve(
            restantes=float(restantes) if restantes not in (None, "") else None,
            umbral=float(umbral) if umbral not in (None, "") else None,
        )
        flash("Créditos de Steve actualizados.")
    except Exception as e:
        flash(f"No se pudo actualizar: {e}")
    return redirect("/admin")

@app.route("/admin/clientes", methods=["POST"])
def admin_crear_cliente():
    if "user_id" not in session or not _es_admin():
        return redirect("/")
    email = request.form.get("email", "").strip()
    password = request.form.get("password", "").strip()
    saldo_inicial = float(request.form.get("saldo") or 0)
    try:
        user_id = crear_cliente_supabase(email, password)
        # limites por defecto seguros para el servidor (editables luego en /admin)
        campos = {"max_numeros": NUEVO_MAX_NUMEROS, "max_cola": NUEVO_MAX_COLA}
        if saldo_inicial:
            campos["saldo"] = saldo_inicial
        actualizar_perfil(user_id, **campos)
        flash(f"Cliente {email} creado — máx. {NUEVO_MAX_NUMEROS:,} números/archivo y "
              f"{NUEVO_MAX_COLA} archivos en cola. Ajusta precio y herramientas abajo.")
    except Exception as e:
        flash(f"No se pudo crear el cliente: {e}")
    return redirect("/admin")

@app.route("/admin/demo", methods=["POST"])
def admin_crear_demo():
    if "user_id" not in session or not _es_admin():
        return redirect("/")
    sufijo = secrets.token_hex(4)
    email = f"demo-{sufijo}@marcaya.demo"
    password = secrets.token_urlsafe(8)
    try:
        user_id = crear_cliente_supabase(email, password)
        expira = (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat()
        # demo blindado: saldo minimo, tope de 100 numeros/archivo y 1 en cola
        actualizar_perfil(user_id, saldo=1, es_demo=True, demo_expira=expira,
                          max_numeros=100, max_cola=1)
        flash(f"Demo creado — correo: {email} · contraseña: {password} (expira en 24h, saldo S/ 1 de regalo, máx. 100 números/archivo). Cópialo ahora, no se mostrará otra vez.")
    except Exception as e:
        flash(f"No se pudo crear el demo: {e}")
    return redirect("/admin")

@app.route("/admin/clientes/<user_id>/saldo", methods=["POST"])
def admin_ajustar_saldo(user_id):
    if "user_id" not in session or not _es_admin():
        return redirect("/")
    perfil_obj = obtener_perfil(user_id)
    if perfil_obj and perfil_obj.get("es_demo"):
        flash("Las cuentas demo no admiten recargas de saldo (máx. S/ 1). Crea una cuenta completa para este cliente.")
        return redirect("/admin")
    try:
        monto = float(request.form.get("monto") or 0)
        saldo_actual = obtener_saldo(user_id)
        fijar_saldo(user_id, round(saldo_actual + monto, 4))
        flash("Saldo actualizado.")
    except Exception as e:
        flash(f"No se pudo actualizar el saldo: {e}")
    return redirect("/admin")

@app.route("/admin/clientes/<user_id>/limites", methods=["POST"])
def admin_editar_limites(user_id):
    if "user_id" not in session or not _es_admin():
        return redirect("/")
    try:
        campos = dict(
            max_numeros=int(request.form["max_numeros"]),
            max_cola=int(request.form["max_cola"]),
            precio_por_numero=float(request.form["precio_por_numero"]),
        )
        # opcionales: vacío = None (usa el valor global / precio normal)
        pr = (request.form.get("precio_robot") or "").strip()
        campos["precio_robot"] = float(pr) if pr else None
        sr = (request.form.get("sonar_ratio") or "").strip()
        campos["sonar_ratio"] = int(sr) if sr else None
        actualizar_perfil(user_id, **campos)
        flash("Límites actualizados.")
    except Exception as e:
        flash(f"No se pudo actualizar: {e}")
    return redirect("/admin")

@app.route("/admin/clientes/<user_id>/funciones", methods=["POST"])
def admin_editar_funciones(user_id):
    if "user_id" not in session or not _es_admin():
        return redirect("/")
    try:
        actualizar_perfil(
            user_id,
            func_generador=(request.form.get("func_generador") == "on"),
            func_categorizar=(request.form.get("func_categorizar") == "on"),
            func_robot=(request.form.get("func_robot") == "on"),
        )
        flash("Herramientas del cliente actualizadas.")
    except Exception as e:
        flash(f"No se pudo actualizar: {e}")
    return redirect("/admin")

@app.route("/admin/clientes/<user_id>/password", methods=["POST"])
def admin_cambiar_password(user_id):
    if "user_id" not in session or not _es_admin():
        return redirect("/")
    nueva = (request.form.get("password") or "").strip()
    if len(nueva) < 6:
        flash("La contraseña debe tener al menos 6 caracteres.")
        return redirect("/admin")
    try:
        cambiar_password_supabase(user_id, nueva)
        flash("Contraseña cambiada. Anótala y pásasela al cliente; la anterior ya no sirve.")
    except Exception as e:
        flash(f"No se pudo cambiar la contraseña: {e}")
    return redirect("/admin")

@app.route("/admin/clientes/<user_id>/eliminar", methods=["POST"])
def admin_eliminar_cliente(user_id):
    if "user_id" not in session or not _es_admin():
        return redirect("/")
    try:
        eliminar_cliente_supabase(user_id)
        flash("Cliente eliminado.")
    except Exception as e:
        flash(f"No se pudo eliminar: {e}")
    return redirect("/admin")

# ---------- RECARGA DE SALDO (Mercado Pago) ----------

@app.route("/herramientas/generador")
def generador():
    if "user_id" not in session:
        return redirect("/")
    if not _tiene_funcion("func_generador"):
        flash("🔢 El Generador crea listas de números correlativos automáticamente, listas para procesar. Es una herramienta adicional — escríbenos para activarla en tu cuenta.", "info")
        return redirect("/")
    return render_template_string(PAGINA, autorizado=True, vista="generador", es_admin=_es_admin())

@app.route("/herramientas/generador", methods=["POST"])
def generador_post():
    if "user_id" not in session:
        return redirect("/")
    if not _tiene_funcion("func_generador"):
        return redirect("/")
    bases = leer_bases(request.form.get("bases", ""))
    if not bases:
        flash("No se encontraron números base válidos (9 dígitos, empiezan en 6 o 7).")
        return redirect("/herramientas/generador")
    try:
        npa = int(request.form.get("numeros_por_archivo") or 3000)
        apb = int(request.form.get("archivos_por_base") or 50)
    except ValueError:
        npa, apb = 3000, 50
    npa = max(100, min(npa, 50000))
    apb = max(1, min(apb, 200))

    total = len(bases) * npa * apb
    if total > MAX_GENERAR_TOTAL:
        flash(f"Generarías {total:,} números — el máximo es {MAX_GENERAR_TOTAL:,}. Reduce los valores.")
        return redirect("/herramientas/generador")

    zip_buf = generar_zip(bases, npa, apb)
    sello = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    return send_file(zip_buf, mimetype="application/zip",
                     as_attachment=True, download_name=f"Marcaya_correlativos_{sello}.zip")


# ---------- CATEGORIZAR BASE COMPLETA ----------

CAT_DIR = SALIDAS_DIR / "cat_temp"
CAT_DIR.mkdir(exist_ok=True)

@app.route("/herramientas/categorizar")
def categorizar():
    if "user_id" not in session:
        return redirect("/")
    if not _tiene_funcion("func_categorizar"):
        flash("📇 'Categorizar base completa' procesa tu base conservando TODAS tus columnas y te agrega el operador al lado. Es una herramienta adicional — escríbenos para activarla.", "info")
        return redirect("/")
    return render_template_string(PAGINA, autorizado=True, vista="categorizar", es_admin=_es_admin())

@app.route("/herramientas/categorizar", methods=["POST"])
def categorizar_subir():
    if "user_id" not in session or not _tiene_funcion("func_categorizar"):
        return redirect("/")
    f = request.files.get("archivo")
    if not f or not f.filename:
        flash("No se recibió ningún archivo.")
        return redirect("/herramientas/categorizar")
    ext = Path(f.filename).suffix.lower()
    if ext not in (".csv", ".txt", ".xlsx"):
        flash("Formato no soportado. Sube un archivo .csv o .xlsx.")
        return redirect("/herramientas/categorizar")

    token = secrets.token_hex(8)
    ruta = CAT_DIR / f"{token}{ext}"
    f.save(ruta)
    try:
        filas = leer_tabla(str(ruta), ext)
    except Exception:
        flash("No se pudo leer el archivo. Revisa que sea un CSV o Excel válido.")
        return redirect("/herramientas/categorizar")
    if not filas:
        flash("El archivo está vacío.")
        return redirect("/herramientas/categorizar")

    col = detectar_columna_telefono(filas)
    if col is None:
        flash("No encontré ninguna columna con móviles españoles válidos en el archivo.")
        return redirect("/herramientas/categorizar")

    # ejemplos de cada columna (de una fila con teléfono, para elegir)
    _, datos = _separar_header(filas, col)
    ejemplo = datos[0] if datos else filas[0]
    columnas = [(i, (ejemplo[i] if i < len(ejemplo) else "")) for i in range(len(ejemplo))]
    unicos = numeros_unicos_tabla(filas, col)
    perfil = obtener_perfil(session["user_id"])
    costo = round(len(unicos) * float(perfil["precio_por_numero"]), 4)
    return render_template_string(
        PAGINA, autorizado=True, vista="categorizar_confirmar", es_admin=_es_admin(),
        token=token, ext=ext, nombre=f.filename, col=col, columnas=columnas,
        unicos=len(unicos), costo=costo, saldo=float(perfil["saldo"]),
    )

@app.route("/herramientas/categorizar/confirmar", methods=["POST"])
def categorizar_confirmar():
    if "user_id" not in session or not _tiene_funcion("func_categorizar"):
        return redirect("/")
    token = re.sub(r"[^a-f0-9]", "", request.form.get("token", ""))
    ext = request.form.get("ext", "")
    nombre = request.form.get("nombre", "base")
    ruta = CAT_DIR / f"{token}{ext}"
    if not token or ext not in (".csv", ".txt", ".xlsx") or not ruta.exists():
        flash("La sesión de carga expiró. Vuelve a subir el archivo.")
        return redirect("/herramientas/categorizar")
    try:
        col = int(request.form.get("col"))
    except (TypeError, ValueError):
        flash("Selecciona la columna del teléfono.")
        return redirect("/herramientas/categorizar")

    filas = leer_tabla(str(ruta), ext)
    unicos = numeros_unicos_tabla(filas, col)
    if not unicos:
        flash("Esa columna no tiene móviles válidos. Elige otra.")
        return redirect("/herramientas/categorizar")
    if len(unicos) > CAT_MAX_NUMEROS:
        flash(f"La base tiene {len(unicos):,} números únicos; el máximo por archivo es {CAT_MAX_NUMEROS:,}. Divídela en partes.")
        return redirect("/herramientas/categorizar")
    if not creditos_alcanzan(len(unicos)):
        flash("No hay créditos suficientes para procesar esta base ahora mismo. Inténtalo más tarde.")
        return redirect("/herramientas/categorizar")

    user_id = session["user_id"]
    perfil = obtener_perfil(user_id)
    costo = round(len(unicos) * float(perfil["precio_por_numero"]), 4)
    if float(perfil["saldo"]) < costo:
        flash(f"Saldo insuficiente. Necesitas ${costo:.2f} y tienes ${float(perfil['saldo']):.2f}. Recarga tu saldo.")
        return redirect("/recargar")

    fijar_saldo(user_id, round(float(perfil["saldo"]) - costo, 4))
    job_id = crear_trabajo(user_id, len(unicos), nombre)
    # mover el archivo a la carpeta del job para que el worker lo lea
    destino = SALIDAS_DIR / job_id
    destino.mkdir(parents=True, exist_ok=True)
    ruta_job = destino / f"input{ext}"
    ruta.replace(ruta_job)
    fila.submit(procesar_categorizar, job_id, user_id, str(ruta_job), ext, col, costo)
    flash("Tu base entró a la fila. Revisa el Historial para descargarla cuando termine.")
    return redirect("/historial")


# ---------- ROBOT GENERADOR ----------

@app.route("/herramientas/robot")
def robot():
    if "user_id" not in session:
        return redirect("/")
    if not _tiene_funcion("func_robot"):
        flash("🤖 El Generador Inteligente crea números de los operadores que elijas, listos para marcar, sin que subas nada. Es nuestra herramienta estrella — escríbenos para activarla.", "info")
        return redirect("/")
    perfil = obtener_perfil(session["user_id"])
    # solo ofrecemos operadores que tienen al menos una semilla en la biblioteca
    ops = sorted({simplificar_operador(s["operador"]) for s in listar_semillas()})
    return render_template_string(
        PAGINA, autorizado=True, vista="robot", es_admin=_es_admin(),
        operadores=ops, precio=precio_base_robot(perfil),
        saldo=float(perfil["saldo"]), max_entrega=ROBOT_MAX_ENTREGA,
        mult_precio=ROBOT_MULT_PRECIO,
    )

@app.route("/herramientas/robot/lanzar", methods=["POST"])
def robot_lanzar():
    if "user_id" not in session or not _tiene_funcion("func_robot"):
        return redirect("/")
    user_id = session["user_id"]
    disponibles = {simplificar_operador(s["operador"]) for s in listar_semillas()}
    operadores = [o for o in request.form.getlist("operadores") if o in disponibles]
    if not operadores:
        flash("Elige al menos un operador de la lista.")
        return redirect("/herramientas/robot")

    perfil = obtener_perfil(user_id)
    exacto = request.form.get("exacto") == "on"
    cuotas = None

    if exacto:
        # cantidad exacta por operador: se arma una cuota por cada operador pedido
        cuotas = {}
        for o in operadores:
            try:
                q = int(request.form.get(f"cant_{o}") or 0)
            except ValueError:
                q = 0
            if q > 0:
                cuotas[o] = q
        operadores = [o for o in operadores if o in cuotas]
        if not operadores:
            flash("Indica una cantidad (mayor a 0) para al menos un operador.")
            return redirect("/herramientas/robot")
        cantidad = sum(cuotas.values())
        # se cobra segun cuantos operadores pidio (igual que el modo normal, sin recargo)
        precio = precio_robot(precio_base_robot(perfil), len(operadores))
    else:
        try:
            cantidad = int(request.form.get("cantidad") or 0)
        except ValueError:
            cantidad = 0
        if cantidad < 1:
            flash("Indica cuántos números quieres.")
            return redirect("/herramientas/robot")
        # el precio por entregado depende de cuantos operadores pidio (1 = mas caro, varios = mas barato)
        precio = precio_robot(precio_base_robot(perfil), len(operadores))

    # precio piso: nunca por debajo de lo que garantiza margen sobre el costo de Steve
    precio = max(precio, PRECIO_PISO_ROBOT)

    if cantidad > ROBOT_MAX_ENTREGA:
        flash(f"El máximo por pedido es {ROBOT_MAX_ENTREGA:,} números.")
        return redirect("/herramientas/robot")

    if not creditos_alcanzan(cantidad):
        flash("No hay créditos suficientes para lanzar este pedido ahora mismo. Inténtalo más tarde.")
        return redirect("/herramientas/robot")

    saldo = float(perfil["saldo"])
    reservado = round(cantidad * precio, 4)
    # (decision del dueño) VERIFICAR saldo ANTES de arrancar: si no alcanza, no se gasta ni un credito
    if saldo < reservado:
        flash(f"Saldo insuficiente. Para {cantidad:,} números necesitas S/ {reservado:.2f} y tienes S/ {saldo:.2f}. Recarga tu saldo.")
        return redirect("/recargar")

    # reservamos el maximo; al terminar se cobra solo lo entregado y se devuelve la diferencia
    fijar_saldo(user_id, round(saldo - reservado, 4))
    if exacto:
        etiqueta = " ".join(f"{op}:{q:,}" for op, q in cuotas.items())
        nombre = f"🤖 Generador · exacto · {etiqueta}"
    else:
        nombre = f"🤖 Generador · {cantidad:,} {'+'.join(operadores)}"
    job_id = crear_trabajo(user_id, cantidad, nombre)
    fila.submit(procesar_robot, job_id, user_id, operadores, cantidad, precio, reservado, cuotas)
    flash("🤖 El Generador Inteligente se puso a trabajar. Míralo en el Historial; solo se te cobra por los números entregados.")
    return redirect("/historial")


# ---------- MEDIDOR DE RENDIMIENTO (solo admin) ----------

PAGINA_MEDIDOR = """
<!doctype html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MARCAYA — Medidor de rendimiento</title>
<link rel="icon" type="image/png" href="/static/logo.png">
<link rel="stylesheet" href="/static/design-system.css">
<style>
  body{ margin:0; }
  .barra{ background:var(--bg-panel); border-bottom:1px solid var(--border-subtle); padding:14px 28px;
          display:flex; justify-content:space-between; align-items:center; }
  .barra .marca{ display:flex; align-items:center; gap:12px; }
  .barra .marca img{ height:38px; width:38px; border-radius:9px; }
  .barra .marca b{ color:var(--text-primary); font-size:16px; }
  .barra a{ color:var(--text-secondary); font-size:13px; text-decoration:none; font-weight:700; margin-left:18px; }
  .barra a:hover{ color:var(--text-primary); }
  .pagina{ max-width:640px; margin:36px auto; padding:0 20px; }
  h1{ font-size:20px; color:var(--text-primary); margin:0 0 6px; }
  p.sub{ color:var(--text-secondary); font-size:14px; margin:0 0 20px; line-height:1.5; }
  .alerta{ background:var(--error-muted); border:1px solid var(--error); color:var(--error);
           padding:12px 14px; border-radius:var(--radius-md); font-size:14px; margin-bottom:18px; }
  label{ display:block; font-size:12px; color:var(--text-secondary); text-transform:uppercase;
         letter-spacing:.05em; margin-bottom:6px; }
  textarea, input{ width:100%; padding:11px 13px; border:1px solid var(--border-subtle);
         border-radius:var(--radius-md); background:var(--bg-panel); color:var(--text-primary);
         font-size:14px; margin-bottom:14px; }
  textarea{ font-family:var(--font-mono); }
  .aviso-costo{ background:var(--warning-muted); border:1px solid var(--warning); color:var(--warning);
                padding:12px 14px; border-radius:var(--radius-md); font-size:14px; margin-bottom:16px; }
  .pie{ text-align:center; color:var(--text-tertiary); font-size:12px; margin-top:28px; }
</style></head><body>
<div class="barra">
  <div class="marca"><img src="/static/logo.png" alt="Marcaya"><b>Medidor de rendimiento</b></div>
  <div><a href="/herramientas/semillas">🌱 Semillas</a><a href="/admin">Admin</a><a href="/">Plataforma</a><a href="/salir">Salir</a></div>
</div>
<div class="pagina">
  {% with mensajes = get_flashed_messages() %}
    {% if mensajes %}<div class="alerta">{{ mensajes[0] }}</div>{% endif %}
  {% endwith %}

  {% if paso == "resultado" %}
    <h1>Resultado de la medición</h1>
    <p class="sub">Consultaste <b>{{ total }}</b> números únicos (costo: <b>${{ "%.4f"|format(costo) }}</b>).</p>

    {% if precision %}
    <div class="card" style="margin-bottom:20px;">
      <h2 style="font-size:15px; margin:0 0 6px;">🎯 Precisión real vs. tu ganancia</h2>
      <p class="sub" style="margin:0 0 14px; font-size:13px;">
        Medido con la verdad en la mano: qué % acertarías consultando <b>1 de cada N</b> y asumiendo el resto.
        Ganancia calculada a <b>S/ {{ "%.4f"|format(precio) }}</b> por número (S/ {{ "%.0f"|format(precio * 1000000) }} el millón).</p>
      <div class="table-container">
      <table>
        <tr><th>1 de cada</th><th>Precisión</th><th>Costo /millón</th><th>Tu ganancia /millón</th><th>Margen</th></tr>
        {% for f in precision %}
        <tr{% if f.actual %} style="background:var(--accent-red-muted);"{% endif %}>
          <td><b>{{ f.tam }}</b>{% if f.actual %} <span class="badge badge-warning">actual</span>{% endif %}</td>
          <td><b style="color:{{ 'var(--success)' if f.precision >= 90 else ('var(--warning)' if f.precision >= 75 else 'var(--error)') }}">{{ "%.1f"|format(f.precision) }}%</b></td>
          <td>S/ {{ "%.0f"|format(f.costo) }}</td>
          <td><b>S/ {{ "%.0f"|format(f.ganancia) }}</b></td>
          <td>{{ "%.0f"|format(f.margen) }}%</td>
        </tr>
        {% endfor %}
      </table>
      </div>
      <p class="sub" style="margin:12px 0 0; font-size:12px;">
        💡 Elige la fila que equilibre precisión y ganancia para ese cliente, y pon ese número en su campo
        <b>"Sonar 1 de"</b> en <a href="/admin">Admin</a>. Lo que baja la precisión suele ser la <b>portabilidad</b>
        (números que se cambiaron de operador), no el tamaño de la zona.</p>
    </div>
    {% endif %}

    <p class="sub">Resultado <b>de cada semilla por separado</b>:</p>

    {% for r in resultados %}
    <div class="card" style="margin-bottom:16px;">
      <div style="display:flex; justify-content:space-between; align-items:baseline; margin-bottom:10px;">
        <div style="font-family:var(--font-mono); font-weight:700; color:var(--text-primary);">Semilla {{ r.semilla }}</div>
        <div style="font-size:12px; color:var(--text-secondary);">{{ r.n }} números · domina <b style="color:var(--accent-red)">{{ r.top_op }}</b> ({{ "%.0f"|format(r.top_pct) }}%)</div>
      </div>
      <table>
        <tr><th>Operador</th><th>Cantidad</th><th>%</th></tr>
        {% for op, cant, pct in r.filas %}
        <tr>
          <td>{{ op }}</td>
          <td>{{ cant }}</td>
          <td><b style="color:var(--accent-red)">{{ "%.1f"|format(pct) }}%</b></td>
        </tr>
        {% endfor %}
      </table>
      <form method="post" action="/herramientas/semillas" style="margin-top:12px;">
        <input type="hidden" name="numero" value="{{ r.semilla }}">
        <input type="hidden" name="operador" value="{{ r.top_op }}">
        <input type="hidden" name="rendimiento" value="{{ "%.0f"|format(r.top_pct) }}">
        <button type="submit" class="btn btn-secondary">🌱 Guardar como semilla de {{ r.top_op }} ({{ "%.0f"|format(r.top_pct) }}%)</button>
      </form>
    </div>
    {% endfor %}

    <p class="sub" style="margin-top:8px;">💡 Usa como semilla del operador la que más lo domine. Si "domina" un operador al <b>70%+</b>, es una buena semilla para venderlo. <a href="/herramientas/medidor">Medir otras semillas →</a></p>

  {% elif paso == "confirmar" %}
    <h1>Confirmar medición</h1>
    <div class="aviso-costo">Se van a consultar <b>{{ total }}</b> números únicos en Steve. Costo estimado: <b>${{ "%.4f"|format(costo) }}</b> (se descuenta de tus créditos de Steve).</div>
    <form method="post" action="/herramientas/medidor">
      <input type="hidden" name="semillas" value="{{ semillas }}">
      <input type="hidden" name="n" value="{{ n }}">
      <input type="hidden" name="precio" value="{{ precio }}">
      <input type="hidden" name="accion" value="confirmar">
      <button type="submit" class="btn btn-primary" style="width:100%; padding:12px;">Sí, consultar (${{ "%.4f"|format(costo) }})</button>
    </form>
    <p class="sub" style="margin-top:12px;"><a href="/herramientas/medidor">← Cancelar</a></p>

  {% else %}
    <h1>Medidor de rendimiento</h1>
    <p class="sub">Pega números <b>semilla</b> (uno por línea) y cuántos correlativos probar de cada uno. La plataforma los genera, los consulta en Steve y te dice <b>qué % sale de cada operador</b> — para saber cuánto te cuesta antes de vender.</p>
    <form method="post" action="/herramientas/medidor">
      <label>Números semilla (móviles ES, 9 dígitos, 6 o 7)</label>
      <textarea name="semillas" rows="4" placeholder="612345678&#10;698765432" required></textarea>
      <label>Cuántos correlativos probar por semilla</label>
      <input type="number" name="n" value="100" min="10" max="300">
      <label>Precio de venta por número (para calcular tu ganancia)</label>
      <input type="number" name="precio" step="0.0001" value="0.0007">
      <input type="hidden" name="accion" value="estimar">
      <button type="submit" class="btn btn-primary" style="width:100%; padding:12px;">Calcular costo →</button>
    </form>
  {% endif %}
  <div class="pie">Powered by <b>Vencore Solutions</b></div>
</div>
</body></html>
"""

@app.route("/herramientas/medidor")
def medidor():
    if "user_id" not in session or not _es_admin():
        return redirect("/")
    return render_template_string(PAGINA_MEDIDOR, paso="form")

TAMS_A_PROBAR = [4, 5, 6, 8, 10, 12, 16, 20, 24]

def _simular_precision(numeros, mapa, tam):
    """Con la VERDAD en la mano (mapa = operador real de cada numero), simula que
    hubiera pasado consultando solo 1 numero por cada zona de 'tam' y asumiendo el resto.
    Devuelve (aciertos, total, consultas)."""
    zonas = {}
    for x in sorted(numeros, key=int):        # el 1o de cada zona es el que se consultaria
        z = int(x) // tam
        if z not in zonas:
            zonas[z] = simplificar_operador(mapa.get(x, "DESCONOCIDO"))
    aciertos = 0
    for x in numeros:
        real = simplificar_operador(mapa.get(x, "DESCONOCIDO"))
        if zonas.get(int(x) // tam) == real:
            aciertos += 1
    return aciertos, len(numeros), len(zonas)

def _tabla_precision(numeros, mapa, precio_venta):
    """Para cada tamano de zona: precision real medida, costo por millon y ganancia."""
    filas = []
    for tam in TAMS_A_PROBAR:
        aciertos, total, consultas = _simular_precision(numeros, mapa, tam)
        if not total:
            continue
        precision = 100.0 * aciertos / total
        consultas_por_num = consultas / total          # cuanto consultarias por cada numero
        costo_millon = consultas_por_num * 1_000_000 * COSTO_STEVE_NUM
        ingreso_millon = 1_000_000 * precio_venta
        ganancia = ingreso_millon - costo_millon
        margen = (ganancia / ingreso_millon * 100) if ingreso_millon else 0
        filas.append({"tam": tam, "precision": precision, "costo": costo_millon,
                      "ganancia": ganancia, "margen": margen,
                      "actual": tam == ZONA_TAM})
    return filas

@app.route("/herramientas/medidor", methods=["POST"])
def medidor_post():
    if "user_id" not in session or not _es_admin():
        return redirect("/")
    bases = leer_bases(request.form.get("semillas", ""))
    if not bases:
        flash("No se encontraron semillas válidas (9 dígitos, empiezan en 6 o 7).")
        return redirect("/herramientas/medidor")
    try:
        n = int(request.form.get("n") or 100)
    except ValueError:
        n = 100
    n = max(10, min(n, 300))
    try:
        precio_venta = float(request.form.get("precio") or 0.0007)
    except ValueError:
        precio_venta = 0.0007

    seed_map, unicos = generar_por_semilla(bases, n)
    if len(unicos) > MEDIDOR_MAX_TOTAL:
        flash(f"Serían {len(unicos)} números — el máximo por medición es {MEDIDOR_MAX_TOTAL}. Usa menos semillas o menos correlativos.")
        return redirect("/herramientas/medidor")
    total = len(unicos)
    costo = round(total * 0.0006, 4)

    if request.form.get("accion") != "confirmar":
        return render_template_string(PAGINA_MEDIDOR, paso="confirmar", total=total, costo=costo,
                                       semillas=request.form.get("semillas", ""), n=n,
                                       precio=precio_venta)

    # Confirmado: consultar Steve de verdad
    try:
        mapa = consultar_steve_paralelo(unicos)
    except Exception as e:
        flash("Error consultando Steve: " + str(e))
        return redirect("/herramientas/medidor")
    descontar_creditos_steve(total)

    from collections import Counter
    # Resultado SEPARADO por cada semilla que puso el admin
    resultados = []
    for semilla, lista in seed_map.items():
        if not lista:
            continue
        c = Counter(simplificar_operador(mapa.get(x, "DESCONOCIDO")) for x in lista)
        filas = [(op, cant, 100.0 * cant / len(lista)) for op, cant in c.most_common()]
        top_op, top_pct = filas[0][0], filas[0][2]
        resultados.append({"semilla": semilla, "n": len(lista), "filas": filas,
                           "top_op": top_op, "top_pct": top_pct})
    # tabla de precision REAL medida por tamano de zona + cuanto ganas con cada una
    precision_filas = _tabla_precision(unicos, mapa, precio_venta)
    return render_template_string(PAGINA_MEDIDOR, paso="resultado", total=total, costo=costo,
                                   resultados=resultados, precision=precision_filas,
                                   precio=precio_venta, zona_actual=ZONA_TAM)


# ---------- BIBLIOTECA DE SEMILLAS (solo admin) ----------

PAGINA_SEMILLAS = """
<!doctype html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MARCAYA — Biblioteca de semillas</title>
<link rel="icon" type="image/png" href="/static/logo.png">
<link rel="stylesheet" href="/static/design-system.css">
<style>
  body{ margin:0; }
  .barra{ background:var(--bg-panel); border-bottom:1px solid var(--border-subtle); padding:14px 28px;
          display:flex; justify-content:space-between; align-items:center; }
  .barra .marca{ display:flex; align-items:center; gap:12px; }
  .barra .marca img{ height:38px; width:38px; border-radius:9px; }
  .barra .marca b{ color:var(--text-primary); font-size:16px; }
  .barra a{ color:var(--text-secondary); font-size:13px; text-decoration:none; font-weight:700; margin-left:18px; }
  .barra a:hover{ color:var(--text-primary); }
  .pagina{ max-width:820px; margin:36px auto; padding:0 20px; }
  h1{ font-size:20px; color:var(--text-primary); margin:0 0 6px; }
  h2{ font-size:15px; color:var(--text-primary); margin:0 0 12px; }
  p.sub{ color:var(--text-secondary); font-size:14px; margin:0 0 20px; line-height:1.5; }
  .alerta{ background:var(--accent-red-muted); border:1px solid var(--accent-red); color:var(--accent-red);
           padding:12px 14px; border-radius:var(--radius-md); font-size:14px; margin-bottom:18px; }
  .fila-form{ display:flex; gap:10px; flex-wrap:wrap; align-items:end; }
  .fila-form .campo{ display:flex; flex-direction:column; gap:4px; }
  .fila-form label{ font-size:11px; color:var(--text-secondary); text-transform:uppercase; letter-spacing:.05em; }
  .fila-form input{ padding:9px 11px; }
  .pie{ text-align:center; color:var(--text-tertiary); font-size:12px; margin-top:28px; }
  .badge-rend{ font-weight:700; color:var(--accent-red); }
</style></head><body>
<div class="barra">
  <div class="marca"><img src="/static/logo.png" alt="Marcaya"><b>Biblioteca de semillas</b></div>
  <div><a href="/herramientas/medidor">📊 Medidor</a><a href="/admin">Admin</a><a href="/salir">Salir</a></div>
</div>
<div class="pagina">
  {% with mensajes = get_flashed_messages() %}
    {% if mensajes %}<div class="alerta">{{ mensajes[0] }}</div>{% endif %}
  {% endwith %}

  <div class="card" style="margin-bottom:26px;">
    <h2>Agregar semilla</h2>
    <p class="sub" style="margin-bottom:14px;">Guarda un número semilla con el operador que domina y su rendimiento (mídelo antes en el <a href="/herramientas/medidor">Medidor</a>).</p>
    <form method="post" action="/herramientas/semillas" class="fila-form">
      <div class="campo"><label>Número semilla</label><input name="numero" placeholder="627729054" required></div>
      <div class="campo"><label>Operador</label><input name="operador" placeholder="Movistar" required></div>
      <div class="campo"><label>Rendimiento %</label><input type="number" step="0.1" name="rendimiento" placeholder="68"></div>
      <div class="campo"><label>Nota (opcional)</label><input name="nota" placeholder="zona Murcia"></div>
      <button type="submit" class="btn btn-primary">Guardar</button>
    </form>
  </div>

  <h2>Semillas guardadas ({{ semillas|length }})</h2>
  <p class="sub" style="margin:-6px 0 14px;">🤖 La biblioteca <b>crece sola</b>: cada base que pasa por la plataforma (Generador Inteligente, categorizar o clasificador) descubre y corrige semillas automáticamente. Las que dicen <b>“auto”</b> en la nota nacieron así.</p>
  {% if semillas %}
  <div class="table-container">
  <table>
    <tr><th>Número</th><th>Operador</th><th>Rendimiento</th><th>Nota</th><th></th></tr>
    {% for s in semillas %}
    <tr>
      <td style="font-family:var(--font-mono)">{{ s.numero }}</td>
      <td>{{ s.operador }}</td>
      <td><span class="badge-rend">{{ "%.0f"|format(s.rendimiento|float) }}%</span></td>
      <td style="color:var(--text-tertiary)">{{ s.nota or "-" }}</td>
      <td>
        <form method="post" action="/herramientas/semillas/{{ s.id }}/eliminar" onsubmit="return confirm('¿Eliminar esta semilla?');">
          <button type="submit" class="btn btn-ghost" style="color:var(--error);">Eliminar</button>
        </form>
      </td>
    </tr>
    {% endfor %}
  </table>
  </div>
  {% else %}
    <p class="sub">Todavía no tienes semillas guardadas. Mídelas en el Medidor y guárdalas aquí.</p>
  {% endif %}
  <div class="pie">Powered by <b>Vencore Solutions</b></div>
</div>
</body></html>
"""

@app.route("/herramientas/semillas")
def semillas():
    if "user_id" not in session or not _es_admin():
        return redirect("/")
    return render_template_string(PAGINA_SEMILLAS, semillas=listar_semillas())

@app.route("/herramientas/semillas", methods=["POST"])
def semillas_agregar():
    if "user_id" not in session or not _es_admin():
        return redirect("/")
    numero = _tel_norm(request.form.get("numero", ""))
    operador = request.form.get("operador", "").strip()
    try:
        rendimiento = float(request.form.get("rendimiento") or 0)
    except ValueError:
        rendimiento = 0
    if not es_movil_valido(numero) or not operador:
        flash("Necesitas un número móvil válido y un operador.")
        return redirect("/herramientas/semillas")
    try:
        agregar_semilla(numero, operador, rendimiento, request.form.get("nota", "").strip())
        flash("Semilla guardada.")
    except Exception as e:
        flash(f"No se pudo guardar: {e}")
    return redirect("/herramientas/semillas")

@app.route("/herramientas/semillas/<semilla_id>/eliminar", methods=["POST"])
def semillas_eliminar(semilla_id):
    if "user_id" not in session or not _es_admin():
        return redirect("/")
    try:
        eliminar_semilla(semilla_id)
        flash("Semilla eliminada.")
    except Exception as e:
        flash(f"No se pudo eliminar: {e}")
    return redirect("/herramientas/semillas")

@app.route("/recargar")
def recargar():
    if "user_id" not in session:
        return redirect("/")
    perfil = obtener_perfil(session["user_id"])
    if perfil and perfil.get("es_demo"):
        flash("Las cuentas demo no pueden recargar saldo. Escríbenos para abrir una cuenta completa.")
        return redirect("/")
    return render_template_string(
        PAGINA, autorizado=True, vista="recargar", es_admin=_es_admin(),
        saldo=float(perfil["saldo"]), precio=float(perfil["precio_por_numero"]),
        min_recarga=MIN_RECARGA, mp_activo=bool(MP_ACCESS_TOKEN),
        recargas=listar_recargas(session["user_id"]),
    )

@app.route("/recargar", methods=["POST"])
def recargar_post():
    if "user_id" not in session:
        return redirect("/")
    perfil_demo = obtener_perfil(session["user_id"])
    if perfil_demo and perfil_demo.get("es_demo"):
        flash("Las cuentas demo no pueden recargar saldo.")
        return redirect("/")
    if not MP_ACCESS_TOKEN:
        flash("Los pagos todavía no están activos. Inténtalo más tarde.")
        return redirect("/recargar")
    try:
        monto = round(float(request.form.get("monto") or 0), 2)
    except ValueError:
        monto = 0
    if monto < MIN_RECARGA:
        flash(f"El monto mínimo de recarga es S/ {MIN_RECARGA:.0f}.")
        return redirect("/recargar")
    try:
        url = mp_crear_preferencia(session["user_id"], monto)
        return redirect(url)
    except Exception:
        flash("No se pudo iniciar el pago. Inténtalo de nuevo en un momento.")
        return redirect("/recargar")

@app.route("/recarga/resultado")
def recarga_resultado():
    if "user_id" not in session:
        return redirect("/")
    estado = request.args.get("status") or request.args.get("collection_status") or "desconocido"
    return render_template_string(
        PAGINA, autorizado=True, vista="recarga_resultado", es_admin=_es_admin(),
        estado_pago=estado, saldo=obtener_saldo(session["user_id"]),
    )

@app.route("/webhook/mercadopago", methods=["POST"])
def webhook_mercadopago():
    """Mercado Pago avisa aqui cuando hay un pago. Confirmamos contra su API y acreditamos."""
    payment_id = request.args.get("data.id") or request.args.get("id")
    topic = request.args.get("type") or request.args.get("topic")
    if not payment_id:
        body = request.get_json(silent=True) or {}
        payment_id = (body.get("data") or {}).get("id") or body.get("id")
        topic = body.get("type") or topic
    # Solo nos interesan notificaciones de pago.
    if topic and topic not in ("payment",):
        return "ignorado", 200
    if not payment_id:
        return "sin id", 200

    pago = mp_consultar_pago(payment_id)
    if not pago or pago.get("status") != "approved":
        return "no aprobado", 200
    if recarga_ya_acreditada(payment_id):
        return "ya acreditada", 200

    referencia = pago.get("external_reference") or ""
    user_id = referencia.split("|")[0] if referencia else None
    monto = float(pago.get("transaction_amount") or 0)
    if not user_id or monto <= 0:
        return "datos invalidos", 200

    fijar_saldo(user_id, round(obtener_saldo(user_id) + monto, 2))
    registrar_recarga(user_id, payment_id, monto, "aprobado")
    return "ok", 200


# ---------- PAGINAS LEGALES ----------
# Redactadas para Vencore Solutions (persona natural, Perú).
# NO son asesoria legal: son un punto de partida; conviene que un abogado de
# proteccion de datos las revise antes de operar en serio.

_LEGAL_AVISO = """
<p class="fecha">Última actualización: 3 de julio de 2026</p>
<h3>1. Titular</h3>
<p>Este sitio y la plataforma <b>Marcaya</b> son operados por <b>Vencore Solutions</b>, titular persona natural domiciliado en la República del Perú.</p>
<p>Correo de contacto: <a href="mailto:vsolutions.pe@gmail.com">vsolutions.pe@gmail.com</a></p>
<h3>2. Objeto</h3>
<p>Vencore Solutions ofrece, a través de Marcaya, herramientas informáticas para la clasificación, verificación y generación de números telefónicos por operador, dirigidas a empresas (call centers y similares).</p>
<h3>3. Propiedad intelectual</h3>
<p>La marca Marcaya, el software y los contenidos de la plataforma pertenecen a Vencore Solutions. Queda prohibida su reproducción o uso no autorizado.</p>
<h3>4. Ley aplicable</h3>
<p>Estas condiciones se rigen por las leyes de la República del Perú. Para cualquier controversia, las partes se someten a los jueces y tribunales del Perú.</p>
"""

_LEGAL_PRIVACIDAD = """
<p class="fecha">Última actualización: 3 de julio de 2026 · Ley N.° 29733 (Perú)</p>
<h3>1. Responsable</h3>
<p>Vencore Solutions, Perú. Contacto: <a href="mailto:vsolutions.pe@gmail.com">vsolutions.pe@gmail.com</a>. Esta política se rige por la Ley N.° 29733 de Protección de Datos Personales del Perú y su reglamento.</p>
<h3>2. Qué datos tratamos</h3>
<p>De los usuarios que crean una cuenta en Marcaya tratamos: correo electrónico, datos de acceso, saldo e historial de operaciones y pagos. No solicitamos datos sensibles.</p>
<h3>3. Finalidad</h3>
<p>Usamos estos datos para permitir el acceso a la plataforma, gestionar el saldo y los pagos, prestar el servicio y dar soporte. <b>No vendemos los datos de nuestros usuarios a terceros.</b></p>
<h3>4. Base y consentimiento</h3>
<p>El tratamiento se basa en la relación contractual y en el consentimiento que el usuario otorga al registrarse y aceptar estos términos.</p>
<h3>5. Encargados / terceros</h3>
<p>Para operar usamos proveedores tecnológicos que actúan como encargados del tratamiento (alojamiento, base de datos y pagos). Cada uno trata los datos únicamente para prestar su servicio y bajo nuestras instrucciones.</p>
<h3>6. Conservación</h3>
<p>Conservamos los datos mientras la cuenta esté activa y durante los plazos legales aplicables; luego se eliminan o anonimizan.</p>
<h3>7. Tus derechos</h3>
<p>Puedes ejercer tus derechos de acceso, rectificación, cancelación y oposición escribiendo a <a href="mailto:vsolutions.pe@gmail.com">vsolutions.pe@gmail.com</a>. También puedes reclamar ante la Autoridad Nacional de Protección de Datos Personales del Perú.</p>
<h3>8. Números telefónicos procesados</h3>
<p>Los números que el usuario sube o solicita procesar se tratan por cuenta y bajo instrucción del propio usuario, quien es responsable de contar con base legal para su uso. Marcaya actúa únicamente como herramienta de procesamiento.</p>
<h3>9. Seguridad</h3>
<p>Aplicamos medidas técnicas razonables (conexiones cifradas, control de acceso) para proteger la información.</p>
"""

_LEGAL_TERMINOS = """
<p class="fecha">Última actualización: 3 de julio de 2026</p>
<h3>1. Aceptación</h3>
<p>Al usar Marcaya, plataforma operada por Vencore Solutions (Perú), aceptas estos Términos y Condiciones. Si no estás de acuerdo, no uses la plataforma.</p>
<h3>2. El servicio</h3>
<p>Marcaya ofrece herramientas informáticas para clasificar, verificar y generar números telefónicos por operador. Marcaya es un proveedor de herramientas técnicas; <b>no realiza llamadas ni campañas</b> y no participa en el uso que el cliente dé a los resultados.</p>
<h3>3. Cuenta y saldo</h3>
<p>El cliente es responsable de la seguridad de su cuenta. El uso de las herramientas descuenta saldo según el precio acordado, que se recarga por los medios habilitados.</p>
<h3>4. Pagos</h3>
<p>Las recargas se procesan por Mercado Pago u otros medios. Los montos consumidos por servicios ya prestados no son reembolsables, salvo error comprobado imputable a Marcaya.</p>
<h3>5. Naturaleza del resultado</h3>
<p>Las herramientas entregan resultados según la información disponible; no se garantiza un rendimiento exacto por operador ni una cantidad mínima. En el Generador Inteligente, solo se cobra por los números efectivamente entregados.</p>
<h3>6. Responsabilidad del cliente sobre el uso de los datos</h3>
<p><b>El cliente es el único y exclusivo responsable del uso que dé a los números y datos obtenidos a través de Marcaya.</b> En particular, el cliente se obliga a:</p>
<ul>
<li>Contar con base legal y, cuando corresponda, el consentimiento de los titulares antes de contactarlos.</li>
<li>Cumplir la normativa aplicable de protección de datos y comunicaciones comerciales, incluyendo la Ley N.° 29733 del Perú y, cuando los números correspondan a titulares en España o la Unión Europea, el Reglamento General de Protección de Datos (RGPD) y la normativa española.</li>
<li>Consultar y respetar los sistemas de exclusión publicitaria aplicables (por ejemplo, la Lista Robinson en España).</li>
<li>Responder frente a cualquier reclamo, sanción o demanda derivada de sus campañas o del uso de los datos.</li>
</ul>
<p>Marcaya no verifica ni garantiza la licitud del uso que el cliente haga de los datos, y queda indemne frente a cualquier responsabilidad derivada de dicho uso.</p>
<h3>7. Limitación de responsabilidad</h3>
<p>El servicio se presta "tal cual". En la medida permitida por la ley, Vencore Solutions no será responsable por daños indirectos, lucro cesante ni por el uso que el cliente haga de los resultados. La responsabilidad total de Marcaya se limita al monto pagado por el cliente en los últimos 30 días.</p>
<h3>8. Uso aceptable</h3>
<p>El cliente no usará la plataforma para fines ilícitos, fraudulentos o que vulneren derechos de terceros. Marcaya puede suspender cuentas que incumplan estos términos.</p>
<h3>9. Cambios</h3>
<p>Marcaya puede actualizar estos términos; los cambios se publican en esta página.</p>
<h3>10. Ley y jurisdicción</h3>
<p>Estos términos se rigen por las leyes del Perú. Cualquier controversia se somete a los tribunales del Perú.</p>
<p style="margin-top:16px;"><a href="/legal/privacidad">Ver Política de Privacidad</a></p>
"""

LEGAL_DOCS = {
    "aviso":      ("Aviso Legal", _LEGAL_AVISO),
    "privacidad": ("Política de Privacidad", _LEGAL_PRIVACIDAD),
    "terminos":   ("Términos y Condiciones", _LEGAL_TERMINOS),
}

PAGINA_LEGAL = """
<!doctype html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MARCAYA — {{ titulo }}</title>
<link rel="icon" type="image/png" href="/static/logo.png">
<link rel="stylesheet" href="/static/design-system.css">
<style>
  html{ color-scheme:dark; } body{ margin:0; }
  .barra{ background:var(--bg-panel); border-bottom:1px solid var(--border-subtle); padding:14px 28px;
          display:flex; justify-content:space-between; align-items:center; }
  .barra .marca{ display:flex; align-items:center; gap:10px; }
  .barra .marca img{ height:36px; width:36px; border-radius:9px; }
  .barra .marca b{ color:var(--text-primary); font-size:16px; letter-spacing:1.5px; }
  .barra a{ color:var(--text-secondary); font-size:13px; text-decoration:none; font-weight:700; }
  .barra a:hover{ color:var(--text-primary); }
  .doc{ max-width:760px; margin:36px auto; padding:0 22px; line-height:1.65; font-size:14px; color:var(--text-secondary); }
  .doc h1{ color:var(--text-primary); font-size:22px; margin:0 0 4px; }
  .doc h3{ color:var(--text-primary); font-size:15px; margin:26px 0 6px; }
  .doc p, .doc li{ color:var(--text-secondary); }
  .doc a{ color:var(--accent-red); }
  .doc .fecha{ color:var(--text-tertiary); font-size:12px; margin-bottom:8px; }
  .doc ul{ padding-left:20px; }
  .pie{ text-align:center; color:var(--text-tertiary); font-size:12px; margin:32px 0 40px; }
  .pie b{ color:var(--text-secondary); }
</style></head><body>
<div class="barra">
  <div class="marca"><img src="/static/logo.png" alt="Marcaya"><b>MARCAYA</b></div>
  <a href="/">← Volver a la plataforma</a>
</div>
<div class="doc">
  <h1>{{ titulo }}</h1>
  {{ cuerpo|safe }}
  <div class="pie">Powered by <b>Vencore Solutions</b></div>
</div>
</body></html>
"""

@app.route("/legal/<doc>")
def legal(doc):
    if doc not in LEGAL_DOCS:
        return redirect("/")
    titulo, cuerpo = LEGAL_DOCS[doc]
    return render_template_string(PAGINA_LEGAL, titulo=titulo, cuerpo=cuerpo)


@app.route("/salir")
def salir():
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
