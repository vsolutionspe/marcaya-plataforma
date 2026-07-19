"""
CARGADOR DE INVENTARIO — Marcaya
=================================
Lee TODOS los archivos .xlsx y .csv de la carpeta 'inventario/', extrae
numero + operador, y los sube a la tabla 'inventario' de Supabase.

- NO gasta creditos del proveedor (los numeros ya estan clasificados).
- Salta archivos danados y te avisa cuales.
- Ignora duplicados (puedes correrlo varias veces sin problema).

COMO USARLO:
1. Pon tus archivos en la carpeta 'inventario/'.
2. Crea un archivo '.env' en esta carpeta con estas 2 lineas (tus datos reales):
       SUPABASE_URL=https://xxxxx.supabase.co
       SUPABASE_SERVICE_KEY=eyJ...tu-clave-secreta...
   (Se sacan de Supabase -> Settings -> API. La service key es la 'service_role'.)
3. Corre:  python cargar_inventario.py
"""

import os, csv, glob, sys, json, io, unicodedata
import requests

CARPETA = "inventario"
LOTE = 1000          # cuantas filas subir por request
MAX_TOTAL = 1_000_000  # freno: primera carga segura (se puede subir luego)

# ---------- credenciales (de .env o del entorno) ----------
def cargar_env():
    datos = {}
    if os.path.exists(".env"):
        for linea in open(".env", encoding="utf-8"):
            linea = linea.strip()
            if linea and not linea.startswith("#") and "=" in linea:
                k, v = linea.split("=", 1)
                datos[k.strip()] = v.strip().strip('"').strip("'")
    url = datos.get("SUPABASE_URL") or os.environ.get("SUPABASE_URL")
    key = datos.get("SUPABASE_SERVICE_KEY") or os.environ.get("SUPABASE_SERVICE_KEY")
    return url, key

SUPABASE_URL, SUPABASE_KEY = cargar_env()
if not SUPABASE_URL or not SUPABASE_KEY:
    print("ERROR: falta SUPABASE_URL o SUPABASE_SERVICE_KEY.")
    print("Crea un archivo .env con esas 2 lineas (ver instrucciones arriba en el archivo).")
    sys.exit(1)

# ---------- helpers de texto ----------
def _sin_acentos(s):
    return "".join(c for c in unicodedata.normalize("NFKD", str(s)) if not unicodedata.combining(c))

def _leer_texto(ruta):
    """Lee un archivo probando codificaciones (Windows/Espana suele ser cp1252)."""
    with open(ruta, "rb") as f:
        raw = f.read()
    for enc in ("utf-8", "cp1252", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1", errors="ignore")

# ---------- normalizar operador (igual que la plataforma) ----------
def simplificar_operador(op):
    o = _sin_acentos(op).upper()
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

def es_movil_valido(s):
    return len(s) == 9 and s.isdigit() and s[0] in "67"

# ---------- localizar columnas numero/operador ----------
def indices_columnas(cabecera):
    """Devuelve (idx_numero, idx_operador) buscando por nombre (por coincidencia
    parcial, para agarrar 'TELEFONO' u 'OPERADOR_ACTUAL'); si no, por posicion."""
    inum = iop = None
    for i, c in enumerate(cabecera):
        cl = str(c).strip().lower()
        if inum is None and ("telefono" in cl or "numero" in cl or "movil" in cl or "msisdn" in cl):
            inum = i
        if iop is None and ("operador" in cl or "operator" in cl):
            iop = i
    return inum, iop

# ---------- leer un archivo (.xlsx o .csv) ----------
def leer_archivo(ruta):
    """Devuelve lista de (numero, operador). Lanza excepcion si el archivo esta danado."""
    filas = []
    if ruta.lower().endswith(".xlsx"):
        import openpyxl
        wb = openpyxl.load_workbook(ruta, read_only=True, data_only=True)
        ws = wb[wb.sheetnames[0]]
        it = ws.iter_rows(values_only=True)
        cabecera = next(it, None) or ()
        inum, iop = indices_columnas(cabecera)
        if inum is None: inum = 1   # col B por defecto (segun tu formato)
        if iop is None:  iop = 2    # col C por defecto
        for row in it:
            if row is None or len(row) <= max(inum, iop):
                continue
            filas.append((row[inum], row[iop]))
        wb.close()
    else:  # csv / txt
        texto = _leer_texto(ruta)
        muestra = texto[:4096]
        delim = ";" if muestra.count(";") >= muestra.count(",") else ","
        lector = csv.reader(io.StringIO(texto), delimiter=delim)
        cabecera = next(lector, [])
        inum, iop = indices_columnas(cabecera)
        if inum is None: inum = 1 if len(cabecera) > 2 else 0
        if iop is None:  iop = 2 if len(cabecera) > 2 else 1
        for row in lector:
            if len(row) <= max(inum, iop):
                continue
            filas.append((row[inum], row[iop]))
    return filas

# ---------- subir a Supabase en lotes ----------
def subir(lote):
    if not lote:
        return
    r = requests.post(
        f"{SUPABASE_URL}/rest/v1/inventario?on_conflict=numero",
        headers={
            "apikey": SUPABASE_KEY,
            "Authorization": f"Bearer {SUPABASE_KEY}",
            "Content-Type": "application/json",
            "Prefer": "resolution=ignore-duplicates,return=minimal",
        },
        data=json.dumps(lote), timeout=60,
    )
    if r.status_code >= 300:
        raise RuntimeError(f"Supabase respondio {r.status_code}: {r.text[:200]}")

# ---------- proceso principal ----------
def main():
    archivos = (glob.glob(os.path.join(CARPETA, "*.xlsx")) +
                glob.glob(os.path.join(CARPETA, "*.csv")) +
                glob.glob(os.path.join(CARPETA, "*.txt")))
    archivos.sort(key=lambda p: os.path.getmtime(p), reverse=True)  # mas frescos primero
    if not archivos:
        print(f"No hay archivos en la carpeta '{CARPETA}/'. Pon ahi tus .xlsx/.csv.")
        return

    print(f"Encontrados {len(archivos)} archivos. Cargando...\n")
    por_operador = {}
    total = 0
    danados = []
    buffer = []
    vistos = set()

    tope = False
    for ruta in archivos:
        if tope:
            break
        nombre = os.path.basename(ruta)
        try:
            filas = leer_archivo(ruta)
        except Exception as e:
            danados.append(f"{nombre}  ({e})")
            print(f"  x {nombre}: DANADO, saltado")
            continue

        n_ok = 0
        for num, op in filas:
            s = str(num).strip().split(".")[0]  # por si viene como 6.9e8
            if not es_movil_valido(s):
                continue
            if s in vistos:
                continue
            vistos.add(s)
            operador = simplificar_operador(op)
            buffer.append({"numero": s, "operador": operador})
            por_operador[operador] = por_operador.get(operador, 0) + 1
            n_ok += 1
            if len(buffer) >= LOTE:
                subir(buffer); total += len(buffer); buffer = []
            if total + len(buffer) >= MAX_TOTAL:
                tope = True
                break
        print(f"  ok {nombre}: {n_ok:,} numeros")

    if buffer:
        subir(buffer); total += len(buffer)
    if tope:
        print(f"\n[!] Se alcanzo el freno de {MAX_TOTAL:,} numeros (limite del plan gratis de Supabase).")
        print("    El resto NO se cargo. Carga menos, o sube de plan si necesitas mas.")

    print(f"\n===== LISTO =====")
    print(f"Total numeros cargados: {total:,}")
    print("Por operador:")
    for op, n in sorted(por_operador.items(), key=lambda x: -x[1]):
        print(f"   {op}: {n:,}")
    if danados:
        print(f"\nArchivos danados (saltados): {len(danados)}")
        for d in danados:
            print(f"   - {d}")

if __name__ == "__main__":
    main()
