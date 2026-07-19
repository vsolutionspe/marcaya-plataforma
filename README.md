# Marcaya — Plataforma SaaS de procesamiento de datos telefónicos

Plataforma web multi-cliente construida y **desplegada en producción**, con clientes reales y cobros reales. Procesa bases de números telefónicos, las clasifica por operador consultando una API externa, y entrega los resultados listos para usar — todo con control de saldo prepago, cola de trabajos y panel de administración.

> **Estado:** proyecto cerrado por decisión de negocio (ver [Resultado y aprendizajes](#resultado-y-aprendizajes)). El código y la arquitectura quedan como referencia de trabajo.

---

## El problema que resolvía

Los call centers que hacen campañas telefónicas necesitan saber a qué operador pertenece cada número **antes** de marcarlo, para segmentar sus campañas. Hacerlo a mano es inviable con volúmenes de cientos de miles de registros.

La plataforma automatiza todo el flujo: el cliente sube su base → se procesa en segundo plano → descarga un ZIP organizado por operador, listo para cargar en su marcador.

---

## Stack

| Capa | Tecnología |
|---|---|
| Backend | **Python / Flask** |
| Base de datos y Auth | **Supabase** (PostgreSQL + Auth + Storage) |
| Pagos | **Mercado Pago** (Checkout Pro + webhooks verificados) |
| Infraestructura | **Render** (deploy continuo desde GitHub) |
| Servidor | **Gunicorn** |
| Procesamiento | `openpyxl` (Excel), `zipfile`, `ThreadPoolExecutor` |

---

## Lo que construí

**Multi-cliente y autenticación**
- Login con Supabase Auth; sesiones firmadas con cookies `Secure`, `HttpOnly` y `SameSite`.
- Perfiles por cliente con **límites individuales**: precio por unidad, máximo por archivo, trabajos simultáneos y herramientas habilitadas.
- Cuentas demo desechables con autoexpiración a las 24 h.

**Motor de procesamiento**
- **Cola de trabajos** con `ThreadPoolExecutor`: N trabajos en paralelo, el resto espera turno — el servidor nunca se satura por más carga que reciba.
- Procesamiento **en segundo plano**: el usuario sube y sigue navegando; el historial se actualiza solo.
- Consultas por lotes a la API externa, con reintentos y manejo de fallos.
- **Caché propio** de resultados: los tramos ya consultados no se vuelven a pagar, así el costo baja con el uso.
- **Reembolso automático** del saldo si un trabajo falla.

**Cobros y saldo**
- Saldo prepago descontado por unidad procesada.
- Integración con Mercado Pago: creación de preferencias, **webhook verificado contra la API** (nunca se confía en el frontend) e **idempotencia** para no acreditar dos veces el mismo pago.
- Lectura del **saldo real del proveedor** desde su respuesta de API, para monitoreo de costos en tiempo real.

**Panel de administración**
- Alta de clientes, ajuste de saldo, límites y precios por cliente.
- Vista de actividad: quién está activo y cuántos trabajos tiene en curso, en cola o terminados.
- Cambio de contraseña de clientes y borrado en cascada (datos + cuenta).
- Herramienta de medición para evaluar la calidad y el costo del servicio antes de venderlo.

**Entregables**
- ZIP con carpeta raíz única y marca de tiempo (evita colisiones al descomprimir varios).
- CSV por categoría + archivo combinado.
- Almacenamiento en Supabase Storage para que los resultados persistan a los reinicios del servidor.

---

## Decisiones técnicas que vale la pena mirar

**Control de costos como parte del producto.** Cada consulta a la API externa cuesta dinero. El sistema incluye: caché para no repetir consultas, un tope de gasto por trabajo, un precio piso que garantiza margen y un contador de créditos con alertas. *El costo no era un detalle de infraestructura: era el corazón del negocio.*

**La cola como protección, no como feature.** Limitar los trabajos concurrentes significa que el pico de carga se convierte en espera, no en caída. Con 512 MB de RAM, es la diferencia entre un servicio lento y uno muerto.

**Cobrar solo por lo entregado.** En la herramienta generadora, el costo máximo se reserva al inicio y al terminar se cobra únicamente lo realmente entregado; el resto vuelve al saldo del cliente.

**Seguridad aplicada, no decorativa**
- Sin SQL: todo el acceso a datos pasa por la API de Supabase (PostgREST), con valores codificados — sin superficie de inyección.
- Cabeceras `X-Frame-Options`, `nosniff`, `HSTS` y `Referrer-Policy` en cada respuesta.
- Límite de tamaño de subida con su manejador de error.
- **Freno anti fuerza bruta** en el login (N intentos por IP → bloqueo temporal), con registro en logs.
- Secretos exclusivamente por variables de entorno (ver `.env.example`).

---

## Correr en local

```bash
pip install -r requirements.txt
cp .env.example .env      # completar con tus credenciales
python app.py             # http://localhost:5000
```

Variables necesarias: credenciales de la API de datos, `SUPABASE_URL`, claves de Supabase, `FLASK_SECRET_KEY`, credenciales de Mercado Pago y `ADMIN_EMAILS`.

---

## Resultado y aprendizajes

La plataforma **funcionó**: se desplegó, tuvo clientes reales y cobró.

**Se cerró por economía unitaria, no por fallas técnicas.** Al medir con datos reales descubrí que el método económico de clasificación tenía una precisión muy inferior a la que suponía, y que el método preciso costaba unas **3 veces más de lo que estaba cobrando**. El modelo no era rentable a ese precio, y los clientes de ese segmento no pagaban el precio real del producto preciso.

**Lo que me llevo:**
- Validar la **economía unitaria** antes de construir: la prueba que reveló todo costaba centavos y minutos.
- Medir **la métrica que decide**, no la que se le parece. Confundí "concentración" con "precisión" — dos números completamente distintos.
- Evitar negocios con un **costo variable que no controlo** vendiendo a clientes que pelean precio: es quedar aplastado en el medio.
- Cerrar a tiempo y con transparencia vale más que insistir por orgullo.

*Cerré el proyecto ordenadamente, sin deudas y comunicándolo con honestidad a cada cliente.*

---

**Autor:** proyecto desarrollado de punta a punta — producto, arquitectura, desarrollo, despliegue, cobros y atención a clientes.
