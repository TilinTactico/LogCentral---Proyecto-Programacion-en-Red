# LogCentral — diseño, protocolo y guía de uso

Sistema de centralización de bitácoras para una red local institucional. Un **agente** en cada equipo envía sus eventos por **TCP + TLS** a un **servidor central** concurrente, que los normaliza, los guarda, aplica reglas de detección y los expone mediante una **API REST sobre HTTPS**.

Solo usa la biblioteca estándar de Python 3 y OpenSSL (para generar el certificado).

## 1. Arquitectura

```
 Equipo del laboratorio                    Servidor central                         Administrador
┌──────────────────────┐   TCP + TLS    ┌───────────────────────────────┐   HTTPS   ┌─────────────┐
│ bitácora ─► agente.py │ ────────────► │ COLECTOR :6514 (1 hilo/agente) │          │ cliente.py  │
│  (tail)   normaliza   │ ◄──── ACK ─── │        │                       │          │ curl        │
└──────────────────────┘               │        ▼                       │          └──────┬──────┘
        × N equipos                    │   Almacén (Lock) ──► Detector  │                 │
                                       │   eventos.jsonl    alertas.json│ ◄───────────────┘
                                       │        ▲                       │   peticiones JSON
                                       │ API REST :8443 (1 hilo/petición)│
                                       └───────────────────────────────┘
```

| Archivo | Responsabilidad |
|---|---|
| `protocolo.py` | Framing y validación de mensajes (lo comparten agente y servidor). |
| `servidor.py` | Colector TCP/TLS concurrente y arranque de ambos servicios. |
| `almacen.py` | Estado compartido protegido con `Lock`; persistencia en disco. |
| `detector.py` | Reglas de detección (fuerza bruta, evento crítico, escalada de privilegios). |
| `api.py` | API REST sobre HTTPS con autenticación por token. |
| `agente.py` | Lectura de la bitácora, normalización y envío con reintentos. |
| `cliente.py` | Cliente de terminal de la API. |
| `generar_certificado.py`, `generar_logs.py` | Utilidades: certificado TLS y bitácoras simuladas. |
| `pruebas.py` | Pruebas automáticas de extremo a extremo. |

## 2. Protocolo agente ↔ colector

**Transporte:** TCP, puerto 6514, dentro de TLS 1.2 o superior. El agente verifica el certificado del servidor.

**Framing:** cada mensaje es `[4 bytes: longitud N, big-endian][N bytes: JSON UTF-8]`, con N ≤ 65 536. Se usa prefijo de longitud y no un delimitador porque el texto de una bitácora puede contener cualquier carácter.

| Mensaje | Dirección | Campos | Respuesta |
|---|---|---|---|
| `HOLA` | agente → colector | `agente`, `token`, `version` | `OK` o `ERROR` |
| `EVENTO` | agente → colector | `seq`, `evento{fecha, nivel, servicio, mensaje}` | `ACK` o `ERROR` |
| `LATIDO` | agente → colector | — | `ACK` con `seq` 0 |
| `ADIOS` | agente → colector | — | cierre de la conexión |
| `OK` | colector → agente | `version`, `ultimo_seq` | |
| `ACK` | colector → agente | `seq` | |
| `ERROR` | colector → agente | `codigo`, `detalle` | |

Códigos de error: `AUTENTICACION` y `PROTOCOLO` (cierran la conexión), `FORMATO` y `TIPO_DESCONOCIDO` (la conexión continúa).

`nivel` es uno de `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`.

### Ejemplo de una sesión real

La línea original en el equipo:

```
Nov 12 19:39:37 pc03 sshd[6515]: Failed password for invalid user admin from 10.0.0.207 port 4207 ssh2
```

Los mensajes que viajan (sin el prefijo de 4 bytes):

```json
→ {"tipo": "HOLA", "agente": "lab1-pc03", "token": "********", "version": 1}
← {"tipo": "OK", "version": 1, "ultimo_seq": 5}

→ {"tipo": "EVENTO", "seq": 6, "evento": {"fecha": "2026-11-12T19:39:41", "nivel": "WARNING",
     "servicio": "sshd", "mensaje": "Failed password for invalid user admin from 10.0.0.207 port 4207 ssh2"}}
← {"tipo": "ACK", "seq": 6}

→ {"tipo": "EVENTO", "seq": 7, "evento": {"nivel": "URGENTE"}}
← {"tipo": "ERROR", "codigo": "FORMATO", "seq": 7, "detalle": "falta el campo de texto \"fecha\""}

→ {"tipo": "LATIDO"}
← {"tipo": "ACK", "seq": 0}

→ {"tipo": "ADIOS"}
```

### Garantía de entrega

Entrega **al menos una vez, sin duplicados almacenados**:

1. El colector envía el `ACK` solo después de escribir el evento en disco.
2. El agente guarda su avance (posición en el archivo y último `seq`) solo después del `ACK`.
3. Si la conexión se cae entre ambos pasos, el agente reenvía con el mismo `seq`; el colector detecta `seq ≤ ultimo_seq`, no lo guarda otra vez y solo repite el `ACK`.
4. Al reconectar, `OK.ultimo_seq` le dice al agente hasta dónde confirmó el servidor.

## 3. API REST

Base: `https://<servidor>:8443`. Todas las rutas, excepto `/salud`, requieren `Authorization: Bearer <token>`.

| Método y ruta | Descripción | Códigos |
|---|---|---|
| `GET /salud` | Comprobación rápida, sin token. | 200 |
| `GET /eventos` | Eventos más recientes. Filtros combinables: `agente`, `nivel`, `servicio`, `contiene`, `limite` (1–1000). | 200, 400, 401 |
| `GET /eventos/<id>` | Un evento. | 200, 401, 404 |
| `GET /agentes` | Equipos conocidos y su estado. | 200, 401 |
| `GET /alertas` | Alertas. Filtros: `estado`, `agente`. | 200, 400, 401 |
| `GET /alertas/<id>` | Una alerta. | 200, 401, 404 |
| `PATCH /alertas/<id>` | Cambia el estado: `nueva`, `atendida` o `descartada`. | 200, 400, 401, 404 |
| `DELETE /alertas/<id>` | Elimina una alerta. | 204, 401, 404 |
| `GET /estadisticas` | Resumen general. | 200, 401 |

### Ejemplos reales

```bash
curl --cacert certificado.pem -H "Authorization: Bearer token-api-demo" "https://127.0.0.1:8443/eventos?nivel=WARNING&limite=1"
```

```json
{
  "total": 1,
  "eventos": [
    {
      "id": 10, "agente": "lab1-pc03", "seq": 10, "ip": "127.0.0.1",
      "recibido": "2026-11-12T19:39:41", "fecha": "2026-11-12T19:39:41",
      "nivel": "WARNING", "servicio": "sshd",
      "mensaje": "Failed password for invalid user admin from 10.0.0.108 port 4108 ssh2"
    }
  ]
}
```

```bash
curl --cacert certificado.pem -H "Authorization: Bearer token-api-demo" -X PATCH -d '{"estado": "atendida"}' https://127.0.0.1:8443/alertas/1
```

```json
{
  "id": 1, "regla": "fuerza_bruta", "severidad": "alta", "agente": "lab1-pc03",
  "descripcion": "5 fallos de autenticacion en menos de 60 s",
  "evento_id": 10, "creada": "2026-11-12T19:39:41", "estado": "atendida"
}
```

Sin token: `401` con `{"error": "token ausente o incorrecto"}`. Filtro inválido: `400` con `{"error": "nivel debe ser uno de DEBUG, INFO, WARNING, ERROR, CRITICAL"}`.

## 4. Algoritmo principal (pseudocódigo)

**Colector, un hilo por agente:**

```
al aceptar una conexión:
    si no hay cupo (50 agentes): cerrar
    lanzar hilo atender_agente(conexión)

atender_agente(conexión):
    saludo TLS (máx. 10 s)
    leer HOLA; si el token no coincide: responder ERROR y terminar
    marcar agente como conectado; responder OK con ultimo_seq
    repetir (máx. 90 s sin recibir nada):
        mensaje ← recibir_mensaje()
        si es EVENTO:
            si es inválido: responder ERROR FORMATO y continuar
            con el Lock tomado:
                si seq ≤ ultimo_seq: es duplicado, no guardar
                si no: escribir en eventos.jsonl y actualizar la memoria
            si se guardó: aplicar reglas del detector (pueden crear alertas)
            responder ACK
        si es LATIDO: responder ACK
        si es ADIOS o la conexión se cerró: terminar
    al terminar por cualquier motivo: marcar desconectado, cerrar, liberar cupo
```

**Agente:**

```
estado ← leer (posición, seq) del disco
repetir para siempre:
    intentar:
        conectar con TLS, verificar certificado, enviar HOLA
        repetir:
            para cada línea completa nueva desde 'posición':
                evento ← normalizar(línea)
                enviar EVENTO con seq+1 y esperar su ACK
                guardar (posición, seq) en disco
            si no hubo líneas: esperar 1 s; cada 20 s enviar LATIDO
    si falla la red: esperar 1, 2, 4 ... 30 s y volver a intentar
```

## 5. Las nueve funciones del sistema

Mismo reparto que la propuesta de solución y el reporte.

| # | Funcionalidad | Funciones en el código | Tema del curso | Integrante |
|---|---|---|---|---|
| F1 | Recolección y normalización de bitácoras | `leer_lineas_nuevas`, `normalizar_linea` (`agente.py`) | Serialización a un formato común | Yazmín Rodríguez Salazar |
| F2 | Envío seguro y autenticado | `conectar`, `enviar_evento` (`agente.py`) | Cliente TCP con TLS, autenticación | Yazmín Rodríguez Salazar |
| F3 | Recepción concurrente y validación | `enviar_mensaje`, `recibir_mensaje` (`protocolo.py`); `atender_agente`, `iniciar_colector` (`servidor.py`) | Sockets TCP, framing, hilos, manejo de errores | Yazmín Rodríguez Salazar |
| F4 | Almacenamiento persistente sin duplicados | `Almacen.guardar_evento` (`almacen.py`) | Sección crítica con `Lock`, persistencia | Jesús Onofre Rodríguez Cortes |
| F5 | Entrega confiable y reanudación tras fallos | `cargar_estado`, `guardar_estado`, `ejecutar` (`agente.py`) | Tolerancia a fallos, reconexión | Jesús Onofre Rodríguez Cortes |
| F6 | Detección de eventos sospechosos | `Detector.analizar` (`detector.py`) | Estado compartido entre hilos, ventana deslizante | Jesús Onofre Rodríguez Cortes |
| F7 | Consulta de eventos con filtros | `do_GET`, ruta `/eventos` (`api.py`); `cliente.py` | Servicio REST: recursos y filtros | Emmanuel Alexis Esperilla Castro |
| F8 | Consulta de equipos, alertas y estadísticas | `do_GET`, rutas `/agentes`, `/alertas`, `/estadisticas` (`api.py`) | Servicio REST, códigos de estado | Emmanuel Alexis Esperilla Castro |
| F9 | Gestión de alertas | `do_PATCH`, `do_DELETE`, `autorizado` (`api.py`) | REST: modificación, autenticación, HTTPS | Emmanuel Alexis Esperilla Castro |

## 6. Cómo ejecutarlo

En el servidor, una sola vez (incluya la IP con la que se conectarán los agentes):

```bash
python generar_certificado.py --ip 192.168.1.10
```

```bash
python servidor.py
```

En cada equipo, con una copia de `certificado.pem` (nunca `llave.pem`):

```bash
python agente.py --servidor 192.168.1.10 --nombre lab1-pc03 --archivo bitacora_pc03.log
```

Desde el equipo del administrador:

```bash
python cliente.py --servidor 192.168.1.10 alertas --estado nueva
```

Los tokens por defecto son de demostración. Para cambiarlos, defina las variables de entorno `LOGCENTRAL_TOKEN_AGENTES` y `LOGCENTRAL_TOKEN_API` antes de arrancar cada programa.

### Guion para la demostración en vivo

Cuatro terminales en la carpeta `logcentral`, todo en la misma máquina:

1. `python servidor.py`
2. `python agente.py --nombre lab1-pc03 --archivo pc03.log`
3. `python generar_logs.py pc03.log` y luego `python cliente.py eventos`
4. `python generar_logs.py pc03.log --ataque` y luego `python cliente.py alertas` (aparece `fuerza_bruta`)
5. Tolerancia a fallos: detener el servidor con Ctrl+C, ejecutar `python generar_logs.py pc03.log --critico`, volver a arrancar el servidor. El agente reconecta solo y el evento pendiente llega.
6. `python cliente.py atender 1` y `python cliente.py estadisticas`

## 7. Pruebas

```bash
python pruebas.py -v
```

| # | Caso | Requisito que cubre | Resultado esperado |
|---|---|---|---|
| 01 | Mensajes que llegan byte a byte | Framing | Se reensamblan intactos |
| 02 | `HOLA` con token incorrecto | Autenticación | `ERROR AUTENTICACION`, no se registra el agente |
| 03 | Evento inválido y tipo desconocido | Manejo de errores | `ERROR`, la conexión sigue útil |
| 04 | Cliente que no habla TLS | TLS, robustez | El servidor sigue atendiendo |
| 05 | 5 agentes × 100 eventos simultáneos | **Concurrencia** | 500 eventos, sin pérdidas ni duplicados |
| 06 | Corte a mitad de un mensaje | **Tolerancia a fallos** | Fragmento descartado; el reenvío se acepta |
| 07 | Reenvío con el mismo `seq` | Tolerancia a fallos | No se duplica |
| 08 | Reinicio de `agente.py` | Persistencia del avance | Solo se envían las líneas nuevas |
| 09 | 5 fallos de inicio de sesión | Detección, REST (PATCH, DELETE) | Una alerta `fuerza_bruta`, gestionable |
| 10 | Evento crítico y `sudo` no autorizado | Detección | Dos alertas, ninguna por el evento normal |
| 11 | API sin token, filtros y rutas inválidas | REST, HTTPS | 401, 400, 404, 405 según el caso |

## 8. Limitaciones conocidas

- Un solo token compartido por todos los agentes; no hay credenciales por equipo.
- Si se borra el archivo de estado del agente, la bitácora completa se reenvía como eventos nuevos.
- Los eventos se mantienen también en memoria: está pensado para un laboratorio, no para millones de registros.
- La fecha del evento es la hora en que el agente leyó la línea, porque el formato syslog clásico no incluye el año.
- Las reglas de detección son fijas en el código.
