# =============================================================================
# LogCentral - agente.py
# -----------------------------------------------------------------------------
# Agente que corre en cada equipo del laboratorio. Vigila un archivo de bitacora
# (como "tail -f"), convierte cada linea nueva en un evento estructurado y lo
# envia al servidor central por TCP + TLS.
#
# Tolerancia a fallos (entrega "al menos una vez"):
#   - Cada evento lleva un numero de secuencia y se espera su ACK.
#   - La posicion leida del archivo y el ultimo seq confirmado se guardan en
#     disco DESPUES de cada ACK. Si la conexion o el agente se caen, al volver
#     se reanuda desde ahi: no se pierde nada.
#   - Si se perdio el ACK pero el servidor si guardo el evento, el reenvio
#     lleva el mismo seq y el servidor lo descarta como duplicado.
#   - Reconexion con espera exponencial: 1, 2, 4 ... hasta 30 s.
#
# Ejecutar:
#   python agente.py --nombre lab1-pc03 --archivo C:\ruta\bitacora.log
#   python agente.py --servidor 192.168.1.10 --nombre lab1-pc03 --archivo ...
# El agente necesita una copia de certificado.pem del servidor (NO la llave).
# =============================================================================
import argparse
import json
import os
import re
import socket
import ssl
import time

from protocolo import ErrorProtocolo, enviar_mensaje, recibir_mensaje

TIEMPO_RESPUESTA = 10   # s maximo esperando un OK o un ACK
INTERVALO_LATIDO = 20   # s sin eventos antes de enviar un LATIDO
INTERVALO_LECTURA = 1   # s entre revisiones del archivo
ESPERA_MAXIMA = 30      # tope de la espera exponencial

# Formato syslog clasico:  "Nov 12 18:39:05 pc03 sshd[812]: Failed password ..."
RE_SYSLOG = re.compile(r"^\w{3}\s+\d+\s[\d:]{8}\s\S+\s([\w\-./]+?)(?:\[\d+\])?:\s(.*)$")

# De mayor a menor gravedad: gana la primera palabra clave que aparezca
PALABRAS_NIVEL = (
    ("CRITICAL", re.compile(r"critical|panic|emerg|segfault|fatal", re.I)),
    ("ERROR", re.compile(r"\berror\b|\bfailure\b", re.I)),
    ("WARNING", re.compile(r"fail|denied|invalid|refused|warning|incorrect|not in the sudoers", re.I)),
    ("DEBUG", re.compile(r"\bdebug\b", re.I)),
)


class AutenticacionRechazada(Exception):
    """El servidor rechazo el token: reintentar no sirve de nada."""


def log(texto):
    print(f"[agente] {time.strftime('%H:%M:%S')} {texto}", flush=True)


# ------------------------------------------------------------- normalizacion
def normalizar_linea(linea):
    """Convierte una linea de bitacora en un evento con formato comun
    (fecha, nivel, servicio, mensaje), sin importar el formato de origen."""
    coincide = RE_SYSLOG.match(linea)
    if coincide:
        servicio, mensaje = coincide.group(1), coincide.group(2)
    else:
        servicio, mensaje = "desconocido", linea
    nivel = "INFO"
    for nombre, patron in PALABRAS_NIVEL:
        if patron.search(mensaje):
            nivel = nombre
            break
    return {
        # syslog no incluye el año: se usa la hora en que el agente leyo la linea
        "fecha": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "nivel": nivel,
        "servicio": servicio,
        "mensaje": mensaje[:2000],
    }


# ------------------------------------------------------------------- estado
def cargar_estado(ruta):
    """Lee la posicion del archivo y el ultimo seq confirmado."""
    try:
        with open(ruta, encoding="utf-8") as f:
            estado = json.load(f)
        return {"posicion": int(estado["posicion"]), "seq": int(estado["seq"])}
    except (FileNotFoundError, json.JSONDecodeError, KeyError, ValueError):
        return {"posicion": 0, "seq": 0}


def guardar_estado(ruta, estado):
    temporal = ruta + ".tmp"
    with open(temporal, "w", encoding="utf-8") as f:
        json.dump(estado, f)
    os.replace(temporal, ruta)  # reemplazo atomico: nunca queda a medias


def leer_lineas_nuevas(ruta_bitacora, posicion):
    """Devuelve [(linea, posicion_despues_de_la_linea), ...] con las lineas
    COMPLETAS escritas desde 'posicion'. Una linea sin salto final se deja
    para la siguiente vuelta (todavia la estan escribiendo)."""
    try:
        tam = os.path.getsize(ruta_bitacora)
    except OSError:
        return [], posicion           # el archivo aun no existe
    if tam < posicion:                # el archivo se roto o se vacio
        posicion = 0
    lineas = []
    with open(ruta_bitacora, "rb") as f:
        f.seek(posicion)
        for cruda in f:
            if not cruda.endswith(b"\n"):
                break
            posicion += len(cruda)
            texto = cruda.decode("utf-8", errors="replace").strip()
            if texto:
                lineas.append((texto, posicion))
            else:
                lineas.append((None, posicion))  # linea vacia: solo se avanza
    return lineas, posicion


# -------------------------------------------------------------------- red
def conectar(servidor, puerto, certificado, nombre, token):
    """Abre el canal TLS (verificando el certificado del servidor) y se
    identifica con HOLA. Devuelve (socket, ultimo seq que conoce el servidor)."""
    contexto = ssl.create_default_context(cafile=certificado)
    contexto.minimum_version = ssl.TLSVersion.TLSv1_2
    crudo = socket.create_connection((servidor, puerto), timeout=TIEMPO_RESPUESTA)
    try:
        sock = contexto.wrap_socket(crudo, server_hostname=servidor)
    except Exception:
        crudo.close()
        raise
    try:
        sock.settimeout(TIEMPO_RESPUESTA)
        enviar_mensaje(sock, {"tipo": "HOLA", "agente": nombre, "token": token, "version": 1})
        respuesta = recibir_mensaje(sock)
        if respuesta is None:
            raise ConnectionError("el servidor cerro la conexion durante el saludo")
        if respuesta["tipo"] == "ERROR" and respuesta.get("codigo") == "AUTENTICACION":
            raise AutenticacionRechazada(respuesta.get("detalle", ""))
        if respuesta["tipo"] != "OK":
            raise ErrorProtocolo(f"respuesta inesperada al HOLA: {respuesta}")
        return sock, int(respuesta.get("ultimo_seq", 0))
    except Exception:
        sock.close()
        raise


def enviar_evento(sock, seq, evento):
    """Envia un evento y espera su confirmacion.
    Devuelve True si el servidor lo confirmo, False si lo rechazo por formato."""
    enviar_mensaje(sock, {"tipo": "EVENTO", "seq": seq, "evento": evento})
    respuesta = recibir_mensaje(sock)
    if respuesta is None:
        raise ConnectionError("el servidor cerro la conexion antes del ACK")
    if respuesta["tipo"] == "ACK" and respuesta.get("seq") == seq:
        return True
    if respuesta["tipo"] == "ERROR" and respuesta.get("codigo") == "FORMATO":
        log(f"el servidor rechazo el evento seq={seq}: {respuesta.get('detalle')}")
        return False
    raise ErrorProtocolo(f"respuesta inesperada al EVENTO: {respuesta}")


def sesion(args, estado, ruta_estado, marca):
    """Una sesion completa contra el servidor: conecta y envia eventos hasta
    que algo falle (la excepcion sube a ejecutar()) o, con --una-vez, hasta
    vaciar lo pendiente."""
    sock, seq_servidor = conectar(args.servidor, args.puerto, args.certificado,
                                  args.nombre, args.token)
    marca["conecto"] = True
    log(f"conectado a {args.servidor}:{args.puerto} como '{args.nombre}'")
    if seq_servidor > estado["seq"]:
        # se perdio el archivo de estado local: se continua la numeracion del
        # servidor para que no descarte los eventos nuevos como duplicados
        estado["seq"] = seq_servidor
    ultimo_envio = time.monotonic()
    try:
        while True:
            lineas, fin = leer_lineas_nuevas(args.archivo, estado["posicion"])
            if fin < estado["posicion"]:
                estado["posicion"] = fin  # hubo rotacion: se relee desde el inicio
            for texto, posicion in lineas:
                if texto is not None:
                    seq = estado["seq"] + 1
                    enviar_evento(sock, seq, normalizar_linea(texto))
                    estado["seq"] = seq
                    ultimo_envio = time.monotonic()
                # solo tras el ACK (o el rechazo definitivo) se avanza y se guarda
                estado["posicion"] = posicion
                guardar_estado(ruta_estado, estado)
            if args.una_vez and not lineas:
                enviar_mensaje(sock, {"tipo": "ADIOS"})
                return
            if not lineas:
                if time.monotonic() - ultimo_envio >= INTERVALO_LATIDO:
                    enviar_mensaje(sock, {"tipo": "LATIDO"})
                    if recibir_mensaje(sock) is None:
                        raise ConnectionError("el servidor no respondio al LATIDO")
                    ultimo_envio = time.monotonic()
                time.sleep(INTERVALO_LECTURA)
    finally:
        sock.close()


def ejecutar(args):
    """Ciclo de vida del agente: mantiene una sesion y, si se cae, reconecta
    con espera exponencial. El avance vive en 'estado' y en su archivo."""
    ruta_estado = args.estado or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), f"estado_{args.nombre}.json")
    estado = cargar_estado(ruta_estado)
    log(f"vigilando {args.archivo} (posicion {estado['posicion']}, seq {estado['seq']})")
    espera = 1
    while True:
        marca = {"conecto": False}
        try:
            sesion(args, estado, ruta_estado, marca)
            return 0                      # solo se llega aqui con --una-vez
        except AutenticacionRechazada as e:
            log(f"el servidor rechazo el token ({e}); se detiene el agente")
            return 2
        except ssl.SSLCertVerificationError as e:
            log(f"certificado del servidor no valido ({e.verify_message}); se detiene el agente")
            return 3
        except (OSError, ErrorProtocolo) as e:
            # OSError cubre: conexion rechazada, tiempo agotado, corte, fallo TLS
            if marca["conecto"]:
                espera = 1                # la conexion si funciono: empezar de nuevo
            log(f"sin conexion ({e}); reintento en {espera} s")
            time.sleep(espera)
            espera = min(espera * 2, ESPERA_MAXIMA)


def main():
    aqui = os.path.dirname(os.path.abspath(__file__))
    p = argparse.ArgumentParser(description="Agente de bitacoras LogCentral")
    p.add_argument("--servidor", default="127.0.0.1",
                   help="nombre o IP del servidor (debe aparecer en su certificado)")
    p.add_argument("--puerto", type=int, default=6514)
    p.add_argument("--nombre", default=socket.gethostname(), help="identificador del equipo")
    p.add_argument("--archivo", required=True, help="bitacora a vigilar")
    p.add_argument("--certificado", default=os.path.join(aqui, "certificado.pem"))
    p.add_argument("--token",
                   default=os.environ.get("LOGCENTRAL_TOKEN_AGENTES", "token-agentes-demo"))
    p.add_argument("--estado", help="archivo donde se guarda el avance (opcional)")
    p.add_argument("--una-vez", action="store_true",
                   help="enviar lo pendiente y terminar (para pruebas)")
    args = p.parse_args()
    try:
        raise SystemExit(ejecutar(args))
    except KeyboardInterrupt:
        log("detenido por el usuario")


if __name__ == "__main__":
    main()
