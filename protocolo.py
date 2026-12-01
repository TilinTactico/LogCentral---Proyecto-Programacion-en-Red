# =============================================================================
# LogCentral - protocolo.py
# -----------------------------------------------------------------------------
# Protocolo de aplicacion entre el agente y el colector (va dentro de TLS).
#
# FRAMING: TCP es un flujo de bytes sin fronteras, asi que cada mensaje viaja
# como   [4 bytes: longitud N, entero sin signo big-endian][N bytes: JSON UTF-8]
# Se eligio prefijo de longitud (y no el delimitador "\n" de la practica de
# framing) porque el texto de una bitacora puede traer cualquier caracter.
#
# MENSAJES (todos son objetos JSON con el campo "tipo"):
#   agente  -> colector : HOLA, EVENTO, LATIDO, ADIOS
#   colector -> agente  : OK, ACK, ERROR
# El detalle y los ejemplos reales estan en DISENO.md.
# =============================================================================
import json
import struct

VERSION = 1
MAX_TAM = 64 * 1024          # tope por mensaje: evita que un cliente agote la memoria
CABECERA = struct.Struct("!I")  # 4 bytes, big-endian (orden de red)

NIVELES = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")


class ErrorProtocolo(Exception):
    """El otro extremo envio algo que no respeta el protocolo."""


def enviar_mensaje(sock, mensaje):
    """Serializa 'mensaje' (dict) a JSON y lo envia con su prefijo de longitud."""
    cuerpo = json.dumps(mensaje, ensure_ascii=False).encode("utf-8")
    if len(cuerpo) > MAX_TAM:
        raise ErrorProtocolo(f"mensaje de {len(cuerpo)} bytes excede el maximo ({MAX_TAM})")
    # sendall: send() puede enviar solo una parte; sendall insiste hasta terminar
    sock.sendall(CABECERA.pack(len(cuerpo)) + cuerpo)


def _recibir_exacto(sock, n):
    """Lee exactamente n bytes. Devuelve None si el otro extremo cerro ANTES de
    enviar nada; lanza ConnectionError si cerro a la mitad."""
    partes = []
    faltan = n
    while faltan > 0:
        trozo = sock.recv(faltan)   # recv puede devolver menos de lo pedido
        if not trozo:               # b"" = el otro extremo cerro la conexion
            if faltan == n:
                return None
            raise ConnectionError("conexion cerrada a mitad de un mensaje")
        partes.append(trozo)
        faltan -= len(trozo)
    return b"".join(partes)


def recibir_mensaje(sock):
    """Lee un mensaje completo y lo devuelve como dict.
    Devuelve None si la conexion se cerro limpiamente entre mensajes."""
    cabecera = _recibir_exacto(sock, CABECERA.size)
    if cabecera is None:
        return None
    (tam,) = CABECERA.unpack(cabecera)
    if tam == 0 or tam > MAX_TAM:
        raise ErrorProtocolo(f"longitud invalida: {tam}")
    cuerpo = _recibir_exacto(sock, tam)
    if cuerpo is None:
        raise ConnectionError("conexion cerrada a mitad de un mensaje")
    try:
        mensaje = json.loads(cuerpo.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ErrorProtocolo(f"el cuerpo no es JSON valido: {e}") from e
    if not isinstance(mensaje, dict) or not isinstance(mensaje.get("tipo"), str):
        raise ErrorProtocolo('el mensaje debe ser un objeto JSON con el campo "tipo"')
    return mensaje


def validar_evento(evento):
    """Devuelve un texto con el problema si el evento no es valido, o None."""
    if not isinstance(evento, dict):
        return '"evento" debe ser un objeto'
    for campo in ("fecha", "nivel", "servicio", "mensaje"):
        valor = evento.get(campo)
        if not isinstance(valor, str) or not valor.strip():
            return f'falta el campo de texto "{campo}"'
    if evento["nivel"] not in NIVELES:
        return f'"nivel" debe ser uno de {", ".join(NIVELES)}'
    return None
