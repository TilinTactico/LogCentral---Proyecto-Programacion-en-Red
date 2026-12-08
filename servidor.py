# =============================================================================
# LogCentral - servidor.py
# -----------------------------------------------------------------------------
# Servidor central de bitacoras. Levanta dos servicios sobre el mismo almacen:
#
#   COLECTOR  TCP + TLS, puerto 6514. Recibe los eventos de los agentes con el
#             protocolo de protocolo.py. Un hilo por agente.
#   API REST  HTTPS, puerto 8443. Consulta de eventos, agentes y alertas
#             (ver api.py).
#
# Ejecutar:  python generar_certificado.py      (una sola vez)
#            python servidor.py
# Detener:   Ctrl+C
# =============================================================================
import argparse
import hmac
import os
import socket
import ssl
import threading

import protocolo
from almacen import Almacen
from api import crear_api
from detector import Detector
from protocolo import ErrorProtocolo, enviar_mensaje, recibir_mensaje

MAX_AGENTES = 50      # conexiones simultaneas que se atienden
TIEMPO_INACTIVO = 90  # s sin recibir nada (ni LATIDO) antes de soltar al agente
TIEMPO_SALUDO = 10    # s para completar TLS + HOLA


def log(texto):
    print(f"[colector] {texto}", flush=True)


def atender_agente(conn, direccion, contexto, almacen, detector, token, cupo):
    """Hilo que atiende a UN agente: saludo TLS, autenticacion y ciclo de eventos.
    Cualquier error de este agente termina solo este hilo; el servidor sigue."""
    ip = direccion[0]
    nombre = None
    try:
        # El saludo TLS se hace aqui, en el hilo, y con limite de tiempo: asi un
        # cliente lento (o que no habla TLS) no bloquea el accept() de los demas.
        conn.settimeout(TIEMPO_SALUDO)
        canal = contexto.wrap_socket(conn, server_side=True)
        conn = canal

        # ---- 1. HOLA: identificacion y autenticacion ----
        hola = recibir_mensaje(conn)
        if hola is None:
            return
        nombre_recibido = hola.get("agente")
        if hola["tipo"] != "HOLA" or not isinstance(nombre_recibido, str) \
                or not nombre_recibido.strip():
            enviar_mensaje(conn, {"tipo": "ERROR", "codigo": "FORMATO",
                                  "detalle": "se esperaba HOLA con el campo agente"})
            return
        # compare_digest compara en tiempo constante (no filtra el token por tiempos)
        if not hmac.compare_digest(str(hola.get("token", "")).encode(), token.encode()):
            log(f"{ip}: token incorrecto para '{nombre_recibido}', conexion rechazada")
            enviar_mensaje(conn, {"tipo": "ERROR", "codigo": "AUTENTICACION",
                                  "detalle": "token incorrecto"})
            return
        nombre = nombre_recibido.strip()
        ultimo_seq = almacen.registrar_conexion(nombre, ip)
        enviar_mensaje(conn, {"tipo": "OK", "version": protocolo.VERSION,
                              "ultimo_seq": ultimo_seq})
        log(f"{nombre} ({ip}) conectado; ultimo seq confirmado = {ultimo_seq}")

        # ---- 2. Ciclo de mensajes ----
        conn.settimeout(TIEMPO_INACTIVO)
        while True:
            mensaje = recibir_mensaje(conn)
            if mensaje is None:           # cerro sin despedirse
                log(f"{nombre}: conexion cerrada por el agente")
                return
            tipo = mensaje["tipo"]

            if tipo == "EVENTO":
                seq = mensaje.get("seq")
                problema = protocolo.validar_evento(mensaje.get("evento"))
                if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
                    problema = '"seq" debe ser un entero positivo'
                if problema:
                    enviar_mensaje(conn, {"tipo": "ERROR", "codigo": "FORMATO",
                                          "seq": seq if isinstance(seq, int) else None,
                                          "detalle": problema})
                    continue              # el evento se rechaza, la conexion sigue
                guardado = almacen.guardar_evento(nombre, seq, mensaje["evento"], ip)
                if guardado is not None:  # None = duplicado: solo se confirma de nuevo
                    for alerta in detector.analizar(guardado):
                        log(f"ALERTA #{alerta['id']} [{alerta['regla']}] "
                            f"{alerta['agente']}: {alerta['descripcion']}")
                # el ACK sale DESPUES de escribir en disco: confirmar = ya esta guardado
                enviar_mensaje(conn, {"tipo": "ACK", "seq": seq})

            elif tipo == "LATIDO":
                almacen.registrar_contacto(nombre)
                enviar_mensaje(conn, {"tipo": "ACK", "seq": 0})

            elif tipo == "ADIOS":
                log(f"{nombre}: se despidio")
                return

            else:
                enviar_mensaje(conn, {"tipo": "ERROR", "codigo": "TIPO_DESCONOCIDO",
                                      "detalle": f"tipo no soportado: {tipo}"})

    except socket.timeout:
        log(f"{nombre or ip}: sin actividad, conexion cerrada")
    except ssl.SSLError as e:
        log(f"{ip}: fallo el saludo TLS ({e.reason or e})")
    except ErrorProtocolo as e:
        log(f"{nombre or ip}: violacion del protocolo ({e})")
        try:
            enviar_mensaje(conn, {"tipo": "ERROR", "codigo": "PROTOCOLO", "detalle": str(e)})
        except OSError:
            pass
    except (ConnectionError, OSError) as e:
        log(f"{nombre or ip}: conexion perdida ({e})")
    finally:
        # pase lo que pase: liberar el socket, el cupo y marcar al agente
        if nombre:
            almacen.registrar_desconexion(nombre)
        try:
            conn.close()
        except OSError:
            pass
        cupo.release()


def iniciar_colector(host, puerto, contexto, almacen, detector, token, detener):
    """Acepta conexiones y lanza un hilo por agente hasta que 'detener' se active."""
    cupo = threading.BoundedSemaphore(MAX_AGENTES)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as escucha:
        if os.name != "nt":
            # reutilizar el puerto tras reiniciar (en Windows SO_REUSEADDR
            # permitiria que DOS servidores usaran el mismo puerto: no se activa)
            escucha.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        escucha.bind((host, puerto))
        escucha.listen()
        escucha.settimeout(1)  # para revisar 'detener' cada segundo
        log(f"escuchando agentes en {host}:{puerto} (TCP + TLS)")
        while not detener.is_set():
            try:
                conn, direccion = escucha.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not cupo.acquire(blocking=False):
                log(f"{direccion[0]}: rechazado, limite de {MAX_AGENTES} agentes")
                conn.close()
                continue
            threading.Thread(
                target=atender_agente,
                args=(conn, direccion, contexto, almacen, detector, token, cupo),
                daemon=True).start()


def crear_contexto_tls(certificado, llave):
    """Contexto TLS de servidor: presenta el certificado y exige TLS 1.2 o superior."""
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contexto.minimum_version = ssl.TLSVersion.TLSv1_2
    contexto.load_cert_chain(certificado, llave)
    return contexto


def main():
    aqui = os.path.dirname(os.path.abspath(__file__))
    p = argparse.ArgumentParser(description="Servidor central de bitacoras LogCentral")
    p.add_argument("--host", default="0.0.0.0", help="interfaz donde escuchar")
    p.add_argument("--puerto-colector", type=int, default=6514)
    p.add_argument("--puerto-api", type=int, default=8443)
    p.add_argument("--datos", default=os.path.join(aqui, "datos"))
    p.add_argument("--certificado", default=os.path.join(aqui, "certificado.pem"))
    p.add_argument("--llave", default=os.path.join(aqui, "llave.pem"))
    p.add_argument("--token-agentes",
                   default=os.environ.get("LOGCENTRAL_TOKEN_AGENTES", "token-agentes-demo"))
    p.add_argument("--token-api",
                   default=os.environ.get("LOGCENTRAL_TOKEN_API", "token-api-demo"))
    args = p.parse_args()

    try:
        contexto = crear_contexto_tls(args.certificado, args.llave)
    except (FileNotFoundError, ssl.SSLError) as e:
        raise SystemExit(f"No se pudo cargar el certificado o la llave ({e}).\n"
                         "Genere ambos con:  python generar_certificado.py")
    if "demo" in args.token_agentes or "demo" in args.token_api:
        print("AVISO: se usan los tokens de demostracion; cambielos con "
              "LOGCENTRAL_TOKEN_AGENTES y LOGCENTRAL_TOKEN_API.", flush=True)

    almacen = Almacen(args.datos)
    detector = Detector(almacen)
    detener = threading.Event()

    api = crear_api(args.host, args.puerto_api, contexto, almacen, args.token_api)
    threading.Thread(target=api.serve_forever, daemon=True).start()
    print(f"[api] escuchando en https://{args.host}:{args.puerto_api}", flush=True)

    try:
        iniciar_colector(args.host, args.puerto_colector, contexto,
                         almacen, detector, args.token_agentes, detener)
    except KeyboardInterrupt:
        print("\nDeteniendo el servidor...", flush=True)
    finally:
        detener.set()
        api.shutdown()
        almacen.cerrar()


if __name__ == "__main__":
    main()
