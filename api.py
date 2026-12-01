# =============================================================================
# LogCentral - api.py
# -----------------------------------------------------------------------------
# API REST (HTTPS) para consultar lo que el colector ha reunido.
# Todas las rutas, salvo /salud, piden la cabecera:
#     Authorization: Bearer <token de la API>
#
#   GET    /salud                         comprobacion rapida (sin token)
#   GET    /eventos[?agente=&nivel=&servicio=&contiene=&limite=]
#   GET    /eventos/<id>
#   GET    /agentes                       equipos conocidos y si estan conectados
#   GET    /alertas[?estado=&agente=]
#   GET    /alertas/<id>
#   PATCH  /alertas/<id>   {"estado": "atendida"}        -> 200
#   DELETE /alertas/<id>                                 -> 204
#   GET    /estadisticas
#
# Las respuestas son JSON; los errores tienen la forma {"error": "..."}.
# =============================================================================
import hmac
import http.server
import json
from urllib.parse import parse_qs, urlparse

from protocolo import NIVELES

ESTADOS_ALERTA = ("nueva", "atendida", "descartada")
MAX_CUERPO = 4096


def crear_api(host, puerto, contexto_tls, almacen, token):
    """Construye el servidor HTTPS (un hilo por peticion) listo para serve_forever()."""

    class Manejador(http.server.BaseHTTPRequestHandler):
        server_version = "LogCentral/1.0"
        timeout = 15  # s: una peticion colgada no retiene su hilo para siempre

        # ------------------------------------------------------ utilidades
        def responder(self, codigo, cuerpo=None):
            datos = b"" if cuerpo is None else json.dumps(
                cuerpo, ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(codigo)
            if datos:
                self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(datos)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(datos)

        def error(self, codigo, texto):
            self.responder(codigo, {"error": texto})

        def autorizado(self):
            """Valida el token Bearer; si falla responde 401 y devuelve False."""
            cabecera = self.headers.get("Authorization", "")
            recibido = cabecera[7:] if cabecera.startswith("Bearer ") else ""
            if hmac.compare_digest(recibido.encode(), token.encode()):
                return True
            self.send_response(401)
            self.send_header("WWW-Authenticate", "Bearer")
            cuerpo = json.dumps({"error": "token ausente o incorrecto"}).encode()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(cuerpo)))
            self.end_headers()
            self.wfile.write(cuerpo)
            return False

        def ruta(self):
            """Devuelve (segmentos de la ruta, parametros de la consulta)."""
            url = urlparse(self.path)
            segmentos = [s for s in url.path.split("/") if s]
            consulta = {k: v[-1] for k, v in parse_qs(url.query).items()}
            return segmentos, consulta

        def id_de(self, texto):
            """Convierte el <id> de la ruta a entero, o None si no es valido."""
            return int(texto) if texto.isdigit() else None

        def log_message(self, formato, *args):
            print(f"[api] {self.client_address[0]} {formato % args}", flush=True)

        # ------------------------------------------------------------- GET
        def do_GET(self):
            segmentos, q = self.ruta()
            if segmentos == ["salud"]:
                return self.responder(200, {"estado": "ok"})
            if not self.autorizado():
                return

            if segmentos == ["eventos"]:
                nivel = q.get("nivel")
                if nivel and nivel not in NIVELES:
                    return self.error(400, f"nivel debe ser uno de {', '.join(NIVELES)}")
                limite = q.get("limite", "100")
                if not limite.isdigit() or not 1 <= int(limite) <= 1000:
                    return self.error(400, "limite debe ser un entero entre 1 y 1000")
                eventos = almacen.consultar_eventos(
                    agente=q.get("agente"), nivel=nivel, servicio=q.get("servicio"),
                    contiene=q.get("contiene"), limite=int(limite))
                return self.responder(200, {"total": len(eventos), "eventos": eventos})

            if len(segmentos) == 2 and segmentos[0] == "eventos":
                id_evento = self.id_de(segmentos[1])
                evento = almacen.obtener_evento(id_evento) if id_evento else None
                if evento is None:
                    return self.error(404, "evento no encontrado")
                return self.responder(200, evento)

            if segmentos == ["agentes"]:
                agentes = almacen.listar_agentes()
                return self.responder(200, {"total": len(agentes), "agentes": agentes})

            if segmentos == ["alertas"]:
                estado = q.get("estado")
                if estado and estado not in ESTADOS_ALERTA:
                    return self.error(400, f"estado debe ser uno de {', '.join(ESTADOS_ALERTA)}")
                alertas = almacen.listar_alertas(estado=estado, agente=q.get("agente"))
                return self.responder(200, {"total": len(alertas), "alertas": alertas})

            if len(segmentos) == 2 and segmentos[0] == "alertas":
                id_alerta = self.id_de(segmentos[1])
                alerta = almacen.obtener_alerta(id_alerta) if id_alerta else None
                if alerta is None:
                    return self.error(404, "alerta no encontrada")
                return self.responder(200, alerta)

            if segmentos == ["estadisticas"]:
                return self.responder(200, almacen.estadisticas())

            self.error(404, "ruta no encontrada")

        do_HEAD = do_GET

        # ----------------------------------------------------------- PATCH
        def do_PATCH(self):
            segmentos, _ = self.ruta()
            if not self.autorizado():
                return
            if len(segmentos) != 2 or segmentos[0] != "alertas":
                return self.error(404, "ruta no encontrada")
            id_alerta = self.id_de(segmentos[1])
            if id_alerta is None:
                return self.error(404, "alerta no encontrada")

            longitud = self.headers.get("Content-Length", "")
            if not longitud.isdigit():
                return self.error(411, "falta Content-Length")
            if int(longitud) > MAX_CUERPO:
                return self.error(413, "cuerpo demasiado grande")
            try:
                datos = json.loads(self.rfile.read(int(longitud)).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return self.error(400, "el cuerpo no es JSON valido")
            if not isinstance(datos, dict) or datos.get("estado") not in ESTADOS_ALERTA:
                return self.error(400, f'se espera {{"estado": ...}} con uno de '
                                       f'{", ".join(ESTADOS_ALERTA)}')

            alerta = almacen.cambiar_estado_alerta(id_alerta, datos["estado"])
            if alerta is None:
                return self.error(404, "alerta no encontrada")
            self.responder(200, alerta)

        # ---------------------------------------------------------- DELETE
        def do_DELETE(self):
            segmentos, _ = self.ruta()
            if not self.autorizado():
                return
            if len(segmentos) != 2 or segmentos[0] != "alertas":
                return self.error(404, "ruta no encontrada")
            id_alerta = self.id_de(segmentos[1])
            if id_alerta is None or not almacen.eliminar_alerta(id_alerta):
                return self.error(404, "alerta no encontrada")
            self.responder(204)

        # los demas metodos no existen en esta API
        def do_POST(self):
            self.error(405, "metodo no permitido")

        do_PUT = do_POST

    servidor = http.server.ThreadingHTTPServer((host, puerto), Manejador)
    servidor.daemon_threads = True
    # do_handshake_on_connect=False: el saludo TLS ocurre en el hilo de la
    # peticion y no en accept(), para que un cliente lento no bloquee a los demas
    servidor.socket = contexto_tls.wrap_socket(
        servidor.socket, server_side=True, do_handshake_on_connect=False)
    return servidor
