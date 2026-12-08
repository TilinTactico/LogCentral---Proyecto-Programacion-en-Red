# =============================================================================
# LogCentral - pruebas.py
# -----------------------------------------------------------------------------
# Pruebas automaticas del sistema completo. Levantan un servidor REAL en
# puertos de prueba, con datos y certificado temporales, y lo ejercitan por la
# red (no se simula nada).
#
#   python pruebas.py -v
#
# Cobertura: framing, autenticacion, validacion, concurrencia (5 agentes a la
# vez), tolerancia a fallos (corte a mitad de un mensaje, reenvio duplicado,
# reanudacion del agente), reglas de deteccion y API REST.
# =============================================================================
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

import agente
import protocolo

AQUI = os.path.dirname(os.path.abspath(__file__))
PUERTO_COLECTOR = 16514
PUERTO_API = 18443
TOKEN_AGENTES = "token-agentes-prueba"
TOKEN_API = "token-api-prueba"


def evento(mensaje, nivel="INFO", servicio="prueba"):
    return {"fecha": time.strftime("%Y-%m-%dT%H:%M:%S"), "nivel": nivel,
            "servicio": servicio, "mensaje": mensaje}


class PruebasLogCentral(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.cert = os.path.join(cls.tmp.name, "certificado.pem")
        subprocess.run([sys.executable, os.path.join(AQUI, "generar_certificado.py"),
                        "--carpeta", cls.tmp.name], check=True, capture_output=True)
        cls.servidor = subprocess.Popen(
            [sys.executable, os.path.join(AQUI, "servidor.py"),
             "--host", "127.0.0.1",
             "--puerto-colector", str(PUERTO_COLECTOR), "--puerto-api", str(PUERTO_API),
             "--datos", os.path.join(cls.tmp.name, "datos"),
             "--certificado", cls.cert, "--llave", os.path.join(cls.tmp.name, "llave.pem"),
             "--token-agentes", TOKEN_AGENTES, "--token-api", TOKEN_API],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.tls = ssl.create_default_context(cafile=cls.cert)
        for _ in range(50):  # espera a que la API responda
            try:
                if cls.api("GET", "/salud", token=None)[0] == 200:
                    return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("el servidor de prueba no arranco")

    @classmethod
    def tearDownClass(cls):
        cls.servidor.terminate()
        cls.servidor.wait(timeout=10)
        cls.tmp.cleanup()

    # ------------------------------------------------------------ auxiliares
    @classmethod
    def api(cls, metodo, ruta, cuerpo=None, token=TOKEN_API):
        datos = json.dumps(cuerpo).encode() if cuerpo is not None else None
        peticion = urllib.request.Request(
            f"https://127.0.0.1:{PUERTO_API}{ruta}", data=datos, method=metodo)
        if token:
            peticion.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(peticion, context=cls.tls, timeout=10) as r:
                texto = r.read().decode()
                return r.status, json.loads(texto) if texto else None
        except urllib.error.HTTPError as e:
            texto = e.read().decode()
            return e.code, json.loads(texto) if texto else None

    def conectar(self, nombre, token=TOKEN_AGENTES):
        return agente.conectar("127.0.0.1", PUERTO_COLECTOR, self.cert, nombre, token)

    def total_de(self, nombre):
        return self.api("GET", "/estadisticas")[1]["eventos_por_agente"].get(nombre, 0)

    # ------------------------------------------------------------- protocolo
    def test_01_framing_reensambla_mensajes_partidos(self):
        """Dos mensajes que llegan troceados byte a byte se recuperan intactos."""
        a, b = socket.socketpair()
        try:
            m1, m2 = {"tipo": "EVENTO", "texto": "ñandú\ncon salto"}, {"tipo": "ADIOS"}
            crudo = b""
            for m in (m1, m2):
                cuerpo = json.dumps(m).encode()
                crudo += struct.pack("!I", len(cuerpo)) + cuerpo
            hilo = threading.Thread(target=lambda: [a.send(bytes([x])) for x in crudo])
            hilo.start()
            self.assertEqual(protocolo.recibir_mensaje(b), m1)
            self.assertEqual(protocolo.recibir_mensaje(b), m2)
            hilo.join()
            a.close()
            self.assertIsNone(protocolo.recibir_mensaje(b))  # cierre limpio
        finally:
            a.close()
            b.close()

    def test_02_token_incorrecto_se_rechaza(self):
        with self.assertRaises(agente.AutenticacionRechazada):
            self.conectar("intruso", token="no-es-el-token")
        nombres = [a["nombre"] for a in self.api("GET", "/agentes")[1]["agentes"]]
        self.assertNotIn("intruso", nombres)

    def test_03_evento_invalido_no_tumba_la_conexion(self):
        sock, _ = self.conectar("validacion")
        with sock:
            protocolo.enviar_mensaje(sock, {"tipo": "EVENTO", "seq": 1,
                                            "evento": {"nivel": "URGENTE"}})
            r = protocolo.recibir_mensaje(sock)
            self.assertEqual((r["tipo"], r["codigo"]), ("ERROR", "FORMATO"))
            protocolo.enviar_mensaje(sock, {"tipo": "BAILAR"})
            self.assertEqual(protocolo.recibir_mensaje(sock)["codigo"], "TIPO_DESCONOCIDO")
            # la misma conexion sigue sirviendo
            self.assertTrue(agente.enviar_evento(sock, 1, evento("ahora si")))
        self.assertEqual(self.total_de("validacion"), 1)

    def test_04_cliente_sin_tls_no_afecta_al_servidor(self):
        with socket.create_connection(("127.0.0.1", PUERTO_COLECTOR), timeout=5) as s:
            s.sendall(b"GET / HTTP/1.0\r\n\r\n")  # texto plano en un puerto TLS
            s.settimeout(5)
            try:
                s.recv(100)
            except OSError:
                pass
        sock, _ = self.conectar("despues-de-basura")
        sock.close()

    # ----------------------------------------------------------- concurrencia
    def test_05_concurrencia_cinco_agentes_simultaneos(self):
        """5 agentes envian 100 eventos cada uno al mismo tiempo: llegan los 500,
        sin perdidas, sin duplicados y con identificadores unicos."""
        AGENTES, POR_AGENTE = 5, 100
        barrera = threading.Barrier(AGENTES)  # todos arrancan en el mismo instante
        errores = []

        def trabajar(i):
            try:
                sock, _ = self.conectar(f"conc-{i}")
                with sock:
                    barrera.wait(timeout=10)
                    for seq in range(1, POR_AGENTE + 1):
                        agente.enviar_evento(sock, seq, evento(f"agente {i} evento {seq}"))
            except Exception as e:  # se reporta en el hilo principal
                errores.append(repr(e))

        hilos = [threading.Thread(target=trabajar, args=(i,)) for i in range(AGENTES)]
        for h in hilos:
            h.start()
        for h in hilos:
            h.join(timeout=60)
        self.assertEqual(errores, [])
        ids = set()
        for i in range(AGENTES):
            self.assertEqual(self.total_de(f"conc-{i}"), POR_AGENTE)
            eventos = self.api("GET", f"/eventos?agente=conc-{i}&limite=1000")[1]["eventos"]
            self.assertEqual(sorted(e["seq"] for e in eventos), list(range(1, POR_AGENTE + 1)))
            ids.update(e["id"] for e in eventos)
        self.assertEqual(len(ids), AGENTES * POR_AGENTE)

    # ----------------------------------------------------- tolerancia a fallos
    def test_06_corte_a_mitad_de_un_mensaje(self):
        """El agente muere tras enviar medio mensaje: el servidor descarta el
        fragmento, sigue atendiendo y el agente se marca desconectado."""
        sock, _ = self.conectar("corte")
        agente.enviar_evento(sock, 1, evento("completo antes del corte"))
        cuerpo = json.dumps({"tipo": "EVENTO", "seq": 2, "evento": evento("a medias")}).encode()
        sock.sendall(struct.pack("!I", len(cuerpo)) + cuerpo[:len(cuerpo) // 2])
        sock.close()  # desconexion a mitad de la operacion
        time.sleep(0.5)
        self.assertEqual(self.total_de("corte"), 1)  # el fragmento no se guardo
        estado = {a["nombre"]: a["estado"] for a in self.api("GET", "/agentes")[1]["agentes"]}
        self.assertEqual(estado["corte"], "desconectado")
        # al reconectar, el servidor informa hasta donde confirmo y acepta el reenvio
        sock, ultimo = self.conectar("corte")
        with sock:
            self.assertEqual(ultimo, 1)
            self.assertTrue(agente.enviar_evento(sock, 2, evento("a medias")))
        self.assertEqual(self.total_de("corte"), 2)

    def test_07_reenvio_con_ack_perdido_no_duplica(self):
        sock, _ = self.conectar("duplicados")
        with sock:
            agente.enviar_evento(sock, 1, evento("unico"))
            agente.enviar_evento(sock, 1, evento("unico"))  # reenvio del mismo seq
        self.assertEqual(self.total_de("duplicados"), 1)

    def test_08_agente_reanuda_donde_se_quedo(self):
        """El programa agente.py envia solo las lineas nuevas tras reiniciarse."""
        bitacora = os.path.join(self.tmp.name, "equipo.log")
        estado = os.path.join(self.tmp.name, "estado.json")
        orden = [sys.executable, os.path.join(AQUI, "agente.py"), "--una-vez",
                 "--servidor", "127.0.0.1", "--puerto", str(PUERTO_COLECTOR), "--nombre", "reanuda",
                 "--archivo", bitacora, "--certificado", self.cert,
                 "--token", TOKEN_AGENTES, "--estado", estado]
        with open(bitacora, "w", encoding="utf-8") as f:
            for i in range(10):
                f.write(f"Nov 12 10:00:{i:02d} pc01 sshd[100]: Accepted password for alumno\n")
            f.write("linea a medio escribir")  # sin salto: aun no debe enviarse
        subprocess.run(orden, check=True, capture_output=True, timeout=30)
        self.assertEqual(self.total_de("reanuda"), 10)
        with open(bitacora, "a", encoding="utf-8") as f:
            f.write(" ...terminada\n")
            for i in range(4):
                f.write(f"formato libre numero {i}\n")
        subprocess.run(orden, check=True, capture_output=True, timeout=30)
        self.assertEqual(self.total_de("reanuda"), 15)  # 10 + 5, no 25
        eventos = self.api("GET", "/eventos?agente=reanuda&servicio=sshd")[1]
        self.assertEqual(eventos["total"], 10)  # el formato syslog se reconocio

    # --------------------------------------------------------------- deteccion
    def test_09_fuerza_bruta_genera_una_alerta_y_se_gestiona(self):
        sock, _ = self.conectar("victima")
        with sock:
            for seq in range(1, 6):
                agente.enviar_evento(sock, seq, evento(
                    "Failed password for invalid user admin from 10.0.0.9", "WARNING", "sshd"))
        codigo, r = self.api("GET", "/alertas?agente=victima")
        self.assertEqual(codigo, 200)
        self.assertEqual([a["regla"] for a in r["alertas"]], ["fuerza_bruta"])
        id_alerta = r["alertas"][0]["id"]

        codigo, r = self.api("PATCH", f"/alertas/{id_alerta}", {"estado": "atendida"})
        self.assertEqual((codigo, r["estado"]), (200, "atendida"))
        self.assertEqual(self.api("PATCH", f"/alertas/{id_alerta}", {"estado": "x"})[0], 400)
        self.assertEqual(self.api("DELETE", f"/alertas/{id_alerta}")[0], 204)
        self.assertEqual(self.api("GET", f"/alertas/{id_alerta}")[0], 404)

    def test_10_evento_critico_y_escalada_generan_alertas(self):
        sock, _ = self.conectar("reglas")
        with sock:
            agente.enviar_evento(sock, 1, evento("Kernel panic - not syncing", "CRITICAL", "kernel"))
            agente.enviar_evento(sock, 2, evento("alumno : user NOT in the sudoers", "WARNING", "sudo"))
            agente.enviar_evento(sock, 3, evento("Accepted password for alumno", "INFO", "sshd"))
        reglas = sorted(a["regla"] for a in self.api("GET", "/alertas?agente=reglas")[1]["alertas"])
        self.assertEqual(reglas, ["escalada_privilegios", "evento_critico"])

    # --------------------------------------------------------------------- API
    def test_11_api_autenticacion_filtros_y_errores(self):
        self.assertEqual(self.api("GET", "/eventos", token=None)[0], 401)
        self.assertEqual(self.api("GET", "/eventos", token="otro")[0], 401)
        self.assertEqual(self.api("GET", "/eventos?nivel=URGENTE")[0], 400)
        self.assertEqual(self.api("GET", "/eventos?limite=0")[0], 400)
        self.assertEqual(self.api("GET", "/eventos/999999")[0], 404)
        self.assertEqual(self.api("GET", "/no-existe")[0], 404)
        self.assertEqual(self.api("POST", "/eventos", {"a": 1})[0], 405)

        sock, _ = self.conectar("filtros")
        with sock:
            agente.enviar_evento(sock, 1, evento("disco al 91 por ciento", "WARNING", "df"))
            agente.enviar_evento(sock, 2, evento("respaldo terminado", "INFO", "backup"))
        r = self.api("GET", "/eventos?agente=filtros&nivel=WARNING&contiene=DISCO")[1]
        self.assertEqual(r["total"], 1)
        self.assertEqual(r["eventos"][0]["servicio"], "df")
        self.assertEqual(self.api("GET", f"/eventos/{r['eventos'][0]['id']}")[1]["mensaje"],
                         "disco al 91 por ciento")


if __name__ == "__main__":
    unittest.main()
