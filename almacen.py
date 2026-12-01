# =============================================================================
# LogCentral - almacen.py
# -----------------------------------------------------------------------------
# Estado compartido del servidor: eventos, alertas y agentes.
# Lo usan A LA VEZ los hilos del colector (uno por agente) y los de la API REST,
# por eso todo acceso pasa por un threading.Lock (seccion critica).
#
# Persistencia:
#   datos/eventos.jsonl  un evento JSON por linea; solo se agrega al final
#                        (append), asi un corte de luz daña a lo mas una linea.
#   datos/alertas.json   lista de alertas; se reescribe completa (son pocas).
# =============================================================================
import json
import os
import threading
import time


def ahora():
    """Fecha y hora local en formato ISO 8601 (2026-11-12T18:39:05)."""
    return time.strftime("%Y-%m-%dT%H:%M:%S")


class Almacen:
    def __init__(self, carpeta):
        os.makedirs(carpeta, exist_ok=True)
        self.ruta_eventos = os.path.join(carpeta, "eventos.jsonl")
        self.ruta_alertas = os.path.join(carpeta, "alertas.json")
        self.lock = threading.Lock()
        self.eventos = []
        self.alertas = []
        self.agentes = {}  # nombre -> {estado, ip, ultimo_contacto, ultimo_seq, eventos}
        self._cargar()
        # el archivo queda abierto en modo append durante toda la ejecucion
        self._archivo = open(self.ruta_eventos, "a", encoding="utf-8")

    # ---------------------------------------------------------------- carga
    def _cargar(self):
        """Reconstruye el estado en memoria a partir de lo que hay en disco."""
        try:
            with open(self.ruta_eventos, encoding="utf-8") as f:
                for linea in f:
                    try:
                        ev = json.loads(linea)
                    except json.JSONDecodeError:
                        continue  # linea truncada por un apagado: se ignora
                    self.eventos.append(ev)
                    ag = self._agente(ev["agente"])
                    ag["ultimo_seq"] = max(ag["ultimo_seq"], ev["seq"])
                    ag["eventos"] += 1
                    ag["ultimo_contacto"] = ev["recibido"]
                    ag["ip"] = ev.get("ip")
        except FileNotFoundError:
            pass
        try:
            with open(self.ruta_alertas, encoding="utf-8") as f:
                self.alertas = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            self.alertas = []

    def _agente(self, nombre):
        """Devuelve (creandolo si hace falta) el registro de un agente."""
        return self.agentes.setdefault(nombre, {
            "nombre": nombre, "estado": "desconectado", "ip": None,
            "ultimo_contacto": None, "ultimo_seq": 0, "eventos": 0,
        })

    def _guardar_alertas(self):
        # se escribe a un temporal y se renombra: el archivo nunca queda a medias
        temporal = self.ruta_alertas + ".tmp"
        with open(temporal, "w", encoding="utf-8") as f:
            json.dump(self.alertas, f, ensure_ascii=False, indent=2)
        os.replace(temporal, self.ruta_alertas)

    # -------------------------------------------------------------- agentes
    def registrar_conexion(self, nombre, ip):
        """Marca al agente como conectado y devuelve su ultimo seq confirmado."""
        with self.lock:
            ag = self._agente(nombre)
            ag.update(estado="conectado", ip=ip, ultimo_contacto=ahora())
            return ag["ultimo_seq"]

    def registrar_desconexion(self, nombre):
        with self.lock:
            self._agente(nombre)["estado"] = "desconectado"

    def registrar_contacto(self, nombre):
        with self.lock:
            self._agente(nombre)["ultimo_contacto"] = ahora()

    def listar_agentes(self):
        with self.lock:
            return [dict(a) for a in self.agentes.values()]

    # -------------------------------------------------------------- eventos
    def guardar_evento(self, agente, seq, evento, ip):
        """Guarda un evento y devuelve el registro creado.
        Devuelve None si es un duplicado (seq ya confirmado): pasa cuando el
        agente reenvia un evento cuyo ACK se perdio al caerse la conexion."""
        with self.lock:
            ag = self._agente(agente)
            if seq <= ag["ultimo_seq"]:
                return None
            registro = {
                "id": len(self.eventos) + 1,
                "agente": agente,
                "seq": seq,
                "ip": ip,
                "recibido": ahora(),
                "fecha": evento["fecha"],
                "nivel": evento["nivel"],
                "servicio": evento["servicio"],
                "mensaje": evento["mensaje"],
            }
            # primero a disco y despues a memoria: si falla la escritura, el
            # evento no se confirma (no se envia ACK) y el agente lo reintenta
            self._archivo.write(json.dumps(registro, ensure_ascii=False) + "\n")
            self._archivo.flush()
            self.eventos.append(registro)
            ag["ultimo_seq"] = seq
            ag["eventos"] += 1
            ag["ultimo_contacto"] = registro["recibido"]
            return registro

    def consultar_eventos(self, agente=None, nivel=None, servicio=None,
                          contiene=None, limite=100):
        """Devuelve los eventos mas recientes que cumplen TODOS los filtros."""
        with self.lock:
            copia = list(self.eventos)
        resultado = []
        for ev in reversed(copia):  # del mas nuevo al mas viejo
            if agente and ev["agente"] != agente:
                continue
            if nivel and ev["nivel"] != nivel:
                continue
            if servicio and ev["servicio"] != servicio:
                continue
            if contiene and contiene.lower() not in ev["mensaje"].lower():
                continue
            resultado.append(ev)
            if len(resultado) >= limite:
                break
        return resultado

    def obtener_evento(self, id_evento):
        with self.lock:
            if 1 <= id_evento <= len(self.eventos):
                return self.eventos[id_evento - 1]
            return None

    # -------------------------------------------------------------- alertas
    def crear_alerta(self, regla, severidad, agente, descripcion, evento_id):
        with self.lock:
            alerta = {
                "id": max((a["id"] for a in self.alertas), default=0) + 1,
                "regla": regla,
                "severidad": severidad,
                "agente": agente,
                "descripcion": descripcion,
                "evento_id": evento_id,
                "creada": ahora(),
                "estado": "nueva",
            }
            self.alertas.append(alerta)
            self._guardar_alertas()
            return alerta

    def listar_alertas(self, estado=None, agente=None):
        with self.lock:
            return [dict(a) for a in self.alertas
                    if (not estado or a["estado"] == estado)
                    and (not agente or a["agente"] == agente)]

    def obtener_alerta(self, id_alerta):
        with self.lock:
            for a in self.alertas:
                if a["id"] == id_alerta:
                    return dict(a)
            return None

    def cambiar_estado_alerta(self, id_alerta, estado):
        with self.lock:
            for a in self.alertas:
                if a["id"] == id_alerta:
                    a["estado"] = estado
                    self._guardar_alertas()
                    return dict(a)
            return None

    def eliminar_alerta(self, id_alerta):
        with self.lock:
            for i, a in enumerate(self.alertas):
                if a["id"] == id_alerta:
                    del self.alertas[i]
                    self._guardar_alertas()
                    return True
            return False

    # ---------------------------------------------------------- estadisticas
    def estadisticas(self):
        with self.lock:
            por_nivel, por_agente = {}, {}
            for ev in self.eventos:
                por_nivel[ev["nivel"]] = por_nivel.get(ev["nivel"], 0) + 1
                por_agente[ev["agente"]] = por_agente.get(ev["agente"], 0) + 1
            return {
                "eventos_totales": len(self.eventos),
                "eventos_por_nivel": por_nivel,
                "eventos_por_agente": por_agente,
                "agentes_conectados": sum(1 for a in self.agentes.values()
                                          if a["estado"] == "conectado"),
                "agentes_conocidos": len(self.agentes),
                "alertas_nuevas": sum(1 for a in self.alertas if a["estado"] == "nueva"),
                "alertas_totales": len(self.alertas),
            }

    def cerrar(self):
        with self.lock:
            self._archivo.close()
