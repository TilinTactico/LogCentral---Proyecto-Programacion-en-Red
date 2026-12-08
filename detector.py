# =============================================================================
# LogCentral - detector.py
# -----------------------------------------------------------------------------
# Deteccion de eventos sospechosos con reglas simples y explicables.
# La ventaja de centralizar es que las reglas ven los eventos de TODOS los
# equipos conforme llegan, no despues del incidente.
#
# Reglas:
#   fuerza_bruta          UMBRAL o mas fallos de autenticacion del mismo agente
#                         dentro de VENTANA segundos             (severidad alta)
#   evento_critico        cualquier evento con nivel CRITICAL    (severidad alta)
#   escalada_privilegios  intento fallido de sudo/su             (severidad media)
# =============================================================================
import re
import threading
import time
from collections import deque

UMBRAL_FALLOS = 5
VENTANA_SEG = 60

RE_FALLO_LOGIN = re.compile(
    r"failed password|authentication failure|invalid user|"
    r"inicio de sesi[oó]n fallido|contrase[nñ]a incorrecta", re.IGNORECASE)
RE_ESCALADA = re.compile(
    r"not in the sudoers|incorrect password attempts|su: .*fail", re.IGNORECASE)


class Detector:
    def __init__(self, almacen, umbral=UMBRAL_FALLOS, ventana=VENTANA_SEG):
        self.almacen = almacen
        self.umbral = umbral
        self.ventana = ventana
        self.lock = threading.Lock()  # los hilos de varios agentes entran a la vez
        self.fallos = {}              # agente -> deque con la hora de cada fallo

    def analizar(self, evento):
        """Aplica las reglas a un evento recien guardado.
        Devuelve la lista de alertas que se generaron (puede ser vacia)."""
        alertas = []
        agente, mensaje = evento["agente"], evento["mensaje"]

        if evento["nivel"] == "CRITICAL":
            alertas.append(self.almacen.crear_alerta(
                "evento_critico", "alta", agente,
                f"Evento critico en {evento['servicio']}: {mensaje[:120]}", evento["id"]))

        if RE_ESCALADA.search(mensaje):
            alertas.append(self.almacen.crear_alerta(
                "escalada_privilegios", "media", agente,
                f"Intento fallido de elevar privilegios: {mensaje[:120]}", evento["id"]))

        if RE_FALLO_LOGIN.search(mensaje) and self._supera_umbral(agente):
            alertas.append(self.almacen.crear_alerta(
                "fuerza_bruta", "alta", agente,
                f"{self.umbral} fallos de autenticacion en menos de {self.ventana} s",
                evento["id"]))
        return alertas

    def _supera_umbral(self, agente):
        """Ventana deslizante: registra el fallo y dice si se alcanzo el umbral."""
        t = time.monotonic()
        with self.lock:
            cola = self.fallos.setdefault(agente, deque())
            cola.append(t)
            while cola and t - cola[0] > self.ventana:  # descarta los fallos viejos
                cola.popleft()
            if len(cola) >= self.umbral:
                cola.clear()  # reinicia el conteo: una alerta por rafaga, no una por fallo
                return True
            return False
