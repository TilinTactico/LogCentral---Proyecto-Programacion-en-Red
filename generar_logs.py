# =============================================================================
# LogCentral - generar_logs.py
# -----------------------------------------------------------------------------
# Simulador para la demostracion: escribe lineas con formato syslog en un
# archivo, como lo haria un equipo real, para que el agente tenga que enviar.
#
#   python generar_logs.py bitacora_pc03.log                 actividad normal
#   python generar_logs.py bitacora_pc03.log --ataque        rafaga de fuerza bruta
#   python generar_logs.py bitacora_pc03.log --critico       un evento critico
#   python generar_logs.py bitacora_pc03.log --total 200 --pausa 0
# =============================================================================
import argparse
import random
import time

NORMALES = [
    "sshd[{pid}]: Accepted password for alumno from 192.168.1.{n} port 5{n:03d} ssh2",
    "systemd[1]: Started Session {n} of user alumno.",
    "CRON[{pid}]: (root) CMD (run-parts /etc/cron.hourly)",
    "sshd[{pid}]: Disconnected from user alumno 192.168.1.{n} port 5{n:03d}",
    "kernel: usb 1-2: new high-speed USB device number {n} using xhci_hcd",
    "sudo[{pid}]: alumno : TTY=pts/0 ; PWD=/home/alumno ; USER=root ; COMMAND=/usr/bin/apt update",
    "NetworkManager[{pid}]: <info> dhcp4 (eth0): state changed bound -> renew",
]
ATAQUE = "sshd[{pid}]: Failed password for invalid user admin from 10.0.0.{n} port 4{n:03d} ssh2"
CRITICO = "kernel: Kernel panic - not syncing: Fatal exception in interrupt"
ESCALADA = "sudo[{pid}]: alumno : user NOT in the sudoers ; TTY=pts/1 ; COMMAND=/bin/bash"


def linea(plantilla, equipo):
    marca = time.strftime("%b %d %H:%M:%S")
    cuerpo = plantilla.format(pid=random.randint(300, 9999), n=random.randint(2, 250))
    return f"{marca} {equipo} {cuerpo}\n"


def main():
    p = argparse.ArgumentParser(description="Genera lineas de bitacora de prueba")
    p.add_argument("archivo")
    p.add_argument("--equipo", default="pc03")
    p.add_argument("--total", type=int, default=10, help="lineas normales a escribir")
    p.add_argument("--pausa", type=float, default=0.5, help="segundos entre lineas")
    p.add_argument("--ataque", action="store_true", help="6 fallos de login seguidos")
    p.add_argument("--critico", action="store_true", help="un kernel panic")
    p.add_argument("--escalada", action="store_true", help="un sudo no autorizado")
    args = p.parse_args()

    if args.ataque:
        plantillas = [ATAQUE] * 6
    elif args.critico:
        plantillas = [CRITICO]
    elif args.escalada:
        plantillas = [ESCALADA]
    else:
        plantillas = [random.choice(NORMALES) for _ in range(args.total)]

    # modo "a": se agrega al final, igual que un servicio real
    with open(args.archivo, "a", encoding="utf-8") as f:
        for plantilla in plantillas:
            texto = linea(plantilla, args.equipo)
            f.write(texto)
            f.flush()
            print(texto, end="")
            time.sleep(args.pausa)


if __name__ == "__main__":
    main()
