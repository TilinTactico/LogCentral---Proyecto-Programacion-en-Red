# =============================================================================
# LogCentral - generar_certificado.py
# -----------------------------------------------------------------------------
# Genera con OpenSSL el par llave.pem + certificado.pem (autofirmado) que usan
# el colector y la API. Se ejecuta UNA vez, en el servidor.
#
#   python generar_certificado.py                      solo localhost
#   python generar_certificado.py --ip 192.168.1.10    ademas, la IP del servidor
#
# Los agentes y el cliente verifican el nombre o la IP contra el certificado,
# asi que la direccion con la que se conectan DEBE estar incluida aqui.
# Despues copie certificado.pem (nunca llave.pem) a cada equipo con agente.
# =============================================================================
import argparse
import os
import subprocess


def main():
    aqui = os.path.dirname(os.path.abspath(__file__))
    p = argparse.ArgumentParser(description="Genera el certificado TLS de LogCentral")
    p.add_argument("--ip", action="append", default=[], help="IP del servidor (repetible)")
    p.add_argument("--dns", action="append", default=[], help="nombre DNS adicional (repetible)")
    p.add_argument("--carpeta", default=aqui)
    p.add_argument("--dias", type=int, default=365)
    args = p.parse_args()

    nombres = ["DNS:localhost"] + [f"DNS:{d}" for d in args.dns]
    nombres += ["IP:127.0.0.1"] + [f"IP:{ip}" for ip in args.ip]
    llave = os.path.join(args.carpeta, "llave.pem")
    certificado = os.path.join(args.carpeta, "certificado.pem")
    orden = [
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", llave, "-out", certificado, "-days", str(args.dias),
        "-subj", "/CN=LogCentral",
        "-addext", "subjectAltName=" + ",".join(nombres),
    ]
    # MSYS_NO_PATHCONV evita que Git Bash en Windows convierta "/CN=..." en una ruta
    entorno = dict(os.environ, MSYS_NO_PATHCONV="1")
    try:
        subprocess.run(orden, check=True, env=entorno, capture_output=True, text=True)
    except FileNotFoundError:
        raise SystemExit("No se encontro 'openssl' en el PATH.")
    except subprocess.CalledProcessError as e:
        raise SystemExit(f"OpenSSL fallo:\n{e.stderr}")
    print(f"Listo:\n  {certificado}  (publico: copiar a los agentes)\n"
          f"  {llave}  (privada: solo en el servidor)\n"
          f"Valido para: {', '.join(nombres)}")


if __name__ == "__main__":
    main()
