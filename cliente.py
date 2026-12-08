# =============================================================================
# LogCentral - cliente.py
# -----------------------------------------------------------------------------
# Cliente de terminal para el administrador: consume la API REST por HTTPS
# (solo biblioteca estandar: urllib + ssl).
#
#   python cliente.py estadisticas
#   python cliente.py agentes
#   python cliente.py eventos --nivel WARNING --agente lab1-pc03 --limite 20
#   python cliente.py eventos --contiene "failed password"
#   python cliente.py alertas --estado nueva
#   python cliente.py atender 3          (marca la alerta 3 como atendida)
#   python cliente.py descartar 3
#   python cliente.py eliminar 3
# =============================================================================
import argparse
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request


def pedir(args, metodo, ruta, cuerpo=None, consulta=None):
    """Hace una peticion a la API y devuelve (codigo HTTP, JSON o None)."""
    url = f"https://{args.servidor}:{args.puerto}{ruta}"
    if consulta:
        limpia = {k: v for k, v in consulta.items() if v is not None}
        if limpia:
            url += "?" + urllib.parse.urlencode(limpia)
    datos = json.dumps(cuerpo).encode("utf-8") if cuerpo is not None else None
    peticion = urllib.request.Request(url, data=datos, method=metodo)
    peticion.add_header("Authorization", f"Bearer {args.token}")
    if datos is not None:
        peticion.add_header("Content-Type", "application/json")
    # el cliente solo confia en el certificado del servidor de bitacoras
    contexto = ssl.create_default_context(cafile=args.certificado)
    try:
        with urllib.request.urlopen(peticion, context=contexto, timeout=10) as r:
            texto = r.read().decode("utf-8")
            return r.status, json.loads(texto) if texto else None
    except urllib.error.HTTPError as e:      # respuestas 4xx y 5xx
        texto = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(texto)
        except json.JSONDecodeError:
            return e.code, {"error": texto}
    except urllib.error.URLError as e:       # no hay servidor, TLS invalido, etc.
        raise SystemExit(f"No se pudo conectar con {url}: {e.reason}")


def mostrar_error(codigo, cuerpo):
    detalle = cuerpo.get("error") if isinstance(cuerpo, dict) else cuerpo
    raise SystemExit(f"Error {codigo}: {detalle}")


def cmd_eventos(args):
    codigo, r = pedir(args, "GET", "/eventos", consulta={
        "agente": args.agente, "nivel": args.nivel, "servicio": args.servicio,
        "contiene": args.contiene, "limite": args.limite})
    if codigo != 200:
        mostrar_error(codigo, r)
    for ev in reversed(r["eventos"]):        # del mas viejo al mas nuevo
        print(f"#{ev['id']:<5} {ev['fecha']}  {ev['agente']:<12} "
              f"{ev['nivel']:<8} {ev['servicio']:<12} {ev['mensaje']}")
    print(f"-- {r['total']} evento(s)")


def cmd_agentes(args):
    codigo, r = pedir(args, "GET", "/agentes")
    if codigo != 200:
        mostrar_error(codigo, r)
    for a in r["agentes"]:
        print(f"{a['nombre']:<14} {a['estado']:<13} ip={a['ip']}  "
              f"eventos={a['eventos']}  ultimo contacto={a['ultimo_contacto']}")
    print(f"-- {r['total']} agente(s)")


def cmd_alertas(args):
    codigo, r = pedir(args, "GET", "/alertas",
                      consulta={"estado": args.estado, "agente": args.agente})
    if codigo != 200:
        mostrar_error(codigo, r)
    for a in r["alertas"]:
        print(f"#{a['id']:<4} {a['creada']}  [{a['severidad']:<5}] {a['regla']:<21} "
              f"{a['agente']:<12} {a['estado']:<10} {a['descripcion']}")
    print(f"-- {r['total']} alerta(s)")


def cmd_estadisticas(args):
    codigo, r = pedir(args, "GET", "/estadisticas")
    if codigo != 200:
        mostrar_error(codigo, r)
    print(json.dumps(r, ensure_ascii=False, indent=2))


def cambiar_estado(args, estado):
    codigo, r = pedir(args, "PATCH", f"/alertas/{args.id}", cuerpo={"estado": estado})
    if codigo != 200:
        mostrar_error(codigo, r)
    print(f"Alerta #{r['id']} -> {r['estado']}")


def cmd_eliminar(args):
    codigo, r = pedir(args, "DELETE", f"/alertas/{args.id}")
    if codigo != 204:
        mostrar_error(codigo, r)
    print(f"Alerta #{args.id} eliminada")


def main():
    aqui = os.path.dirname(os.path.abspath(__file__))
    p = argparse.ArgumentParser(description="Cliente de consulta de LogCentral")
    # 127.0.0.1 y no "localhost": en Windows "localhost" prueba antes IPv6 (::1)
    # y cada conexion pierde ~2 s hasta caer en IPv4
    p.add_argument("--servidor", default="127.0.0.1")
    p.add_argument("--puerto", type=int, default=8443)
    p.add_argument("--certificado", default=os.path.join(aqui, "certificado.pem"))
    p.add_argument("--token", default=os.environ.get("LOGCENTRAL_TOKEN_API", "token-api-demo"))
    sub = p.add_subparsers(dest="comando", required=True)

    e = sub.add_parser("eventos", help="lista eventos (los mas recientes)")
    e.add_argument("--agente")
    e.add_argument("--nivel")
    e.add_argument("--servicio")
    e.add_argument("--contiene", help="texto que debe aparecer en el mensaje")
    e.add_argument("--limite", type=int, default=50)
    e.set_defaults(funcion=cmd_eventos)

    sub.add_parser("agentes", help="equipos conocidos").set_defaults(funcion=cmd_agentes)

    a = sub.add_parser("alertas", help="lista alertas")
    a.add_argument("--estado", help="nueva | atendida | descartada")
    a.add_argument("--agente")
    a.set_defaults(funcion=cmd_alertas)

    sub.add_parser("estadisticas", help="resumen general").set_defaults(funcion=cmd_estadisticas)

    for nombre, estado in (("atender", "atendida"), ("descartar", "descartada")):
        s = sub.add_parser(nombre, help=f"marca una alerta como {estado}")
        s.add_argument("id", type=int)
        s.set_defaults(funcion=lambda args, estado=estado: cambiar_estado(args, estado))

    d = sub.add_parser("eliminar", help="borra una alerta")
    d.add_argument("id", type=int)
    d.set_defaults(funcion=cmd_eliminar)

    args = p.parse_args()
    args.funcion(args)


if __name__ == "__main__":
    main()
