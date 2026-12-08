# LogCentral

Sistema de centralización de bitácoras para la red local de un laboratorio de cómputo. Proyecto Integrador de Programación en Red (NRC 19141), Universidad Veracruzana.

Un **agente** en cada equipo lee su archivo de bitácora y envía cada línea nueva, por TCP con TLS, a un **servidor central**. El servidor atiende a varios agentes a la vez, guarda los eventos, detecta los sospechosos (fuerza bruta, eventos críticos, intentos fallidos de `sudo`) y ofrece una **API REST por HTTPS** para consultarlos. Si la red o el servidor se caen, el agente reconecta solo y reenvía lo pendiente sin perder ni duplicar eventos.

El diseño completo (arquitectura, protocolo, API con ejemplos y pseudocódigo) está en [DISENO.md](DISENO.md).

## Requisitos

- Python 3.10 o superior. Solo se usa la biblioteca estándar: no hay que instalar paquetes.
- OpenSSL en el `PATH`, únicamente para generar el certificado.

## Puesta en marcha

Todos los comandos se ejecutan dentro de esta carpeta. El orden importa: primero el certificado, después el servidor y al final los agentes.

**1. Generar el certificado (una sola vez, en el servidor).** Incluya la IP con la que los agentes llegarán al servidor; sin `--ip` solo sirve en la misma máquina.

```bash
python generar_certificado.py --ip 192.168.1.10
```

Esto crea `certificado.pem` (público) y `llave.pem` (privada). Copie **solo** `certificado.pem` a cada equipo con agente; la llave nunca sale del servidor.

**2. Arrancar el servidor.**

```bash
python servidor.py
```

Escucha agentes en el puerto **6514** y la API en el **8443**. En Windows, permita ambos puertos en el firewall si los agentes están en otras máquinas.

**3. Arrancar un agente en cada equipo.**

```bash
python agente.py --servidor 192.168.1.10 --nombre lab1-pc03 --archivo bitacora_pc03.log
```

**4. Consultar desde el equipo del administrador.**

```bash
python cliente.py --servidor 192.168.1.10 estadisticas
```

Otras consultas del cliente:

| Comando | Qué hace |
|---|---|
| `python cliente.py agentes` | Equipos conocidos y si están conectados |
| `python cliente.py eventos --nivel WARNING --limite 20` | Eventos recientes; filtros `--agente`, `--nivel`, `--servicio`, `--contiene` |
| `python cliente.py alertas --estado nueva` | Alertas, filtrables por estado y por agente |
| `python cliente.py atender 3` | Marca la alerta 3 como atendida |
| `python cliente.py descartar 3` | Marca la alerta 3 como descartada |
| `python cliente.py eliminar 3` | Borra la alerta 3 |

Todos los programas aceptan `--help`.

## Prueba rápida en una sola máquina

Sin `--servidor`, todos los programas usan `127.0.0.1`. Abra cuatro terminales en esta carpeta:

```bash
python generar_certificado.py
```

```bash
python servidor.py
```

```bash
python agente.py --nombre lab1-pc03 --archivo pc03.log
```

```bash
python generar_logs.py pc03.log --ataque
```

```bash
python cliente.py alertas
```

Debe aparecer una alerta `fuerza_bruta`. `generar_logs.py` también acepta `--critico` y `--escalada`, o sin opciones escribe actividad normal.

## Pruebas automáticas

```bash
python pruebas.py -v
```

Levantan un servidor real en puertos de prueba (16514 y 18443) con certificado y datos temporales, y comprueban framing, autenticación, manejo de errores, concurrencia con 5 agentes simultáneos, desconexión a mitad de un mensaje, reanudación del agente, reglas de detección y la API. No modifican los datos de `datos/`.

## Tokens

Los agentes y la API se autentican con tokens. Los valores por defecto son de demostración, y el servidor lo avisa al arrancar. Para cambiarlos, defina estas variables de entorno antes de arrancar **cada** programa, con el mismo valor en el servidor y en los clientes:

| Variable | La usan |
|---|---|
| `LOGCENTRAL_TOKEN_AGENTES` | `servidor.py` y `agente.py` |
| `LOGCENTRAL_TOKEN_API` | `servidor.py` y `cliente.py` |

## Archivos

| Archivo | Contenido |
|---|---|
| `servidor.py` | Colector TCP/TLS concurrente y arranque de la API |
| `api.py` | API REST sobre HTTPS |
| `almacen.py` | Eventos, alertas y agentes compartidos entre hilos; persistencia |
| `detector.py` | Reglas de detección |
| `protocolo.py` | Framing y validación de mensajes (compartido por agente y servidor) |
| `agente.py` | Lectura de la bitácora, normalización y envío con reintentos |
| `cliente.py` | Cliente de terminal de la API |
| `generar_certificado.py` | Certificado TLS autofirmado con OpenSSL |
| `generar_logs.py` | Bitácoras simuladas para demostraciones |
| `pruebas.py` | Pruebas automáticas de extremo a extremo |

Archivos que se generan al usarlo y **no** se versionan: `llave.pem`, `certificado.pem`, la carpeta `datos/` (eventos y alertas del servidor) y `estado_*.json` (avance de cada agente).

## Autoría

- GitHub: [@Esperilla](https://github.com/Esperilla)
- GitHub: [@TilinTactico](https://github.com/TilinTactico)
- GitHub: [@Solar016](https://github.com/Solar016)
