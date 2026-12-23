"""Actualización opcional del catálogo de escritorio desde el repositorio del proyecto."""
from base64 import b64decode
from datetime import date
from hashlib import sha1, sha256
import json
from pathlib import Path
import os
import ssl
from tempfile import NamedTemporaryFile
from threading import Lock
from time import monotonic
from urllib.parse import urlsplit

from motor.dominios import DATOS, dominio_registrable, normalizar_dominio
from motor.red import solicitar_publico

ORIGEN = "https://api.github.com/repos/deiber711/QuimeraLink/contents/datos_dominios/marcas.json?ref=main"
MAX = 1_000_000
_bloqueo = Lock()


def ruta():
    return Path(os.environ.get("LOCALAPPDATA", Path.home())) / "QuimeraLink" / "catalogo.json"


def integrado():
    return json.loads((DATOS / "marcas.json").read_text(encoding="utf8"))


def validar(datos):
    def exigir(condicion):
        if not condicion:
            raise ValueError("Catálogo inválido.")

    def direccion(host, fuente):
        exigir(isinstance(host, str) and normalizar_dominio(host)[0] == host and "." in host)
        exigir(isinstance(fuente, str) and fuente.startswith("https://") and urlsplit(fuente).hostname)

    exigir(isinstance(datos, dict) and isinstance(datos.get("fecha_revision"), str))
    date.fromisoformat(datos["fecha_revision"])
    fichas = datos.get("marcas")
    exigir(isinstance(fichas, list) and 1 <= len(fichas) <= 2000)
    nombres = set()
    for f in fichas:
        exigir(isinstance(f, dict) and isinstance(f.get("nombre"), str) and 0 < len(f["nombre"]) <= 100)
        exigir(f["nombre"] not in nombres and isinstance(f.get("categoria"), str))
        nombres.add(f["nombre"])
        exigir(any(f.get(k) for k in ("dominios", "hosts", "autenticacion")))
        for k in ("distintivos", "contextuales"):
            entradas = f.get(k, [])
            exigir(isinstance(entradas, list) and len(entradas) <= 100)
            exigir(all(isinstance(a, str) and 0 < len(a) <= 80 and a.isalnum() for a in entradas))
        for k in ("dominios", "hosts", "autenticacion", "proveedores_autenticacion", "parecidos_verificados"):
            exigir(isinstance(f.get(k, {}), dict))
            for host, fuente in f.get(k, {}).items():
                direccion(host, fuente)
                if k == "dominios":
                    exigir(dominio_registrable(host) == host)
    exigir(isinstance(datos.get("plataformas_autenticacion"), list))
    for plataforma in datos["plataformas_autenticacion"]:
        exigir(isinstance(plataforma, dict) and isinstance(plataforma.get("proveedor"), str))
        direccion(plataforma.get("sufijo"), plataforma.get("fuente"))
    return datos


def descargar():
    with solicitar_publico(ORIGEN, ssl.create_default_context(), monotonic() + 12,
                           aceptar="application/vnd.github+json", agente="QuimeraLink") as respuesta:
        if respuesta.status != 200:
            raise ValueError("No se pudo consultar el catálogo del proyecto.")
        crudo = respuesta.read(MAX * 2 + 1)
    if len(crudo) > MAX * 2:
        raise ValueError("Respuesta demasiado grande.")
    contenido = json.loads(crudo)
    archivo = b64decode("".join(contenido["content"].split()), validate=True)
    # Identificador del objeto Git devuelto por la API. El origen se autentica por HTTPS.
    prefijo = f"blob {len(archivo)}\0".encode()
    if len(archivo) > MAX or sha1(prefijo + archivo, usedforsecurity=False).hexdigest() != contenido["sha"]:
        raise ValueError("No se pudo verificar la copia.")
    return validar(json.loads(archivo))


def huella(datos):
    return sha256(json.dumps(datos, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def leer():
    base = integrado()
    try:
        with ruta().open("rb") as f:
            copia = json.loads(f.read(MAX * 3 + 1))
        actual = validar(copia["actual"])
        if huella(actual) != copia["huella"] or actual["fecha_revision"] < base["fecha_revision"]:
            return base, None
        previa = copia.get("anterior")
        if previa and huella(previa) == copia.get("huella_previa"):
            return actual, validar(previa)
        return actual, None
    except (TypeError, AttributeError, KeyError, RecursionError, OSError, ValueError):
        return base, None


def guardar(actual, previa):
    destino = ruta()
    destino.parent.mkdir(parents=True, exist_ok=True)
    temporal = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf8", dir=destino.parent, delete=False) as archivo:
            temporal = Path(archivo.name)
            json.dump(dict(actual=actual, huella=huella(actual), anterior=previa,
                           huella_previa=huella(previa)), archivo, ensure_ascii=False)
        temporal.replace(destino)
    finally:
        if temporal:
            temporal.unlink(missing_ok=True)


def actualizar(restaurar=False):
    from analyzers.brand_analyzer import activar_catalogo
    with _bloqueo:
        actual, anterior = leer()
        nueva = anterior if restaurar else descargar()
        if nueva is None:
            raise ValueError("No hay una copia anterior disponible.")
        if not restaurar and nueva["fecha_revision"] <= actual["fecha_revision"]:
            return "El catálogo está al día."
        previo = {f["nombre"]: f for f in actual["marcas"]}
        siguiente = {f["nombre"]: f for f in nueva["marcas"]}
        if not restaurar and not previo.keys() <= siguiente.keys():
            raise ValueError("La actualización omite entidades del catálogo.")
        cambios = [nombre for nombre, f in siguiente.items() if previo.get(nombre) != f]
        guardar(nueva, None if restaurar else actual)
        activar_catalogo(nueva)
        return "Copia anterior restaurada." if restaurar else "Catálogo actualizado. " + ", ".join(cambios[:8])
