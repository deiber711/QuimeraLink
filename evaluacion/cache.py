"""Copia consistente de las fuentes disponibles en una fecha de corte."""
from contextlib import closing
import sqlite3
from time import monotonic

from analyzers import reputation as rep
from evaluacion.archivos import ahora_utc, escribir_json, fecha_utc, leer_json, sha256_archivo


def _metadatos(ruta, corte):
    with closing(sqlite3.connect(ruta.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        tabla = db.execute("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'listas'").fetchone()
        filas = {fila[0]: fila[1:] for fila in db.execute(
            "SELECT fuente, fecha_lista, descarga FROM listas"
        )} if tabla else {}
    fuentes = []
    for fuente in rep.FUENTES:
        fila = filas.get(fuente.nombre)
        fecha = descarga = None
        if fila is None:
            estado = "sin_copia"
        else:
            try:
                fecha, descarga = map(rep._fecha_iso, fila)
            except ValueError:
                estado = "fecha_invalida"
            else:
                if descarga > corte or fecha > corte:
                    estado = "posterior_al_corte"
                elif corte - fecha > rep.VIGENCIA:
                    estado = "vencida"
                else:
                    estado = "vigente"
        fuentes.append(dict(fuente=fuente.nombre, regla=fuente.regla, estado=estado,
                            vigente=estado == "vigente", fecha_lista=fecha.isoformat() if fecha else None,
                            descarga=descarga.isoformat() if descarga else None))
    return fuentes


def congelar(origen, carpeta, corte=None):
    inicio = ahora_utc()
    corte = inicio if corte is None else fecha_utc(corte)
    if corte > inicio:
        raise ValueError("La fecha de corte está en el futuro.")
    if not origen.is_file():
        raise ValueError("Falta la caché local de reputación. Proporciona una copia SQLite existente.")
    carpeta.mkdir(parents=True)
    temporal = carpeta / ".copia.sqlite3"
    ruta = carpeta / "reputacion.sqlite3"
    limite = monotonic() + 30

    def verificar_plazo(*_):
        if monotonic() > limite:
            raise TimeoutError("La copia de SQLite superó el plazo de 30 segundos.")

    try:
        with closing(sqlite3.connect(origen.resolve().as_uri() + "?mode=ro", uri=True, timeout=1)) as fuente:
            with closing(sqlite3.connect(temporal)) as copia:
                fuente.backup(copia, pages=256, progress=verificar_plazo, sleep=0.1)
                copia.execute("PRAGMA journal_mode=DELETE")
                if copia.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                    raise ValueError("SQLite detectó una inconsistencia en la copia.")
        fuentes = _metadatos(temporal, corte)
        temporal.replace(ruta)
    finally:
        temporal.unlink(missing_ok=True)
    resumen = dict(version=1, corte=corte.isoformat(), copiada_en=ahora_utc().isoformat(),
                   vigencia_segundos=int(rep.VIGENCIA.total_seconds()), sha256=sha256_archivo(ruta),
                   fuentes=fuentes)
    escribir_json(carpeta / "cache.json", resumen)
    return resumen


def cargar_cache(carpeta):
    resumen = leer_json(carpeta / "cache.json")
    ruta = carpeta / "reputacion.sqlite3"
    corte = fecha_utc(resumen["corte"])
    if (resumen["version"] != 1 or resumen["sha256"] != sha256_archivo(ruta)
            or resumen["fuentes"] != _metadatos(ruta, corte)):
        raise ValueError("La caché congelada no coincide con su manifiesto.")
    return ruta, corte, resumen
