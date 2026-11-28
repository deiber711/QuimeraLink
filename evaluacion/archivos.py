"""Formatos y escrituras atómicas de los artefactos de evaluación."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile


def sha256_archivo(ruta):
    huella = sha256()
    with ruta.open("rb") as archivo:
        for bloque in iter(lambda: archivo.read(1024 * 1024), b""):
            huella.update(bloque)
    return huella.hexdigest()


def ahora_utc():
    return datetime.now(timezone.utc)


def fecha_utc(texto):
    if not isinstance(texto, str) or "T" not in texto:
        raise ValueError("Se requiere fecha y hora ISO 8601 en UTC.")
    fecha = datetime.fromisoformat(texto.removesuffix("Z") + "+00:00" if texto.endswith("Z") else texto)
    if fecha.utcoffset() != timedelta(0):
        raise ValueError("La zona horaria debe ser UTC.")
    return fecha


def _objeto(pares):
    resultado = {}
    for clave, valor in pares:
        if clave in resultado:
            raise ValueError("El JSON contiene un campo repetido.")
        resultado[clave] = valor
    return resultado


def leer_json(ruta):
    with ruta.open(encoding="utf-8-sig") as archivo:
        return json.load(archivo, object_pairs_hook=_objeto)


def leer_jsonl(ruta):
    with ruta.open(encoding="utf-8-sig") as archivo:
        for numero, linea in enumerate(archivo, 1):
            if not linea.strip():
                continue
            try:
                objeto = json.loads(linea, object_pairs_hook=_objeto)
                if not isinstance(objeto, dict):
                    raise ValueError
            except ValueError:
                raise ValueError(f"Línea {numero}: se requiere un objeto JSON válido sin campos repetidos.") from None
            yield numero, objeto


@contextmanager
def escritura_atomica(ruta, *, binario=False):
    opciones = dict(mode="wb") if binario else dict(mode="w", encoding="utf-8", newline="")
    archivo = NamedTemporaryFile(dir=ruta.parent, delete=False, prefix=".temporal-", **opciones)
    temporal = Path(archivo.name)
    try:
        with archivo:
            yield archivo
            archivo.flush()
            os.fsync(archivo.fileno())
        temporal.replace(ruta)
    finally:
        temporal.unlink(missing_ok=True)


def escribir_json(ruta, objeto):
    with escritura_atomica(ruta) as archivo:
        json.dump(objeto, archivo, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)
        archivo.write("\n")


def escribir_jsonl(ruta, objetos):
    with escritura_atomica(ruta) as archivo:
        for objeto in objetos:
            archivo.write(json.dumps(objeto, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n")
