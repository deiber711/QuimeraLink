"""Ajuste y prueba por dominio sobre el CSV original de PhiUSIIL, sin conexiones."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
from io import TextIOWrapper
import json
from pathlib import Path
from zipfile import ZipFile

from analyzers.reputation import ResultadoReputacion
from motor.analisis import analizar
from motor.informe import generar_informe


def casos(ruta):
    with ZipFile(ruta) as z, z.open("PhiUSIIL_Phishing_URL_Dataset.csv") as archivo:
        for fila in csv.DictReader(TextIOWrapper(archivo, encoding="utf-8-sig", newline="")):
            if fila["label"] not in ("0", "1"):
                raise ValueError("Etiqueta inesperada")
            yield fila["URL"], fila["label"] == "0"


def particion(dominio):
    return int.from_bytes(sha256(("ql20|" + dominio).encode()).digest()[:4], "big") % 10


def medir(filas, peso):
    contador = Counter()
    for base, marca, positivo in filas:
        alerta = base + peso * marca >= 40
        contador[("v" if positivo == alerta else "f") + ("p" if alerta else "n")] += 1
    vp, fp, vn, fn = [contador[k] for k in ("vp", "fp", "vn", "fn")]
    return dict(peso=peso, vp=vp, fp=fp, vn=vn, fn=fn, sensibilidad=vp/(vp+fn),
                falsos_positivos=fp/(fp+vn), precision=vp/max(1, vp+fp))


def elegir(filas):
    # Ensayar un único cambio. Aceptar como máximo un falso positivo adicional por mil.
    base, candidato = (medir(filas, peso) for peso in (35, 40))
    if (candidato["sensibilidad"] > base["sensibilidad"]
            and candidato["falsos_positivos"] <= base["falsos_positivos"] + .001):
        return 40
    return 35


def evaluar(ruta):
    ajuste, prueba = [], []
    omitidos = 0
    for enlace, etiqueta in casos(ruta):
        try:
            r = analizar(enlace, consultar_reputacion=lambda _: ResultadoReputacion(()))
        except ValueError:
            omitidos += 1
            continue
        grupo = particion(r.dominio_registrable or r.dominio)
        reglas = generar_informe(r)["reglas"]
        base = sum(s["puntos"] for s in reglas if s["id"] != "marca")
        marca = any(s["id"] == "marca" for s in reglas)
        (prueba if grupo < 3 else ajuste).append((base, marca, etiqueta))
    elegido = elegir(ajuste)
    return dict(sha256=sha256(ruta.read_bytes()).hexdigest(), invalidas=omitidos,
                ajuste=[medir(ajuste, p) for p in (35, 40)], peso_elegido=elegido,
                prueba=[medir(prueba, p) for p in sorted({35, elegido})])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zip", type=Path)
    args = parser.parse_args()
    print(json.dumps(evaluar(args.zip), indent=2))
