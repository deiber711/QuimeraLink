"""Frecuencias empíricas del índice léxico. Solo para análisis local sin alertas de listas."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from sys import argv

from analyzers.reputation import ResultadoReputacion
from evaluacion.calibrar import casos, particion
from motor.analisis import analizar
from motor.informe import generar_informe


def ajustar(filas):
    # Regresión isotónica con el algoritmo de agrupación de violadores adyacentes.
    conteos = Counter(filas)
    bloques = []
    for punto in sorted({p for p, _ in conteos}):
        positivos, negativos = conteos[punto, True], conteos[punto, False]
        bloques.append([punto, punto, positivos, positivos + negativos])
        while len(bloques) > 1:
            a, b = bloques[-2:]
            if a[2] * b[3] < b[2] * a[3]:
                break
            bloques[-2:] = [[a[0], b[1], a[2] + b[2], a[3] + b[3]]]
    return bloques


def frecuencia(puntos, bloques):
    bloque = next((b for b in bloques if puntos <= b[1]), bloques[-1])
    return bloque[2] / bloque[3]


def calcular(ruta):
    ajuste, prueba = [], []
    for enlace, positivo in casos(ruta):
        # Muestra reproducible del 10 %, antes de consultar las etiquetas.
        if sha256(enlace.encode()).digest()[0] >= 26:
            continue
        try:
            r = analizar(enlace, consultar_reputacion=lambda _: ResultadoReputacion(()))
        except ValueError:
            continue
        puntos = generar_informe(r)["puntos"]
        grupo = particion(r.dominio_registrable or r.dominio)
        (prueba if grupo < 3 else ajuste).append((puntos, positivo))
    bloques = ajustar(ajuste)
    media = sum(y for _, y in ajuste) / len(ajuste)

    def brier(funcion):
        return sum((funcion(p)-y)**2 for p, y in prueba)/len(prueba)

    return dict(muestra="PhiUSIIL · UCI 967", ajuste=len(ajuste), prueba=len(prueba),
                bloques=bloques, brier_constante=brier(lambda _: media),
                brier_isotonico=brier(lambda p: frecuencia(p, bloques)))


if __name__ == "__main__":
    print(json.dumps(calcular(Path(argv[1])), ensure_ascii=True, indent=2))
