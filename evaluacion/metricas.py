"""Métricas de clasificación, comparaciones pareadas y remuestreo de campañas."""
from collections import Counter, defaultdict
from itertools import groupby
from math import ceil, floor
from random import Random
from unicodedata import normalize

from evaluacion.dataset import fecha_publicacion
from motor.informe import PESOS, UMBRALES, dictaminar


MODOS = ("A", "B", "C")
POLITICAS = ("excluir", "sin_alerta")
CELDAS = ("VP", "FP", "FN", "VN")
RATIOS = dict(sensibilidad=(0, (0, 2)), precision=(0, (0, 1)), tasa_falsos_positivos=(1, (1, 3)))
DIFICULTADES = {
    "ordinaria": "Ordinaria", "ordinario": "Ordinaria", "pagos": "Pagos",
    "autenticacion_delegada": "Autenticación delegada", "seguimiento_envios": "Seguimiento de envíos",
    "dificil": "Difícil", "alta": "Difícil", "otra": "Otra dificultad", "otro": "Otra dificultad",
}


def recalcular(casos, evidencias, corte):
    filas = []
    for numero, (caso, registro) in enumerate(zip(casos, evidencias, strict=True), 1):
        if caso["id"] != registro["id"]:
            raise ValueError("El orden de los casos no coincide con la evidencia.")
        evidencia = registro["evidencia"]
        reglas = evidencia["reglas"]
        nombres = {r["id"] for r in reglas}
        if len(nombres) != len(reglas) or any(PESOS.get(r["id"]) != r["puntos"] for r in reglas):
            raise ValueError("Los puntos guardados no corresponden a la versión de reglas.")
        reputacion = registro["reputacion"]
        decisiones = {m: dictaminar(evidencia, m, limitaciones_reputacion=reputacion["limitaciones"])
                      for m in MODOS}
        if decisiones["C"] != {k: registro["dictamen_original"][k] for k in decisiones["C"]}:
            raise ValueError("El recálculo C difiere del dictamen completo original.")
        fecha = fecha_publicacion(caso["fecha_publicacion"])
        filas.append(dict(caso=caso, alias=f"Caso {numero:04d}", decisiones=decisiones, evidencia=evidencia,
                          reputacion=reputacion["estado"], posterior=fecha is not None and fecha > corte,
                          publicacion_conocida=fecha is not None))
    return filas


def alerta(decision, umbral):
    return decision["puntos"] >= umbral


def inconcluso(decision):
    return decision["nivel"] == "Inconcluso"


def _proporcion(numerador, denominador):
    return dict(numerador=numerador, denominador=denominador,
                valor=numerador / denominador if denominador else None)


def _cuantil(ordenados, p):
    indice = p * (len(ordenados) - 1)
    inferior, superior = floor(indice), ceil(indice)
    return ordenados[inferior] + (ordenados[superior] - ordenados[inferior]) * (indice - inferior)


def _estimar(por_campana, indices, *, campanas, semilla, remuestreos):
    dimensiones = 1 + max(i for numerador, denominadores in indices.values() for i in (*denominadores, numerador))
    grupos = [por_campana.get(k, {}) for k in campanas]
    totales = [sum(g.get(i, 0) for g in grupos) for i in range(dimensiones)]
    medidas = {k: _proporcion(totales[n], sum(totales[i] for i in d)) for k, (n, d) in indices.items()}
    muestras = defaultdict(list)
    if por_campana:
        vectores = [tuple(g.get(i, 0) for i in range(dimensiones)) for g in grupos]
        azar = Random(semilla)
        for _ in range(remuestreos):
            simulados = [sum(columna) for columna in zip(*azar.choices(vectores, k=len(vectores)))]
            for k, (n, d) in indices.items():
                denominador = sum(simulados[i] for i in d)
                if denominador:
                    muestras[k].append(simulados[n] / denominador)
    for k, medida in medidas.items():
        muestra = sorted(muestras[k])
        medida["ic95"] = [_cuantil(muestra, p) for p in (0.025, 0.975)] if muestra else None
        medida["remuestreos_validos"] = len(muestra)
    return totales, medidas


def _celda(label, con_alerta):
    return (0 if con_alerta else 2) + (label == "legit")


def _matriz(filas, modo, umbral, politica, **opciones):
    por_campana = defaultdict(Counter)
    inconclusos = Counter()
    parciales = Counter()
    excluidos = 0
    alertas_parciales = 0
    for fila in filas:
        decision = fila["decisiones"][modo]
        label = fila["caso"]["label"]
        con_alerta = alerta(decision, umbral)
        if decision["cobertura"] == "parcial":
            parciales[label] += 1
            alertas_parciales += con_alerta
        if inconcluso(decision):
            inconclusos[label] += 1
            if politica == "excluir":
                excluidos += 1
                continue
        por_campana[fila["caso"]["campaign_id"]][_celda(label, con_alerta)] += 1
    totales, razones = _estimar(por_campana, RATIOS, **opciones)
    return dict(modo=modo, umbral=umbral, politica=politica, n=len(filas) - excluidos,
                **dict(zip(CELDAS, totales)), **razones,
                inconclusos=dict(inconclusos), cobertura_parcial=dict(parciales),
                alertas_parciales=alertas_parciales)


def _aporte(filas, umbral, **opciones):
    grupos = {"ausencia_posterior": defaultdict(Counter), "reputacion_desconocida": defaultdict(Counter)}
    for fila in filas:
        caso = fila["caso"]
        if caso["label"] != "phish":
            continue
        if fila["reputacion"] == "ausencia_comprobada" and fila["posterior"]:
            grupo = grupos["ausencia_posterior"]
        elif fila["reputacion"] == "desconocido":
            grupo = grupos["reputacion_desconocida"]
        else:
            continue
        grupo[caso["campaign_id"]][0 if alerta(fila["decisiones"]["B"], umbral) else 1] += 1
    return {clave: _estimar(grupo, {"detecciones": (0, (0, 1))}, **opciones)[1]["detecciones"]
            for clave, grupo in grupos.items()}


def _coste(filas, umbral, **opciones):
    dificultades = defaultdict(Counter)
    publicas = defaultdict(Counter)
    por_campana = defaultdict(Counter)
    todos = Counter()
    for fila in filas:
        caso = fila["caso"]
        if caso["label"] != "legit":
            continue
        a, c = (alerta(fila["decisiones"][m], umbral) for m in ("A", "C"))
        conteo = dict(n=1, A=int(a), C=int(c), adicionales=int(c and not a))
        dificultad = caso["dificultad"]
        clave = normalize("NFKD", dificultad.strip().casefold()).encode("ascii", "ignore").decode()
        clave = "_".join(clave.split())
        dificultades[dificultad].update(conteo)
        publicas[DIFICULTADES.get(clave, "Otra dificultad")].update(conteo)
        todos.update(conteo)
        por_campana[caso["campaign_id"]][0 if conteo["adicionales"] else 1] += 1
    tasa = _estimar(por_campana, {"adicionales": (0, (0, 1))}, **opciones)[1]["adicionales"]
    return dict(totales=dict(todos), por_dificultad_publica=dict(publicas),
                por_dificultad_privada=dict(dificultades), tasa_adicional=tasa)


def _ablacion(filas):
    filas_ablacion = []
    for regla in PESOS:
        cambios = [Counter() for _ in UMBRALES]
        activaciones = 0
        for fila in filas:
            original = fila["decisiones"]["C"]
            if all(r["id"] != regla for r in original["reglas"]):
                continue
            activaciones += 1
            reducida = dictaminar(fila["evidencia"], omitir=regla)
            for umbral, delta in zip(UMBRALES, cambios):
                celda = "VP" if fila["caso"]["label"] == "phish" else "FP"
                delta[celda] += int(alerta(reducida, umbral)) - int(alerta(original, umbral))
        filas_ablacion.extend(dict(regla=regla, umbral=u, activaciones=activaciones, delta_vp=d["VP"],
                                   delta_fp=d["FP"]) for u, d in zip(UMBRALES, cambios))
    return filas_ablacion


def _curva(filas, modo, politica):
    puntos = []
    for fila in filas:
        decision = fila["decisiones"][modo]
        inc = inconcluso(decision)
        if inc and politica == "excluir":
            continue
        puntos.append((-1 if inc else decision["puntos"], fila["caso"]["label"] == "phish"))
    positivos = sum(p for _, p in puntos)
    negativos = len(puntos) - positivos
    if not positivos or not negativos:
        return None
    curva = [dict(umbral=None, sensibilidad=0.0, tasa_falsos_positivos=0.0, precision=None, VP=0, FP=0)]
    vp = fp = 0
    for score, grupo in groupby(sorted(puntos, reverse=True), key=lambda par: par[0]):
        etiquetas = [positiva for _, positiva in grupo]
        vp += sum(etiquetas)
        fp += len(etiquetas) - sum(etiquetas)
        curva.append(dict(umbral=score, sensibilidad=vp / positivos, tasa_falsos_positivos=fp / negativos,
                          precision=vp / (vp + fp), VP=vp, FP=fp))
    return curva


def calcular(filas, *, semilla, remuestreos):
    campanas = sorted({f["caso"]["campaign_id"] for f in filas})
    opciones = dict(campanas=campanas, semilla=semilla, remuestreos=remuestreos)
    return dict(
        clases=dict(Counter(f["caso"]["label"] for f in filas)),
        campanas=len(campanas),
        reputacion=dict(Counter(f["reputacion"] for f in filas)),
        phish_sin_fecha_publicacion=sum(f["caso"]["label"] == "phish" and not f["publicacion_conocida"] for f in filas),
        matrices=[_matriz(filas, m, u, p, **opciones) for p in POLITICAS for m in MODOS for u in UMBRALES],
        aporte={u: _aporte(filas, u, **opciones) for u in UMBRALES},
        coste={u: _coste(filas, u, **opciones) for u in UMBRALES},
        ablacion=_ablacion(filas),
        curvas={p: {m: _curva(filas, m, p) for m in MODOS} for p in POLITICAS},
    )
