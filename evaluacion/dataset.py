"""Validación del dataset y división reproducible por campañas."""
from collections import Counter, defaultdict
from datetime import date, datetime, time, timezone
from random import Random
import re
from urllib.parse import unquote, urlsplit

from analyzers.brand_analyzer import analizar_marca
from analyzers.url_analyzer import analizar_url
from evaluacion.archivos import escribir_json, escribir_jsonl, fecha_utc, leer_json, leer_jsonl, sha256_archivo


CLASES = ("phish", "legit")
PARTICIONES = ("desarrollo", "reservada")
SEMILLA = 1729
CAMPOS = {"id", "url", "label", "fuente", "referencia_etiqueta", "fecha_publicacion",
          "fecha_captura", "campaign_id", "dificultad", "nota"}
IDENTIFICADOR = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}\Z")
FECHA_DIA = re.compile(r"\d{4}-\d{2}-\d{2}\Z")
SEGMENTO_VARIABLE = re.compile(r"\d+|[0-9a-f]{8,}(?:-[0-9a-f]{4,})*")


def fecha_publicacion(texto):
    if texto is None:
        return None
    if isinstance(texto, str) and FECHA_DIA.fullmatch(texto):
        return datetime.combine(date.fromisoformat(texto), time(), timezone.utc)
    return fecha_utc(texto)


def cargar_dataset(ruta):
    casos = []
    ids = set()
    urls = {}
    for linea, caso in leer_jsonl(ruta):
        try:
            faltantes = CAMPOS - caso.keys()
            if faltantes:
                raise ValueError(f"Faltan campos obligatorios ({', '.join(sorted(faltantes))}).")
            for campo in ("id", "campaign_id"):
                if not isinstance(caso[campo], str) or not IDENTIFICADOR.fullmatch(caso[campo]):
                    raise ValueError(f"{campo} requiere entre 1 y 80 caracteres de identificador.")
            for campo in ("fuente", "referencia_etiqueta", "dificultad", "nota"):
                valor = caso[campo]
                if not isinstance(valor, str) or (campo != "nota" and not valor.strip()):
                    raise ValueError(f"{campo} requiere texto.")
            if caso["label"] not in CLASES:
                raise ValueError("label debe ser phish o legit.")
            fecha = fecha_publicacion(caso["fecha_publicacion"])
            captura = fecha_utc(caso["fecha_captura"])
            if fecha is not None and fecha > captura:
                raise ValueError("La publicación es posterior a la captura del enlace.")
            url = caso["url"]
            if not isinstance(url, str) or url != url.strip() or not re.match(r"https?://", url, re.I):
                raise ValueError("url requiere una dirección HTTP o HTTPS exacta.")
            clave = analizar_url(url).clave_reputacion or url
            if clave in urls:
                anterior = urls[clave]
                mensaje = "URL duplicada" if anterior["label"] == caso["label"] else "Etiquetas contradictorias"
                raise ValueError(f"{mensaje} respecto al caso {anterior['id']}.")
            if caso["id"] in ids:
                raise ValueError(f"ID repetido ({caso['id']}).")
        except ValueError as exc:
            raise ValueError(f"Línea {linea}: {exc}") from None
        ids.add(caso["id"])
        urls[clave] = caso
        casos.append(caso)
    if not casos:
        raise ValueError("El dataset está vacío.")
    return casos


def sugerir_grupos(casos):
    claves = defaultdict(list)
    for caso in casos:
        url = analizar_url(caso["url"])
        marca = analizar_marca(url).marca
        dominio = url.dominio_registrable or url.dominio
        segmentos = unquote(urlsplit(caso["url"]).path).lower().split("/")
        ruta = "/" + "/".join("*" if SEGMENTO_VARIABLE.fullmatch(s) else s for s in segmentos if s)
        claves[("mismo_dominio", marca, dominio, ruta)].append((caso, dominio))
        if marca and ruta != "/":
            claves[("entre_dominios", marca, None, ruta)].append((caso, dominio))
    sugerencias = []
    for (criterio, marca, dominio, ruta), grupo in claves.items():
        campanas = sorted({c["campaign_id"] for c, _ in grupo})
        if len(campanas) > 1 and (dominio or len({d for _, d in grupo}) > 1):
            sugerencias.append(dict(criterio=criterio, marca=marca, dominio=dominio, ruta=ruta,
                                     ids=sorted(c["id"] for c, _ in grupo), campaign_ids=campanas))
    return sugerencias


def _repartir(casos, semilla, fraccion):
    grupos = defaultdict(Counter)
    for caso in casos:
        grupos[caso["campaign_id"]][caso["label"]] += 1
    orden = sorted(grupos)
    Random(semilla).shuffle(orden)
    por_clase = {clase: [g for g in orden if grupos[g][clase]] for clase in CLASES}
    if any(len(grupos_clase) < 2 for grupos_clase in por_clase.values()):
        raise ValueError("Se necesitan al menos dos campañas por clase para incluirla en cada partición.")
    mixta = next((g for g in orden if len(grupos[g]) == 2), None)
    reservados = {mixta} if mixta is not None else {por_clase[c][0] for c in CLASES}
    totales = Counter(c["label"] for c in casos)
    reservados_clases = sum((grupos[g] for g in reservados), Counter())

    def distancia(conteos):
        return sum((conteos[c] / totales[c] - fraccion) ** 2 for c in CLASES)

    for grupo in orden:
        if grupo in reservados:
            continue
        siguiente = reservados_clases + grupos[grupo]
        if all(siguiente[c] < totales[c] for c in CLASES) and distancia(siguiente) < distancia(reservados_clases):
            reservados.add(grupo)
            reservados_clases = siguiente
    return {nombre: sorted((c for c in casos if (c["campaign_id"] in reservados) == (nombre == "reservada")),
                           key=lambda c: c["id"]) for nombre in PARTICIONES}


def dividir(ruta, destino, *, semilla=SEMILLA, fraccion=0.25):
    if not 0 < fraccion < 1:
        raise ValueError("La fracción reservada debe estar entre 0 y 1.")
    huella = sha256_archivo(ruta)
    casos = cargar_dataset(ruta)
    if sha256_archivo(ruta) != huella:
        raise ValueError("El dataset cambió durante la validación.")
    particiones = _repartir(casos, semilla, fraccion)
    destino.mkdir(parents=True)
    resumen = {}
    for nombre, datos in particiones.items():
        salida = destino / f"{nombre}.jsonl"
        escribir_jsonl(salida, datos)
        conteos = Counter(c["label"] for c in datos)
        campanas = sorted({c["campaign_id"] for c in datos})
        notas = []
        if min(conteos.values()) < 20 or len(campanas) < 10:
            notas.append("Muestra pequeña (menos de 20 casos por clase o menos de 10 campañas).")
        resumen[nombre] = dict(sha256=sha256_archivo(salida), ids=[c["id"] for c in datos],
                               campaign_ids=campanas, clases=dict(conteos), limitaciones=notas)
    escribir_json(destino / "particiones.json", dict(version=1, sha256_dataset=huella, semilla=semilla,
                  fraccion_reservada=fraccion, particiones=resumen))
    return resumen


def cargar_particion(carpeta, nombre):
    indice = leer_json(carpeta / "particiones.json")
    desarrollo, reservada = (indice["particiones"][p] for p in PARTICIONES)
    if (set(desarrollo["campaign_ids"]) & set(reservada["campaign_ids"])
            or set(desarrollo["ids"]) & set(reservada["ids"])):
        raise ValueError("Las particiones comparten casos o campañas.")
    seleccion = indice["particiones"][nombre]
    ruta = carpeta / f"{nombre}.jsonl"
    casos = cargar_dataset(ruta)
    if (sha256_archivo(ruta) != seleccion["sha256"] or [c["id"] for c in casos] != seleccion["ids"]
            or {c["campaign_id"] for c in casos} != set(seleccion["campaign_ids"])
            or dict(Counter(c["label"] for c in casos)) != seleccion["clases"]
            or set(seleccion["clases"]) != set(CLASES)):
        raise ValueError(f"La partición {nombre} no coincide con su índice o carece de una clase.")
    return indice, casos
