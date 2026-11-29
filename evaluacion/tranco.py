"""Prepara una muestra reproducible de candidatos de Tranco para revisión."""
from collections import Counter
import csv
from hashlib import sha256
import re

from motor.dominios import DATOS, normalizar_dominio, separar_dominio
from evaluacion.archivos import escribir_json, escritura_atomica, sha256_archivo
from evaluacion.dataset import SEMILLA


RANGOS = ((1, 1000), (1001, 10000))
POR_RANGO = 50
COLUMNAS = ("id", "posicion", "dominio", "url_propuesta", "estado_revision",
            "url_verificada", "referencia_etiqueta", "nota")


def _dominio_candidato(texto):
    try:
        dominio, _ = normalizar_dominio(texto)
    except ValueError:
        return None, "dominio_invalido"
    if "." not in dominio or not dominio.rsplit(".", 1)[1][0].isalpha():
        return None, "dominio_invalido"
    privada = separar_dominio(dominio)
    publica = separar_dominio(dominio, incluir_privados=False)
    # El sufijo cambia al activar la sección privada, incluso para el dominio de la plataforma.
    if privada.sufijo != publica.sufijo:
        return None, "plataforma_compartida"
    if dominio != privada.registrable:
        return None, "fuera_del_dominio_registrable"
    return dominio, None


def _leer_rangos(ruta):
    disponibles = {rango: [] for rango in RANGOS}
    exclusiones = {rango: Counter() for rango in RANGOS}
    revisados = set()
    anterior = 0
    with ruta.open(encoding="utf-8-sig", newline="") as archivo:
        lector = csv.reader(archivo, strict=True)
        try:
            for fila in lector:
                numero = lector.line_num
                if len(fila) != 2 or not (fila[0].isascii() and fila[0].isdecimal()):
                    raise ValueError(f"Línea {numero}: se espera posición,dominio sin encabezado.")
                posicion = int(fila[0])
                if posicion <= anterior:
                    raise ValueError(f"Línea {numero}: las posiciones deben ser positivas y ascendentes.")
                anterior = posicion
                if posicion > RANGOS[-1][1]:
                    break
                rango = next(r for r in RANGOS if r[0] <= posicion <= r[1])
                dominio, motivo = _dominio_candidato(fila[1])
                if motivo:
                    exclusiones[rango][motivo] += 1
                elif dominio in revisados:
                    exclusiones[rango]["duplicado"] += 1
                else:
                    revisados.add(dominio)
                    disponibles[rango].append((posicion, dominio))
        except csv.Error as exc:
            raise ValueError(f"Línea {lector.line_num}: CSV de Tranco inválido.") from exc
    return disponibles, exclusiones


def exportar_candidatos(ruta, destino, *, lista_id, semilla=SEMILLA, por_rango=POR_RANGO):
    lista_id = lista_id.upper()
    if not re.fullmatch(r"[A-Z0-9]{1,32}", lista_id) or lista_id == "LATEST":
        raise ValueError("Indica un ID permanente de Tranco.")
    if por_rango < 1:
        raise ValueError("El número de candidatos por rango debe ser positivo.")

    huella = sha256_archivo(ruta)
    disponibles, exclusiones = _leer_rangos(ruta)
    if sha256_archivo(ruta) != huella:
        raise ValueError("El CSV de Tranco cambió durante la lectura.")
    if not any(disponibles.values()):
        raise ValueError("El CSV no contiene dominios aptos para la muestra.")

    def clave_muestreo(par):
        _, dominio = par
        return sha256(f"{semilla}:{lista_id}:{dominio}".encode("ascii")).digest()

    muestras = {rango: sorted(sorted(datos, key=clave_muestreo)[:por_rango])
                for rango, datos in disponibles.items()}
    destino.mkdir(parents=True)
    salida = destino / "candidatos.csv"
    with escritura_atomica(salida) as archivo:
        escritor = csv.DictWriter(archivo, fieldnames=COLUMNAS)
        escritor.writeheader()
        for muestra in muestras.values():
            for posicion, dominio in muestra:
                escritor.writerow(dict(id=f"tranco-{lista_id}-{posicion}", posicion=posicion, dominio=dominio,
                                       url_propuesta=f"https://{dominio}/", estado_revision="pendiente"))

    manifiesto = dict(
        version=1, lista_id=lista_id, referencia_lista=f"https://tranco-list.eu/list/{lista_id}",
        sha256_lista=huella, sha256_psl=sha256_archivo(DATOS / "public_suffix_list.dat"),
        sha256_candidatos=sha256_archivo(salida), semilla=semilla, por_rango=por_rango,
        metodo="Menores hashes SHA-256 de semilla:lista_id:dominio por rango, sin reemplazo.",
        rangos=[dict(desde=inicio, hasta=fin, aptos=len(disponibles[inicio, fin]),
                     seleccionados=len(muestras[inicio, fin]), exclusiones=dict(exclusiones[inicio, fin]))
                for inicio, fin in RANGOS],
    )
    escribir_json(destino / "manifiesto.json", manifiesto)
    return manifiesto
