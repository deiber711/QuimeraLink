"""Comandos de desarrollo y de evaluación de la partición reservada."""
import argparse
import json
from pathlib import Path
import sqlite3
from subprocess import CalledProcessError
import sys

from analyzers import reputation as rep
from evaluacion.archivos import escribir_json, leer_json
from evaluacion.cache import cargar_cache, congelar
from evaluacion.captura import capturar
from evaluacion.dataset import SEMILLA, cargar_dataset, cargar_particion, dividir, sugerir_grupos
from evaluacion.protocolo import fijar_final, plan_ejecucion
from evaluacion.reporte import informar
from evaluacion.tranco import POR_RANGO, exportar_candidatos


def _validar(args):
    casos = cargar_dataset(args.dataset)
    sugerencias = sugerir_grupos(casos)
    if args.sugerencias is not None:
        if args.sugerencias.exists():
            raise ValueError("Elige un archivo nuevo para las sugerencias de campañas.")
        escribir_json(args.sugerencias, sugerencias)
    print(f"{len(casos)} casos válidos. {len(sugerencias)} sugerencias de agrupación.")


def _dividir(args):
    resumen = dividir(args.dataset, args.particiones, semilla=args.semilla, fraccion=args.fraccion_reservada)
    for nombre, particion in resumen.items():
        clases = ", ".join(f"{etiqueta}={n}" for etiqueta, n in sorted(particion["clases"].items()))
        print(f"{nombre}: {clases}, {len(particion['campaign_ids'])} campañas.")
        for nota in particion["limitaciones"]:
            print(nota)


def _tranco(args):
    manifiesto = exportar_candidatos(args.csv_tranco, args.destino, lista_id=args.lista_id,
                                    semilla=args.semilla, por_rango=args.por_rango)
    for rango in manifiesto["rangos"]:
        print(f"Puestos {rango['desde']}–{rango['hasta']}: {rango['seleccionados']} de {rango['aptos']} candidatos aptos.")
    print(args.destino / "candidatos.csv")


def _congelar(args):
    resumen = congelar(args.origen, args.cache, args.corte)
    print(json.dumps(resumen, ensure_ascii=False, indent=2))


def _fijar(args):
    indice = leer_json(args.particiones / "particiones.json")
    _, _, resumen = cargar_cache(args.cache)
    fijar_final(args.protocolo, indice, resumen)
    print(f"Protocolo fijado en {args.protocolo}.")


def _ejecutar(args):
    if not args.entorno_aislado:
        raise ValueError("Ejecuta la captura en un entorno aislado y confirma con --entorno-aislado.")
    ruta, corte, cache = cargar_cache(args.cache)
    indice = leer_json(args.particiones / "particiones.json")
    plan = plan_ejecucion(indice, args.particion, cache)
    if args.particion == "reservada" and leer_json(args.protocolo)["plan"] != plan:
        raise ValueError("El protocolo fijado difiere de la configuración actual.")
    indice_verificado, casos = cargar_particion(args.particiones, args.particion)
    if indice_verificado != indice:
        raise ValueError("El índice cambió durante la lectura.")
    informe = capturar(casos, args.ejecucion, plan, ruta, corte, concurrencia=args.concurrencia)
    print(f"Captura completa de {informe['casos']} casos.")
    if args.particion == "reservada":
        print(informar(casos, args.ejecucion, indice, args.particion, protocolo=plan))


def _informar(args):
    protocolo = leer_json(args.protocolo)["plan"] if args.particion == "reservada" else None
    indice, casos = cargar_particion(args.particiones, args.particion)
    print(informar(casos, args.ejecucion, indice, args.particion, protocolo=protocolo))


def _comandos():
    parser = argparse.ArgumentParser(description=__doc__)
    comandos = parser.add_subparsers(dest="comando", required=True)

    validar = comandos.add_parser("validar", help="Valida el dataset completo antes de dividirlo.")
    validar.add_argument("dataset", type=Path)
    validar.add_argument("--sugerencias", type=Path, help="Archivo privado con candidatos a agrupar.")
    validar.set_defaults(ejecutar=_validar)

    tranco = comandos.add_parser("tranco-candidatos", help="Muestrea un CSV fijo de Tranco para revisión manual.")
    tranco.add_argument("csv_tranco", type=Path, help="CSV local de Tranco con posición y dominio, sin encabezado.")
    tranco.add_argument("destino", type=Path, help="Carpeta nueva para candidatos.csv y manifiesto.json.")
    tranco.add_argument("--lista-id", required=True, help="ID permanente de la lista de Tranco.")
    tranco.add_argument("--semilla", type=int, default=SEMILLA, help=f"Semilla de la muestra. Por defecto, {SEMILLA}.")
    tranco.add_argument("--por-rango", type=int, default=POR_RANGO,
                        help=f"Máximo de candidatos por rango. Por defecto, {POR_RANGO}.")
    tranco.set_defaults(ejecutar=_tranco)

    particiones = comandos.add_parser("dividir", help="Crea dos particiones separadas por campaña.")
    particiones.add_argument("dataset", type=Path)
    particiones.add_argument("particiones", type=Path)
    particiones.add_argument("--semilla", type=int, default=SEMILLA)
    particiones.add_argument("--fraccion-reservada", type=float, default=0.25)
    particiones.set_defaults(ejecutar=_dividir)

    cache = comandos.add_parser("congelar-cache", help="Copia SQLite y registra la vigencia en el corte.")
    cache.add_argument("cache", type=Path)
    cache.add_argument("--origen", type=Path, default=rep._base_local())
    cache.add_argument("--corte", help="Fecha y hora ISO 8601 en UTC. Por defecto se usa el instante actual.")
    cache.set_defaults(ejecutar=_congelar)

    fijar = comandos.add_parser("fijar-final", help="Fija el protocolo por hash antes de abrir la prueba reservada.")
    for campo in ("particiones", "cache", "protocolo"):
        fijar.add_argument(campo, type=Path)
    fijar.set_defaults(ejecutar=_fijar)

    for particion, captura, informe in (
        ("desarrollo", "capturar-desarrollo", "informar-desarrollo"),
        ("reservada", "evaluar-final", "informar-final"),
    ):
        orden_captura = comandos.add_parser(captura, help=f"Captura la partición {particion} en un entorno aislado.")
        orden_informe = comandos.add_parser(informe, help=f"Recalcula {particion} desde evidencia sin conexión.")
        for orden in (orden_captura, orden_informe):
            orden.add_argument("particiones", type=Path)
            if orden is orden_captura:
                orden.add_argument("cache", type=Path)
            if particion == "reservada":
                orden.add_argument("protocolo", type=Path)
            orden.add_argument("ejecucion", type=Path)
        orden_captura.add_argument("--concurrencia", type=int, choices=range(1, 5), default=2)
        orden_captura.add_argument("--entorno-aislado", action="store_true", help="Confirma el entorno de captura.")
        orden_captura.set_defaults(ejecutar=_ejecutar, particion=particion)
        orden_informe.set_defaults(ejecutar=_informar, particion=particion)
    return parser


def main(argv=None):
    args = _comandos().parse_args(argv)
    try:
        args.ejecutar(args)
    except KeyboardInterrupt:
        print("Captura interrumpida. Los casos terminados se conservan si repites la orden.", file=sys.stderr)
        return 130
    except (OSError, ValueError, sqlite3.Error, CalledProcessError) as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
