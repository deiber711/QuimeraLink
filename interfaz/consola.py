from __future__ import annotations

import argparse
import json
import sys
from uuid import uuid4

from motor.analisis import analizar
from analyzers.brand_analyzer import lineas_catalogo
from analyzers.rdap_dns import lineas_dns_rdap
from analyzers.reputation import actualizar_listas, lineas_actualizacion, lineas_reputacion
from dataclasses import replace
from analyzers.rdap_dns import analizar_dns_rdap
from motor.captura import tomar_captura
from motor.informe import generar_informe
from motor.inspeccion import describir, destino_final, inspeccionar


def main() -> int:
    parser = argparse.ArgumentParser(description="QuimeraLink analiza enlaces localmente, inspecciona la página o solicita una captura.")
    parser.add_argument("url", nargs="?")
    parser.add_argument("--json", action="store_true", help="Imprimir el dictamen como JSON")
    parser.add_argument("salida", nargs="?", help="Ruta PNG para solicitar una captura")
    parser.add_argument("--captura", action="store_true", help="Visitar el sitio y guardar una imagen")
    parser.add_argument("--full", action="store_true", help="Solicitar una captura de página completa")
    parser.add_argument("--inspeccionar", action="store_true", help="Examinar el HTML y los formularios tras cargar JavaScript")
    parser.add_argument("--dns-rdap", action="store_true", help="Consultar el host en Google Public DNS y el dominio en su registro RDAP")
    parser.add_argument("--actualizar-reputacion", action="store_true", help="Descargar las listas de reputación sin analizar un enlace")
    grupo = parser.add_mutually_exclusive_group()
    grupo.add_argument("--archivo", help="Analizar localmente un QR, correo EML o lote TXT, CSV o JSON")
    grupo.add_argument("--mensaje", help="Analizar un mensaje localmente")
    parser.add_argument("--listas-extra", action="store_true", help="Incluir Phishing.Database y PhishDestroy en lotes o actualizaciones")
    args = parser.parse_args()
    from analyzers.reputation import FUENTES, OPCIONALES
    extras = OPCIONALES if args.listas_extra else ()
    if args.archivo is not None or args.mensaje is not None:
        if any((args.url, args.salida, args.inspeccionar, args.captura, args.full, args.dns_rdap, args.actualizar_reputacion)):
            parser.error("La revisión de mensajes y archivos se ejecuta solo en modo local.")
        from motor.entradas import Entrada, cargar, revisar
        try:
            entrada = cargar(args.archivo) if args.archivo is not None else Entrada(texto=args.mensaje)
            resumen, _ = revisar(entrada, extras=extras)
        except (ValueError, OSError, RecursionError) as exc:
            print(f"No se pudo analizar la entrada ({type(exc).__name__}).", file=sys.stderr)
            return 1
        print(json.dumps(resumen, ensure_ascii=True, indent=2))
        return 0
    if extras and not args.actualizar_reputacion:
        parser.error("--listas-extra requiere --archivo, --mensaje o --actualizar-reputacion")
    if args.actualizar_reputacion:
        if args.url or args.salida or args.inspeccionar or args.captura or args.full or args.dns_rdap or args.json:
            parser.error("--actualizar-reputacion se usa sin URL ni opciones web")
        actualizaciones = actualizar_listas(FUENTES + extras) if extras else actualizar_listas()
        print("\n".join(lineas_actualizacion(actualizaciones)))
        return int(any(r.error for r in actualizaciones))
    if not args.url:
        if args.json:
            parser.error("--json requiere una URL")
        if args.inspeccionar:
            parser.error("--inspeccionar requiere una URL")
        if args.dns_rdap:
            parser.error("--dns-rdap requiere una URL")
        from interfaz.escritorio import abrir
        abrir()
        return 0
    try:
        resultado = analizar(args.url, consultar_dominio=args.dns_rdap and not args.inspeccionar)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
    inspeccion = inspeccionar(args.url, javascript=True, seguir_meta=True, capturar_tls=True) if args.inspeccionar else None
    if inspeccion and args.dns_rdap:
        resultado = replace(resultado, dns_rdap=analizar_dns_rdap(destino_final(inspeccion) or args.url))
    informe = generar_informe(resultado, inspeccion)
    if inspeccion:
        from motor.revision import certificados
        informe["certificados"] = certificados(inspeccion)
    if args.json:
        print(json.dumps(informe, ensure_ascii=True, indent=2))
    else:
        _imprimir(resultado, inspeccion, informe)
    if args.captura or args.salida or args.full:
        try:
            tomar_captura(args.url, args.salida or f"captura-{uuid4().hex[:12]}.png", full_page=args.full)
        except Exception:
            print("No se pudo obtener la captura.", file=sys.stderr)
            return 1
        print("Captura guardada.", file=sys.stderr if args.json else sys.stdout)
    return int(inspeccion is not None and bool(inspeccion.limitacion or (
        inspeccion.javascript and inspeccion.javascript.limitacion)))


def _imprimir(resultado, inspeccion, informe):
    print(f"{informe['nivel']} · {informe['puntos']}/100 · Cobertura {informe['cobertura']}")
    if informe["marca_oficial"]:
        print("Dominio reconocido ·", informe["marca_oficial"])
    if acortador := informe.get("acortador"):
        print(f"Enlace acortado · {resultado.dominio}")
        if destino := acortador["dominio_alcanzado"]:
            print(f"Dominio alcanzado · {destino}")
    else:
        print("Destino:", resultado.dominio)
    if aviso := informe["disponibilidad"]:
        print(f"{aviso['host']} · {aviso['mensaje']}")
    if resultado.dominio_registrable:
        print("Dominio registrable:", resultado.dominio_registrable)
    if resultado.dominio_unicode:
        print("Nombre internacional (Unicode):", resultado.dominio_unicode)
    for linea in lineas_catalogo(resultado.coincidencias_marca):
        print(linea)
    for senal in resultado.senales:
        print("-", senal)
    print("\nReputación")
    for linea in lineas_reputacion(resultado.reputacion):
        print(linea)
    if resultado.dns_rdap:
        print("\n" + "\n".join(lineas_dns_rdap(resultado.dns_rdap)))
    for regla in informe["reglas"]:
        print(f"+{regla['puntos']} · {regla['motivo']}")
    print(informe["recomendacion"])
    if inspeccion:
        print("\n" + describir(inspeccion, urls_completas=True))
        if informe.get("certificados"):
            from interfaz.reporte import lineas_tls
            print("\n".join(lineas_tls(informe)))
