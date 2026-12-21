"""Recoge una vez la evidencia del analizador y conserva los casos terminados."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import asdict
from datetime import datetime
from hashlib import sha256
import sqlite3
from time import monotonic
from urllib.parse import urlsplit

from analyzers import reputation as rep
from evaluacion.archivos import ahora_utc, escribir_json, escribir_jsonl, leer_json, leer_jsonl, sha256_archivo
from evaluacion.certificados import FUENTE_CT, PLAZO_CT_CASO, PLAZO_CT_HOST, consultar_ct
from motor.revision import analizar_completo


def _serializar(objeto):
    datos = asdict(objeto)
    for clave, valor in datos.items():
        if isinstance(valor, datetime):
            datos[clave] = valor.isoformat()
    return datos


def _comprobaciones(revision, consultadas):
    candidatos = [(0, revision.resultado.dominio, revision.resultado.reputacion)]
    for numero, paso in enumerate(revision.inspeccion.pasos, 1):
        if paso.origen_redireccion:
            candidatos.append((numero, urlsplit(paso.origen_redireccion).hostname, paso.reputacion_destino))
    saltos = []
    for numero, host, reputacion in candidatos:
        url, aplicables = consultadas.get(id(reputacion), (None, rep.FUENTES))
        evidencias = {e.fuente: e for e in reputacion.evidencias} if reputacion else {}
        comprobaciones = []
        for fuente in rep.FUENTES:
            evidencia = evidencias.get(fuente)
            datos = _serializar(evidencia) if evidencia else dict(estado="faltante", vigente=False)
            datos.update(fuente=fuente.nombre, aplicable=fuente in aplicables)
            comprobaciones.append(datos)
        saltos.append(dict(salto=numero, host=host, url_consultada=url, fuentes=comprobaciones))
    return saltos


def resumir_reputacion(saltos):
    coincidencias = []
    faltantes = []
    if not saltos or saltos[0]["salto"] != 0:
        faltantes.append("Falta la consulta de reputación de la URL inicial.")
    for salto in saltos:
        numero = salto["salto"]
        aplicables = [e for e in salto["fuentes"] if e["aplicable"]]
        if not aplicables:
            faltantes.append(f"Salto {numero} · ninguna fuente aplicable.")
        for fuente in aplicables:
            if not fuente["vigente"] or fuente["estado"] not in ("observado", "ausente"):
                faltantes.append(f"Salto {numero} · {salto['host']} · {fuente['fuente']} sin comprobación vigente.")
            elif fuente["estado"] == "observado":
                coincidencias.append(dict(salto=numero, fuente=fuente["fuente"]))
    if coincidencias:
        estado = "coincidencia"
    elif faltantes:
        estado = "desconocido"
    else:
        estado = "ausencia_comprobada"
    return dict(estado=estado, coincidencias=coincidencias, limitaciones=faltantes)


def _pasos_con_certificados(inspeccion):
    limite_ct = monotonic() + PLAZO_CT_CASO
    consultados = {}
    pasos = []
    for paso in inspeccion.pasos:
        origen = urlsplit(paso.origen)
        certificado = paso.certificado_tls
        if origen.scheme != "https":
            tls = dict(estado="no_aplicable")
            ct = dict(estado="no_aplicable", motivo="salto_http")
        elif certificado is None:
            tls = dict(estado="desconocido")
            ct = dict(estado="no_consultado", motivo="tls_no_observado")
        else:
            tls = _serializar(certificado)
            tls["estado"] = "observado" if certificado.inicio_validez and certificado.sha256 else "parcial"
            if origen.hostname not in consultados:
                consultados[origen.hostname] = consultar_ct(origen.hostname, limite_ct)
            ct = consultados[origen.hostname]
        pasos.append(dict(origen=paso.origen, http=paso.estado, destino_anunciado=paso.origen_redireccion,
                          redireccion_html=paso.redireccion_html,
                          senales_marca=paso.senales_marca_destino, puntos_marca=paso.puntos_marca_destino,
                          certificado_tls=tls, historial_ct=ct))
    return pasos


def capturar_caso(caso, ruta_cache, corte):
    inicio = ahora_utc()
    consultadas = {}

    def consultar(url):
        resultado = rep.consultar_copia(url, ruta_cache, corte, congelada=True)
        consultadas[id(resultado)] = (url.clave_reputacion, rep.fuentes_aplicables(url))
        return resultado

    revision = analizar_completo(caso["url"], consultar_reputacion=consultar, capturar_tls=True)
    inspeccion = revision.inspeccion
    resultado = revision.resultado
    dominio = resultado.dns_rdap
    marca = resultado.analisis_marca
    pasos = _pasos_con_certificados(inspeccion)
    saltos = _comprobaciones(revision, consultadas)
    reputacion = resumir_reputacion(saltos)
    comprobaciones = dict(
        url=dict(estado="analizada", dominio=resultado.dominio, registrable=resultado.dominio_registrable,
                 senales=resultado.senales[:len(resultado.senales) - len(marca.senales)]),
        marca=_serializar(marca),
        dns_sistema=_serializar(resultado.dns_sistema) if resultado.dns_sistema else dict(estado="no_aplicable"),
        dns=_serializar(dominio.dns),
        rdap=_serializar(dominio.rdap),
        fecha_dns_rdap=dominio.fecha_consulta.isoformat(),
        reputacion=saltos,
        inspeccion=dict(estado="limitada" if inspeccion.limitacion or (
                            inspeccion.javascript and inspeccion.javascript.limitacion) else "completa",
                        javascript=revision.informe.get("javascript"),
                        paginas_intermedias=revision.informe.get("paginas_intermedias", []),
                        pasos=pasos, ultimo_paso=pasos[-1] if pasos else None,
                        dominios_contactados=inspeccion.dominios_contactados, limitacion=inspeccion.limitacion,
                        fallo_acceso=inspeccion.fallo_acceso, senales_contenido=inspeccion.senales_contenido,
                        formularios=None if inspeccion.formularios is None else
                        [asdict(f) for f in inspeccion.formularios]),
    )
    errores = [dict(fuente=f, detalle=comprobaciones[f]["explicacion"]) for f in ("dns_sistema", "dns", "rdap")
               if comprobaciones[f]["estado"] == "error"]
    errores.extend(dict(fuente=e["fuente"], salto=s["salto"], detalle=e["explicacion"])
                   for s in saltos for e in s["fuentes"] if e["estado"] == "error")
    if inspeccion.fallo_acceso or (pasos and (pasos[-1]["http"] or 0) >= 400):
        errores.append(dict(fuente="inspeccion", detalle=inspeccion.limitacion,
                            http=pasos[-1]["http"], estado=inspeccion.fallo_acceso or "error_http"))
    return dict(id=caso["id"], estado="completada", inicio=inicio.isoformat(), fin=ahora_utc().isoformat(),
                comprobaciones=comprobaciones, reputacion=reputacion, errores=errores,
                evidencia=revision.evidencia, dictamen_original=revision.informe)


@contextmanager
def _turno(carpeta):
    with closing(sqlite3.connect(carpeta / "control.sqlite3", timeout=0)) as db:
        try:
            db.execute("BEGIN EXCLUSIVE")
        except sqlite3.OperationalError as exc:
            if getattr(exc, "sqlite_errorname", None) in ("SQLITE_BUSY", "SQLITE_LOCKED") or (
                str(exc) == "database is locked"
            ):
                raise ValueError("Ya hay otra captura en esta carpeta.") from None
            raise
        yield


def capturar(casos, carpeta, plan, ruta_cache, corte, *, concurrencia):
    carpeta.mkdir(parents=True, exist_ok=True)
    with _turno(carpeta):
        return _capturar(casos, carpeta, plan, ruta_cache, corte, concurrencia)


def _capturar(casos, carpeta, plan, ruta_cache, corte, concurrencia):
    ruta_manifesto = carpeta / "manifiesto.json"
    ruta_evidencia = carpeta / "evidencia.jsonl"
    parciales = carpeta / "casos"
    if ruta_manifesto.exists():
        manifiesto = leer_json(ruta_manifesto)
        if manifiesto["plan"] != plan:
            raise ValueError("La configuración cambió. Usa otra carpeta para iniciar una captura.")
        if manifiesto["estado"] == "completada":
            cargar_evidencia(carpeta, casos)
            return manifiesto
    else:
        manifiesto = dict(plan=plan, inicio=ahora_utc().isoformat(), estado="incompleta",
                          captura=dict(concurrencia_maxima=concurrencia, dns_sistema_segundos=4,
                                       dns_segundos=7, rdap_segundos=8, inspeccion_segundos=15,
                                       ct_fuente=FUENTE_CT, ct_host_segundos=PLAZO_CT_HOST,
                                       ct_caso_segundos=PLAZO_CT_CASO))
        escribir_json(ruta_manifesto, manifiesto)
    if concurrencia > manifiesto["captura"]["concurrencia_maxima"]:
        raise ValueError("La reanudación debe usar como máximo la concurrencia inicial.")
    parciales.mkdir(exist_ok=True)
    rutas = {c["id"]: parciales / ("caso-" + sha256(c["id"].encode()).hexdigest() + ".json") for c in casos}

    def guardar(caso):
        escribir_json(rutas[caso["id"]], capturar_caso(caso, ruta_cache, corte))

    pendientes = [c for c in casos if not rutas[c["id"]].exists()]
    ejecutor = ThreadPoolExecutor(max_workers=concurrencia)
    try:
        for _ in ejecutor.map(guardar, pendientes):
            pass
    finally:
        ejecutor.shutdown(wait=True, cancel_futures=True)
    evidencia = [leer_json(rutas[c["id"]]) for c in casos]
    _verificar_casos(evidencia, casos)
    if sha256_archivo(ruta_cache) != plan["cache"]["sha256"]:
        raise ValueError("La copia SQLite cambió durante la captura. Usa otra carpeta para repetirla.")
    escribir_jsonl(ruta_evidencia, evidencia)
    manifiesto.update(estado="completada", fin=ahora_utc().isoformat(), casos=len(evidencia),
                      primera_captura=min(e["inicio"] for e in evidencia),
                      ultima_captura=max(e["fin"] for e in evidencia),
                      sha256_evidencia=sha256_archivo(ruta_evidencia))
    escribir_json(ruta_manifesto, manifiesto)
    return manifiesto


def _verificar_casos(evidencia, casos):
    if ([e["id"] for e in evidencia] != [c["id"] for c in casos]
            or any(e["estado"] != "completada" for e in evidencia)):
        raise ValueError("La evidencia contiene casos faltantes, repetidos o incompletos.")


def cargar_evidencia(carpeta, casos):
    manifiesto = leer_json(carpeta / "manifiesto.json")
    if manifiesto["estado"] != "completada":
        raise ValueError("Hay una captura interrumpida. Reanúdala antes de calcular el informe.")
    ruta = carpeta / "evidencia.jsonl"
    evidencia = [registro for _, registro in leer_jsonl(ruta)]
    _verificar_casos(evidencia, casos)
    if sha256_archivo(ruta) != manifiesto["sha256_evidencia"]:
        raise ValueError("La evidencia no coincide con el hash del manifiesto.")
    return manifiesto, evidencia
