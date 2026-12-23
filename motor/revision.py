"""Flujo del análisis profundo. La captura se solicita aparte y no interviene en los puntos."""
from functools import partial
from datetime import datetime, timezone
from dataclasses import dataclass, replace
from threading import Lock
from time import monotonic
from urllib.parse import urlsplit

from motor.cancelacion import comprobar
from motor.analisis import Resultado, analizar
from analyzers.rdap_dns import analizar_dns_rdap
from analyzers.reputation import FUENTES, Actualizacion, actualizar_listas, analizar_reputacion
from motor.informe import generar_informe, recoger_evidencia, referencia_local
from motor.inspeccion import Inspeccion, destino_final, inspeccionar


@dataclass(frozen=True)
class Revision:
    resultado: Resultado
    inspeccion: Inspeccion | None
    informe: dict
    actualizaciones: tuple[Actualizacion, ...]
    evidencia: dict | None = None


_ultimo_intento = {}
_turno_listas = Lock()


def _renovar(reputacion):
    # Un proveedor caído no debe recibir otra descarga por cada enlace de la sesión.
    with _turno_listas:
        comprobar()
        ahora = monotonic()
        faltantes = [e.fuente for e in reputacion.evidencias if e.estado != "no_aplicable" and not e.vigente
                     and ahora - _ultimo_intento.get(e.fuente, float("-inf")) >= 900]
        if not faltantes:
            return ()
        resultados = []
        for fuente in faltantes:
            comprobar()
            _ultimo_intento[fuente] = monotonic()
            resultados.extend(actualizar_listas([fuente]))
        return tuple(resultados)


MODOS = ("Local", "Estándar", "Profundo")


def analizar_completo(enlace, progreso=lambda mensaje: None, *, consultar_reputacion=None, capturar_tls=False,
                      modo="Profundo", renovar=True, dns_publico=True, rdap=True, extras=(), transparencia=False):
    if modo not in MODOS:
        raise ValueError("Modo de análisis desconocido.")
    web = modo != "Local"
    progreso("Dirección, marcas y reputación local")
    comprobar()
    consulta = consultar_reputacion or partial(analizar_reputacion, fuentes=FUENTES + tuple(extras))
    resultado = analizar(enlace, verificar_dns=web, consultar_reputacion=consulta)
    cambios = ()
    inspeccion = None
    if web:
        if renovar and consultar_reputacion is None:
            progreso("Vigencia de las listas")
            comprobar()
            cambios = _renovar(resultado.reputacion)
            if any(not fuente.error for fuente in cambios):
                resultado = replace(resultado, reputacion=consulta(enlace))
        progreso("Recorrido y HTML" + (" con JavaScript" if modo == "Profundo" else ""))
        comprobar()
        inspeccion = inspeccionar(enlace, consultar_reputacion=consulta, capturar_tls=capturar_tls or transparencia,
                                  javascript=modo == "Profundo", seguir_meta=True)
        if dns_publico or rdap:
            progreso("Consultas de dominio")
            comprobar()
            destino = destino_final(inspeccion) or enlace
            opciones = {} if dns_publico and rdap else dict(dns_publico=dns_publico, rdap=rdap)
            resultado = replace(resultado, dns_rdap=analizar_dns_rdap(destino, **opciones))
    progreso("Dictamen")
    comprobar()
    evidencia = recoger_evidencia(resultado, inspeccion)
    informe = generar_informe(resultado, inspeccion, evidencia=evidencia)
    if inspeccion and (capturar_tls or transparencia):
        informe["certificados"] = certificados(inspeccion, transparencia)
    if modo == "Local" and (referencia := referencia_local(informe)):
        informe["referencia_historica"] = referencia
    informe["modo"] = modo
    informe["fecha"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return Revision(resultado, inspeccion, informe, cambios, evidencia)


def certificados(inspeccion, transparencia=False):
    """Publica solo propiedades de las conexiones observadas. CT requiere consentimiento."""
    historial = {}
    limite = monotonic() + 10
    filas = []
    for paso in inspeccion.pasos:
        comprobar()
        origen = urlsplit(paso.origen)
        if origen.scheme != "https":
            continue
        cert = paso.certificado_tls
        fila = dict(host=origen.hostname, estado="rechazado" if paso.tls_rechazado else "sin observar")
        if cert:
            fila.update(estado="validado", emisor=cert.emisor, protocolo=cert.protocolo, sha256=cert.sha256,
                        observado=cert.observado_en.isoformat(),
                        desde=cert.inicio_validez.isoformat() if cert.inicio_validez else None,
                        hasta=cert.fin_validez.isoformat() if cert.fin_validez else None)
            if transparencia:
                from evaluacion.certificados import consultar_ct
                if origen.hostname not in historial:
                    historial[origen.hostname] = consultar_ct(origen.hostname, limite)
                fila["historial_ct"] = historial[origen.hostname]
        filas.append(fila)
    return filas
