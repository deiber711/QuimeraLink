"""Flujo del análisis profundo. La captura se solicita aparte y no interviene en los puntos."""
from datetime import datetime, timezone
from dataclasses import dataclass, replace
from threading import Lock
from time import monotonic

from motor.cancelacion import comprobar
from motor.analisis import Resultado, analizar
from analyzers.rdap_dns import analizar_dns_rdap
from analyzers.reputation import Actualizacion, actualizar_listas, analizar_reputacion
from motor.informe import generar_informe, recoger_evidencia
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
                      modo="Profundo", renovar=True, dns_publico=True, rdap=True):
    if modo not in MODOS:
        raise ValueError("Modo de análisis desconocido.")
    web = modo != "Local"
    progreso("Dirección, marcas y reputación local")
    comprobar()
    resultado = analizar(enlace, verificar_dns=web, consultar_reputacion=consultar_reputacion)
    cambios = ()
    inspeccion = None
    if web:
        if renovar and consultar_reputacion is None:
            progreso("Vigencia de las listas")
            comprobar()
            cambios = _renovar(resultado.reputacion)
            if any(not fuente.error for fuente in cambios):
                resultado = replace(resultado, reputacion=analizar_reputacion(enlace))
        progreso("Recorrido y HTML" + (" con JavaScript" if modo == "Profundo" else ""))
        comprobar()
        inspeccion = inspeccionar(enlace, consultar_reputacion=consultar_reputacion, capturar_tls=capturar_tls,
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
    informe["modo"] = modo
    informe["fecha"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return Revision(resultado, inspeccion, informe, cambios, evidencia)
