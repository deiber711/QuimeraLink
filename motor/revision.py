"""Flujo del análisis profundo. La captura se solicita aparte y no interviene en los puntos."""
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
    inspeccion: Inspeccion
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


def analizar_completo(enlace, progreso=lambda mensaje: None, *, consultar_reputacion=None, capturar_tls=False):
    progreso("Revisando la dirección y las marcas que menciona…")
    comprobar()
    resultado = analizar(enlace, verificar_dns=True, consultar_reputacion=consultar_reputacion)
    progreso("Comprobando las listas de sitios denunciados…")
    comprobar()
    cambios = _renovar(resultado.reputacion) if consultar_reputacion is None else ()
    if any(not fuente.error for fuente in cambios):
        resultado = replace(resultado, reputacion=analizar_reputacion(enlace))
    progreso("Revisando la página y los datos que solicita…")
    comprobar()
    inspeccion = inspeccionar(enlace, consultar_reputacion=consultar_reputacion, capturar_tls=capturar_tls,
                              javascript=True, seguir_meta=True)
    progreso("Consultando el registro y la antigüedad del sitio…")
    comprobar()
    resultado = replace(resultado, dns_rdap=analizar_dns_rdap(destino_final(inspeccion) or enlace))
    evidencia = recoger_evidencia(resultado, inspeccion)
    return Revision(resultado, inspeccion, generar_informe(resultado, inspeccion, evidencia=evidencia), cambios,
                    evidencia)
