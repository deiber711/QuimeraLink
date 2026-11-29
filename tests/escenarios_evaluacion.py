from dataclasses import replace
from datetime import datetime, timezone

from motor.analisis import analizar
from analyzers import reputation as rep
from analyzers.rdap_dns import ResultadoDNS, ResultadoDominio, ResultadoRDAP
from motor.informe import generar_informe
from motor.inspeccion import inspeccionar
from tests.test_inspeccion import html, redireccion, simular


CORTE = datetime(2026, 11, 24, 12, tzinfo=timezone.utc)


def cargar_listas(*, fecha=CORTE, descarga=CORTE):
    rep._guardar(rep.PHISHTANK, "phish_id,url,verified,verification_time,online\n"
                 "1,https://listado.example/ruta?x=1,yes,,yes\n", fecha, descarga)
    rep._guardar(rep.CERT_POLSKA, "nequi-premios.example", fecha, descarga)


def escenarios():
    formulario = b'<form action="http://otro.example/"><input type=password></form>'
    with simular(redireccion("https://nequi-premios.example/privada?token=ejemplo"), html(formulario)):
        salto = inspeccionar("https://inicio.example/")
    with simular(TimeoutError()):
        falla = inspeccionar("https://inicio.example/")
    local = analizar("https://inicio.example/")
    rdap = ResultadoDominio(CORTE, ResultadoDNS(local.dominio, "resuelve", ""),
                            ResultadoRDAP(local.dominio, "error", "Fallo simulado."))
    return {
        "limpio": (local, None),
        "precaucion_sin_puntos": (analizar("http://inicio.example/"), None),
        "inconcluso_rdap": (replace(local, dns_rdap=rdap), None),
        "inconcluso_red": (local, falla),
        "sobre_tope_con_redireccion": (local, salto),
    }


def informes_originales():
    return {nombre: generar_informe(*args) for nombre, args in escenarios().items()}
