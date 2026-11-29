"""Historial CT descriptivo para los hosts HTTPS observados por el evaluador."""
from datetime import datetime, timezone
from http.client import HTTPException
import json
import ssl
from time import monotonic
from urllib.parse import urlencode

from analyzers.rdap_dns import SUFIJOS_LOCALES
from motor.dominios import normalizar_dominio
from evaluacion.archivos import ahora_utc
from motor.red import DestinoNoPublico, solicitar_publico


FUENTE_CT = "crt.sh"
PLAZO_CT_HOST = 5
PLAZO_CT_CASO = 10
MAX_RESPUESTA_CT = 1024 * 1024


def _host_admitido(host):
    dominio, _ = normalizar_dominio(host)
    _, punto, sufijo = dominio.rpartition(".")
    if punto and sufijo[0].isalpha() and sufijo not in SUFIJOS_LOCALES:
        return dominio
    return None


def _registro_mas_antiguo(filas, host, consultado_en):
    if not isinstance(filas, list):
        raise ValueError("Se esperaba una lista de certificados.")
    primera = None
    for fila in filas:
        if not isinstance(fila, dict) or not isinstance(fila.get("name_value"), str):
            raise ValueError("No se pudieron identificar los nombres del certificado.")
        nombres = {nombre.strip().removesuffix(".").lower() for nombre in fila["name_value"].splitlines()}
        if host not in nombres:
            continue
        texto = fila.get("entry_timestamp")
        if not isinstance(texto, str) or "T" not in texto:
            raise ValueError("Falta la fecha de registro.")
        if texto.endswith("Z"):
            texto = texto[:-1] + "+00:00"
        fecha = datetime.fromisoformat(texto)
        # crt.sh representa en UTC también las fechas que omiten el desplazamiento.
        fecha = fecha.astimezone(timezone.utc) if fecha.tzinfo else fecha.replace(tzinfo=timezone.utc)
        if fecha > consultado_en:
            raise ValueError("La fecha de registro está en el futuro.")
        if primera is None or fecha < primera:
            primera = fecha
    return primera


def consultar_ct(host, limite_caso):
    resultado = dict(fuente=FUENTE_CT, host=host, estado="desconocido",
                     consultado_en=None, primera_aparicion_observada=None)
    try:
        dominio = _host_admitido(host)
    except ValueError:
        dominio = None
    if dominio is None:
        return dict(resultado, estado="no_aplicable", motivo="host_no_admitido")
    resultado["host"] = dominio
    ahora = monotonic()
    if ahora >= limite_caso:
        return dict(resultado, motivo="plazo_del_caso_agotado")
    limite = min(limite_caso, ahora + PLAZO_CT_HOST)
    url = f"https://{FUENTE_CT}/?" + urlencode(dict(q=dominio, output="json"))
    resultado["consultado_en"] = ahora_utc().isoformat()
    try:
        tls = ssl.create_default_context()
        with solicitar_publico(url, tls, limite, aceptar="application/json") as respuesta:
            if respuesta.status != 200:
                return dict(resultado, motivo=f"http_{respuesta.status}")
            datos = respuesta.read(MAX_RESPUESTA_CT + 1)
    except TimeoutError:
        return dict(resultado, motivo="tiempo_agotado")
    except (OSError, HTTPException, DestinoNoPublico):
        return dict(resultado, motivo="error_de_red")
    if len(datos) > MAX_RESPUESTA_CT:
        return dict(resultado, motivo="respuesta_excede_limite")
    try:
        primera = _registro_mas_antiguo(json.loads(datos), dominio, ahora_utc())
    except (ValueError, OverflowError, RecursionError):
        return dict(resultado, motivo="respuesta_invalida")
    if primera is None:
        return dict(resultado, motivo="sin_coincidencias_exactas")
    return dict(resultado, estado="observado", primera_aparicion_observada=primera.isoformat(), motivo=None)
