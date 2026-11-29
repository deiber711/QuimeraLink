"""Dictamen versionado y serializable para la consola y el escritorio."""
from urllib.parse import urlsplit

from motor.analisis import Resultado
from analyzers.reputation import FUENTES
from analyzers.url_analyzer import MENSAJES_URL
from motor.dominios import dominio_registrable
from motor.inspeccion import Inspeccion, acceso_documentado, evidencias_redirecciones


VERSION_REGLAS = 5
UMBRALES = (40, 70)
PESOS_URL = {
    "usuario_url": 15, "dominio_incrustado": 12, "dominio_ruta": 8,
    "unicode_confuso": 12, "host_codificado": 8, "ip_literal": 5, "acortador": 3,
}
PESOS = {
    **PESOS_URL, "tls_rechazado": 10, "descenso_https": 8,
    "reputacion": 70, "marca": 35, "registro_reciente": 10,
    "credenciales": 20, "http_sensible": 10, "formulario_externo": 20,
}


_MENSAJES_DISPONIBILIDAD = {
    "nxdomain": "El sitio probablemente no existe.",
    "sin_direccion": "El sitio no tiene una dirección DNS confirmada.",
    "pagina_no_encontrada": "La página no se encontró en el sitio.",
    "inaccesible": "No se pudo acceder a la página.",
    "desconocido": "No se pudo comprobar la disponibilidad del sitio.",
}


def _disponibilidad(resultado, inspeccion):
    if inspeccion and inspeccion.pasos:
        paso = inspeccion.pasos[-1]
        host = urlsplit(paso.origen).hostname
        if paso.estado in (404, 410):
            return "pagina_no_encontrada", host, f"{paso.origen} respondió con HTTP {paso.estado}."
        if paso.estado is not None and 400 <= paso.estado < 600:
            return "inaccesible", host, f"{paso.origen} respondió con HTTP {paso.estado}."
        if inspeccion.fallo_acceso:
            return inspeccion.fallo_acceso, host, inspeccion.limitacion
        if any(p.estado is not None for p in inspeccion.pasos):
            return None

    dns_externo = resultado.dns_rdap.dns if resultado.dns_rdap else None
    dns = dns_externo if dns_externo and dns_externo.estado not in ("desconocido", "error") else (
        resultado.dns_sistema or dns_externo
    )
    if dns and dns.estado != "resuelve":
        estado = "desconocido" if dns.estado == "error" else dns.estado
        detalle = f"DNS · {dns.explicacion}" if dns is dns_externo else dns.explicacion
        return estado, dns.host, detalle
    return None


def _reglas_formularios(origen, formularios, marca_final):
    if not formularios:
        return
    pagina = urlsplit(origen)
    registrable = dominio_registrable(pagina.hostname)
    sensibles = [f for f in formularios if f.sensible]
    if marca_final and any(f.codigo_un_solo_uso for f in sensibles):
        yield "credenciales", "La página con indicios de suplantación solicita un código de un solo uso."
    elif marca_final and any(f.tiene_password for f in sensibles):
        yield "credenciales", "La página con indicios de suplantación solicita una contraseña."
    destinos = {urlsplit(o) for f in sensibles for o in (f.origen, *f.destinos_botones) if o}
    if sensibles and (pagina.scheme == "http" or any(o.scheme == "http" for o in destinos)):
        yield "http_sensible", "La página o el destino del formulario sensible usa HTTP."
    for destino in destinos:
        if destino.hostname == pagina.hostname or (
            registrable and dominio_registrable(destino.hostname) == registrable
        ):
            continue
        if acceso_documentado(pagina, destino):
            continue
        yield "formulario_externo", "Un formulario sensible apunta fuera del dominio sin relación documentada."
        break


def recoger_evidencia(resultado: Resultado, inspeccion: Inspeccion | None = None) -> dict:
    """Clasifica motivos y comprobaciones antes de aplicar el tope."""
    reglas = []
    limitaciones = []
    fuentes = []
    observaciones = [("B", senal) for senal in resultado.senales]
    marca = resultado.analisis_marca
    marca_final = bool(marca and marca.puntos_sugeridos)
    marca_observada = marca_final
    similitud_sola = bool(marca and marca.solo_similitud)
    consultas = [(resultado.dominio, resultado.reputacion)]
    reglas_formularios = {}
    indicadores = set(resultado.indicadores_url)
    descenso = False
    js = inspeccion.javascript if inspeccion else None
    if inspeccion:
        observaciones.extend(evidencias_redirecciones(inspeccion.pasos))
        for paso in inspeccion.pasos:
            indicadores.update(paso.indicadores_url)
            if paso.origen_redireccion:
                descenso |= paso.origen.startswith("https://") and paso.origen_redireccion.startswith("http://")
                marca_observada |= bool(paso.puntos_marca_destino)
                if not paso.redireccion_html:
                    marca_final = bool(paso.puntos_marca_destino)
                    similitud_sola = paso.marca_solo_similitud
                if paso.reputacion_destino is not None:
                    consultas.append((urlsplit(paso.origen_redireccion).hostname, paso.reputacion_destino))
        muestras = [(inspeccion.formularios, inspeccion.senales_contenido)]
        if js and js.formularios is not None:
            muestras.append((js.formularios, js.senales_contenido))
        if js and js.limitacion:
            limitaciones.append(("B", "JavaScript · " + js.limitacion))
        if inspeccion.limitacion:
            limitaciones.append(("B", inspeccion.limitacion))
        for formularios, senales in muestras:
            marca_observada |= bool(senales)
            observaciones.extend(("B", senal) for senal in senales)
            if not formularios or not inspeccion.pasos:
                continue
            origen = inspeccion.pasos[-1].origen
            marca_con_contexto = (marca_final and not similitud_sola) or bool(senales)
            reglas_formularios.update(_reglas_formularios(origen, formularios, marca_con_contexto))
            for f in formularios:
                if f.sensible:
                    receptores = (f.origen, *f.destinos_botones)
                    if None in receptores:
                        limitaciones.append(("B", "Destino de formulario sensible sin identificar."))
                    if any(o and o != origen and not acceso_documentado(urlsplit(origen), urlsplit(o))
                           for o in receptores):
                        observaciones.append(("B", "Un formulario sensible declara otro origen de envío."))
    for host, rep in consultas:
        for e in rep.evidencias:
            fuentes.append(dict(host=host, fuente=e.fuente.nombre, estado=e.estado, vigente=e.vigente,
                                consulta=e.fecha_consulta.isoformat(), detalle=e.explicacion,
                                fecha_lista=e.fecha_lista.isoformat() if e.fecha_lista else None,
                                fecha_indicador=e.fecha_indicador.isoformat() if e.fecha_indicador else None))
        disponibles = {e.fuente for e in rep.evidencias if e.vigente and e.estado in ("observado", "ausente")}
        for fuente in FUENTES:
            if fuente not in disponibles:
                limitaciones.append(("A", f"{host} · {fuente.nombre} sin comprobación vigente."))
    if any(rep.puntos_sugeridos for _, rep in consultas):
        reglas.append(("reputacion", "Alto riesgo por reputación. Coincidencia vigente en una lista de phishing."))
    if marca_observada:
        reglas.append(("marca", "Indicios de suplantación de marca en el enlace o la página."))
    dominio = resultado.dns_rdap
    if dominio:
        for fuente, consulta in (("DNS", dominio.dns), ("RDAP", dominio.rdap)):
            if consulta.estado in ("error", "desconocido"):
                limitaciones.append(("B", f"{fuente} · {consulta.explicacion}"))
        edad = dominio.rdap.antiguedad_dias
        if edad is None and dominio.rdap.estado in ("observado", "ausente"):
            limitaciones.append(("B", "RDAP no aportó la antigüedad del dominio."))
        if (dominio.rdap.estado == "observado" and not dominio.registro_de_plataforma
                and edad is not None and 0 <= edad < 30):
            reglas.append(("registro_reciente", f"El dominio fue registrado hace {edad} días."))
    reglas.extend(reglas_formularios.items())
    if marca_observada:
        indicadores.difference_update(("unicode_confuso", "dominio_incrustado"))
    # Una dirección puede ocultar su destino de varias maneras en un mismo recorrido.
    principal = max((i for i in PESOS_URL if i in indicadores), key=PESOS_URL.get, default=None)
    if principal:
        reglas.append((principal, MENSAJES_URL[principal]))
    if inspeccion and any(p.tls_rechazado for p in inspeccion.pasos):
        reglas.append(("tls_rechazado", "No se pudo verificar el certificado que identifica al sitio."))
    elif descenso and "http_sensible" not in reglas_formularios:
        reglas.append(("descenso_https", "El recorrido anuncia un cambio de HTTPS a HTTP sin cifrar."))
    disponibilidad = None
    if problema := _disponibilidad(resultado, inspeccion):
        estado, host, detalle = problema
        disponibilidad = dict(estado=estado, host=host, mensaje=_MENSAJES_DISPONIBILIDAD[estado], detalle=detalle)
        if detalle:
            limitaciones.append(("B", detalle))
    html = None
    if inspeccion and inspeccion.pasos and inspeccion.formularios is not None:
        ultimo = inspeccion.pasos[-1]
        html = dict(origen=ultimo.origen,
                    formularios_con_codigo_un_solo_uso=sum(f.codigo_un_solo_uso for f in inspeccion.formularios),
                    origen_meta_refresh=ultimo.origen_redireccion if ultimo.redireccion_html else None)
    return dict(reglas=[dict(id=i, puntos=PESOS[i], motivo=m) for i, m in reglas], html=html,
                javascript=js.resumen() if js else None,
                observaciones=observaciones, limitaciones=limitaciones, reputacion=fuentes,
                disponibilidad=disponibilidad, dns_rdap_solicitado=dominio is not None,
                inspeccion_solicitada=inspeccion is not None,
                dns_rdap=(dict(dns=dominio.dns.estado, rdap=dominio.rdap.estado,
                               antiguedad_dias=dominio.rdap.antiguedad_dias,
                               registro_de_plataforma=dominio.registro_de_plataforma) if dominio else None))


def dictaminar(evidencia, modo="C", *, omitir=None, limitaciones_reputacion=None):
    if modo not in ("A", "B", "C"):
        raise ValueError("Modo de dictamen desconocido.")
    reglas = [r for r in evidencia["reglas"] if r["id"] != omitir and (
        modo == "C" or (r["id"] == "reputacion") == (modo == "A")
    )]
    observaciones = [texto for origen, texto in evidencia["observaciones"] if modo in (origen, "C")]
    limitaciones = [texto for origen, texto in evidencia["limitaciones"] if modo in (origen, "C")]
    if modo == "A" and limitaciones_reputacion is not None:
        limitaciones = limitaciones_reputacion
    puntos = min(100, sum(r["puntos"] for r in reglas))
    if puntos >= UMBRALES[1]:
        nivel = "Alto riesgo"
    elif puntos >= UMBRALES[0]:
        nivel = "Sospechosa"
    elif puntos or observaciones:
        nivel = "Precaución"
    elif limitaciones:
        nivel = "Inconcluso"
    else:
        nivel = "Sin indicadores detectados"
    return dict(puntos=puntos, nivel=nivel,
                cobertura="parcial" if limitaciones else "completa para el modo solicitado",
                reglas=reglas, observaciones=list(dict.fromkeys(observaciones)),
                limitaciones=list(dict.fromkeys(limitaciones)))


def generar_informe(resultado: Resultado, inspeccion: Inspeccion | None = None, *, evidencia=None) -> dict:
    """Resume las comprobaciones solicitadas sin serializar la URL ni el texto del sitio."""
    if evidencia is None:
        evidencia = recoger_evidencia(resultado, inspeccion)
    decision = dictaminar(evidencia)
    return dict(version_reglas=VERSION_REGLAS, dominio=resultado.dominio,
                puntos=decision["puntos"], nivel=decision["nivel"], cobertura=decision["cobertura"],
                disponibilidad=evidencia["disponibilidad"], dns_rdap_solicitado=evidencia["dns_rdap_solicitado"],
                inspeccion_solicitada=evidencia["inspeccion_solicitada"], dns_rdap=evidencia["dns_rdap"],
                html=evidencia.get("html"), javascript=evidencia.get("javascript"),
                reglas=decision["reglas"], observaciones=decision["observaciones"],
                reputacion=evidencia["reputacion"], limitaciones=decision["limitaciones"],
                recomendacion=("Evita ingresar datos y abre el servicio por un canal oficial."
                               if decision["reglas"] or decision["observaciones"]
                               else "Verifica el destino antes de ingresar datos."))
