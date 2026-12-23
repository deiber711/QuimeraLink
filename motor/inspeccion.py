"""Inspección opcional de respuestas HTTP y del HTML recibido."""
from collections import Counter
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from hashlib import sha256
from html import unescape
from html.parser import HTMLParser
import http.client
from ipaddress import ip_address
import re
import socket
import ssl
from time import monotonic
from typing import Literal
import unicodedata
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

from motor.cancelacion import comprobar
from motor.analisis import analizar
from analyzers.brand_analyzer import (
    cliente_de_proveedor, es_opcion_de_proveedor, misma_entidad, senales_identidad_oficial, senales_marcas_en_pagina,
)
from analyzers.html_analyzer import Formulario, FormulariosHTML
from analyzers.reputation import ResultadoReputacion, lineas_reputacion
from analyzers.url_analyzer import analizar_url
from motor.dominios import dominio_registrable, normalizar_dominio
from motor.javascript import RESTRICCIONES, renderizar
from motor.red import DestinoNoPublico, estado_error_dns, plazo_restante as _restante, resolver_publico, solicitar_publico


MAX_REDIRECCIONES = 5
MAX_HTML = 2 * 1024 * 1024
MAX_TEXTO_MARCAS = 24_000
PLAZO = 15
REDIRECCIONES = {301, 302, 303, 307, 308}
ERRORES_RED = (OSError, http.client.HTTPException, DestinoNoPublico)
CAMPOS_PERSONALES = {'tel', 'current-password', 'new-password', 'one-time-code', 'cc-number', 'cc-csc'}


@dataclass(frozen=True)
class CertificadoTLS:
    observado_en: datetime
    inicio_validez: datetime | None = None
    sha256: str | None = None
    fin_validez: datetime | None = None
    emisor: str | None = None
    protocolo: str | None = None


@dataclass(frozen=True)
class PasoHTTP:
    origen: str
    estado: int | None
    origen_redireccion: str | None = None
    senales_marca_destino: tuple[str, ...] = ()
    senales_reputacion_destino: tuple[str, ...] = ()
    puntos_marca_destino: int = 0
    reputacion_destino: ResultadoReputacion | None = None
    certificado_tls: CertificadoTLS | None = None
    redireccion_html: bool = False
    indicadores_url: tuple[str, ...] = ()
    tls_rechazado: bool = False
    marca_solo_similitud: bool = False
    refuerzo_marca_destino: str | None = None
    url_visitada: str | None = field(default=None, repr=False)
    intermedia: "DocumentoHTML | None" = field(default=None, repr=False)


@dataclass(frozen=True)
class ObservacionJS:
    estado: str
    formularios: tuple[Formulario, ...] | None = None
    nuevos_o_modificados: tuple[Formulario, ...] = ()
    senales_contenido: tuple[str, ...] = ()
    limitacion: str | None = None
    afirmaciones_marca: tuple[str, ...] = ()
    componentes: int = 0

    def resumen(self):
        return dict(estado=self.estado, componentes=self.componentes, total_renderizados=len(self.formularios) if self.formularios is not None else None,
                    nuevos_o_modificados=[asdict(f) for f in self.nuevos_o_modificados], limitacion=self.limitacion)


@dataclass(frozen=True)
class Inspeccion:
    pasos: tuple[PasoHTTP, ...]
    titulo: str | None
    formularios: tuple[Formulario, ...] | None
    limitacion: str | None
    senales_contenido: tuple[str, ...] = ()
    dominios_contactados: tuple[str, ...] = ()
    fallo_acceso: Literal['nxdomain', 'sin_direccion', 'inaccesible'] | None = None
    javascript: ObservacionJS | None = None
    afirmaciones_marca: tuple[str, ...] = ()


@dataclass(frozen=True)
class DocumentoHTML:
    titulo: str | None
    formularios: tuple[Formulario, ...]
    senales_contenido: tuple[str, ...]
    # La comparación local de reputación requiere la ruta. Los informes solo publican el origen.
    url_refresh: str | None = field(repr=False)
    tiene_javascript: bool = False
    huellas: tuple[bytes, ...] = field(default=(), repr=False)
    afirmaciones_marca: tuple[str, ...] = ()


def _destino_refresh(contenido, url, base):
    # None permite considerar otra declaración. La cadena vacía representa una recarga.
    tiempo = re.match(r'[\t\n\f\r ]*[0-9.]+(?=$|[;,\t\n\f\r ])', contenido)
    if not tiempo:
        return None
    resto = contenido[tiempo.end():].lstrip(' \t\n\f\r')
    if resto.startswith((';', ',')):
        resto = resto[1:].lstrip(' \t\n\f\r')
    if not resto:
        return ''
    resto = re.sub(r'^url[\t\n\f\r ]*=[\t\n\f\r ]*', '', resto, count=1, flags=re.I | re.ASCII)
    if resto.startswith(('"', "'")):
        resto = resto[1:].partition(resto[0])[0]
    if not resto:
        return ''
    direccion_base = _referencia_formulario(url, base) if base else url
    destino = _referencia_formulario(direccion_base, resto)
    if _origen(destino):
        return destino
    return None


class _Pagina(HTMLParser):
    CDATA_CONTENT_ELEMENTS = (*HTMLParser.CDATA_CONTENT_ELEMENTS, 'title', 'textarea',
                              'xmp', 'iframe', 'noembed', 'noframes', 'noscript')

    def __init__(self, url):
        super().__init__()
        self.url = url
        self.refresh = None
        self.tiene_javascript = False
        self.base = None
        self.titulo = None
        self.formularios = FormulariosHTML()
        self._en_titulo = False
        self._plantillas = 0
        self._texto = []
        self._enlace = None
        self._presupuesto_texto = MAX_TEXTO_MARCAS
        self._campo_personal = False

    def handle_starttag(self, tag, attrs):
        if tag == 'template':
            if ('shadowrootmode', 'open') in attrs:
                self.tiene_javascript = True
            self._plantillas += 1
        if self._plantillas:
            return
        atributos = dict(reversed(attrs))  # El primer atributo con un nombre prevalece.
        if tag == 'script' or 'aria-labelledby' in atributos or any(k.startswith('on') and v for k, v in attrs):
            self.tiene_javascript = True
        self.formularios.inicio(tag, atributos)
        if tag == 'a':
            self._enlace = (len(self._texto), atributos.get('href') or '')
        elif tag == 'base' and self.base is None and 'href' in atributos:
            self.base = atributos['href'] or ''
        elif (tag == 'meta' and self.refresh is None
              and (atributos.get('http-equiv') or '').lower() == 'refresh'):
            self.refresh = _destino_refresh(atributos.get('content') or '', self.url, self.base)
        elif tag == 'title' and self.titulo is None:
            self.titulo = ''
            self._en_titulo = True
        elif tag == 'input':
            tipo = (atributos.get('type') or 'text').lower()
            if tipo in {'text', 'number', 'tel', 'password'} and not {'disabled', 'readonly', 'hidden'} & atributos.keys():
                autocompletar = (atributos.get('autocomplete') or '').lower().split()
                if tipo in {'tel', 'password'} or CAMPOS_PERSONALES.intersection(autocompletar):
                    self._campo_personal = True

    def handle_endtag(self, tag):
        if tag == 'template' and self._plantillas:
            self._plantillas -= 1
        elif not self._plantillas:
            self.formularios.fin(tag)
            if tag == 'title':
                self._en_titulo = False
            elif tag == 'a' and self._enlace is not None:
                inicio, href = self._enlace
                self._enlace = None
                if self._presupuesto_texto and es_opcion_de_proveedor(' '.join(self._texto[inicio:]), href):
                    del self._texto[inicio:]

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_data(self, data):
        if self._plantillas:
            return
        if self._en_titulo:
            self.titulo = (self.titulo + unescape(data))[:512]
        elif self.cdata_elem is None:
            self.formularios.datos(data)
            if self._presupuesto_texto and data.strip():
                fragmento = data[:self._presupuesto_texto]
                self._texto.append(fragmento)
                self._presupuesto_texto -= len(fragmento)

    def senales_contenido(self, url, titulo, formularios):
        if self._campo_personal or self.formularios.solicita_datos or any(f.sensible for f in formularios):
            partes = urlsplit(url)
            return tuple(senales_marcas_en_pagina(
                partes.hostname, _registrable(partes.hostname), titulo, ' '.join(self._texto),
                https_estandar=partes.scheme == 'https' and partes.port in (None, 443),
            ))
        return ()

    def destinos(self, url):
        base = _referencia_formulario(url, self.base) if self.base else url
        return self.formularios.resultados(url, base, _referencia_formulario, _origen)


def _referencia_formulario(base, referencia):
    # Las barras invertidas y autoridades ambiguas se interpretan de forma distinta en navegadores.
    if chr(92) in referencia or referencia.startswith('///') or any(ord(c) < 32 for c in referencia):
        return ''
    try:
        partes = urlsplit(referencia)
        if partes.scheme in ('http', 'https') and not partes.netloc:
            return ''
    except ValueError:
        return ''
    return _referencia(base, referencia)


def _referencia(base, referencia):
    if len(referencia) > 8192:
        return ''
    try:
        return urljoin(base, referencia.strip())
    except ValueError:
        return ''


def _origen(url, *, host=None):
    try:
        partes = urlsplit(url)
        if partes.scheme not in ('http', 'https') or not partes.hostname:
            return None
        if host is None:
            host = (ip_address(partes.hostname).compressed if ':' in partes.hostname
                    else normalizar_dominio(partes.hostname)[0])
        if not host or any(c not in 'abcdefghijklmnopqrstuvwxyz0123456789.-:' for c in host):
            return None
        autoridad = f'[{host}]' if ':' in host else host
        puerto = partes.port
        if puerto is not None and puerto != (443 if partes.scheme == 'https' else 80):
            autoridad += f':{puerto}'
        return f'{partes.scheme}://{autoridad}'
    except (ValueError, UnicodeError):
        return None


def _url_http(resultado):
    if resultado.url_captura is None:
        raise DestinoNoPublico('La dirección requiere un destino público sin credenciales y un puerto web.')
    partes = urlsplit(resultado.url_captura)
    origen = _origen(resultado.url_captura)
    if origen is None:
        raise DestinoNoPublico('La dirección no tiene un origen HTTP o HTTPS válido.')
    ruta = quote(partes.path or '/', safe="/%:@!$&'()*+,;=-._~")
    consulta = quote(partes.query, safe="/%?:@!$&'()*+,;=-._~")
    return origen + urlunsplit(('', '', ruta, consulta, ''))


def _solicitar(url, tls, limite, al_conectar, *, al_validar_tls=None):
    return solicitar_publico(url, tls, limite, aceptar='text/html, application/xhtml+xml',
                             resolver=resolver_publico, al_conectar=al_conectar, al_validar_tls=al_validar_tls)


def _leer_certificado(canal):
    observado_en = datetime.now(timezone.utc)
    inicio_validez = huella = fin = emisor = protocolo = None
    try:
        der = canal.getpeercert(binary_form=True)
        if der:
            huella = sha256(der).hexdigest()
        datos = canal.getpeercert()
        if datos and datos.get('notBefore'):
            inicio_validez = datetime.fromtimestamp(ssl.cert_time_to_seconds(datos['notBefore']), timezone.utc)
        if datos and datos.get('notAfter'):
            fin = datetime.fromtimestamp(ssl.cert_time_to_seconds(datos['notAfter']), timezone.utc)
        nombres = {k: v for grupo in (datos or {}).get("issuer", ()) for k, v in grupo}
        nombre = nombres.get("commonName") or nombres.get("organizationName")
        if isinstance(nombre, str):
            emisor = " ".join(nombre.split())[:140]
        version = canal.version()
        if isinstance(version, str):
            protocolo = version
    except (AttributeError, TypeError, OSError, ValueError, OverflowError):
        pass
    return CertificadoTLS(observado_en, inicio_validez, huella, fin, emisor, protocolo)


def _error_certificado(exc):
    codigo = getattr(exc, 'verify_code', None)
    motivos = {
        9: 'certificado aún fuera de vigencia',
        10: 'certificado vencido',
        18: 'certificado autofirmado sin confianza local',
        19: 'cadena con certificado autofirmado sin confianza local',
        20: 'no se pudo verificar el emisor',
        21: 'no se pudo verificar la firma con la cadena disponible',
        23: 'certificado revocado',
        62: 'el nombre del dominio no coincide con el certificado',
        64: 'la dirección IP no coincide con el certificado',
    }
    return motivos.get(codigo, f'error de verificación {codigo}' if codigo is not None
                       else 'falló la verificación del certificado')


def _motivo_red(exc, limite):
    if isinstance(exc, DestinoNoPublico):
        return 'Se bloqueó el acceso a un destino que no es público.'
    if isinstance(exc, TimeoutError) or monotonic() >= limite:
        return 'Se agotó el tiempo de inspección.'
    if isinstance(exc, ssl.SSLError):
        return 'Falló la conexión TLS con el sitio.'
    if isinstance(exc, socket.gaierror):
        return 'No se pudo resolver el dominio.'
    return 'Se interrumpió la comunicación con el sitio.'


def analizar_html(html: str, url: str) -> tuple[DocumentoHTML, str | None]:
    """Extrae evidencia de un documento en memoria usando su URL como base."""
    pagina = _Pagina(url)
    limitacion = None
    try:
        pagina.feed(html)
        pagina.close()
    except (ValueError, AssertionError):
        limitacion = 'Una parte del HTML no se pudo interpretar.'
    titulo = ''.join(' ' if c.isspace() else c for c in (pagina.titulo or '')
                     if c.isspace() or not unicodedata.category(c).startswith('C'))
    titulo = ' '.join(titulo.split())[:160] or None
    formularios = pagina.destinos(url)
    partes = urlsplit(url)
    afirmaciones = tuple(senales_identidad_oficial(
        partes.hostname, _registrable(partes.hostname), titulo,
        https_estandar=partes.scheme == 'https' and partes.port in (None, 443),
    ))
    return DocumentoHTML(titulo, formularios, pagina.senales_contenido(url, titulo, formularios),
                         pagina.refresh or None, pagina.tiene_javascript, pagina.formularios.huellas,
                         afirmaciones), limitacion


def _observar_javascript(documento, url, cuerpo, cabeceras, al_conectar):
    html, url_dom, problema = renderizar(url, cuerpo, cabeceras, al_conectar)
    if html is None:
        return ObservacionJS('incompleto', limitacion=problema)
    if _origen(url_dom) != _origen(url):
        return ObservacionJS('incompleto', limitacion='El navegador salió del origen del documento inspeccionado.')
    principal, componentes = html if isinstance(html, tuple) else (html, ())
    final, error = analizar_html(principal, url_dom)
    for fragmento in componentes:
        parte, fallo = analizar_html(fragmento, url_dom)
        error = error or fallo
        senales = parte.senales_contenido
        if any(f.sensible for f in parte.formularios):
            host = urlsplit(url_dom).hostname
            senales += tuple(senales_marcas_en_pagina(host, _registrable(host), final.titulo, "",
                                                     https_estandar=urlsplit(url_dom).scheme == "https"))
        final = replace(final, formularios=final.formularios + parte.formularios,
                        huellas=final.huellas + parte.huellas,
                        senales_contenido=tuple(dict.fromkeys(final.senales_contenido + senales)))
    originales = Counter(zip(documento.formularios, documento.huellas))
    cambios = []
    for formulario, huella in zip(final.formularios, final.huellas):
        clave = formulario, huella
        if originales[clave]:
            originales[clave] -= 1
        else:
            cambios.append(formulario)
    limitacion = problema or error
    return ObservacionJS('parcial' if limitacion else 'observado', final.formularios, tuple(cambios),
                         final.senales_contenido, limitacion, final.afirmaciones_marca, len(componentes))


def _leer_html(respuesta, url, limite):
    if respuesta.headers.get_content_type() not in ('text/html', 'application/xhtml+xml'):
        return None, 'La respuesta no contiene HTML.', None
    codificacion = respuesta.getheader('Content-Encoding', 'identity').strip().lower()
    if codificacion not in ('', 'identity'):
        return None, 'El sitio devolvió HTML con una codificación de contenido no admitida.', None

    contenido = bytearray()
    limitacion = None
    try:
        while len(contenido) <= MAX_HTML:
            _restante(limite)
            bloque = respuesta.read1(min(65536, MAX_HTML + 1 - len(contenido)))
            if not bloque:
                _restante(limite)
                if respuesta.length:
                    limitacion = 'El sitio cerró la conexión antes de completar el HTML.'
                break
            contenido.extend(bloque)
        if len(contenido) > MAX_HTML:
            del contenido[MAX_HTML:]
            limitacion = 'El HTML superó el límite de 2 MiB. Se inspeccionó el inicio de la página.'
    except ERRORES_RED as exc:
        limitacion = _motivo_red(exc, limite)
    if not contenido:
        return None, limitacion or 'El sitio devolvió un documento HTML vacío.', None

    charset = respuesta.headers.get_content_charset() or 'utf-8-sig'
    try:
        html = contenido.decode(charset, errors='replace')
    except (LookupError, UnicodeError):
        html = contenido.decode('utf-8-sig', errors='replace')
    documento, error = analizar_html(html, url)
    return documento, limitacion or error, bytes(contenido)


def inspeccionar(url: str, *, consultar_reputacion=None, capturar_tls=False, javascript=False, seguir_meta=False) -> Inspeccion:
    """Recoge evidencia de una URL por GET y sigue hasta cinco redirecciones públicas."""
    try:
        # La inspección solo necesita la URL de captura en el primer paso.
        inicial = analizar_url(url)
        destino = _url_http(inicial)
    except ValueError:
        return Inspeccion((), None, None, 'La inspección requiere una dirección web pública sin credenciales.',
                          javascript=ObservacionJS('sin_documento') if javascript else None)

    limite = monotonic() + PLAZO
    try:
        tls = ssl.create_default_context()
    except OSError:
        return Inspeccion((), None, None, 'No se pudo inicializar la validación de certificados TLS.',
                          javascript=ObservacionJS('sin_documento') if javascript else None)
    pasos = []
    contactados = {}
    visitados = set()
    titulo = formularios = limitacion = None
    senales_contenido = afirmaciones_marca = ()
    fallo_acceso = None
    observacion_js = ObservacionJS('sin_documento') if javascript else None
    muestra = None
    fragmento = urlsplit(inicial.url_captura).fragment

    def guardar_certificado(canal):
        pasos[-1] = replace(pasos[-1], certificado_tls=_leer_certificado(canal))

    opciones = {'al_validar_tls': guardar_certificado} if capturar_tls else {}
    while destino not in visitados:
        comprobar()
        visitados.add(destino)
        origen_actual = _origen(destino)
        pasos.append(PasoHTTP(origen_actual, None, url_visitada=destino if seguir_meta else None))
        titulo = formularios = muestra = None
        senales_contenido = afirmaciones_marca = ()
        observacion_js = ObservacionJS('sin_documento') if javascript else None
        try:
            with _solicitar(destino, tls, limite, contactados.setdefault, **opciones) as respuesta:
                pasos[-1] = replace(pasos[-1], estado=respuesta.status)
                es_html = respuesta.status not in REDIRECCIONES
                if es_html:
                    if not 200 <= respuesta.status < 300:
                        limitacion = 'El servidor devolvió una respuesta HTTP sin una página disponible para inspección.'
                        break
                    documento, limitacion, cuerpo = _leer_html(respuesta, destino, limite)
                    if documento is None:
                        break
                    titulo, formularios = documento.titulo, documento.formularios
                    senales_contenido = documento.senales_contenido
                    afirmaciones_marca = documento.afirmaciones_marca
                    if javascript:
                        if limitacion:
                            observacion_js = ObservacionJS('incompleto', limitacion='El HTML inicial quedó incompleto.')
                        elif documento.tiene_javascript:
                            cabeceras = {'content-type': respuesta.getheader('Content-Type'),
                                         'content-security-policy': ', '.join([
                                             *respuesta.headers.get_all('Content-Security-Policy', []), RESTRICCIONES])}
                            url_navegador = destino + ('#' + fragmento if fragmento else '')
                            muestra = documento, url_navegador, cuerpo, cabeceras
                        else:
                            observacion_js = ObservacionJS('sin_scripts')
                    siguiente = documento.url_refresh
                    if not siguiente:
                        break
                else:
                    ubicaciones = respuesta.headers.get_all('Location', [])
                    if len(ubicaciones) != 1 or not ubicaciones[0].strip():
                        limitacion = 'La redirección no indicó un destino único.'
                        break
                    siguiente = _referencia(destino, ubicaciones[0])
                    if '#' in ubicaciones[0]:
                        fragmento = urlsplit(siguiente).fragment
                try:
                    analisis_siguiente = analizar(siguiente, consultar_reputacion=consultar_reputacion)
                except ValueError:
                    limitacion = 'La redirección indicó un destino HTTP o HTTPS inválido.'
                    break
                origen_siguiente = _origen(siguiente, host=analisis_siguiente.dominio)
                if origen_siguiente is None:
                    limitacion = 'La redirección indicó un destino HTTP o HTTPS inválido.'
                    break
                pasos[-1] = replace(
                    pasos[-1], origen_redireccion=origen_siguiente, redireccion_html=es_html,
                    senales_marca_destino=analisis_siguiente.analisis_marca.senales,
                    senales_reputacion_destino=lineas_reputacion(analisis_siguiente.reputacion, solo_coincidencias=True),
                    indicadores_url=analisis_siguiente.indicadores_url,
                    marca_solo_similitud=analisis_siguiente.analisis_marca.solo_similitud,
                    puntos_marca_destino=analisis_siguiente.analisis_marca.puntos_sugeridos,
                    refuerzo_marca_destino=analisis_siguiente.analisis_marca.refuerzo_url,
                    reputacion_destino=analisis_siguiente.reputacion,
                )
                if es_html and (not seguir_meta or limitacion):
                    break
                if len(pasos) > MAX_REDIRECCIONES:
                    limitacion = 'Se alcanzó el límite de cinco redirecciones.'
                    break
                try:
                    destino = _url_http(analisis_siguiente)
                    if es_html and destino not in visitados:
                        # Solo guardar al avanzar. La última muestra se conserva en Inspeccion.
                        pasos[-1] = replace(pasos[-1], intermedia=replace(
                            documento, titulo=None, url_refresh=None, huellas=()))
                except ValueError:
                    limitacion = 'Se bloqueó una redirección hacia una dirección no admitida.'
                    break
        except ssl.SSLCertVerificationError as exc:
            pasos[-1] = replace(pasos[-1], tls_rechazado=True)
            limitacion = f'Certificado TLS rechazado en {origen_actual} · {_error_certificado(exc)}.'
            fallo_acceso = 'inaccesible'
            break
        except ERRORES_RED as exc:
            limitacion = _motivo_red(exc, limite)
            if pasos[-1].estado is None and not isinstance(exc, DestinoNoPublico):
                estado = estado_error_dns(exc) if isinstance(exc, socket.gaierror) else 'error'
                fallo_acceso = 'inaccesible' if estado == 'error' else estado
            break
    else:
        limitacion = 'Se detectó un ciclo de redirecciones.'
    comprobar()
    if muestra:
        observacion_js = _observar_javascript(*muestra, contactados.setdefault)
    return Inspeccion(tuple(pasos), titulo, formularios, limitacion, senales_contenido, tuple(contactados),
                      fallo_acceso=fallo_acceso, javascript=observacion_js, afirmaciones_marca=afirmaciones_marca)


def _registrable(host):
    try:
        ip_address(host)
    except ValueError:
        return dominio_registrable(host)
    return None


def acceso_documentado(origen, destino):
    if origen.scheme != 'https' or destino.scheme != 'https' or origen.port not in (None, 443) or destino.port not in (None, 443):
        return False
    registrable = _registrable(origen.hostname)
    return (bool(cliente_de_proveedor(origen.hostname, registrable, destino.hostname))
            or misma_entidad(origen.hostname, registrable, destino.hostname, _registrable(destino.hostname)))


def evidencias_redirecciones(pasos):
    for indice, paso in enumerate(pasos):
        destino = paso.origen_redireccion
        if destino is None and indice + 1 < len(pasos):
            destino = pasos[indice + 1].origen
        if destino is None:
            continue
        anterior, siguiente = urlsplit(paso.origen), urlsplit(destino)
        cambio = 'El meta refresh anuncia un cambio' if paso.redireccion_html else 'Una redirección cambia'
        for senal in paso.senales_marca_destino:
            yield 'B', f'Destino anunciado · {siguiente.hostname} · {senal}'
        reputacion = paso.reputacion_destino
        vigentes = [e.vigente for e in reputacion.evidencias if e.estado == 'observado'] if reputacion else []
        for posicion, senal in enumerate(paso.senales_reputacion_destino):
            modo = 'A' if posicion < len(vigentes) and vigentes[posicion] else 'C'
            yield modo, f'Destino anunciado · {siguiente.hostname} · {senal}'
        if anterior.hostname != siguiente.hostname and not acceso_documentado(anterior, siguiente):
            origen_registrable = _registrable(anterior.hostname)
            destino_registrable = _registrable(siguiente.hostname)
            if origen_registrable and destino_registrable:
                if origen_registrable != destino_registrable:
                    yield 'B', f'{cambio} de dominio registrable · {origen_registrable} → {destino_registrable}'
            else:
                yield 'B', f'{cambio} de host · {anterior.hostname} → {siguiente.hostname}'
        if anterior.scheme == 'https' and siguiente.scheme == 'http':
            mensaje = 'El meta refresh anuncia un paso' if paso.redireccion_html else 'Una redirección pasa'
            yield 'B', f'{mensaje} de HTTPS a HTTP · {paso.origen} → {destino}'


def senales_redirecciones(pasos):
    for _, senal in evidencias_redirecciones(pasos):
        yield senal


def destino_final(resultado: Inspeccion) -> str | None:
    if resultado.pasos:
        ultimo = resultado.pasos[-1]
        if (ultimo.estado is not None and 200 <= ultimo.estado < 300
                and not ultimo.origen_redireccion and not resultado.limitacion):
            return ultimo.url_visitada
    return None


def describir(resultado: Inspeccion, *, urls_completas=False) -> str:
    lineas = []
    if resultado.pasos:
        lineas.append('Recorrido de la solicitud')
    for paso in resultado.pasos:
        estado = f'HTTP {paso.estado}' if paso.estado is not None else 'Sin respuesta HTTP'
        direccion = paso.url_visitada if urls_completas and paso.url_visitada else paso.origen
        lineas.append(f'• {direccion} · {estado}')
        if paso.origen_redireccion:
            etiqueta = 'meta refresh del HTML' if paso.redireccion_html else 'destino anunciado'
            lineas.append(f'  → {paso.origen_redireccion} ({etiqueta})')
    if resultado.pasos:
        if urls_completas:
            lineas.append('Destino final · ' + (destino_final(resultado) or 'sin confirmar'))
        dominios = ', '.join(resultado.dominios_contactados) or 'ninguno'
        lineas.append(f'Dominios contactados durante la inspección · {dominios}')
    for anterior, siguiente in zip(resultado.pasos, resultado.pasos[1:]):
        origen, destino = urlsplit(anterior.origen), urlsplit(siguiente.origen)
        if (anterior.origen_redireccion == siguiente.origen and siguiente.estado is not None
                and origen.scheme == destino.scheme == 'https' and origen.port is None and destino.port is None):
            cliente = cliente_de_proveedor(origen.hostname, _registrable(origen.hostname), destino.hostname)
            if cliente:
                lineas.append(f'{cliente} tiene registrado a {destino.hostname} como proveedor de acceso.')
    if resultado.pasos and resultado.pasos[-1].origen_redireccion and not resultado.pasos[-1].redireccion_html:
        lineas.append(f'Destino anunciado por la última redirección · {resultado.pasos[-1].origen_redireccion}')

    for paso in resultado.pasos:
        if paso.intermedia:
            doc = paso.intermedia
            lineas.append(f'Página intermedia · {paso.origen} · HTML inicial')
            lineas.extend(doc.senales_contenido + doc.afirmaciones_marca)
            for campo, nombre in (('tiene_password', 'contraseña'), ('codigo_un_solo_uso', 'código de un solo uso'),
                                  ('datos_financieros', 'datos financieros')):
                if any(getattr(f, campo) for f in doc.formularios):
                    lineas.append(f'• Solicita {nombre}')
    respuestas = [paso for paso in resultado.pasos if paso.estado is not None]
    ultimo = respuestas[-1] if respuestas else None
    if ultimo and not urls_completas:
        if ultimo.estado in REDIRECCIONES:
            lineas.append(f'Último origen que respondió · {ultimo.origen}')
        else:
            lineas.append(f'Destino final · {ultimo.origen}')
            registrable = _registrable(urlsplit(ultimo.origen).hostname)
            if registrable:
                lineas.append(f'Dominio registrable final · {registrable}')
    senales = [*senales_redirecciones(resultado.pasos), *resultado.senales_contenido, *resultado.afirmaciones_marca]

    if resultado.formularios is not None and respuestas:
        lineas.extend(('', f'Título · {resultado.titulo or "Sin título en el HTML inspeccionado"}'))
        cantidad = sum(formulario.tiene_password for formulario in resultado.formularios)
        financieros = sum(f.datos_financieros for f in resultado.formularios)
        codigos = sum(f.codigo_un_solo_uso for f in resultado.formularios)
        lineas.append(f'Formularios en el HTML inspeccionado · {len(resultado.formularios)} '
                      f'({cantidad} con contraseña, {financieros} con datos financieros, {codigos} con código de un solo uso)')
        grupos = Counter(resultado.formularios)

        def receptores(f):
            return (f.origen, *f.destinos_botones)

        def prioridad(f):
            riesgo = any(o and (o != ultimo.origen or o.startswith('http://')) for o in receptores(f))
            return f.sensible and riesgo, f.sensible, grupos[f]

        principales = sorted(grupos, key=prioridad, reverse=True)[:8]
        for formulario in principales:
            campos = []
            if formulario.tiene_password:
                campos.append('contraseña')
            if formulario.datos_financieros:
                campos.append('datos financieros')
            if formulario.codigo_un_solo_uso:
                campos.append('código de un solo uso')
            etiqueta = 'con ' + ' y '.join(campos) if campos else 'sin campos sensibles detectados'
            if formulario.independiente:
                etiqueta = 'grupo de controles independientes ' + etiqueta
            destino = formulario.origen or 'sin destino HTTP o HTTPS identificable'
            lineas.append(f'• {grupos[formulario]} {etiqueta} · {destino}')
            for opcion in formulario.destinos_botones[:8]:
                lineas.append(f'  Destino por botón · {opcion or "sin destino HTTP o HTTPS identificable"}')
            if len(formulario.destinos_botones) > 8:
                lineas.append(f'  Otros destinos por botón · {len(formulario.destinos_botones) - 8}')
        restantes = len(resultado.formularios) - sum(grupos[f] for f in principales)
        if restantes:
            lineas.append(f'• {restantes} formularios más')
        for atributo, nombre in (('tiene_password', 'contraseña'), ('datos_financieros', 'datos financieros'),
                                 ('codigo_un_solo_uso', 'código de un solo uso')):
            destinos = {o for f in grupos if getattr(f, atributo) for o in receptores(f) if o}
            if destinos.difference({ultimo.origen}):
                senales.append(f'Un formulario de {nombre} apunta a otro origen.')
            if any(o.startswith('http://') for o in destinos):
                senales.append(f'Un formulario de {nombre} apunta a una dirección HTTP.')

    js = resultado.javascript
    if js:
        lineas.extend(('', 'Formularios después de cargar JavaScript'))
        if js.componentes:
            lineas.append(f"Componentes con Shadow DOM abierto · {js.componentes}")
        if js.formularios is not None:
            lineas.append(f'{len(js.formularios)} renderizados · {len(js.nuevos_o_modificados)} nuevos o modificados.')
            for f, cantidad in Counter(js.nuevos_o_modificados).most_common(8):
                campos = [nombre for activo, nombre in ((f.tiene_password, 'contraseña'),
                          (f.codigo_un_solo_uso, 'código de un solo uso'), (f.datos_financieros, 'datos financieros')) if activo]
                if f.independiente:
                    campos.append('controles independientes')
                destinos = ', '.join(o or 'desconocido' for o in (f.origen, *f.destinos_botones)[:8])
                lineas.append(f'• {cantidad} · {", ".join(campos) or "sin campos sensibles detectados"} · {destinos}')
            senales.extend(js.senales_contenido)
            senales.extend(js.afirmaciones_marca)
        elif js.estado == 'sin_scripts':
            lineas.append('El HTML recibido carece de scripts o manejadores de eventos declarados.')
        elif js.estado == 'sin_documento':
            lineas.append('No se obtuvo un documento para renderizar.')
        if js.limitacion:
            lineas.append(js.limitacion)
    if senales:
        lineas.extend(('', 'Señales observadas', *(f'• {senal}' for senal in dict.fromkeys(senales))))
    if resultado.limitacion:
        lineas.extend(('', f'Inspección incompleta · {resultado.limitacion}'))
    lineas.extend(('', 'HTTPS cifra la conexión. La autenticidad del sitio sigue sin confirmarse.'))
    return '\n'.join(lineas).strip()
