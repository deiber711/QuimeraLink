"""Entradas locales. Nunca abre enlaces, imágenes remotas ni adjuntos de mensajes."""
import csv
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from io import StringIO
import json
from pathlib import Path
import re
from unicodedata import normalize

from analyzers.brand_analyzer import marcas_mencionadas
from analyzers.url_analyzer import analizar_url
from motor.cancelacion import comprobar
from motor.dominios import dominio_registrable, normalizar_dominio
from motor.revision import analizar_completo

MAX_TEXTO = 2_000_000
MAX_ENLACES = 500
IMAGENES = {".png", ".jpg", ".jpeg", ".webp", ".bmp"}
URL = re.compile(r"""(?<![\w@./:-])(?:https?://|www\.)[^\s<>"'‹›]+|(?<![\w@./:-])(?:[\w-]{1,63}\.)+[a-zA-Z]{2,24}(?::\d+)?(?:[/?#][^\s<>"']*)?(?![\w.-])""", re.I)
PATRONES = (
    ("Urgencia", r"\b(urgente|inmediatamente|ahora mismo|ultim[oa] aviso|en \d+ (horas|minutos)|urgent|immediately|act now|within \d+ hours)\b"),
    ("Amenaza de bloqueo", r"\b(bloquead[ao]|bloquearemos|suspendid[ao]|suspenderemos|suspension|cancelaremos|suspended|account locked|deactivat(e|ed))\b"),
    ("Premio o recompensa", r"\b(ganaste|has ganado|premio|recompensa|sorteo|winner|you won|prize|reward)\b"),
    ("Pago o transferencia", r"\b(paga|pagar|realiza un pago|gira dinero|transfiere|transferencia|consigna|payment|pay now|wire transfer)\b"),
    ("Solicitud de información sensible", r"\b(contrasena|clave dinamica|clave de acceso|codigo de (seguridad|verificacion)|otp|cvv|numero de tarjeta|cedula|password|verification code|one.time code|card number)\b"),
    ("Verificación de cuenta", r"\b(verifica|valida|actualiza|confirma|verify|confirm|update)\b.{0,35}\b(account|identity|cuenta|identidad|datos|informacion)\b"),
    ("Problema de entrega", r"\b(paquete retenido|envio suspendido|entrega fallida|delivery failed|parcel on hold)\b"),
    ("Petición de secreto", r"\b(no le digas|no informes|keep this secret|do not tell)\b"),
)


@dataclass
class Entrada:
    texto: str = field(default="", repr=False)
    enlaces: list[str] = field(default_factory=list, repr=False)
    remitente: str = ""
    avisos: list[str] = field(default_factory=list)
    tipo: str = "Mensaje"


def dominio_correo(cabecera):
    correo = parseaddr(str(cabecera or ""))[1]
    if "@" not in correo:
        return ""
    try:
        host, _ = normalizar_dominio(correo.rsplit("@", 1)[1])
        return dominio_registrable(host) or host
    except ValueError:
        return ""


class CorreoHTML(HTMLParser):
    def __init__(self):
        super().__init__()
        self.texto, self.enlaces = [], []
        self.ignorar = False
        self.ancla = None
        self.discrepancia = False

    def handle_starttag(self, tag, attrs):
        if tag in ("style", "script"):
            self.ignorar = True
        if tag == "a":
            href = dict(attrs).get("href") or ""
            if href.lower().startswith(("http://", "https://")):
                self.enlaces.append(href)
                self.ancla = href

    def handle_endtag(self, tag):
        if tag in ("style", "script"):
            self.ignorar = False
        if tag == "a":
            self.ancla = None

    def handle_data(self, data):
        if self.ignorar:
            return
        if self.ancla and URL.fullmatch(data.strip()):
            try:
                self.discrepancia |= analizar_url(data.strip()).dominio != analizar_url(self.ancla).dominio
            except ValueError:
                pass
            return
        self.texto.append(data)


def correo(datos):
    try:
        mensaje = BytesParser(policy=policy.default).parsebytes(datos)
        origen = dominio_correo(mensaje.get("From"))
        responder = dominio_correo(mensaje.get("Reply-To"))
        salida = Entrada(texto=str(mensaje.get("Subject", "")), remitente=origen, tipo="Correo")
        if origen and responder and origen != responder:
            salida.avisos.append("El dominio de respuesta difiere del remitente declarado.")
        partes = [mensaje]
        while partes:
            comprobar()
            parte = partes.pop()
            if parte.is_attachment() or parte.get_filename() or parte.get_content_maintype() == "message":
                continue
            if parte.is_multipart():
                partes.extend(parte.iter_parts())
            elif parte.get_content_type() in ("text/plain", "text/html"):
                texto = parte.get_content()
                if parte.get_content_type() == "text/html":
                    lector = CorreoHTML()
                    lector.feed(texto)
                    lector.close()
                    texto = " ".join(lector.texto)
                    salida.enlaces.extend(lector.enlaces)
                    if lector.discrepancia:
                        salida.avisos.append("El texto visible de un enlace oculta un host diferente.")
                salida.texto += "\n" + texto
        return salida
    except (LookupError, ValueError, RecursionError, TypeError) as exc:
        raise ValueError("No se pudo interpretar el correo.") from exc


def qr(datos):
    from PySide6.QtCore import QBuffer, QIODevice
    from PySide6.QtGui import QImageReader
    import zxingcpp
    buf = QBuffer()
    buf.setData(datos)
    buf.open(QIODevice.OpenModeFlag.ReadOnly)
    lector = QImageReader(buf)
    if bytes(lector.format()) not in (b"png", b"jpg", b"jpeg", b"bmp", b"webp"):
        raise ValueError("Imagen dañada o no compatible.")
    tamano = lector.size()
    if tamano.isEmpty() or tamano.width() * tamano.height() > 16_000_000:
        raise ValueError("Usa una imagen de hasta 16 megapíxeles.")
    imagen = lector.read()
    if imagen.isNull():
        raise ValueError("No se pudo decodificar la imagen.")
    codigos = zxingcpp.read_barcodes(imagen, formats=zxingcpp.BarcodeFormat.QRCode)
    if not codigos:
        raise ValueError("No se encontró ningún código QR legible.")
    salida = Entrada(tipo="QR")
    for codigo in codigos:
        contenido = codigo.text.strip()
        if URL.fullmatch(contenido):
            salida.enlaces.append(contenido)
        else:
            tipo = contenido.partition(":")[0].lower()
            nombre = {"wifi": "red Wi-Fi", "mailto": "correo", "tel": "teléfono", "sms": "SMS",
                      "begin": "contacto o evento"}.get(tipo, "texto u otro formato")
            salida.avisos.append(f"QR de {nombre}. Contenido privado omitido.")
    return salida


def cargar(ruta):
    ruta = Path(ruta)
    extension = ruta.suffix.lower()
    limite = 12_000_000 if extension in IMAGENES else MAX_TEXTO
    with ruta.open("rb") as archivo:
        datos = archivo.read(limite + 1)
    if len(datos) > limite:
        raise ValueError("El archivo supera el límite de tamaño.")
    if extension in IMAGENES:
        return qr(datos)
    if extension == ".eml":
        return correo(datos)
    texto = datos.decode("utf-8-sig")
    if extension == ".json":
        filas = json.loads(texto)
        if isinstance(filas, dict):
            filas = filas.get("urls")
        if not isinstance(filas, list):
            raise ValueError("Usa una lista JSON de enlaces o de objetos con la propiedad url.")
        enlaces = [fila.get("url") if isinstance(fila, dict) else fila for fila in filas]
        if not all(isinstance(e, str) for e in enlaces):
            raise ValueError("Hay entradas JSON sin una URL de texto.")
        return Entrada(enlaces=enlaces, tipo="JSON")
    if extension == ".csv":
        lector = csv.reader(StringIO(texto), delimiter=";" if texto.partition("\n")[0].count(";") > texto.partition("\n")[0].count(",") else ",")
        filas = [f for f in lector if f]
        indice = next((i for i, c in enumerate(filas[0]) if c.strip().lower() in ("url", "enlace", "link")), None) if filas else None
        if indice is not None:
            filas.pop(0)
        return Entrada(enlaces=[fila[indice or 0] if len(fila) > (indice or 0) else "" for fila in filas], tipo="CSV")
    if extension == ".txt":
        return Entrada(texto=texto, tipo="Texto")
    raise ValueError("Formato de archivo no admitido.")


def senales(texto):
    limpio = normalize("NFKD", texto.lower()).encode("ascii", "ignore").decode()
    limpio = " ".join(limpio.split())
    return [nombre for nombre, patron in PATRONES if re.search(patron, limpio)]


def revisar(entrada, progreso=lambda _: None, extras=()):
    """Devuelve aparte las direcciones originales, solo para selección explícita en memoria."""
    if len(entrada.texto) > MAX_TEXTO:
        raise ValueError("Reduce el texto a dos millones de caracteres.")
    avisos = list(entrada.avisos)
    unicos = {}
    invalidos = repetidos = 0
    def agregar(enlace):
        nonlocal invalidos, repetidos
        comprobar()
        try:
            url = analizar_url(enlace.strip())
        except ValueError:
            invalidos += 1
            return
        clave = url.clave_reputacion or enlace
        if clave in unicos:
            repetidos += 1
        elif len(unicos) >= MAX_ENLACES:
            raise ValueError("Divide el lote en grupos de hasta 500 enlaces diferentes.")
        else:
            unicos[clave] = enlace.strip()

    for enlace in entrada.enlaces:
        agregar(enlace)
    for m in URL.finditer(entrada.texto):
        agregar(m.group().rstrip(".,;:!?)]}»"))
    # El vocabulario de una URL no es una afirmación del autor del mensaje.
    cuerpo = URL.sub(" ", entrada.texto[:50000])
    if len(entrada.texto) > 50000:
        avisos.append("El análisis de lenguaje se limitó a los primeros 50.000 caracteres.")
    lenguaje = senales(cuerpo)
    marcas = marcas_mencionadas(cuerpo)
    filas = []
    for i, enlace in enumerate(unicos.values(), 1):
        comprobar()
        progreso(f"Revisión local · {i} de {len(unicos)}")
        rev = analizar_completo(enlace, modo="Local", extras=extras)
        d = rev.informe
        origen = rev.resultado.dominio_registrable or d["dominio"]
        contraste = []
        if entrada.remitente and origen != entrada.remitente:
            contraste.append("El destino difiere del dominio declarado en el remitente.")
        reconocidos = {c.nombre for c in rev.resultado.coincidencias_marca if c.tipo in ("dominio", "autenticacion")}
        for marca in marcas:
            if marca not in reconocidos:
                contraste.append(f"El catálogo no confirma este dominio para {marca}.")
        filas.append(dict(numero=i, dominio=d["dominio"], nivel=d["nivel"], puntos=d["puntos"],
                          cobertura=d["cobertura"], motivos=[r["motivo"] for r in d["reglas"]],
                          contraste=contraste, limitaciones=d["limitaciones"]))
    sospecha = (len(lenguaje) >= 2 or bool(lenguaje and any(f["contraste"] for f in filas))
                or any("oculta un host" in a for a in avisos))
    return dict(tipo=entrada.tipo, lenguaje=lenguaje, marcas=marcas, avisos=list(dict.fromkeys(avisos)),
                contexto="Posible ingeniería social" if sospecha else "Revisa el contexto" if lenguaje else "Sin patrones de presión detectados",
                omitidos=invalidos, repetidos=repetidos, resultados=filas), list(unicos.values())


def csv_resumen(informe):
    salida = StringIO()
    campos = ("numero", "dominio", "nivel", "puntos", "cobertura")
    escritor = csv.DictWriter(salida, fieldnames=campos, extrasaction="ignore")
    escritor.writeheader()
    escritor.writerows(informe["resultados"])
    return salida.getvalue().encode("utf-8-sig")
