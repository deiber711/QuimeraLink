"""Presentación de la evidencia pública. No usa el texto ni la URL completa de la página."""
from html import escape
from urllib.parse import urlsplit

from PySide6.QtCore import QBuffer, QIODevice, QSaveFile, Qt
from PySide6.QtGui import QPdfWriter, QTextDocument, QPageSize
from PySide6.QtWidgets import QFileDialog, QLabel, QMessageBox, QVBoxLayout, QWidget

from analyzers.url_analyzer import ESQUEMA, analizar_url


def guardar_bytes(padre, ruta, datos):
    archivo = QSaveFile(ruta)
    if not archivo.open(QIODevice.OpenModeFlag.WriteOnly) or archivo.write(datos) != len(datos) or not archivo.commit():
        QMessageBox.warning(padre, "Guardar", "No se pudo guardar el archivo.")


def estructura(enlace):
    url = analizar_url(enlace)
    partes = urlsplit(enlace if ESQUEMA.match(enlace) else "https://" + enlace)
    filas = [("Protocolo", partes.scheme.upper())]
    if url.tiene_credenciales:
        filas.append(("Antes de @", "Credenciales ocultas"))
    if url.subdominio:
        filas.append(("Subdominio", url.subdominio))
    filas.append(("Dominio registrable" if url.dominio_registrable else "Host", url.dominio_registrable or url.dominio))
    if partes.port is not None:
        filas.append(("Puerto", str(partes.port)))
    if url.dominio_unicode:
        filas.append(("Unicode", url.dominio_unicode))
    if partes.path.strip("/"):
        filas.append(("Ruta", "Oculta"))
    if partes.query or partes.fragment:
        filas.append(("Parámetros o fragmento", "Ocultos"))
    return filas


def recorrido(d):
    pasos = d.get("redirecciones", [])
    if not pasos:
        return ["Sin visita web." if not d["inspeccion_solicitada"] else "Sin respuesta registrada."]
    lineas = []
    anterior = None
    for i, paso in enumerate(pasos, 1):
        origen = paso["origen"]
        estado = f"HTTP {paso['estado']}" if paso["estado"] else "Sin respuesta"
        lineas.append(f"{i:02}    {origen}    ·    {estado}")
        if anterior and urlsplit(anterior).hostname != urlsplit(origen).hostname:
            lineas.append("Cambio de host")
        if anterior and anterior.startswith("https:") and origen.startswith("http:"):
            lineas.append("Descenso a HTTP")
        for resumen in d.get("paginas_intermedias", []):
            if resumen["paso"] == i:
                for k, texto in (("solicita_password", "Contraseña"), ("solicita_otp", "Código de un solo uso"),
                                 ("solicita_datos_financieros", "Datos financieros"), ("indicios_marca", "Indicios de marca")):
                    if resumen[k]:
                        lineas.append(texto)
        if paso["destino_anunciado"]:
            lineas.append("↓ " + paso["mecanismo"] + " · " + paso["destino_anunciado"])
        anterior = origen
    lineas.append("Destino final · " + (d.get("origen_final") or "Sin confirmar"))
    return lineas


def mapa(d, enlace):
    vista = QWidget()
    caja = QVBoxLayout(vista)
    for clave, valor in estructura(enlace):
        fila = QLabel()
        fila.setWordWrap(True)
        color = "#9be8d0" if clave in ("Dominio registrable", "Host") else "#d0def2"
        fila.setText(f'<span style="color:#96abc9">{clave}</span>　<b style="color:{color}">{escape(valor)}</b>')
        caja.addWidget(fila)
    caja.addSpacing(12)
    for linea in recorrido(d):
        fila = QLabel()
        fila.setTextFormat(Qt.TextFormat.PlainText)
        fila.setText(linea)
        fila.setWordWrap(True)
        if linea[:2].isdigit():
            fila.setStyleSheet("padding:12px;background:#203452;border-left:4px solid #9be8d0;font-weight:bold")
        else:
            fila.setStyleSheet("padding-left:16px;color:#acc8eb")
        caja.addWidget(fila)
    caja.addStretch()
    return vista


def pdf(d, version):
    def bloque(titulo, textos):
        return "<h3>" + titulo + "</h3>" + "".join("<p>" + escape(t) + "</p>" for t in textos)

    contenido = f"""<style>body {{font-family:'Segoe UI';color:#1a2c44;font-size:10pt}}
        h3 {{color:#106661;margin-top:16px}} p {{margin:4px 0}}</style>
        <body><h1>QuimeraLink · {escape(version)}</h1>
        <p>{escape(d['fecha'])} · {d['modo']} · Reglas v{d['version_reglas']}</p>
        <h2>{escape(d['dominio'])}</h2><h2>{escape(d['nivel'])} · {d['puntos']}/100 puntos</h2>"""
    contenido += bloque("Resumen", ["Cobertura " + d["cobertura"],
                         "Identidad · " + (d["marca_oficial"] or "Sin confirmar"), d["recomendacion"]])
    contenido += bloque("Evidencias", ([f"+{r['puntos']} · {r['motivo']}" for r in d["reglas"]] +
                                         d["observaciones"]) or ["Sin indicadores detectados."])
    contenido += bloque("Recorrido", recorrido(d))
    contenido += bloque("Reputación", [f"{e['host']} · {e['fuente']} · {e['estado']}" +
                         (" · sin vigencia" if not e["vigente"] and e["estado"] != "no_aplicable" else "")
                         for e in d["reputacion"]])
    if datos := d["dns_rdap"]:
        lineas = ["DNS · " + datos["dns"], "RDAP · " + datos["rdap"]]
        if datos["antiguedad_dias"] is not None:
            nombre = "Plataforma" if datos["registro_de_plataforma"] else "Dominio"
            lineas.append(f"{nombre} · {datos['antiguedad_dias']} días")
        contenido += bloque("Registro", lineas)
    elif d["modo"] != "Local":
        contenido += bloque("Registro", ["DNS público y RDAP desactivados."])
    contenido += bloque("Limitaciones", d["limitaciones"] or ["Sin limitaciones dentro del modo elegido."])
    contenido += "<p>El índice resume indicios observados. La cobertura se limita al modo elegido.</p></body>"
    memoria = QBuffer()
    memoria.open(QIODevice.OpenModeFlag.WriteOnly)
    destino = QPdfWriter(memoria)
    destino.setTitle("Informe de QuimeraLink")
    destino.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
    destino.setResolution(96)
    doc = QTextDocument()
    doc.setHtml(contenido)
    doc.print_(destino)
    del destino
    return bytes(memoria.data())


def exportar_pdf(padre, d, version):
    ruta, _ = QFileDialog.getSaveFileName(padre, "Exportar informe", "QuimeraLink.pdf", "PDF (*.pdf)")
    if ruta:
        guardar_bytes(padre, ruta, pdf(d, version))
