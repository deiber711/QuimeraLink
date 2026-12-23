"""Panel de revisión de enlaces para escritorio."""
import json
from time import monotonic, time
from pathlib import Path
from threading import Event

from PySide6.QtCore import QObject, QPoint, QRectF, QRunnable, QSettings, Qt, QThreadPool, QTimer, Signal, Slot
from PySide6.QtGui import QIcon, QColor, QFont, QFontDatabase, QPainter, QPen, QPixmap
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QTabWidget, QDialog, QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QMessageBox, QProgressBar, QPushButton, QScrollArea, QTextEdit, QToolTip, QVBoxLayout, QWidget,
)

from analyzers.brand_analyzer import activar_catalogo, lineas_catalogo
from motor import catalogo
from analyzers.rdap_dns import lineas_dns_rdap
from analyzers.reputation import FUENTES, OPCIONALES, actualizar_listas, estado_listas, lineas_actualizacion, lineas_reputacion
from motor.cancelacion import trabajo as trabajo_cancelable
from motor.captura import imagen
from motor.inspeccion import describir
from motor.revision import MODOS, analizar_completo
from interfaz import historial, reporte
from interfaz.bandeja import Bandeja, guia


ESTILO = """
QWidget { color:#ecf1ff; font-size:15px; background:transparent; }
QWidget#base,QDialog { background:#0c1220; }
QFrame#barra { background:#10182a; border-bottom:1px solid #293248; }
QFrame#hero { background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #18243c,stop:0.62 #1a2945,stop:1 #203654);
              border:1px solid #344660; border-radius:18px; }
QFrame#panel { background:#141e30; border:1px solid #2b3950; border-radius:16px; }
QLabel#marca { font-size:22px;font-weight:700; }
QLabel#titulo { font-size:32px;font-weight:700; }
QLabel#nivel { font-size:25px;font-weight:700; }
QLabel#subtitulo { font-size:17px;font-weight:600; }
QLabel#muted,QLabel#estado { color:#b3c0d6; font-size:14px; }
QLabel#kicker { color:#a4cafa;font-size:12px;font-weight:700; }
QFrame#accion { background:#202f46; border-radius:9px; }
QFrame#servicio { background:#141e30; border:1px solid #2b3950; border-radius:12px; }
QLineEdit { background:#0c1424;border:1px solid #50617c;border-radius:9px;padding:11px;color:white; }
QPushButton { padding:9px 14px;border:1px solid #3a4d68;border-radius:8px;background:#1a283f;color:#e6eeff;font-weight:600; }
QPushButton:hover {background:#283b57;}
QPushButton#principal {background:#9be8d0;color:#0c322e;border-color:#9be8d0;font-size:15px;padding:11px 20px;}
QPushButton#principal:hover {background:#c0f7e5;}
QPushButton:disabled {color:#9aaac2;background:#202e42;}
QPushButton:focus,QLineEdit:focus,QCheckBox:focus {border:2px solid #aae9ff;}
QComboBox, QListWidget, QComboBox QAbstractItemView {background:#141e30;color:#eaf2ff;border:1px solid #425878;
    border-radius:7px;padding:7px;selection-background-color:#285582;}
QListWidget::item {padding:10px;}
QTabWidget::pane {border:0;}
QTabBar::tab {background:#15233c;padding:10px;border-bottom:2px solid #304662;}
QTabBar::tab:selected {color:#9be8d0;border-bottom-color:#9be8d0;}
QTextEdit {background:#111a2c;border:1px solid #34445b;border-radius:8px;padding:12px;}
QCheckBox {spacing:12px;}
QScrollArea {border:0;}
QScrollBar:vertical {background:#111929;width:9px;}
QScrollBar::handle:vertical {background:#43516a;border-radius:4px;min-height:28px;}
QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical {height:0;}
QProgressBar {border:none;background:#303f56;border-radius:3px;}
QProgressBar::chunk {background:#93dec9;border-radius:3px;}
"""

ESTILO_CONFIGURACION = """
QLabel#tituloConfiguracion { font-size:26px; font-weight:700; }
QLabel#ajuste { font-weight:600; }
QLabel#estadoCaptura { color:#c2cfe3; font-size:13px; }
QLabel#estadoCaptura[activa="true"] { color:#9be8d0; }
QLabel#version { color:#9aadc8; font-size:12px; }
QPushButton#ayudaCaptura { padding:0; border-radius:12px; color:#b9cff0; }
QPushButton#listo { min-width:96px; background:#9be8d0; color:#0c322e; border-color:#9be8d0; }
QPushButton#listo:hover { background:#c0f7e5; }
QPushButton#listo:focus { border-color:#aae9ff; }
QToolTip { background:#203049; color:#ecf1ff; border:1px solid #50617c; padding:6px; }
"""


def etiqueta(texto="", nombre=""):
    widget = QLabel(texto)
    widget.setObjectName(nombre)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    widget.setWordWrap(True)
    return widget


def tarjeta(nombre="panel", margen=22):
    marco = QFrame()
    marco.setObjectName(nombre)
    caja = QVBoxLayout(marco)
    caja.setContentsMargins(margen, margen, margen, margen)
    caja.setSpacing(9)
    return marco, caja


ICONO = Path(__file__).resolve().parents[1] / "recursos" / "QuimeraLink.ico"
VERSION = "v2.0"


def logo(lado):
    vista = QLabel()
    vista.setFixedSize(lado, lado)
    vista.setAccessibleName("Escudo de QuimeraLink")
    escala = vista.devicePixelRatioF()
    imagen = QIcon(str(ICONO)).pixmap(round(lado * escala), round(lado * escala))
    imagen.setDevicePixelRatio(escala)
    vista.setAlignment(Qt.AlignmentFlag.AlignCenter)
    vista.setPixmap(imagen)
    return vista


class Puntaje(QWidget):
    def __init__(self):
        super().__init__()
        self.setFixedSize(108, 108)
        self.valor = 0
        self.estimable = False
        self.color = "#bad2ed"

    def mostrar(self, valor, color, estimable=True):
        self.estimable = estimable
        self.valor, self.color = valor, color
        descripcion = f"Índice de riesgo observado de {valor} sobre 100" if estimable else "Riesgo sin estimar"
        self.setAccessibleName(descripcion)
        self.setToolTip(descripcion + ". La escala resume los indicios detectados.")
        self.update()

    def paintEvent(self, evento):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        anillo = QRectF(5, 5, 98, 98)
        p.setPen(QPen(QColor("#32415a"), 6))
        p.drawEllipse(anillo)
        p.setPen(QPen(QColor(self.color), 6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        if self.valor:
            p.drawArc(anillo, 90*16, -round(self.valor*3.6*16))
        fuente = QFont(self.font())
        fuente.setPixelSize(31)
        fuente.setBold(True)
        p.setFont(fuente)
        p.drawText(QRectF(0, 23, 108, 41), Qt.AlignmentFlag.AlignCenter, str(self.valor) if self.estimable else "—")
        fuente.setPixelSize(13)
        p.setFont(fuente)
        p.drawText(QRectF(0, 61, 108, 19), Qt.AlignmentFlag.AlignCenter, "de 100 puntos" if self.estimable else "sin estimar")
        p.end()


class Interruptor(QCheckBox):
    def __init__(self):
        super().__init__()
        self.setFixedSize(54, 32)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def hitButton(self, posicion):
        return self.rect().contains(posicion)

    def paintEvent(self, evento):
        pintor = QPainter(self)
        pintor.setRenderHint(QPainter.RenderHint.Antialiasing)

        if self.hasFocus():
            pintor.setPen(QPen(QColor("#aae9ff"), 1.5))
            pintor.drawRoundedRect(QRectF(1, 1, 52, 30), 15, 15)

        if self.isChecked():
            fondo, borde, control = "#9be8d0", "#9be8d0", "#123831"
            x = 30
        else:
            fondo, borde, control = "#344660", "#8196b6", "#ecf1ff"
            x = 8

        pintor.setPen(QPen(QColor(borde), 1))
        pintor.setBrush(QColor(fondo))
        pintor.drawRoundedRect(QRectF(4, 4, 46, 24), 12, 12)
        pintor.setPen(Qt.PenStyle.NoPen)
        pintor.setBrush(QColor(control))
        pintor.drawEllipse(QRectF(x, 8, 16, 16))
        pintor.end()


class Avisos(QObject):
    progreso = Signal(object, str)
    terminado = Signal(object, object, str)


class Trabajo(QRunnable):
    def __init__(self, operacion, evento):
        super().__init__()
        self.operacion = operacion
        self.evento = evento
        self.avisos = Avisos()

    def run(self):
        try:
            with trabajo_cancelable(self.evento):
                datos = self.operacion(lambda texto: self.avisos.progreso.emit(self.evento, texto))
        except ValueError as exc:
            self.avisos.terminado.emit(self.evento, None, str(exc))
        except Exception:
            self.avisos.terminado.emit(self.evento, None, "No se pudo completar la revisión. Inténtalo de nuevo.")
        else:
            self.avisos.terminado.emit(self.evento, datos, "")


NIVELES = {
    "Alto riesgo": ("Enlace de alto riesgo", "#ff958d"),
    "Sospechosa": ("Este enlace parece sospechoso", "#ffb284"),
    "Precaución": ("Usa este enlace con precaución", "#f6d58a"),
    "Inconcluso": ("Falta información para decidir", "#becff5"),
    "Sin indicadores detectados": ("Sin señales de engaño detectadas", "#a4e4d1"),
}

def razones(revision):
    d = revision.informe
    marca = revision.resultado.analisis_marca
    textos = {
        "reputacion": "El enlace o uno de sus destinos figura en una lista de sitios denunciados por engaño.",
        "marca": (marca.explicacion if marca and marca.puntos_sugeridos
                  else "Hay indicios de que el sitio intenta hacerse pasar por una marca conocida."),
        "formulario_externo": "Un formulario envía información sensible a otro sitio sin relación conocida.",
        "http_sensible": "Los datos que pide la página podrían viajar sin protección.",
        "acortador": "El enlace está acortado y oculta el destino a primera vista.",
        "registro_reciente": "CUIDADO: La dirección del sitio se registró hace menos de un mes, lo que puede indicar un intento de engaño.",
    }
    motivos = [textos.get(r["id"], r["motivo"]) for r in d["reglas"]]
    for observacion in revision.resultado.senales:
        if marca and observacion in marca.senales:
            continue
        if "HTTP" in observacion:
            motivos.append("La conexión con esta dirección no cifra los datos.")
        elif "acortado" in observacion:
            motivos.append("El enlace está acortado y oculta el destino a primera vista.")
        elif "IP literal" in observacion:
            motivos.append("La dirección usa números en lugar del nombre de un sitio.")
        else:
            motivos.append("La forma de escribir el enlace puede ocultar a qué sitio te lleva.")
    if not motivos and d["observaciones"]:
        motivos.append("Encontramos detalles en la dirección o en el recorrido que conviene verificar.")
    return list(dict.fromkeys(motivos))


def pendientes(revision):
    d = revision.informe
    faltan = []
    if any(e["estado"] != "no_aplicable" and not e["vigente"] for e in d["reputacion"]):
        faltan.append("comparar el enlace con todas las listas de sitios denunciados")
    if revision.inspeccion and revision.inspeccion.limitacion:
        faltan.append("revisar todo el contenido de la página")
    if revision.inspeccion and revision.inspeccion.javascript and revision.inspeccion.javascript.limitacion:
        faltan.append("completar la revisión de formularios con JavaScript")
    dominio = revision.resultado.dns_rdap
    if dominio and dominio.rdap.estado != "desactivado" and dominio.rdap.antiguedad_dias is None:
        faltan.append("confirmar cuándo se registró el sitio")
    if dominio and dominio.dns.estado in ("desconocido", "error"):
        faltan.append("confirmar la dirección del sitio")
    if not faltan and d["limitaciones"]:
        return "Quedaron comprobaciones pendientes. Puedes consultarlas en el informe."
    return ("Quedó pendiente " + ", ".join(faltan) + ".") if faltan else ""


class Ventana(QWidget):
    cambio_catalogo = Signal()
    actualizando_catalogo = False
    aviso_catalogo = ""
    cambio_listas = Signal()
    renovando_listas = False
    aviso_listas = ""

    def __init__(self, ajustes=None):
        super().__init__()
        self.setWindowTitle("QuimeraLink · Revisión de enlaces")
        self.setObjectName("base")
        self.setStyleSheet(ESTILO)
        self.resize(900, 790)
        self.setMinimumSize(530, 460)
        self.ajustes = ajustes if ajustes is not None else QSettings("QuimeraLink", "Escritorio")
        self.revision = None
        self.ocupado = False
        self.evento = None
        raiz = QVBoxLayout(self)
        raiz.setContentsMargins(0, 0, 0, 0)
        raiz.setSpacing(0)
        barra = QFrame()
        barra.setObjectName("barra")
        nav = QHBoxLayout(barra)
        nav.setContentsMargins(26, 12, 26, 12)
        nav.addWidget(logo(40))
        nav.addWidget(etiqueta("QuimeraLink", "marca"))
        nav.addStretch()
        historial.leer(self.ajustes)
        self.historial = QPushButton("Historial")
        self.historial.clicked.connect(lambda: historial.mostrar(self))
        nav.addWidget(self.historial)
        self.config = QPushButton("Configuración")
        nav.addWidget(self.config)
        raiz.addWidget(barra)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        raiz.addWidget(self.scroll)
        fondo = QWidget()
        self.scroll.setWidget(fondo)
        centrar = QHBoxLayout(fondo)
        centrar.setContentsMargins(20, 20, 20, 22)
        cuerpo = QWidget()
        cuerpo.setMaximumWidth(960)
        centrar.addWidget(cuerpo)
        pagina = QVBoxLayout(cuerpo)
        pagina.setContentsMargins(0, 0, 0, 0)
        pagina.setSpacing(14)

        hero, caja = tarjeta("hero")
        fila = QHBoxLayout()
        titulos = QVBoxLayout()
        titulos.addWidget(etiqueta("REVISIÓN DE ENLACES", "kicker"))
        titulos.addWidget(etiqueta("¿Puedes confiar en este enlace?", "titulo"))
        titulos.addWidget(etiqueta("Pega la dirección para comprobar si hay señales de engaño.", "muted"))
        fila.addLayout(titulos, 1)
        self.ilustracion = logo(104)
        fila.addWidget(self.ilustracion)
        caja.addLayout(fila)
        entrada = QHBoxLayout()
        self.entrada = QLineEdit()
        self.entrada.setAccessibleName("Dirección del enlace")
        self.entrada.setPlaceholderText("https://ejemplo.com")
        self.entrada.setClearButtonEnabled(True)
        self.analizar = QPushButton("Analizar enlace")
        self.analizar.setObjectName("principal")
        entrada.addWidget(self.entrada, 1)
        entrada.addWidget(self.analizar)
        caja.addLayout(entrada)
        opciones = QHBoxLayout()
        self.modo = QComboBox()
        self.modo.setAccessibleName("Modo de análisis")
        self.modo.addItems(MODOS)
        self.modo.setCurrentText(self.ajustes.value("modo", "Local"))
        opciones.addWidget(self.modo)
        self.aviso = etiqueta("", "muted")
        opciones.addWidget(self.aviso, 1)
        caja.addLayout(opciones)
        self.acciones = QWidget()
        accesos = QHBoxLayout(self.acciones)
        accesos.setContentsMargins(0, 3, 0, 0)
        self.accesos = []
        for nombre, categoria in (("Mensajes y lotes", "texto"), ("Leer QR", "qr"), ("Importar", "archivo")):
            boton = QPushButton(nombre)
            boton.setStyleSheet("padding:7px 8px;font-size:13px")
            boton.clicked.connect(lambda _, tipo=categoria: self.bandeja(tipo))
            self.accesos.append(boton)
            accesos.addWidget(boton)
        accesos.addStretch()
        caja.addWidget(self.acciones)
        self.reloj = QTimer(self)
        self.reloj.setInterval(500)
        self.reloj.timeout.connect(self.mostrar_etapa)
        self.barra = QProgressBar()
        self.barra.setRange(0, 0)
        self.barra.setTextVisible(False)
        self.barra.setFixedHeight(4)
        caja.addWidget(self.barra)
        self.estado = etiqueta("", "estado")
        caja.addWidget(self.estado)
        self.cancelar = QPushButton("Cancelar análisis")
        self.cancelar.clicked.connect(self.cancelar_revision)
        self.cancelar.hide()
        caja.addWidget(self.cancelar, 0, Qt.AlignmentFlag.AlignRight)
        pagina.addWidget(hero)

        self.inicio = QWidget()
        caja = QVBoxLayout(self.inicio)
        caja.setContentsMargins(0, 5, 0, 0)
        caja.addWidget(etiqueta("Qué comprobaremos", "subtitulo"))
        servicios = QHBoxLayout()
        for titulo, desc, tono in (("Identidad", "¿Intenta hacerse pasar por una marca conocida?", "#a6caff"),
                                   ("Denuncias", "¿Ya se ha denunciado esta dirección por engaño?", "#e9c098"),
                                   ("Contenido", "¿Adónde te lleva y qué datos te pide?", "#99e6cd")):
            servicio, contenido = tarjeta("servicio", 15)
            clave = etiqueta(titulo, "subtitulo")
            clave.setStyleSheet(f"color:{tono}")
            contenido.addWidget(clave)
            descripcion = etiqueta(desc, "muted")
            contenido.addWidget(descripcion)
            if titulo == "Contenido":
                self.tipo_revision, self.alcance = clave, descripcion
            contenido.addStretch()
            servicios.addWidget(servicio, 1)
        caja.addLayout(servicios)
        pagina.addWidget(self.inicio)
        self.panel, caja = tarjeta()
        fila = QHBoxLayout()
        self.puntos = Puntaje()
        fila.addWidget(self.puntos)
        fila.addSpacing(12)
        cab = QVBoxLayout()
        cab.addWidget(etiqueta("RIESGO OBSERVADO", "kicker"))
        self.nivel = etiqueta("", "nivel")
        self.host = etiqueta("", "muted")
        cab.addWidget(self.nivel)
        cab.addWidget(self.host)
        self.identidad = etiqueta("", "muted")
        self.cobertura = etiqueta("", "muted")
        cab.addWidget(self.identidad)
        cab.addWidget(self.cobertura)
        fila.addLayout(cab, 1)
        caja.addLayout(fila)
        accion, recomendacion = tarjeta("accion", 12)
        recomendacion.addWidget(etiqueta("Qué hacer", "kicker"))
        self.consejo = etiqueta("", "subtitulo")
        recomendacion.addWidget(self.consejo)
        self.titulo_motivos = etiqueta("Razones para tener cuidado", "kicker")
        recomendacion.addWidget(self.titulo_motivos)
        self.motivos = etiqueta()
        recomendacion.addWidget(self.motivos)
        caja.addWidget(accion)
        self.pendiente = etiqueta("", "muted")
        caja.addWidget(self.pendiente)
        self.foto = QLabel()
        self.foto.setAlignment(Qt.AlignmentFlag.AlignCenter)
        caja.addWidget(self.foto)
        self.nota_foto = etiqueta("", "muted")
        caja.addWidget(self.nota_foto)
        self.detalle = QPushButton("Ver informe detallado")
        caja.addWidget(self.detalle, 0, Qt.AlignmentFlag.AlignLeft)
        pagina.addWidget(self.panel)
        ayuda = QPushButton("Ayuda ante un fraude")
        ayuda.clicked.connect(lambda: guia(self))
        pagina.addWidget(ayuda, 0, Qt.AlignmentFlag.AlignLeft)
        pagina.addStretch()
        self.entrada.textChanged.connect(self.limpiar)
        self.entrada.returnPressed.connect(self.revisar)
        self.analizar.clicked.connect(self.revisar)
        self.config.clicked.connect(self.configurar)
        self.detalle.clicked.connect(self.mostrar_informe)
        self.modo.currentTextChanged.connect(self.cambiar_modo)
        self.cambiar_modo(self.modo.currentText())
        self.entrada.setFocus()

    def resizeEvent(self, evento):
        self.ilustracion.setVisible(self.width() >= 700)
        self.accesos[0].setText("Mensajes" if self.width() < 660 else "Mensajes y lotes")
        self.accesos[1].setText("QR" if self.width() < 660 else "Leer QR")
        super().resizeEvent(evento)

    def limpiar(self):
        self.revision = None
        self.panel.hide()
        self.inicio.show()
        self.estado.clear()
        self.estado.hide()
        self.barra.hide()
        self.foto.clear()
        self.foto.hide()
        self.nota_foto.hide()

    def cambiar_modo(self, modo):
        if self.ajustes.value("modo") != modo:
            self.ajustes.setValue("modo", modo)
        self.limpiar()
        self.aviso.setText({
            "Local": "Sin conexión. Comprueba el enlace, las marcas y las listas guardadas.",
            "Estándar": "Visita el enlace y revisa el HTML sin ejecutar JavaScript. El sitio verá tu IP y la dirección solicitada.",
            "Profundo": "Visita el enlace y ejecuta JavaScript en Chromium. El sitio verá tu IP y la dirección solicitada.",
        }[modo])
        self.tipo_revision.setText("Dirección" if modo == "Local" else "Contenido")
        self.alcance.setText("¿Qué dominio hay detrás del enlace?" if modo == "Local"
                             else "¿Adónde te lleva y qué datos te pide?")

    def bandeja(self, tipo):
        dialogo = Bandeja(self, Trabajo)
        if tipo != "texto":
            QTimer.singleShot(0, lambda: dialogo.abrir(tipo))
        dialogo.exec()
        dialogo.deleteLater()

    def extras(self):
        return tuple(f for f in OPCIONALES if self.ajustes.value(f.nombre, False, type=bool))

    def renovar_listas(self):
        if self.modo.currentText() == "Local":
            return
        pendientes = [fuente for fuente, (vigente, _) in estado_listas(FUENTES + self.extras()).items() if not vigente]
        if pendientes and not self.renovando_listas:
            self.renovando_listas = True
            self.modo.setEnabled(False)
            self.aviso_listas = ""
            self.cambio_listas.emit()
            self._trabajo(lambda _: actualizar_listas(pendientes), self.listas_recibidas)

    @Slot(object, object, str)
    def listas_recibidas(self, evento, resultados, error):
        self.renovando_listas = False
        self.modo.setEnabled(not self.ocupado and not self.actualizando_catalogo)
        self.aviso_listas = error or "\n".join(f"{r.fuente.nombre} · {r.error}" for r in resultados if r.error)
        self.cambio_listas.emit()

    def cambiar_catalogo(self, restaurar=False):
        if self.actualizando_catalogo or (not restaurar and self.modo.currentText() == "Local"):
            return
        self.actualizando_catalogo = True
        self.analizar.setEnabled(False)
        self.acciones.setEnabled(False)
        self.modo.setEnabled(False)
        self.cambio_catalogo.emit()
        self._trabajo(lambda _: catalogo.actualizar(restaurar), self.catalogo_recibido)

    @Slot(object, object, str)
    def catalogo_recibido(self, evento, resultado, error):
        self.actualizando_catalogo = False
        self.aviso_catalogo = error or resultado
        self.analizar.setEnabled(True)
        self.acciones.setEnabled(True)
        self.modo.setEnabled(not self.renovando_listas)
        self.cambio_catalogo.emit()

    def configurar(self):
        dialogo = QDialog(self)
        dialogo.setWindowTitle("Configuración")
        dialogo.setStyleSheet(ESTILO_CONFIGURACION)
        caja = QVBoxLayout(dialogo)
        caja.setContentsMargins(24, 22, 24, 20)
        caja.setSpacing(16)
        caja.addWidget(etiqueta("Configuración", "tituloConfiguracion"))

        captura, contenido = tarjeta(margen=16)
        fila = QHBoxLayout()
        fila.setSpacing(8)
        titulo_captura = "Incluir una captura de la página"
        descripcion = ("Hace una visita adicional para mostrar una imagen del enlace original. "
                       "La imagen se mantiene en memoria.")
        tooltip = f'<p style="white-space:normal">{descripcion}</p>'
        titulo = etiqueta(titulo_captura, "ajuste")
        titulo.setWordWrap(False)
        titulo.setToolTip(tooltip)
        fila.addWidget(titulo)
        ayuda = QPushButton("?")
        ayuda.setObjectName("ayudaCaptura")
        ayuda.setFixedSize(24, 24)
        ayuda.setAutoDefault(False)
        ayuda.setCursor(Qt.CursorShape.PointingHandCursor)
        ayuda.setAccessibleName("Información sobre la captura")
        ayuda.setAccessibleDescription(descripcion)
        ayuda.setToolTip(tooltip)
        ayuda.clicked.connect(lambda: QToolTip.showText(ayuda.mapToGlobal(ayuda.rect().bottomRight()), tooltip, ayuda))
        fila.addWidget(ayuda)
        fila.addStretch()
        estado_captura = etiqueta(nombre="estadoCaptura")
        estado_captura.setWordWrap(False)
        fila.addWidget(estado_captura)
        opcion = Interruptor()
        opcion.setAccessibleName(titulo_captura)
        opcion.setAccessibleDescription(descripcion)
        opcion.setToolTip(tooltip)
        opcion.setChecked(self.ajustes.value("captura", False, type=bool))
        fila.addWidget(opcion)
        contenido.addLayout(fila)
        caja.addWidget(captura)

        def mostrar_captura(activa):
            estado_captura.setText("Activada" if activa else "Desactivada")
            estado_captura.setProperty("activa", activa)
            estado_captura.style().unpolish(estado_captura)
            estado_captura.style().polish(estado_captura)

        mostrar_captura(opcion.isChecked())
        opcion.toggled.connect(mostrar_captura)
        opcion.toggled.connect(lambda valor: self.ajustes.setValue("captura", valor))

        privacidad, controles = tarjeta(margen=14)
        controles.addWidget(etiqueta("Privacidad en modos web", "subtitulo"))
        for clave, titulo in (("dns_publico", "Consultar el host en Google Public DNS"),
                              ("rdap", "Consultar el dominio en su registro RDAP"),
                              ("renovar", "Actualizar listas vencidas durante el análisis")):
            opcion_red = QCheckBox(titulo)
            opcion_red.setChecked(self.ajustes.value(clave, True, type=bool))
            opcion_red.toggled.connect(lambda valor, k=clave: self.ajustes.setValue(k, valor))
            controles.addWidget(opcion_red)
        controles.addWidget(etiqueta("Local omite la red. La captura solo se aplica en Profundo. "
                                     "Gestiona los resúmenes guardados en Historial.", "muted"))
        ct = QCheckBox("Consultar certificados en crt.sh (comparte el host HTTPS)")
        ct.setChecked(self.ajustes.value("transparencia", False, type=bool))
        ct.toggled.connect(lambda valor: self.ajustes.setValue("transparencia", valor))
        controles.addWidget(ct)
        caja.addWidget(privacidad)
        listas, contenido = tarjeta(margen=16)
        contenido.setSpacing(12)
        contenido.addWidget(etiqueta("Listas de reputación", "subtitulo"))
        estados_fuente = {}
        opcionales = []
        for fuente in FUENTES + OPCIONALES:
            fila = QVBoxLayout()
            fila.setSpacing(3)
            if fuente in OPCIONALES:
                activar = QCheckBox(fuente.nombre + " · host exacto")
                activar.setChecked(fuente in self.extras())
                activar.toggled.connect(lambda activo, f=fuente: self.ajustes.setValue(f.nombre, activo))
                opcionales.append(activar)
                fila.addWidget(activar)
            else:
                fila.addWidget(etiqueta(fuente.nombre, "ajuste"))
            estado = etiqueta(nombre="muted")
            fila.addWidget(estado)
            contenido.addLayout(fila)
            estados_fuente[fuente] = estado

        actualizar = QPushButton("Actualizar listas")
        actualizar.setAutoDefault(False)
        actualizar.clicked.connect(self.renovar_listas)
        contenido.addWidget(actualizar, 0, Qt.AlignmentFlag.AlignLeft)
        estado_actualizacion = etiqueta(nombre="estado")
        contenido.addWidget(estado_actualizacion)
        caja.addWidget(listas)

        def refrescar():
            estados = estado_listas(FUENTES + self.extras())
            for f in OPCIONALES:
                if f not in estados:
                    estados_fuente[f].setText("Fuente opcional desactivada")
            for fuente, (_, mensaje) in estados.items():
                estados_fuente[fuente].setText(mensaje)
            aviso = "Descargando listas…" if self.renovando_listas else self.aviso_listas
            estado_actualizacion.setText(aviso)
            estado_actualizacion.setVisible(bool(aviso))
            local = self.modo.currentText() == "Local"
            actualizar.setText("Sin conexión en modo Local" if local else "Actualizar listas")
            actualizar.setEnabled(not local and not self.renovando_listas and any(not v for v, _ in estados.values()))

        for activar in opcionales:
            activar.toggled.connect(refrescar)
        self.cambio_listas.connect(refrescar)
        reloj = QTimer(dialogo)
        reloj.timeout.connect(refrescar)
        reloj.start(60000)
        refrescar()

        marcas, ficha = tarjeta(margen=14)
        ficha.addWidget(etiqueta("Catálogo de marcas", "subtitulo"))
        estado_marcas = etiqueta("", "muted")
        ficha.addWidget(estado_marcas)
        auto = QCheckBox("Buscar cambios en GitHub al analizar en modos web")
        auto.setChecked(self.ajustes.value("auto_catalogo", False, type=bool))
        auto.toggled.connect(lambda valor: self.ajustes.setValue("auto_catalogo", valor))
        ficha.addWidget(auto)
        botones = QHBoxLayout()
        buscar = QPushButton("Buscar cambios")
        volver = QPushButton("Restaurar anterior")
        buscar.clicked.connect(lambda: self.cambiar_catalogo())
        volver.clicked.connect(lambda: self.cambiar_catalogo(True))
        botones.addWidget(buscar)
        botones.addWidget(volver)
        ficha.addLayout(botones)
        caja.addWidget(marcas)

        def estado_catalogo():
            actual, previa = catalogo.leer()
            aviso = "Comprobando…" if self.actualizando_catalogo else self.aviso_catalogo
            estado_marcas.setText(f"{len(actual['marcas'])} entidades · {actual['fecha_revision']}  {aviso}")
            buscar.setEnabled(not self.actualizando_catalogo and self.modo.currentText() != "Local")
            volver.setEnabled(not self.actualizando_catalogo and bool(previa))

        self.cambio_catalogo.connect(estado_catalogo)
        estado_catalogo()
        pie = QHBoxLayout()
        version = etiqueta(VERSION, "version")
        version.setAccessibleName(f"Versión {VERSION}")
        pie.addWidget(version)
        pie.addStretch()
        listo = QPushButton("Listo")
        listo.setObjectName("listo")
        listo.setDefault(True)
        listo.clicked.connect(dialogo.accept)
        pie.addWidget(listo)
        caja.addLayout(pie)
        listo.setFocus()
        contenedor = QWidget()
        contenedor.setLayout(caja)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(contenedor)
        marco = QVBoxLayout(dialogo)
        marco.addWidget(scroll)
        dialogo.resize(570, min(800, self.screen().availableGeometry().height() - 80))
        dialogo.exec()
        self.cambio_catalogo.disconnect(estado_catalogo)
        self.cambio_listas.disconnect(refrescar)
        dialogo.deleteLater()

    def revisar(self):
        if self.ocupado or self.actualizando_catalogo:
            return
        self.limpiar()
        enlace = self.entrada.text().strip()
        self.estado.show()
        if not enlace:
            self.estado.setText("Pega un enlace para empezar.")
            self.entrada.setFocus()
            return
        self.inicio.hide()
        self.ocupado = True
        self.evento = Event()
        self.cancelar.setText("Cancelar análisis")
        self.cancelar.show()
        self.barra.show()
        self.estado.setText("Iniciando la revisión…")
        self.entrada.setEnabled(False)
        self.analizar.setEnabled(False)
        self.config.setEnabled(False)
        self.analizar.setText("Analizando…")
        self.acciones.setEnabled(False)
        self.historial.setEnabled(False)
        self.modo.setEnabled(False)
        modo = self.modo.currentText()
        opciones = {k: self.ajustes.value(k, True, type=bool) for k in ("renovar", "dns_publico", "rdap")}
        opciones.update(extras=self.extras(), capturar_tls=modo != "Local",
                        transparencia=modo != "Local" and self.ajustes.value("transparencia", False, type=bool))
        self.capturar = modo == "Profundo" and self.ajustes.value("captura", False, type=bool)
        self.etapa = "Iniciando"
        self.iniciado = monotonic()
        etapas = 2 + (1 + int(opciones["renovar"]) + int(opciones["dns_publico"] or opciones["rdap"]) if modo != "Local" else 0)
        self.barra.setRange(0, etapas + int(self.capturar))
        self.barra.setValue(0)
        self.reloj.start()
        buscar = (modo != "Local" and self.ajustes.value("auto_catalogo", False, type=bool)
                  and time() - self.ajustes.value("ultimo_catalogo", 0., type=float) >= 86400)
        if buscar:
            self.ajustes.setValue("ultimo_catalogo", time())
            self.barra.setMaximum(self.barra.maximum()+1)

        def ejecutar(progreso):
            aviso = ""
            if buscar:
                progreso("Catálogo de marcas")
                try:
                    aviso = catalogo.actualizar()
                except (OSError, ValueError, KeyError, TypeError, RecursionError):
                    aviso = "No se pudo actualizar el catálogo. Se conservó la copia local."
            revision = analizar_completo(enlace, progreso, modo=modo, **opciones)
            if aviso:
                revision.informe["actualizacion_catalogo"] = aviso
            return revision

        self._trabajo(ejecutar, self.recibir, self.evento)

    def mostrar_etapa(self):
        if self.ocupado:
            self.estado.setText(f"{self.barra.value()}/{self.barra.maximum()} · {self.etapa} · {monotonic()-self.iniciado:.1f} s")

    def cancelar_revision(self):
        if self.ocupado:
            self.evento.set()
            self.terminar()
            self.estado.setText("Captura cancelada." if self.revision else "Análisis cancelado.")
            self.estado.show()
            self.inicio.setVisible(self.revision is None)
            self.entrada.setFocus()

    @Slot(object, str)
    def _progreso(self, evento, texto):
        if evento is self.evento:
            self.etapa = texto
            self.barra.setValue(self.barra.value() + 1)
            self.mostrar_etapa()

    def _trabajo(self, operacion, recibir, evento=None):
        trabajo = Trabajo(operacion, evento)
        trabajo.avisos.progreso.connect(self._progreso, Qt.ConnectionType.QueuedConnection)
        trabajo.avisos.terminado.connect(recibir, Qt.ConnectionType.QueuedConnection)
        QThreadPool.globalInstance().start(trabajo)

    def terminar(self):
        self.reloj.stop()
        self.modo.setEnabled(not self.renovando_listas)
        self.acciones.setEnabled(True)
        self.historial.setEnabled(True)
        self.evento = None
        self.cancelar.hide()
        self.ocupado = False
        self.barra.hide()
        self.entrada.setEnabled(True)
        self.analizar.setEnabled(True)
        self.config.setEnabled(True)
        self.analizar.setText("Analizar enlace")

    @Slot(object, object, str)
    def recibir(self, evento, revision, error):
        if evento is not self.evento:
            return
        if error:
            self.terminar()
            self.inicio.show()
            self.estado.setText(error)
            return
        self.revision = revision
        self.aviso_catalogo = revision.informe.get("actualizacion_catalogo", self.aviso_catalogo)
        historial.registrar(self.ajustes, revision)
        self.inicio.hide()
        d = revision.informe
        titulo, color = NIVELES[d["nivel"]]
        self.nivel.setText(titulo)
        self.nivel.setStyleSheet(f"color:{color};")
        destino = d.get("acortador", {}).get("dominio_alcanzado")
        self.host.setText(f"{d['dominio']} → {destino}" if destino else d["dominio"])
        identidad = "Identidad sin confirmar en el catálogo"
        if d["marca_oficial"]:
            identidad = "Dominio reconocido · " + d["marca_oficial"]
        elif d["modo"] == "Local":
            identidad = "Sin visita · " + (revision.resultado.dominio_registrable or d["dominio"])
        self.identidad.setText(identidad)
        alcance = f"{d['modo']} · Cobertura {d['cobertura']} · {monotonic()-self.iniciado:.1f} s"
        if d["modo"] != "Local":
            omitidas = [nombre for clave, nombre in (("dns_publico", "DNS público"), ("rdap", "RDAP"))
                        if not self.ajustes.value(clave, True, type=bool)]
            if omitidas:
                alcance += " · Sin " + " ni ".join(omitidas)
        self.cobertura.setText(alcance)
        estimable = bool(d["puntos"]) or d["cobertura"] != "parcial"
        self.puntos.mostrar(d["puntos"], color, estimable)
        self.consejo.setText(d["recomendacion"])
        motivos = razones(revision)
        if aviso := d["disponibilidad"]:
            motivos.append(aviso["mensaje"])
        self.motivos.setText("\n".join("•  " + t for t in motivos))
        self.titulo_motivos.setVisible(bool(motivos))
        self.motivos.setVisible(bool(motivos))
        nota = pendientes(revision)
        self.pendiente.setText(nota)
        self.pendiente.setVisible(bool(nota))
        self.panel.show()
        QTimer.singleShot(0, self.enfocar_resultado)
        if self.capturar:
            destino = revision.resultado.url_captura
            if destino:
                self._progreso(self.evento, "Captura opcional")
                self.cancelar.setText("Cancelar captura")
                evento = self.evento
                self._trabajo(lambda _: imagen(destino, cancelacion=evento), self.recibir_foto, evento)
                return
            self.nota_foto.setText("La captura requiere una dirección pública sin credenciales.")
            self.nota_foto.show()
        self.estado.hide()
        self.terminar()

    def enfocar_resultado(self):
        if self.panel.isVisible():
            alto = self.scroll.viewport().height()
            inicio = self.panel.mapTo(self.scroll.widget(), QPoint()).y()
            barra = self.scroll.verticalScrollBar()
            if inicio + min(self.panel.height(), 215) > barra.value() + alto:
                barra.setValue(inicio - 12)

    @Slot(object, object, str)
    def recibir_foto(self, evento, datos, error):
        if evento is not self.evento:
            return
        foto = QPixmap()
        if datos and foto.loadFromData(datos, "PNG"):
            self.foto.setPixmap(foto.scaled(400, 195, Qt.AspectRatioMode.KeepAspectRatio,
                                             Qt.TransformationMode.SmoothTransformation))
            self.foto.show()
            self.nota_foto.setText("Captura del enlace original")
        else:
            self.nota_foto.setText("No se pudo obtener la captura opcional.")
        self.nota_foto.show()
        self.estado.hide()
        self.terminar()

    def mostrar_informe(self):
        revision = self.revision
        r, d = revision.resultado, revision.informe
        lineas = [r.dominio, self.identidad.text(), d["modo"] + " · " + d["fecha"], f"{d['nivel']} · {d['puntos']}/100 · Cobertura {d['cobertura']}",
                  d["recomendacion"], "", "Señales y puntuación"]
        lineas.extend(f"+{regla['puntos']} · {regla['motivo']}" for regla in d["reglas"])
        lineas.extend(d["observaciones"] or ["Sin observaciones adicionales."])
        lineas.extend(["", "Limitaciones", *(d["limitaciones"] or ["Ninguna en las comprobaciones realizadas."])])
        if d.get("umbral_marca_local"):
            lineas.append("En Local, los indicios de marca activan una alerta desde 35 puntos.")
        if d.get("referencia_historica"):
            lineas.extend(["", "Referencia histórica de URL y marca", reporte.referencia(d), ""])
        if r.dominio_registrable:
            lineas.append("Dominio registrable · " + r.dominio_registrable)
        if r.dominio_unicode:
            lineas.append("Nombre internacional · " + r.dominio_unicode)
        lineas.extend(lineas_catalogo(r.coincidencias_marca))
        if d.get("actualizacion_catalogo"):
            lineas.append(d["actualizacion_catalogo"])
        lineas.extend(["", "Reputación", *lineas_actualizacion(revision.actualizaciones), *lineas_reputacion(r.reputacion)])
        if r.dns_sistema:
            lineas.extend(["", "DNS del sistema", r.dns_sistema.explicacion])
        if r.dns_rdap:
            lineas.extend(["", *lineas_dns_rdap(r.dns_rdap)])
        if revision.inspeccion:
            lineas.extend(["", describir(revision.inspeccion)])
        dialogo = QDialog(self)
        dialogo.setWindowTitle("Informe detallado · QuimeraLink")
        caja = QVBoxLayout(dialogo)
        caja.addWidget(etiqueta("Informe detallado", "nivel"))
        texto = QTextEdit()
        texto.setObjectName("evidencias")
        texto.setReadOnly(True)
        texto.setPlainText("\n".join(lineas))
        tabs = QTabWidget()
        tabs.addTab(texto, "Evidencias")
        grafico = QScrollArea()
        grafico.setWidgetResizable(True)
        grafico.setWidget(reporte.mapa(d, self.entrada.text().strip()))
        tabs.addTab(grafico, "Dirección y recorrido")
        if d.get("certificados"):
            certificados = QTextEdit()
            certificados.setReadOnly(True)
            certificados.setPlainText("\n".join(reporte.lineas_tls(d)))
            tabs.addTab(certificados, "Certificados")
        caja.addWidget(tabs)
        if revision.inspeccion:
            revelar = QCheckBox("Mostrar rutas y parámetros privados en pantalla")
            revelar.toggled.connect(lambda mostrar: texto.setPlainText(
                "\n".join(lineas[:-1] + [describir(revision.inspeccion, urls_completas=mostrar)])))
            tabs.currentChanged.connect(lambda indice: revelar.setVisible(indice == 0))
            caja.addWidget(revelar)
        acciones = QHBoxLayout()
        caja.addLayout(acciones)
        pdf = QPushButton("Exportar PDF")
        pdf.clicked.connect(lambda: reporte.exportar_pdf(dialogo, d, VERSION))
        acciones.addStretch()
        acciones.addWidget(pdf)
        guardar = QPushButton("Guardar dictamen JSON")
        guardar.clicked.connect(self.guardar)
        acciones.addWidget(guardar)
        dialogo.resize(min(self.width(), 720), min(self.height(), 620))
        dialogo.exec()
        dialogo.deleteLater()

    def guardar(self):
        ruta, _ = QFileDialog.getSaveFileName(self, "Guardar dictamen", "dictamen.json", "Informe JSON (*.json)")
        if ruta:
            datos = json.dumps(self.revision.informe, ensure_ascii=False, indent=2).encode("utf-8")
            reporte.guardar_bytes(self, ruta, datos)


def abrir():
    app = QApplication.instance() or QApplication([])
    app.setWindowIcon(QIcon(str(ICONO)))
    app.setStyle("Fusion")
    app.setFont(QFont("Inter" if "Inter" in QFontDatabase.families() else "Segoe UI", 10))
    activar_catalogo(catalogo.leer()[0])
    ventana = Ventana()
    ventana.show()
    app.exec()
