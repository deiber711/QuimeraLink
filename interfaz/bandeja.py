"""Revisión local por lotes y orientación según el incidente."""
from collections import Counter
import json
from threading import Event

from PySide6.QtCore import QBuffer, QIODevice, QThreadPool, Qt, Slot
from PySide6.QtWidgets import (QApplication, QComboBox, QDialog, QFileDialog, QHBoxLayout,
                               QLabel, QListWidget, QPlainTextEdit, QPushButton, QVBoxLayout)

from interfaz.reporte import guardar_bytes
from motor.entradas import Entrada, cargar, csv_resumen, qr, revisar


PASOS = {
    "Solo recibí el mensaje": [
        "Evita responder y abrir los enlaces o adjuntos.",
        "Contacta a la entidad desde su aplicación habitual o un número que ya conozcas.",
        "Reporta el mensaje como phishing o spam y bloquea al remitente."],
    "Abrí una página": [
        "Cierra la pestaña y rechaza permisos o descargas inesperadas.",
        "Si aceptaste notificaciones, revoca el permiso desde la configuración del navegador.",
        "Si descargaste algo o compartiste información, consulta también la opción correspondiente."],
    "Escribí mi contraseña": [
        "Desde un dispositivo de confianza, entra por la aplicación o el sitio oficial y cambia la contraseña.",
        "Cámbiala también en otros servicios donde la hayas reutilizado. Prioriza tu correo.",
        "Cierra las demás sesiones, revisa los medios de recuperación y activa la verificación en dos pasos."],
    "Compartí datos bancarios o hice un pago": [
        "Contacta cuanto antes al banco o proveedor de pago desde su aplicación o el número de la tarjeta.",
        "Solicita que protejan tu cuenta y pregunta si pueden bloquear la tarjeta o revertir la operación.",
        "Revisa movimientos y conserva comprobantes para reportar el incidente."],
    "Compartí un código de verificación": [
        "Contacta al proveedor de inmediato por un canal oficial. Si es un código bancario, avisa primero al banco.",
        "Revisa accesos y operaciones, cierra sesiones desconocidas y cambia la contraseña.",
        "Rechaza solicitudes de acceso inesperadas y evita compartir nuevos códigos."],
    "Descargué o ejecuté un archivo": [
        "Si todavía no lo has abierto, evita ejecutarlo.",
        "Si lo ejecutaste y sospechas una infección, desconecta el equipo de la red y pide ayuda técnica.",
        "Actualiza las herramientas de seguridad y realiza un análisis completo. Usa otro equipo de confianza para proteger tus cuentas."],
}


def guia(padre):
    dialogo = QDialog(padre)
    dialogo.setWindowTitle("Qué hacer ante un posible fraude")
    caja = QVBoxLayout(dialogo)
    titulo = QLabel("¿Qué ocurrió?")
    titulo.setObjectName("nivel")
    caja.addWidget(titulo)
    selector = QComboBox()
    selector.addItems(PASOS)
    caja.addWidget(selector)
    pasos = QLabel()
    pasos.setWordWrap(True)
    caja.addWidget(pasos)
    caja.addStretch()
    nota = QLabel("Si es una cuenta de trabajo, avisa también al equipo de seguridad. "
                  "QuimeraLink no realiza bloqueos ni envía denuncias.")
    nota.setObjectName("muted")
    nota.setWordWrap(True)
    caja.addWidget(nota)
    cerrar = QPushButton("Listo")
    cerrar.clicked.connect(dialogo.accept)
    caja.addWidget(cerrar)

    def elegir(texto):
        pasos.setText("\n\n".join(f"{i}.  {s}" for i, s in enumerate(PASOS[texto], 1)))

    selector.currentTextChanged.connect(elegir)
    elegir(selector.currentText())
    dialogo.resize(550, 410)
    dialogo.exec()
    dialogo.deleteLater()


class Bandeja(QDialog):
    def __init__(self, padre, trabajador):
        super().__init__(padre)
        self.trabajador = trabajador
        self.evento = self.informe = None
        self.enlaces = []
        self.setWindowTitle("Mensajes, correos, QR y lotes · QuimeraLink")
        self.resize(790, 700)
        caja = QVBoxLayout(self)
        titulo = QLabel("Análisis local")
        titulo.setObjectName("nivel")
        caja.addWidget(titulo)
        aviso = QLabel("Pega un mensaje, un SMS o hasta 500 enlaces. También puedes importar un correo, "
                       "una lista o una imagen QR. No se visitan páginas ni se guarda historial.")
        aviso.setWordWrap(True)
        caja.addWidget(aviso)
        self.texto = QPlainTextEdit()
        self.texto.setPlaceholderText("Pega el contenido de WhatsApp, un correo o una lista de enlaces…")
        self.texto.setMaximumHeight(125)
        self.texto.setStyleSheet("background:#111a2c;border:1px solid #425878;border-radius:9px;padding:8px;")
        self.texto.textChanged.connect(self.limpiar)
        caja.addWidget(self.texto)
        fila = QHBoxLayout()
        caja.addLayout(fila)
        self.analizar = QPushButton("Analizar texto")
        self.analizar.setObjectName("principal")
        self.archivo = QPushButton("Importar archivo")
        self.imagen = QPushButton("Pegar QR")
        self.cancelar = QPushButton("Cancelar")
        self.cancelar.hide()
        for boton in (self.analizar, self.archivo, self.imagen, self.cancelar):
            boton.setAutoDefault(False)
            fila.addWidget(boton)
        self.analizar.clicked.connect(self.desde_texto)
        self.archivo.clicked.connect(self.abrir)
        self.imagen.clicked.connect(self.desde_imagen)
        self.cancelar.clicked.connect(self.detener)
        self.estado = QLabel("Archivos admitidos · EML, TXT, CSV, JSON, PNG, JPEG, WEBP y BMP")
        self.estado.setTextFormat(Qt.TextFormat.PlainText)
        self.estado.setWordWrap(True)
        self.estado.setObjectName("estado")
        caja.addWidget(self.estado)
        self.lista = QListWidget()
        self.lista.setAccessibleName("Enlaces encontrados")
        caja.addWidget(self.lista, 1)
        self.detalle = QPlainTextEdit()
        self.detalle.setReadOnly(True)
        self.detalle.setMaximumHeight(134)
        self.detalle.setPlaceholderText("Selecciona un enlace para ver las evidencias.")
        self.lista.currentRowChanged.connect(self.evidencia)
        caja.addWidget(self.detalle)
        pie = QHBoxLayout()
        self.usar = QPushButton("Llevar al analizador")
        self.usar.clicked.connect(self.seleccionar)
        self.exportar = QPushButton("Exportar lote")
        self.exportar.clicked.connect(self.guardar)
        ayuda = QPushButton("¿Qué hago ahora?")
        ayuda.clicked.connect(lambda: guia(self))
        for boton in (self.usar, self.exportar, ayuda):
            boton.setAutoDefault(False)
            pie.addWidget(boton)
        caja.addLayout(pie)
        self.limpiar()

    def limpiar(self):
        self.informe = None
        self.enlaces = []
        self.lista.clear()
        self.estado.setMinimumHeight(0)
        self.estado.setStyleSheet("")
        self.usar.setEnabled(False)
        self.exportar.setEnabled(False)
        self.detalle.clear()
        self.estado.setText("Listo para analizar localmente." if self.texto.toPlainText() else
                            "Archivos admitidos · EML, TXT, CSV, JSON, PNG, JPEG, WEBP y BMP")

    def abrir(self, categoria="archivo"):
        tipos = "Imágenes (*.png *.jpg *.jpeg *.webp *.bmp)" if categoria == "qr" else (
            "Mensajes y listas (*.eml *.txt *.csv *.json);;Imágenes (*.png *.jpg *.jpeg *.webp *.bmp)")
        ruta, _ = QFileDialog.getOpenFileName(self, "Importar para revisión local", "", tipos)
        if ruta:
            self.texto.clear()
            self.iniciar(lambda: cargar(ruta))

    def desde_imagen(self):
        imagen = QApplication.clipboard().image()
        if imagen.isNull() or imagen.width() * imagen.height() > 16_000_000:
            self.estado.setText("Copia una imagen de hasta 16 megapíxeles al portapapeles.")
            return
        buf = QBuffer()
        buf.open(QIODevice.OpenModeFlag.WriteOnly)
        imagen.save(buf, "PNG")
        datos = bytes(buf.data())
        self.texto.clear()
        self.iniciar(lambda: qr(datos))

    def desde_texto(self):
        texto = self.texto.toPlainText().strip()
        if not texto:
            self.estado.setText("Pega un mensaje o una lista para empezar.")
            return
        self.iniciar(lambda: Entrada(texto=texto))

    def ocupado(self, activo):
        for widget in (self.analizar, self.archivo, self.imagen, self.texto):
            widget.setEnabled(not activo)
        self.cancelar.setVisible(activo)

    def iniciar(self, entrada):
        self.limpiar()
        self.ocupado(True)
        self.estado.setText("Leyendo contenido local…")
        self.evento = Event()
        extras = self.parent().extras()
        tarea = self.trabajador(lambda progreso: revisar(entrada(), progreso, extras), self.evento)
        tarea.avisos.progreso.connect(self.progreso, Qt.ConnectionType.QueuedConnection)
        tarea.avisos.terminado.connect(self.resultado, Qt.ConnectionType.QueuedConnection)
        QThreadPool.globalInstance().start(tarea)

    @Slot(object, str)
    def progreso(self, evento, mensaje):
        if evento is self.evento:
            self.estado.setText(mensaje)

    @Slot(object, object, str)
    def resultado(self, evento, datos, error):
        if evento is not self.evento:
            return
        self.evento = None
        self.ocupado(False)
        if error:
            self.estado.setText(error)
            return
        d, self.enlaces = datos
        self.informe = d
        filas = d["resultados"]
        resumen = [f"{d['tipo']} · {len(filas)} enlaces únicos · {d['repetidos']} repetidos · {d['omitidos']} omitidos"]
        if d["tipo"] in ("Mensaje", "Texto", "Correo"):
            resumen.append(" · ".join([d["contexto"], *d["lenguaje"], *d["marcas"]]))
        resumen.extend(d["avisos"])
        cuenta = Counter(f["nivel"] for f in filas)
        if cuenta:
            resumen.append("   ".join(f"{k} · {v}" for k, v in cuenta.items()))
        self.estado.setText("\n".join(resumen))
        self.estado.setMinimumHeight(self.estado.heightForWidth(max(self.estado.width(), 320)) + 8)
        self.estado.setStyleSheet("color:#f7cb82" if d["contexto"] == "Posible ingeniería social" else "")
        for f in filas:
            self.lista.addItem(f"{f['numero']:02}    {f['dominio']}    ·    {f['puntos']}/100    ·    {f['nivel']}")
        self.lista.setCurrentRow(0)
        self.exportar.setEnabled(True)

    def evidencia(self, i):
        self.usar.setEnabled(i >= 0)
        if i >= 0 and self.informe:
            f = self.informe["resultados"][i]
            self.detalle.setPlainText("\n".join([f"Cobertura {f['cobertura']}", *f["contraste"],
                                                *f["motivos"], *f["limitaciones"]]))

    def seleccionar(self):
        i = self.lista.currentRow()
        if i >= 0:
            self.parent().modo.setCurrentText("Local")
            self.parent().entrada.setText(self.enlaces[i])
            self.accept()

    def guardar(self):
        ruta, formato = QFileDialog.getSaveFileName(self, "Exportar resumen sin rutas", "lote", "JSON (*.json);;CSV (*.csv)")
        if ruta:
            csv = formato.startswith("CSV")
            ext = ".csv" if csv else ".json"
            datos = csv_resumen(self.informe) if csv else json.dumps(self.informe, ensure_ascii=False, indent=2).encode()
            guardar_bytes(self, ruta if ruta.lower().endswith(ext) else ruta + ext, datos)

    def detener(self):
        if self.evento:
            self.evento.set()
            self.evento = None
            self.ocupado(False)
            self.estado.setText("Revisión cancelada.")

    def done(self, codigo):
        self.detener()
        super().done(codigo)
