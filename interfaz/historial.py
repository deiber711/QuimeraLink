"""Historial voluntario de resúmenes. Nunca persiste la URL original."""
from datetime import datetime, timedelta, timezone
import json

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QCheckBox, QComboBox, QDialog, QFileDialog, QHBoxLayout,
                               QLabel, QLineEdit, QListWidget, QListWidgetItem, QMessageBox,
                               QPushButton, QVBoxLayout)

from interfaz.reporte import guardar_bytes


def escribir(ajustes, filas):
    if filas:
        ajustes.setValue("resumenes", json.dumps(filas[:100], ensure_ascii=False))
    else:
        ajustes.remove("resumenes")
    ajustes.sync()


def leer(ajustes):
    limite = datetime.now(timezone.utc) - timedelta(days=ajustes.value("dias", 30, type=int))
    try:
        filas = json.loads(ajustes.value("resumenes", "[]"))
        vigentes = [f for f in filas if isinstance(f, dict)
                    and all(isinstance(f.get(k), str) for k in ("dominio", "fecha", "modo", "nivel"))
                    and isinstance(f.get("puntos"), int) and datetime.fromisoformat(f["fecha"]) >= limite]
    except (TypeError, ValueError):
        return []
    if len(vigentes) != len(filas):
        escribir(ajustes, vigentes)
    return vigentes


def registrar(ajustes, revision):
    if not ajustes.value("historial", False, type=bool):
        return
    d = revision.informe
    fila = {k: d[k] for k in ("fecha", "modo", "nivel", "puntos", "cobertura", "version_reglas")}
    fila["dominio"] = revision.resultado.dominio_registrable or revision.resultado.dominio
    escribir(ajustes, [fila, *leer(ajustes)])


def mostrar(ventana):
    ajustes = ventana.ajustes
    filas = leer(ajustes)
    dialogo = QDialog(ventana)
    dialogo.setWindowTitle("Historial local · QuimeraLink")
    dialogo.resize(730, 470)
    caja = QVBoxLayout(dialogo)
    activo = QCheckBox("Guardar hasta 100 resúmenes locales sin rutas ni consultas")
    activo.setChecked(ajustes.value("historial", False, type=bool))
    activo.toggled.connect(lambda valor: ajustes.setValue("historial", valor))
    caja.addWidget(activo)
    filtros = QHBoxLayout()
    buscar = QLineEdit()
    buscar.setPlaceholderText("Buscar dominio")
    nivel = QComboBox()
    nivel.addItems(["Todos los niveles", *sorted({f["nivel"] for f in filas})])
    dias = QComboBox()
    for n in (1, 7, 30, 90):
        dias.addItem(f"{n} días" if n != 1 else "1 día", n)
    dias.setCurrentIndex(dias.findData(ajustes.value("dias", 30, type=int)))
    filtros.addWidget(buscar, 1)
    filtros.addWidget(nivel)
    filtros.addWidget(QLabel("Conservar"))
    filtros.addWidget(dias)
    caja.addLayout(filtros)
    lista = QListWidget()
    caja.addWidget(lista)
    estado = QLabel()
    estado.setWordWrap(True)
    caja.addWidget(estado)
    botones = QHBoxLayout()
    caja.addLayout(botones)
    usar, favorito, borrar, vaciar, exportar = [
        QPushButton(t) for t in ("Usar dominio", "★", "Eliminar", "Borrar todo", "Exportar JSON")]
    favorito.setAccessibleName("Marcar o desmarcar favorito")
    for boton in (usar, favorito, borrar, vaciar, exportar):
        botones.addWidget(boton)
        boton.setAutoDefault(False)

    def seleccion():
        return lista.currentItem().data(Qt.ItemDataRole.UserRole) if lista.currentItem() else None

    def comparar():
        i = seleccion()
        for boton in (usar, favorito, borrar):
            boton.setEnabled(i is not None)
        estado.setText("Sin resultados para este filtro." if filas else "Todavía no hay resúmenes guardados.")
        if i is not None:
            f = filas[i]
            anterior = next((a for a in filas[i+1:] if a["dominio"] == f["dominio"] and a["modo"] == f["modo"]), None)
            cambio = f" · {f['puntos']-anterior['puntos']:+d} puntos frente al anterior del mismo dominio y modo" if anterior else ""
            estado.setText(f"Cobertura {f['cobertura']}{cambio}. Usar dominio carga la raíz HTTPS sin abrirla.")

    def refrescar():
        lista.clear()
        for i, f in enumerate(filas):
            if buscar.text().casefold() not in f["dominio"].casefold() or (nivel.currentIndex() and nivel.currentText() != f["nivel"]):
                continue
            fecha = datetime.fromisoformat(f["fecha"]).astimezone()
            item = QListWidgetItem(f"{'★ ' if f.get('favorito') else ''}{fecha:%d/%m %H:%M}   {f['dominio']}   ·   "
                                   f"{f['modo']}   ·   {f['nivel']}   ·   {f['puntos']}/100")
            item.setData(Qt.ItemDataRole.UserRole, i)
            lista.addItem(item)
        lista.setCurrentRow(0)
        exportar.setEnabled(bool(lista.count()))
        vaciar.setEnabled(bool(filas))
        comparar()

    def conservar():
        anterior = ajustes.value("dias", 30, type=int)
        if filas and dias.currentData() < anterior:
            if QMessageBox.question(dialogo, "Reducir plazo", "¿Eliminar los resúmenes anteriores al nuevo plazo?") != QMessageBox.StandardButton.Yes:
                dias.blockSignals(True)
                dias.setCurrentIndex(dias.findData(anterior))
                dias.blockSignals(False)
                return
        ajustes.setValue("dias", dias.currentData())
        filas[:] = leer(ajustes)
        refrescar()

    def modificar(boton):
        i = seleccion()
        fila_actual = lista.currentRow()
        if boton is vaciar:
            if QMessageBox.question(dialogo, "Borrar historial", "¿Eliminar todos los resúmenes, incluidos los favoritos?") != QMessageBox.StandardButton.Yes:
                return
            filas.clear()
        elif boton is favorito:
            filas[i]["favorito"] = not filas[i].get("favorito")
        elif boton is borrar:
            filas.pop(i)
        elif boton is usar:
            host = filas[i]["dominio"]
            ventana.entrada.setText("https://" + (f"[{host}]" if ":" in host else host) + "/")
            dialogo.accept()
            return
        elif boton is exportar:
            ruta, _ = QFileDialog.getSaveFileName(dialogo, "Exportar selección filtrada", "historial.json", "JSON (*.json)")
            if ruta:
                visibles = [filas[lista.item(j).data(Qt.ItemDataRole.UserRole)] for j in range(lista.count())]
                guardar_bytes(dialogo, ruta, json.dumps(visibles, ensure_ascii=False, indent=2).encode())
            return
        escribir(ajustes, filas)
        refrescar()
        if lista.count():
            lista.setCurrentRow(min(fila_actual, lista.count() - 1))

    for boton in (usar, favorito, borrar, vaciar, exportar):
        boton.clicked.connect(lambda _, b=boton: modificar(b))
    lista.currentRowChanged.connect(comparar)
    dias.currentIndexChanged.connect(conservar)
    buscar.textChanged.connect(refrescar)
    nivel.currentIndexChanged.connect(refrescar)
    refrescar()
    dialogo.exec()
    dialogo.deleteLater()
