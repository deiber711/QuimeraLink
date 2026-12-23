from datetime import datetime, timedelta, timezone
import json
import socket
from threading import Barrier

import pytest
from PySide6.QtCore import QSettings, QTimer
from PySide6.QtWidgets import QApplication, QPushButton

from analyzers import rdap_dns
from interfaz import historial, reporte
from interfaz.escritorio import Ventana
from motor import revision
from tests.test_escritorio import analizar, ventana
from tests.test_inspeccion import html, redireccion, simular


def prohibido(*args, **kwargs):
    pytest.fail("Conexión o renderizado no solicitado")


def test_local_predeterminado_sin_red(ventana, monkeypatch, tmp_path):
    monkeypatch.setattr(socket, "getaddrinfo", prohibido)
    monkeypatch.setattr(revision, "inspeccionar", prohibido)
    monkeypatch.setattr(revision, "actualizar_listas", prohibido)
    monkeypatch.setattr(revision, "analizar_dns_rdap", prohibido)
    monkeypatch.setattr("interfaz.escritorio.imagen", prohibido)
    nueva = Ventana(QSettings(str(tmp_path / "local.ini"), QSettings.Format.IniFormat))
    nueva.ajustes.setValue("captura", True)
    assert nueva.modo.currentText() == "Local"
    nueva.renovar_listas()
    analizar(nueva, "https://www.example.com/?token=privado")
    assert nueva.revision.inspeccion is None
    assert nueva.revision.informe["modo"] == "Local"
    assert nueva.barra.maximum() == nueva.barra.value() == 2
    assert not nueva.ajustes.contains("resumenes")
    nueva.close()


def test_estandar_sin_navegador_y_recorrido(ventana, monkeypatch):
    monkeypatch.setattr("motor.inspeccion.renderizar", prohibido)
    monkeypatch.setattr("interfaz.escritorio.imagen", prohibido)
    monkeypatch.setattr(revision, "actualizar_listas", prohibido)
    monkeypatch.setattr(revision, "analizar_dns_rdap", prohibido)
    ventana.modo.setCurrentText("Estándar")
    for clave in ("renovar", "dns_publico", "rdap"):
        ventana.ajustes.setValue(clave, False)
    ventana.ajustes.setValue("captura", True)
    with simular(redireccion("https://nequi-premios.example/?clave=privada"),
                 html(b"<script></script><input type=password>")):
        analizar(ventana, "https://inicio.example")
    d = ventana.revision.informe
    assert d["modo"] == "Estándar" and d["javascript"] is None
    assert not d["dns_rdap_solicitado"] and d["puntos"] == 55
    assert ventana.barra.maximum() == ventana.barra.value() == 3
    ruta = "\n".join(reporte.recorrido(d))
    assert "Cambio de host" in ruta and "302" in ruta and "privada" not in ruta


def test_historial_limites_privacidad_y_vencimiento(ventana):
    ajustes = ventana.ajustes
    ajustes.setValue("historial", True)
    ventana.modo.setCurrentText("Local")
    analizar(ventana, "https://secreto.portal.example/privado?token=clave")
    fila, = historial.leer(ajustes)
    assert fila["dominio"] == "portal.example"
    assert not any(t in json.dumps(fila) for t in ("secreto", "privado", "clave"))
    historial.escribir(ajustes, [fila] * 110)
    assert len(historial.leer(ajustes)) == 100
    caducada = (datetime.now(timezone.utc) - timedelta(days=31)).isoformat()
    historial.escribir(ajustes, [dict(fila, fecha=caducada), fila])
    assert historial.leer(ajustes) == [fila]
    historial.escribir(ajustes, [])
    assert not ajustes.contains("resumenes")


def test_historial_favorito_y_reutilizacion(ventana):
    ventana.modo.setCurrentText("Local")
    ventana.ajustes.setValue("historial", True)
    analizar(ventana, "https://portal.example/privado")
    def seleccionar():
        dialogo = QApplication.activeModalWidget()
        botones = {b.text(): b for b in dialogo.findChildren(QPushButton)}
        botones["★"].click()
        botones["Usar dominio"].click()
    QTimer.singleShot(0, seleccionar)
    ventana.historial.click()
    assert historial.leer(ventana.ajustes)[0]["favorito"]
    assert ventana.entrada.text() == "https://portal.example/" and not ventana.ocupado


def test_estructura_y_pdf(ventana, tmp_path, monkeypatch):
    enlace = "https://yo:oculto@acceso.portal.example/ruta?token=privado"
    filas = dict(reporte.estructura(enlace))
    assert filas["Dominio registrable"] == "portal.example"
    assert filas["Subdominio"] == "acceso"
    assert not any(v in str(filas) for v in ("oculto@", "/ruta", "privado"))
    ventana.modo.setCurrentText("Local")
    analizar(ventana, enlace)
    ruta = tmp_path / "informe.pdf"
    monkeypatch.setattr(reporte.QFileDialog, "getSaveFileName", lambda *_: (str(ruta), ""))
    reporte.exportar_pdf(ventana, ventana.revision.informe, "v1.9")
    datos = ruta.read_bytes()
    assert datos.startswith(b"%PDF-") and datos.rstrip().endswith(b"%%EOF")


def test_dns_y_rdap_en_paralelo(monkeypatch):
    barrera = Barrier(2, timeout=3)
    def dns(host, tls):
        barrera.wait()
        return rdap_dns.ResultadoDNS(host, "resuelve", "")
    def registro(dominio, tls, ahora):
        barrera.wait()
        return rdap_dns.ResultadoRDAP(dominio, "ausente")
    monkeypatch.setattr(rdap_dns, "_consultar_dns", dns)
    monkeypatch.setattr(rdap_dns, "_consultar_rdap", registro)
    resultado = rdap_dns.analizar_dns_rdap("www.example.com")
    assert resultado.rdap.dominio == "example.com" and resultado.dns.estado == "resuelve"


@pytest.mark.parametrize("dns,rdap", [(True, False), (False, True), (False, False)])
def test_privacidad_individual(monkeypatch, dns, rdap):
    monkeypatch.setattr(rdap_dns, "_consultar_dns",
                        (lambda host, _: rdap_dns.ResultadoDNS(host, "resuelve", "")) if dns else prohibido)
    monkeypatch.setattr(rdap_dns, "_consultar_rdap",
                        (lambda host, *_: rdap_dns.ResultadoRDAP(host, "ausente")) if rdap else prohibido)
    resultado = rdap_dns.analizar_dns_rdap("example.com", dns_publico=dns, rdap=rdap)
    assert (resultado.dns.estado == "desactivado") != dns
    assert (resultado.rdap.estado == "desactivado") != rdap
