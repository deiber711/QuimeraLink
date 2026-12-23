from datetime import timedelta
from email.message import EmailMessage
from io import BytesIO
import json
import sys
from time import monotonic, sleep
from unittest.mock import Mock

import pytest
from PySide6.QtWidgets import QApplication

from analyzers import reputation as rep
from evaluacion.calibrar import elegir, particion
from evaluacion.frecuencias import ajustar, frecuencia
from interfaz.bandeja import Bandeja, PASOS
from interfaz.escritorio import Trabajo
from interfaz.reporte import lineas_tls
from main import main
from motor import entradas as e
from motor.inspeccion import Inspeccion, PasoHTTP, _leer_certificado, analizar_html
from motor.revision import analizar_completo, certificados
from tests.test_escritorio import ventana
from tests.test_inspeccion import html, simular


@pytest.fixture(autouse=True)
def aislar(tmp_path, monkeypatch):
    monkeypatch.setattr(rep, "_base_local", lambda: tmp_path / "listas.sqlite3")
    monkeypatch.setattr(rep, "_descargar", lambda *_: pytest.fail("Descarga inesperada"))
    monkeypatch.setattr("motor.revision.analizar_dns_rdap", lambda *_: pytest.fail("Consulta inesperada"))


def test_mensaje_y_lote_local_sin_fugas(monkeypatch):
    monkeypatch.setattr("socket.getaddrinfo", lambda *_a, **_k: pytest.fail("DNS inesperado"))
    mensaje = ("Bancolombia urgente, verifica tu cuenta y confirma tu contraseña. "
               "https://portal.example/privado?token=oculto https://portal.example/privado?token=oculto "
               "www.example.com y https://otra.example")
    d, urls = e.revisar(e.Entrada(mensaje))
    assert len(urls) == 3 and d["repetidos"] == 1
    assert "Bancolombia" in d["marcas"] and len(d["lenguaje"]) >= 3
    assert d["contexto"] == "Posible ingeniería social" and d["resultados"][0]["contraste"]
    for privado in ("privado", "oculto", "token=", "verifica tu cuenta"):
        assert privado not in json.dumps(d) and privado not in e.csv_resumen(d).decode("utf8")


def test_mensaje_sin_enlaces_y_control():
    d, urls = e.revisar(e.Entrada("Urgente, ganaste un premio. Comparte tu contraseña"))
    assert not urls and d["contexto"] == "Posible ingeniería social"
    d, urls = e.revisar(e.Entrada("Hoy nos vemos a las 2. Trae tu cuaderno."))
    assert not urls and not d["lenguaje"]


def test_eml_ignora_adjuntos_y_recursos():
    m = EmailMessage()
    m["Subject"] = "Urgente, verifica tu cuenta"
    m["From"] = "Entidad <uno@correo.example>"
    m["Reply-To"] = "dos@diferente.example"
    m.set_content("Revisa el mensaje")
    m.add_alternative('<img src="https://remoto.example/foto">'
                      '<a href="https://otro.example/privado">https://banco.example</a>', subtype="html")
    m.add_attachment("https://adjunto.example", filename="notas.txt")
    d, urls = e.revisar(e.correo(m.as_bytes()))
    assert urls == ["https://otro.example/privado"]
    assert len(d["avisos"]) == 2 and len(d["resultados"][0]["contraste"]) >= 1
    assert "uno@" not in json.dumps(d)


@pytest.mark.parametrize("ext,datos", [
    ("csv", "nombre;URL\na;https://uno.example\nb;https://dos.example"),
    ("txt", "https://uno.example\nhttps://dos.example"),
    ("json", '[{"url":"https://uno.example"},{"url":"https://dos.example"}]'),
])
def test_importaciones(tmp_path, ext, datos):
    ruta = tmp_path / ("archivo." + ext)
    ruta.write_text(datos, encoding="utf8")
    d, urls = e.revisar(e.cargar(ruta))
    assert len(urls) == len(d["resultados"]) == 2


def test_limites(tmp_path):
    with pytest.raises(ValueError):
        e.revisar(e.Entrada(enlaces=[f"https://x{i}.example" for i in range(501)]))
    with pytest.raises(ValueError):
        e.qr(b"no-imagen")
    archivo = tmp_path / "grande.txt"
    archivo.write_bytes(b"x" * (e.MAX_TEXTO+1))
    with pytest.raises(ValueError):
        e.cargar(archivo)


@pytest.mark.parametrize("valor,esperado", [("https://banco.example/ruta", 1), ("WIFI:S:red;P:secreto123;;", 0)])
def test_qr_real(valor, esperado):
    from PIL import Image
    import zxingcpp as z
    codigo = z.create_barcode(valor, z.BarcodeFormat.QRCode)
    buf = BytesIO()
    Image.fromarray(z.write_barcode_to_image(codigo, scale=5)).save(buf, format="PNG")
    d, urls = e.revisar(e.qr(buf.getvalue()))
    assert len(urls) == esperado and "secreto123" not in str(d)


def test_consola_json(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["main.py", "--mensaje", "Verifica tu cuenta en https://nequi-premios.example/privado"])
    assert main() == 0
    texto = capsys.readouterr().out
    assert "privado" not in texto and len(json.loads(texto)["resultados"]) == 1


def test_bandeja_y_seleccion(ventana):
    b = Bandeja(ventana, Trabajo)
    b.texto.setPlainText("https://uno.example/ruta y https://dos.example/")
    b.analizar.click()
    fin = monotonic() + 8
    while b.evento and monotonic() < fin:
        QApplication.processEvents()
        sleep(.01)
    assert b.lista.count() == 2 and b.exportar.isEnabled()
    b.usar.click()
    assert ventana.modo.currentText() == "Local" and ventana.entrada.text().endswith("/ruta")
    assert ventana.revision is None and len(PASOS) == 6


@pytest.mark.parametrize("fuente,contenido", [(rep.PHISHING_DB, "malo.example"), (rep.DESTROYLIST, "# comentario\n0.0.0.0 malo.example")])
def test_listas_opcionales_y_caducidad(fuente, contenido, monkeypatch):
    ahora = rep._ahora()
    rep._guardar(fuente, contenido, ahora, ahora)
    assert analizar_completo("malo.example", modo="Local").informe["puntos"] == 0
    def puntos(host):
        return analizar_completo(host, modo="Local", extras=(fuente,)).informe["puntos"]
    assert puntos("malo.example") == 70
    assert puntos("otro.malo.example") == 0
    monkeypatch.setattr(rep, "_ahora", lambda: ahora + timedelta(days=2))
    assert puntos("malo.example") == 0


def test_listas_duplicadas_no_suman_dos_veces():
    ahora = rep._ahora()
    for fuente, cuerpo in zip(rep.OPCIONALES, ("malo.example", "0.0.0.0 malo.example")):
        rep._guardar(fuente, cuerpo, ahora, ahora)
    d = analizar_completo("malo.example", modo="Local", extras=rep.OPCIONALES).informe
    assert d["puntos"] == 70
    with pytest.raises(ValueError):
        rep._guardar(rep.DESTROYLIST, "<html>error", ahora, ahora)


def test_tls_ct_opcional_y_unico(monkeypatch):
    canal = Mock()
    canal.version.return_value = "TLSv1.3"
    canal.getpeercert.side_effect = lambda binary_form=False: b"der" if binary_form else {
        "issuer": ((("commonName", "Autoridad"),),), "notBefore": "Nov 22 13:20:00 2026 GMT",
        "notAfter": "Nov 22 13:20:00 2027 GMT"}
    tls = _leer_certificado(canal)
    paso = PasoHTTP("https://portal.example", 200, certificado_tls=tls)
    revision = Inspeccion((paso, paso), None, (), None)
    mock = Mock(return_value=dict(estado="desconocido", motivo="sin_datos"))
    monkeypatch.setattr("evaluacion.certificados.consultar_ct", mock)
    filas = certificados(revision)
    mock.assert_not_called()
    assert filas[0]["emisor"] == "Autoridad" and filas[0]["hasta"].startswith("2027")
    assert "TLSv1.3" in str(lineas_tls({"certificados": filas}))
    assert certificados(revision, True)[0]["historial_ct"]["motivo"] == "sin_datos"
    assert mock.call_count == 1


def test_shadow_abierto_anidado_real():
    pagina = b"""<body><div id="host"></div><script>
      const a = document.querySelector('#host').attachShadow({mode:'open'});
      a.innerHTML='<div id="interno"></div>';
      a.querySelector('div').attachShadow({mode:'open'}).innerHTML='<input type=password>';
      </script></body>"""
    with simular(html(pagina)):
        d = analizar_completo("nequi-premios.example", renovar=False, dns_publico=False, rdap=False).informe
    assert d["javascript"]["componentes"] == 2
    assert "credenciales" in [r["id"] for r in d["reglas"]]


def test_aria_y_sombra_declarativa():
    pagina = b"""<div><template shadowrootmode="open"><span id="lbl">OTP</span>
        <input aria-labelledby="lbl"></template></div>"""
    with simular(html(pagina)):
        d = analizar_completo("nequi-premios.example", renovar=False, dns_publico=False, rdap=False).informe
    assert d["javascript"]["componentes"] == 1
    assert d["javascript"]["nuevos_o_modificados"][0]["codigo_un_solo_uso"]


def test_campo_editable_y_control_inerte():
    doc, _ = analizar_html('<div contenteditable aria-label="OTP"></div>'
                           '<x-control role="textbox" tabindex="0" aria-readonly="true" aria-label="password"></x-control>',
                           "https://portal.example")
    campo, = doc.formularios
    assert campo.codigo_un_solo_uso and not campo.tiene_password


def test_catalogo_actualizar_revertir_y_recuperar(tmp_path, monkeypatch):
    from motor import catalogo
    from analyzers import brand_analyzer
    monkeypatch.setattr(brand_analyzer, "_catalogo_escritorio", None)
    monkeypatch.setattr(catalogo, "ruta", lambda: tmp_path / "catalogo.json")
    original = catalogo.integrado()
    nueva = dict(original, fecha_revision="2030-01-01")
    monkeypatch.setattr(catalogo, "descargar", lambda: nueva)
    catalogo.actualizar()
    assert catalogo.leer() == (nueva, original)
    catalogo.actualizar(True)
    assert catalogo.leer() == (original, None)
    catalogo.ruta().write_text("{}", encoding="utf8")
    assert catalogo.leer() == (original, None)
    brand_analyzer._catalogo.cache_clear()
    with pytest.raises(ValueError):
        catalogo.validar(dict(nueva, marcas=[]))


def test_perfil_omite_grupos_pequenos():
    from motor.informe import referencia_local
    informe = analizar_completo("example.info", modo="Local").informe
    assert informe["referencia_historica"]["casos"] >= 100
    assert referencia_local(dict(informe, puntos=40)) is None
    assert referencia_local(dict(informe, inspeccion_solicitada=True)) is None


def test_alerta_marca_solo_local():
    enlace = "https://nequi-premios.example"
    local = analizar_completo(enlace, modo="Local").informe
    with simular(html(b"<title>Inicio</title>")):
        web = analizar_completo(enlace, renovar=False, dns_publico=False, rdap=False).informe
    assert web["puntos"] == local["puntos"] == 35
    assert local["nivel"] == "Sospechosa" and web["nivel"] == "Precaución"


def test_calibracion():
    assert 0 <= particion("dominio.example") < 10
    assert elegir([(0, True, True), (0, True, False)]) == 35
    assert elegir([(0, True, True), (0, False, False)]) == 40
    bloques = ajustar([(0, False), (10, True), (15, False), (35, True)])
    assert frecuencia(10, bloques) == frecuencia(15, bloques) == .5
