import json
import socket
import sqlite3
import sys
from dataclasses import replace
from datetime import timedelta

import pytest

from motor.analisis import analizar
from analyzers import reputation as rep
from analyzers.rdap_dns import ResultadoDNS, ResultadoDominio, ResultadoRDAP
from motor.informe import generar_informe
from motor.inspeccion import analizar_html, describir, inspeccionar
from main import main
from tests.test_inspeccion import html, redireccion, respuesta, simular


@pytest.fixture(autouse=True)
def cache_local(monkeypatch, tmp_path):
    monkeypatch.setattr(rep, "_base_local", lambda: tmp_path / "reputacion.sqlite3")


def cargar(host, *, horas=0):
    ahora = rep._ahora()
    fecha = ahora - timedelta(hours=horas)
    csv = "phish_id,url,verified,verification_time,online\n1,https://" + host + "/,yes,,yes\n"
    rep._guardar(rep.PHISHTANK, csv, fecha, ahora)
    rep._guardar(rep.CERT_POLSKA, host, fecha, ahora)


def test_json_local_inconcluso_y_privado(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(sys, "argv", ["main.py", "--json", "https://ejemplo.test/ruta?token=secreto#ancla"])
    assert main() == 0
    salida = capsys.readouterr().out
    informe = json.loads(salida)
    assert informe["nivel"] == "Inconcluso" and informe["puntos"] == 0
    assert len(informe["limitaciones"]) == 2
    assert not any(token in salida for token in ("/ruta", "secreto", "ancla"))
    assert not list(tmp_path.iterdir())


def test_cobertura_por_fuente_y_copia_danada():
    cargar("alerta.test")
    informe = generar_informe(analizar("ejemplo.test"))
    assert informe["nivel"] == "Sin indicadores detectados" and not informe["limitaciones"]
    with sqlite3.connect(rep._base_local()) as db:
        db.execute("UPDATE listas SET fecha_lista=NULL WHERE fuente='PhishTank'")
    informe = generar_informe(analizar("alerta.test"))
    assert informe["puntos"] == 70 and informe["cobertura"] == "parcial"
    assert [r["estado"] for r in informe["reputacion"]] == ["error", "observado"]


def test_copia_vencida():
    cargar("alerta.test", horas=25)
    informe = generar_informe(analizar("alerta.test"))
    assert informe["puntos"] == 0 and informe["cobertura"] == "parcial"
    assert all(e["estado"] == "observado" for e in informe["reputacion"])


@pytest.mark.parametrize("fallo,estado", [
    (404, "pagina_no_encontrada"),
    (410, "pagina_no_encontrada"),
    (503, "inaccesible"),
    (TimeoutError(), "inaccesible"),
    (socket.gaierror(socket.EAI_NONAME, "Nombre ausente"), "nxdomain"),
])
def test_disponibilidad_del_destino_de_la_redireccion(fallo, estado):
    cargar("alerta.test")
    final = respuesta(fallo) if isinstance(fallo, int) else fallo
    with simular(redireccion("https://destino.test/ruta?token=secreto"), final):
        inspeccion = inspeccionar("https://inicio.test")
    informe = generar_informe(analizar("inicio.test"), inspeccion)

    assert informe["disponibilidad"]["estado"] == estado
    assert informe["disponibilidad"]["host"] == "destino.test"
    assert informe["puntos"] == 0 and informe["cobertura"] == "parcial"
    if isinstance(fallo, int):
        assert f"HTTP {fallo}" in informe["disponibilidad"]["detalle"]
    assert "secreto" not in json.dumps(informe)


def test_disponibilidad_no_oculta_la_alerta_de_reputacion():
    cargar("alerta.test")
    local = analizar("alerta.test")
    dns = ResultadoDNS(local.dominio, "nxdomain", "El DNS del sistema no encontró el nombre solicitado.")
    informe = generar_informe(replace(local, dns_sistema=dns))

    assert informe["disponibilidad"]["estado"] == "nxdomain"
    assert informe["nivel"] == "Alto riesgo" and informe["puntos"] == 70

    with simular(html(b"<title>En servicio</title>")):
        inspeccion = inspeccionar("https://alerta.test")
    assert generar_informe(replace(local, dns_sistema=dns), inspeccion)["disponibilidad"] is None


def test_redireccion_repeticion_de_senales_y_limite():
    cargar("nequi-premios.example")
    formulario = b'<form action="http://otro.test/"><input type=password></form>'
    with simular(redireccion("https://nequi-premios.example"), html(formulario * 2)):
        inspeccion = inspeccionar("https://inicio.test")
    informe = generar_informe(analizar("inicio.test"), inspeccion)
    assert informe["puntos"] == 100 and informe["nivel"] == "Alto riesgo"
    assert {r["id"]: r["puntos"] for r in informe["reglas"]} == {
        "marca": 35, "reputacion": 70, "credenciales": 20,
        "formulario_externo": 20, "http_sensible": 10,
    }
    assert len(informe["reglas"]) == 5


def test_no_asocia_credenciales_de_otro_sitio_a_la_marca_inicial():
    with simular(redireccion("https://otro.test"), html(b'<form><input type=password></form>')):
        inspeccion = inspeccionar("https://nequi-premios.example")
    informe = generar_informe(analizar("nequi-premios.example"), inspeccion)
    assert [r["id"] for r in informe["reglas"]] == ["marca"]


@pytest.mark.parametrize("edad,plataforma,puntos", [(29, False, 10), (30, False, 0), (2, True, 0)])
def test_registro_reciente_solo_del_dominio_evaluado(edad, plataforma, puntos):
    local = analizar("ejemplo.test")
    datos = ResultadoDominio(rep._ahora(), ResultadoDNS(local.dominio, "resuelve", ""),
                             ResultadoRDAP(local.dominio, "observado", antiguedad_dias=edad), plataforma)
    informe = generar_informe(replace(local, dns_rdap=datos))
    assert informe["puntos"] == puntos


def test_proveedor_documentado_sin_puntos_por_formulario_externo():
    with simular(html(b'<form action="https://secure.login.gov/"><input type=password></form>')):
        inspeccion = inspeccionar("https://www.ssa.gov")
    informe = generar_informe(analizar("www.ssa.gov"), inspeccion)
    assert "formulario_externo" not in [r["id"] for r in informe["reglas"]]
    assert not informe["observaciones"]


def test_redireccion_de_acceso_documentada_no_sube_el_nivel():
    cargar("listado.test")
    with simular(redireccion("https://secure.login.gov"), html(b"<form><input type=password></form>")):
        inspeccion = inspeccionar("https://www.ssa.gov")
    informe = generar_informe(analizar("www.ssa.gov"), inspeccion)
    assert informe["nivel"] == "Sin indicadores detectados"
    assert "secure.login.gov" in describir(inspeccion)


@pytest.mark.parametrize("destino,puntos", [("https://www.bancolombia.com.co", 0),
                                            ("http://www.bancolombia.com.co", 30),
                                            ("https://tercero.example", 20)])
def test_formulario_entre_dominios_de_la_entidad(destino, puntos):
    url = "https://www.bancolombia.com"
    with simular(html(f'<form action="{destino}"><input type=password></form>'.encode())):
        informe = generar_informe(analizar(url), inspeccionar(url))
    assert informe["puntos"] == puntos


def test_etiqueta_sin_campo_no_atribuye_un_formulario_a_una_marca():
    pagina = b'<title>Nequi</title><label for="ausente">Celular</label><form><input name="buscar"></form>'
    with simular(html(pagina)):
        assert not inspeccionar("https://revista.example").senales_contenido
    with simular(html(pagina.replace(b'name="buscar"', b'id="ausente"'))):
        assert inspeccionar("https://revista.example").senales_contenido


def test_parecido_ortografico_y_login_generico_requieren_corroboracion():
    url = "https://servientega.example"
    local = analizar(url)
    assert local.analisis_marca.solo_similitud
    for titulo, esperado in (("Mi cuenta", 35), ("Servientrega", 55)):
        pagina = f"<title>{titulo}</title><form><input type=password></form>"
        with simular(html(pagina.encode())):
            informe = generar_informe(local, inspeccionar(url))
        assert informe["puntos"] == esperado


def test_codigo_y_marca_en_html_con_receptor_por_boton():
    pagina = """
        <title>Nequi</title><label for="campo">Clave dinámica</label>
        <input form="acceso" id="campo" value="123456">
        <form id="acceso"><button formaction="http://otro.test/ruta-privada">Enviar</button></form>
    """
    with simular(html(pagina.encode())) as pedir:
        inspeccion = inspeccionar("https://inicio.test")
    pedir.assert_called_once()
    informe = generar_informe(analizar("inicio.test"), inspeccion)
    assert informe["html"]["formularios_con_codigo_un_solo_uso"] == 1
    assert {r["id"] for r in informe["reglas"]} == {"marca", "credenciales", "http_sensible", "formulario_externo"}
    assert "código de un solo uso" in describir(inspeccion)
    for privado in ("123456", "ruta-privada"):
        assert privado not in json.dumps(informe) + describir(inspeccion)


def test_codigo_legitimo_y_campos_inertes():
    cargar("listado.test")
    pagina = b"""
        <form><input autocomplete="section-login one-time-code"></form>
        <form><input name="codigo_postal"><input placeholder="Codigo de descuento">
          <input type="hidden" name="otp"><input readonly name="otp"><input disabled name="otp"></form>
        <template><form><input name="otp"></form></template>
    """
    with simular(html(pagina)):
        inspeccion = inspeccionar("https://www.nequi.com.co")
    assert [f.codigo_un_solo_uso for f in inspeccion.formularios] == [True, False]
    informe = generar_informe(analizar("www.nequi.com.co"), inspeccion)
    assert informe["nivel"] == "Sin indicadores detectados"


@pytest.mark.parametrize("contenido,esperado", [
    ("5", None), ("0; url='/otra?token=valor'", "https://base.test/otra?token=valor"),
    ("0.5,URL = //otro.test/r", "https://otro.test/r"), ("0 /otra", "https://base.test/otra"),
    ("invalido", None), ("0;url=javascript:void(0)", None), ("0;url=https://[", None),
])
def test_refresh_estatico(contenido, esperado):
    pagina = f'<base href="https://base.test/"><meta http-equiv="REFRESH" content="{contenido}">'
    documento, error = analizar_html(pagina, "https://origen.test/")
    assert error is None and documento.url_refresh == esperado


def test_refresh_respeta_orden_base_y_contexto():
    pagina = """
        <script>'<meta http-equiv=refresh content="0;url=//script.test">'</script>
        <template><meta http-equiv=refresh content="0;url=//plantilla.test"></template>
        <meta http-equiv=refresh content="0;url=/primera"><base href="https://tardia.test/">
        <meta http-equiv=refresh content="0;url=//segunda.test">
    """
    assert analizar_html(pagina, "https://origen.test/")[0].url_refresh == "https://origen.test/primera"
    assert analizar_html('<meta http-equiv=refresh content="5">' + pagina, "https://origen.test/")[0].url_refresh is None


def test_refresh_consulta_lista_exacta_y_separa_la_marca_del_formulario():
    ahora = rep._ahora()
    rep._guardar(rep.PHISHTANK, "phish_id,url,verified,verification_time,online\n"
                 "1,https://nequi-premios.example/ruta?token=privado,yes,,yes\n", ahora, ahora)
    pagina = b'''<form><input name="otp"></form>
        <meta http-equiv="refresh" content="0;URL=https://nequi-premios.example/ruta?token=privado">'''
    with simular(redireccion("https://portal.test"), html(pagina)) as pedir:
        inspeccion = inspeccionar("https://inicio.test")
    assert pedir.call_count == 2
    assert inspeccion.dominios_contactados == ("inicio.test", "portal.test")
    informe = generar_informe(analizar("inicio.test"), inspeccion)
    assert {r["id"] for r in informe["reglas"]} == {"reputacion", "marca"}
    assert informe["html"] == dict(origen="https://portal.test", origen_meta_refresh="https://nequi-premios.example",
                                  formularios_con_codigo_un_solo_uso=1)
    assert "meta refresh" in describir(inspeccion) and "Destino final · https://portal.test" in describir(inspeccion)
    assert "privado" not in json.dumps(informe) + describir(inspeccion)


def test_refresh_no_borra_marca_del_origen_ni_duplica_credenciales():
    pagina = b'''<form><input type=password><input autocomplete=one-time-code></form>
        <meta http-equiv=refresh content="0;url=https://destino.test">'''
    with simular(html(pagina)):
        inspeccion = inspeccionar("https://nequi-premios.example")
    informe = generar_informe(analizar("nequi-premios.example"), inspeccion)
    assert [r["id"] for r in informe["reglas"]] == ["marca", "credenciales"]


def test_refresh_y_codigo_desde_la_consola(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["main.py", "https://ejemplo.test", "--inspeccionar", "--json"])
    pagina = b'''<form><input aria-label="verification code"></form>
        <meta http-equiv=refresh content="2;url=http://otro.test/privada">'''
    with simular(html(pagina)) as pedir:
        assert main() == 0
    pedir.assert_called_once()
    salida = capsys.readouterr().out
    informe = json.loads(salida)
    assert informe["puntos"] == 8 and informe["nivel"] == "Precaución"
    assert informe["html"]["formularios_con_codigo_un_solo_uso"] == 1
    assert any("de HTTPS a HTTP" in s for s in informe["observaciones"])
    assert "privada" not in salida


def test_indicios_de_url_en_el_recorrido_se_cuentan_una_vez():
    with simular(redireccion("https://usuario@8.8.8.8/")):
        inspeccion = inspeccionar("https://bit.ly/ejemplo")
    informe = generar_informe(analizar("https://bit.ly/ejemplo"), inspeccion)
    assert [(r["id"], r["puntos"]) for r in informe["reglas"]] == [("usuario_url", 15)]


def test_certificado_rechazado_aporta_riesgo_y_conserva_cobertura_parcial():
    import ssl
    with simular(ssl.SSLCertVerificationError("certificado no válido")):
        inspeccion = inspeccionar("https://portal.test")
    informe = generar_informe(analizar("portal.test"), inspeccion)
    assert [r["id"] for r in informe["reglas"]] == ["tls_rechazado"]
    assert informe["puntos"] == 10 and informe["cobertura"] == "parcial"
