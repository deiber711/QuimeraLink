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
from motor.dominios import DATOS, separar_dominio
from motor.informe import dictaminar, generar_informe, recoger_evidencia
from motor.inspeccion import analizar_html, describir, inspeccionar
from main import main
from tests.test_inspeccion import html, redireccion, respuesta, simular


MARCAS = json.loads((DATOS / "marcas.json").read_text(encoding="utf-8"))["marcas"]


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


@pytest.mark.parametrize(("host", "nivel"), [
    ("www.tiktok.com", "Sin indicadores detectados"),
    ("account.apple.com", "Sin indicadores detectados"),
    ("cliente.okta.com", "Sin indicadores detectados"),
    ("portal.example", "Sin indicadores detectados"),
])
def test_pagina_disponible_sin_indicios_distingue_las_referencias_oficiales(host, nivel):
    cargar("alerta.test")
    enlace = f"https://{host}/"
    with simular(html(b"<title>Inicio</title>")):
        inspeccion = inspeccionar(enlace)
    informe = generar_informe(analizar(enlace), inspeccion)

    assert informe["nivel"] == nivel and informe["puntos"] == 0
    assert not informe["limitaciones"]
    assert informe["recomendacion"].startswith("El dominio figura" if host in ("www.tiktok.com", "account.apple.com") else "Ten cuidado.")


@pytest.mark.parametrize(("destino", "nivel"), [
    ("https://www.tiktok.com/", "Inconcluso"),
    ("https://portal.example/", "Precaución"),
])
def test_referencia_oficial_considera_el_destino_de_la_redireccion(destino, nivel):
    enlace = "https://tiktok.com/"
    with simular(redireccion(destino), html(b"<title>Inicio</title>")):
        inspeccion = inspeccionar(enlace)
    assert generar_informe(analizar(enlace), inspeccion)["nivel"] == nivel


def test_referencia_oficial_requiere_una_pagina_disponible():
    enlace = "https://www.tiktok.com/"
    resultado = analizar(enlace)
    assert generar_informe(resultado)["nivel"] == "Inconcluso"
    for fallo in (respuesta(404), TimeoutError()):
        with simular(fallo):
            inspeccion = inspeccionar(enlace)
        informe = generar_informe(resultado, inspeccion)
        assert informe["nivel"] == "Inconcluso" and informe["disponibilidad"]


def test_referencia_oficial_no_oculta_una_alerta_de_reputacion():
    enlace = "https://www.tiktok.com/"
    cargar("www.tiktok.com")
    with simular(html(b"<title>Inicio</title>")):
        inspeccion = inspeccionar(enlace)
    informe = generar_informe(analizar(enlace), inspeccion)
    assert informe["nivel"] == "Alto riesgo" and informe["puntos"] == 70


def test_google_share_sin_redireccion_externa_mantiene_la_precaucion():
    cargar("alerta.test")
    enlace = "https://share.google/token-privado"
    with simular(redireccion("https://www.google.com/share.google?q=token-privado"),
                 html(b"<title>Abrir en la app</title>")):
        inspeccion = inspeccionar(enlace)
    informe = generar_informe(analizar(enlace), inspeccion)

    assert informe["nivel"] == "Precaución" and informe["puntos"] == 3
    assert informe["cobertura"] == "parcial"
    assert informe["acortador"] == {"dominio_alcanzado": None}
    assert "Pide el enlace completo" in informe["recomendacion"]
    assert "token-privado" not in json.dumps(informe)


def test_google_share_conserva_la_alerta_del_destino_alcanzado():
    cargar("alerta.test")
    enlace = "https://www.google.com/share.google?q=token-privado"
    with simular(redireccion("https://alerta.test/ruta-privada?dato=privado"), html(b"<title>Inicio</title>")):
        inspeccion = inspeccionar(enlace)
    informe = generar_informe(analizar(enlace), inspeccion)

    assert informe["nivel"] == "Alto riesgo" and informe["puntos"] == 73
    assert informe["acortador"] == {"dominio_alcanzado": "alerta.test"}
    assert not any("privado" in texto for texto in (json.dumps(informe), describir(inspeccion)))


def test_google_share_no_da_por_visitado_un_destino_anunciado():
    cargar("alerta.test")
    enlace = "https://www.google.com/share.google?q=token"
    pagina = b'<meta http-equiv="refresh" content="0;url=https://alerta.test/">'
    with simular(html(pagina)) as solicitudes:
        inspeccion = inspeccionar(enlace)
    informe = generar_informe(analizar(enlace), inspeccion)

    solicitudes.assert_called_once()
    assert informe["nivel"] == "Alto riesgo"
    assert informe["acortador"] == {"dominio_alcanzado": None}
    assert informe["html"]["origen_meta_refresh"] == "https://alerta.test"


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


@pytest.mark.parametrize(("url", "puntos"), [
    ("https://apple-support.click/privado.PHP/", 40),
    ("https://steam-login.xyz/privado%2ephp", 40),
    ("https://apple-support.click/", 35),
    ("https://apple-support.com/privado.php", 35),
    ("https://apple-support.click/?next=privado.php", 35),
    ("https://apple-support.click/privado.php.png", 35),
    ("https://apple-supportt.okta.com/privado.php", 35),
    ("https://account.apple.com/privado.php", 0),
    ("https://noticias-apple.click/privado.php", 0),
    ("https://tienda.click/privado.php", 0),
])
def test_refuerzo_lexico_requiere_marca_sufijo_y_ruta(url, puntos):
    evidencia = recoger_evidencia(analizar(url))
    decision = dictaminar(evidencia)
    assert decision["puntos"] == puntos
    assert dictaminar(evidencia, omitir="marca")["puntos"] == 0
    assert "privado" not in json.dumps(decision)


def test_reconoce_applerecoverylogin_sin_reputacion_ni_registro():
    resultado = analizar("https://applerecoverylogin.click/isignesp.php")
    informe = generar_informe(resultado)
    assert resultado.analisis_marca.marca == "Apple"
    assert [r["id"] for r in informe["reglas"]] == ["marca", "marca_sufijo_ruta"]
    assert (informe["puntos"], informe["nivel"]) == (40, "Sospechosa")


@pytest.mark.parametrize(("url", "marca", "fragmento"), [
    ("https://nubankemprestimo.vercel.app/", "Nu", "nubankemprestimo"),
    ("https://tremu.dire5783102.pro/", "Temu", "tremu"),
    ("https://tremu.tercero.example/", "Temu", "tremu"),
])
def test_indicio_lexico_independiente_de_reputacion_registro_y_html(url, marca, fragmento):
    resultado = analizar(url)
    assert resultado.analisis_marca.marca == marca
    assert fragmento in resultado.analisis_marca.explicacion
    informe = generar_informe(resultado)
    assert [regla["id"] for regla in informe["reglas"]] == ["marca"]
    assert (informe["nivel"], informe["puntos"]) == ("Sospechosa", 35)
    assert informe["umbral_marca_local"] == 35


def test_texto_libre_en_alojamientos_con_los_alias_del_catalogo():
    for ficha in MARCAS:
        alias = max(ficha.get("distintivos") or ficha["contextuales"], key=len)
        if len(alias) >= 4:
            for etiqueta in (f"{alias}mirador", f"mirador{alias}central"):
                resultado = analizar(f"https://{etiqueta}.pages.dev/")
                assert resultado.analisis_marca.marca == ficha["nombre"], etiqueta
                assert resultado.analisis_marca.puntos_sugeridos == 35, etiqueta


@pytest.mark.parametrize("ficha", MARCAS, ids=lambda ficha: ficha["nombre"])
def test_recuperacion_concatenada_para_todo_el_catalogo(ficha):
    alias = (ficha.get("distintivos") or ficha["contextuales"])[0]
    resultado = analizar(f"https://{alias}recoverylogin.example/")
    assert resultado.analisis_marca.marca == ficha["nombre"]
    assert resultado.analisis_marca.puntos_sugeridos == 35
    assert not resultado.analisis_marca.solo_similitud


@pytest.mark.parametrize("ficha", MARCAS, ids=lambda ficha: ficha["nombre"])
def test_refuerzo_lexico_usa_los_sufijos_de_cada_marca(ficha):
    alias = (ficha.get("distintivos") or ficha["contextuales"])[0]
    referencia = next(dominio for campo in ("dominios", "hosts", "autenticacion")
                      for dominio in ficha.get(campo, ()))
    sufijo_oficial = separar_dominio(referencia).sufijo

    for sufijo in ("example", "test"):
        resultado = analizar(f"https://{alias}-verificacion.{sufijo}/entrada.php")
        assert resultado.analisis_marca.marca == ficha["nombre"]
        informe = generar_informe(resultado)
        refuerzo = next(r for r in informe["reglas"] if r["id"] == "marca_sufijo_ruta")
        assert ficha["nombre"] in refuerzo["motivo"] and f".{sufijo}," in refuerzo["motivo"]
        assert (informe["puntos"], informe["nivel"]) == (40, "Sospechosa")

    resultado = analizar(f"https://{alias}-verificacion.{sufijo_oficial}/entrada.php")
    informe = generar_informe(resultado)
    assert [r["id"] for r in informe["reglas"]] == ["marca"]
    assert informe["puntos"] == 35

    informe = generar_informe(analizar(f"https://{referencia}/entrada.php"))
    assert informe["puntos"] == 0


@pytest.mark.parametrize("ficha", MARCAS, ids=lambda ficha: ficha["nombre"])
def test_identidad_oficial_sin_formulario_se_contrasta_para_cada_marca(ficha):
    alias = (ficha.get("distintivos") or ficha["contextuales"])[0]
    titulo = f"<title>Sitio web oficial de {alias}</title>"
    url = "https://portal-con-texto-arbitrario.example/"
    with simular(html(titulo.encode())):
        inspeccion = inspeccionar(url)
    assert not inspeccion.formularios
    informe = generar_informe(analizar(url), inspeccion)
    assert [r["id"] for r in informe["reglas"]] == ["marca", "marca_identidad"]
    assert ficha["nombre"] in informe["reglas"][1]["motivo"]
    assert (informe["puntos"], informe["nivel"]) == (50, "Sospechosa")


@pytest.mark.parametrize(("url", "titulo"), [
    ("https://telegram.org", "Telegram官方網站"),
    ("https://portal.example", "Opiniones sobre el sitio oficial de Telegram"),
    ("https://portal.example", "如何进入Telegram官方网站"),
    ("https://portal.example", "Telegram"),
])
def test_mencion_o_sitio_oficial_documentado_no_activa_identidad_ajena(url, titulo):
    with simular(html(f"<title>{titulo}</title>".encode())):
        inspeccion = inspeccionar(url)
    informe = generar_informe(analizar(url), inspeccion)
    assert not informe["reglas"]


@pytest.mark.parametrize("titulo_inicial", ["Inicio", "PayPal - Official Website"])
def test_identidad_oficial_en_html_inicial_y_renderizado_suma_una_vez(monkeypatch, titulo_inicial):
    url = "https://portal.example/"
    inicial = f"<title>{titulo_inicial}</title><script></script>"
    final = "<title>PayPal - Official Website</title>"
    monkeypatch.setattr("motor.inspeccion.renderizar", lambda *_: (final, url, None))
    with simular(html(inicial.encode())):
        inspeccion = inspeccionar(url, javascript=True)
    assert inspeccion.javascript.afirmaciones_marca
    if titulo_inicial != "Inicio":
        assert inspeccion.afirmaciones_marca == inspeccion.javascript.afirmaciones_marca
    informe = generar_informe(analizar(url), inspeccion)
    assert informe["puntos"] == 50


@pytest.mark.parametrize(("inicial", "destino", "puntos"), [
    ("https://inicio.test", "https://steam-login.xyz/privado.php", 40),
    ("https://steam-login.xyz", "https://inicio.test/privado.php", 35),
    ("https://steam-login.xyz/privado.php", "https://steam-login.xyz/otro.php", 40),
])
def test_refuerzo_lexico_en_redirecciones_se_cuenta_una_vez(inicial, destino, puntos):
    with simular(redireccion(destino), html(b"<title>En servicio</title>")):
        inspeccion = inspeccionar(inicial)
    informe = generar_informe(analizar(inicial), inspeccion)
    assert informe["puntos"] == puntos
    assert "privado" not in json.dumps(informe)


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
    with simular(html(pagina), html(b'<form><input aria-label="verification code"></form>')) as pedir:
        assert main() == 0
    assert pedir.call_count == 2
    salida = capsys.readouterr().out
    informe = json.loads(salida)
    assert informe["puntos"] == 10 and informe["nivel"] == "Precaución"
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

def test_recorrido_mixto_analiza_pagina_final():
    cargar("alerta.test")
    enlace = "https://inicio.test/entrada"
    meta = b'<title>Intermedio</title><meta http-equiv="refresh" content="0;url=https://alerta.test/privado">'
    with simular(redireccion("/paso"), html(meta), html(b"<title>Final</title>")):
        inspeccion = inspeccionar(enlace, seguir_meta=True)
    informe = generar_informe(analizar(enlace), inspeccion)
    assert inspeccion.titulo == "Final"
    assert [p.estado for p in inspeccion.pasos] == [302, 200, 200]
    assert informe["origen_final"] == "https://alerta.test"
    assert "/privado" in describir(inspeccion, urls_completas=True)
    assert "/privado" not in json.dumps(informe)
    assert informe["nivel"] == "Alto riesgo"


def test_matriz_html_reglas_15():
    from evaluacion.comparar_html import medir
    casos = medir()
    assert len(casos) == 8
    for grupo, valores in casos.items():
        assert len(valores) == 5
        if grupo.startswith("control"):
            assert max(valores) < 40
        else:
            assert valores == [55] * 5


def test_intermedias_sin_duplicar_y_sin_rutas():
    enlace = "https://nequi-premios.example"
    pagina = (b'<form action="https://otro.example/privado"><input type=password></form>'
              b'<script></script><meta http-equiv="refresh" content="0;url=/segunda?token=oculto">')
    with simular(html(pagina), html(b'<input name=otp>')):
        inspeccion = inspeccionar(enlace, seguir_meta=True, javascript=True)
    informe = generar_informe(analizar(enlace), inspeccion)
    assert informe["puntos"] == 75
    assert informe["paginas_intermedias"][0]["solicita_password"]
    assert informe["html"]["controles_independientes"] == ["otp"]
    assert "Página intermedia" in describir(inspeccion)
    assert any("intermedia" in texto for texto in informe["limitaciones"])
    assert not any(dato in json.dumps(informe) for dato in ("oculto", "privado", "segunda"))


def test_control_renderizado_sin_formulario(monkeypatch):
    url = "https://nequi-premios.example"
    monkeypatch.setattr("motor.inspeccion.renderizar", lambda *_: ("<input type=password>", url, None))
    with simular(html(b"<script></script>")):
        informe = generar_informe(analizar(url), inspeccionar(url, javascript=True))
    assert informe["puntos"] == 55
    assert informe["javascript"]["nuevos_o_modificados"][0]["independiente"]


def test_fuentes_no_aplicables_con_y_sin_cache():
    for cache in (False, True):
        if cache:
            cargar("alerta.test")
        for enlace, fuente in (("https://192.0.2.1", "CERT Polska"), ("https://yo:x@portal.example", "PhishTank")):
            informe = generar_informe(analizar(enlace))
            assert [e["fuente"] for e in informe["reputacion"] if e["estado"] == "no_aplicable"] == [fuente]
            assert all(fuente not in linea for linea in informe["limitaciones"])
            assert (informe["cobertura"] == "parcial") != cache
