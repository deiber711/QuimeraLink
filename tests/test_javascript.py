import json

from analyzers import reputation
from motor import javascript
from motor.analisis import analizar
from motor.informe import generar_informe
from motor.inspeccion import describir, inspeccionar
from tests.test_inspeccion import html, redireccion, simular


def test_render_real_observa_cambios_y_aplica_reglas_una_vez(monkeypatch, tmp_path):
    monkeypatch.setattr(reputation, "_base_local", lambda: tmp_path / "listas.sqlite3")
    llamadas = []
    def recurso(url, tls, limite, al_conectar):
        llamadas.append(url)
        return dict(status=200, headers={"content-type": "application/javascript"}, body=b"""
            addEventListener('load', () => setTimeout(() => {
                if (location.hash !== '#paso') return;
                document.querySelector('form').action = 'http://otro.test/secreto';
                document.querySelector('form').insertAdjacentHTML('beforeend', '<input autocomplete="one-time-code">');
                document.body.insertAdjacentHTML('beforeend', '<form><input autocomplete="cc-number"></form>');
            }, 100))
        """)
    monkeypatch.setattr(javascript, "_descargar", recurso)
    pagina = b'''<title>Nequi</title><form><input type=password value=privado></form>
        <form action="/fijo"></form><script src="/app.js"></script>'''
    with simular(redireccion("https://portal.test/inicio"), html(pagina)) as pedir:
        inspeccion = inspeccionar("https://entrada.test/#paso", javascript=True)
    assert pedir.call_count == 2 and llamadas == ["https://portal.test/app.js"]
    js = inspeccion.javascript
    assert js.estado == "observado", js.limitacion
    assert len(js.formularios) == 3 and len(js.nuevos_o_modificados) == 2
    assert js.nuevos_o_modificados[0].codigo_un_solo_uso and js.nuevos_o_modificados[1].datos_financieros
    informe = generar_informe(analizar("entrada.test"), inspeccion)
    assert informe["puntos"] == 85 and len(informe["reglas"]) == 4
    assert informe["html"]["formularios_con_codigo_un_solo_uso"] == 0
    assert informe["javascript"]["total_renderizados"] == 3
    assert "2 nuevos o modificados" in describir(inspeccion)
    for secreto in ("secreto", "privado", "app.js", "#paso"):
        assert secreto not in json.dumps(informe) + describir(inspeccion)


def test_formulario_dinamico_legitimo_sin_puntos_y_envio_bloqueado(monkeypatch, tmp_path):
    monkeypatch.setattr(reputation, "_base_local", lambda: tmp_path / "listas.sqlite3")
    def inesperado(*args):
        raise AssertionError("Solo se esperaba el documento precargado")
    monkeypatch.setattr(javascript, "_descargar", inesperado)
    pagina = b"""<body><script>
        document.body.insertAdjacentHTML('beforeend','<form><input autocomplete="one-time-code"></form>');
        document.querySelector('form').submit();
        fetch('/api', {method:'POST'}).catch(()=>{});
    </script></body>"""
    with simular(html(pagina)) as pedir:
        inspeccion = inspeccionar("https://portal.test/", javascript=True)
    pedir.assert_called_once()
    assert inspeccion.javascript.estado == "parcial"
    assert len(inspeccion.javascript.nuevos_o_modificados) == 1
    informe = generar_informe(analizar("portal.test"), inspeccion)
    assert informe["puntos"] == 0 and not informe["observaciones"]


def test_fallo_render_conserva_el_dictamen_estatico(monkeypatch):
    monkeypatch.setattr("motor.inspeccion.renderizar", lambda *_: (None, None, "Tiempo agotado."))
    with simular(html(b'<form><input type=password></form><script></script>')):
        inspeccion = inspeccionar("https://nequi-premios.example", javascript=True)
    informe = generar_informe(analizar("nequi-premios.example"), inspeccion)
    assert informe["puntos"] >= 55 and informe["cobertura"] == "parcial"
    assert informe["javascript"]["total_renderizados"] is None


def test_cambio_de_ruta_y_formularios_identicos_con_datos_del_mismo_origen(monkeypatch):
    llamadas = []
    def datos(url, *_):
        llamadas.append(url)
        return dict(status=200, headers={"content-type": "application/json"}, body=b'{"ok":true}')
    monkeypatch.setattr(javascript, "_descargar", datos)
    pagina = b"""<body><form></form><form></form><form action="/antes"><input name="usuario"></form>
        <script>fetch('/datos').then(r => r.json()).then(d => {
            if (d.ok) document.forms[2].action = '/despues';
        });</script></body>"""
    with simular(html(pagina)):
        inspeccion = inspeccionar("https://portal.test/#paso", javascript=True)
    assert llamadas == ["https://portal.test/datos"]
    assert inspeccion.javascript.estado == "observado"
    assert len(inspeccion.javascript.formularios) == 3
    assert len(inspeccion.javascript.nuevos_o_modificados) == 1
    assert "/despues" not in json.dumps(inspeccion.javascript.resumen())


def test_render_real_controles_independientes(monkeypatch, tmp_path):
    monkeypatch.setattr(reputation, "_base_local", lambda: tmp_path / "listas.sqlite3")
    url = "https://nequi-premios.example"
    pagina = b"""<body><script>
        document.body.insertAdjacentHTML('beforeend', '<input autocomplete="one-time-code"><input name="cvv">')
    </script></body>"""
    with simular(html(pagina)):
        inspeccion = inspeccionar(url, javascript=True)
    informe = generar_informe(analizar(url), inspeccion)
    assert informe["puntos"] == 55
    campo, = informe["javascript"]["nuevos_o_modificados"]
    assert campo["independiente"] and campo["codigo_un_solo_uso"] and campo["datos_financieros"]
    assert campo["origen"] is None
