from contextlib import contextmanager
from hashlib import sha256
from http.client import RemoteDisconnected
import json
from time import monotonic
from unittest.mock import MagicMock, Mock
from urllib.parse import parse_qs, urlsplit

import pytest

from analyzers.reputation import ResultadoReputacion
from analyzers.rdap_dns import ResultadoDNS, ResultadoDominio, ResultadoRDAP
from evaluacion import captura, certificados
from evaluacion.metricas import recalcular
from tests.escenarios_evaluacion import CORTE
from motor.red import solicitar_publico
from motor.revision import analizar_completo
from tests.test_evaluacion import fila
from tests.test_inspeccion import html, redireccion, respuesta


def test_ct_utiliza_host_exacto_y_fecha_mas_antigua(monkeypatch):
    datos = [
        dict(name_value="example.org\n*.example.org", entry_timestamp="2026-11-22T21:00:00"),
        dict(name_value="otro.example.org", entry_timestamp="2016-01-01T12:00:00"),
        dict(name_value="*.example.org\nsitio.example.org", entry_timestamp="2017-01-01T12:00:00"),
        dict(name_value="EXAMPLE.ORG.", entry_timestamp="2022-10-01T11:00:00-05:00"),
    ]
    monkeypatch.setattr(certificados, "ahora_utc", lambda: CORTE)

    @contextmanager
    def solicitar(url, tls, limite, *, aceptar):
        assert urlsplit(url).hostname == "crt.sh"
        assert parse_qs(urlsplit(url).query) == {"q": ["example.org"], "output": ["json"]}
        assert aceptar == "application/json" and limite > monotonic()
        with respuesta(cuerpo=json.dumps(datos).encode()) as recibido:
            yield recibido

    monkeypatch.setattr(certificados, "solicitar_publico", solicitar)
    encontrado = certificados.consultar_ct("EXAMPLE.ORG", monotonic() + 3)
    assert encontrado["estado"] == "observado"
    assert encontrado["primera_aparicion_observada"] == "2022-10-01T16:00:00+00:00"
    assert encontrado["consultado_en"] == CORTE.isoformat()
    del datos[-1]
    encontrado = certificados.consultar_ct("example.org", monotonic() + 3)
    assert encontrado["primera_aparicion_observada"] == "2026-11-22T21:00:00+00:00"


@pytest.mark.parametrize(("codigo", "cuerpo", "motivo"), [
    (503, b"Servicio ocupado", "http_503"),
    (200, b"[]", "sin_coincidencias_exactas"),
    (200, b"{}", "respuesta_invalida"),
    (200, b'[{"name_value":"example.org","entry_timestamp":"?"}]', "respuesta_invalida"),
    (200, b"[", "respuesta_invalida"),
    (200, b" " * (certificados.MAX_RESPUESTA_CT + 1), "respuesta_excede_limite"),
])
def test_ct_desconocido_nunca_se_interpreta_como_historial_reciente(monkeypatch, codigo, cuerpo, motivo):
    @contextmanager
    def solicitar(*_, **__):
        with respuesta(codigo, cuerpo=cuerpo) as recibido:
            yield recibido

    monkeypatch.setattr(certificados, "solicitar_publico", solicitar)
    resultado = certificados.consultar_ct("example.org", monotonic() + 3)
    assert resultado["estado"] == "desconocido"
    assert resultado["motivo"] == motivo
    assert resultado["primera_aparicion_observada"] is None


def test_ct_omite_nombres_locales_ips_y_casos_sin_tiempo(monkeypatch):
    pedir = Mock(side_effect=TimeoutError)
    monkeypatch.setattr(certificados, "solicitar_publico", pedir)
    for host in ("127.0.0.1", "2001:db8::1", "sitio.test", "localhost"):
        assert certificados.consultar_ct(host, monotonic() + 2)["estado"] == "no_aplicable"
    assert certificados.consultar_ct("example.org", monotonic() - 1)["motivo"] == "plazo_del_caso_agotado"
    pedir.assert_not_called()
    assert certificados.consultar_ct("example.org", monotonic() + 2)["motivo"] == "tiempo_agotado"


def test_tls_se_observa_en_la_misma_conexion_aunque_falle_http(monkeypatch):
    tcp = MagicMock()
    tcp.__enter__.return_value = tcp
    conectar = Mock(return_value=tcp)
    monkeypatch.setattr("motor.red.socket.socket", conectar)
    contexto = Mock()
    conexion = Mock()
    conexion.getresponse.side_effect = RemoteDisconnected
    monkeypatch.setattr("motor.red.http.client.HTTPConnection", Mock(return_value=conexion))
    validado = Mock()
    with pytest.raises(RemoteDisconnected), solicitar_publico(
        "https://example.org/", contexto, monotonic() + 3, aceptar="text/html",
        resolver=lambda *_args, **_kwargs: "93.184.216.34", al_validar_tls=validado,
    ):
        pytest.fail("No se recibió una respuesta HTTP")
    conectar.assert_called_once()
    contexto.wrap_socket.assert_called_once_with(tcp, server_hostname="example.org")
    validado.assert_called_once_with(contexto.wrap_socket.return_value)


def test_captura_conserva_certificado_por_salto_y_dictamen_original(tmp_path, monkeypatch):
    monkeypatch.setattr(captura.rep, "consultar_copia", lambda *_args, **_kwargs: ResultadoReputacion(()))
    monkeypatch.setattr("motor.analisis.analizar_dns_sistema", lambda _: None)
    dominio = ResultadoDominio(CORTE, ResultadoDNS("example.org", "resuelve", ""),
                               ResultadoRDAP("example.org", "observado", antiguedad_dias=500))
    monkeypatch.setattr("motor.revision.analizar_dns_rdap", lambda _: dominio)
    consultados = []

    def historial(host, limite):
        consultados.append(host)
        return dict(estado="desconocido", motivo="tiempo_agotado")

    monkeypatch.setattr(captura, "consultar_ct", historial)

    @contextmanager
    def solicitar(url, tls, limite, al_conectar, *, al_validar_tls=None):
        origen = urlsplit(url)
        al_conectar(origen.hostname)
        if origen.scheme == "https" and al_validar_tls:
            canal = Mock()
            canal.getpeercert.side_effect = lambda binary_form=False: (
                origen.path.encode() if binary_form else {"notBefore": "Nov 22 13:20:00 2026 GMT"})
            al_validar_tls(canal)
        if origen.path == "/inicial":
            obtenido = redireccion("/segundo")
        elif origen.path == "/segundo":
            obtenido = redireccion("http://example.net/final")
        else:
            obtenido = html(b"<title>Sitio de prueba</title>")
        with obtenido:
            yield obtenido

    monkeypatch.setattr("motor.inspeccion._solicitar", solicitar)
    caso = fila("ejemplo", "https://example.org/inicial?dato=privado", "legit")
    # Ambas revisiones representan el mismo instante del protocolo, incluso al cruzar un segundo.
    reloj = Mock()
    reloj.now.return_value = CORTE
    monkeypatch.setattr("motor.revision.datetime", reloj)
    original = analizar_completo(caso["url"], consultar_reputacion=lambda _: ResultadoReputacion(()))
    assert all(p.certificado_tls is None for p in original.inspeccion.pasos)
    captura_caso = captura.capturar_caso(caso, tmp_path / "lista.sqlite3", CORTE)
    assert original.informe["fecha"] == CORTE.isoformat(timespec="seconds")
    con_tls = captura_caso["dictamen_original"].copy()
    assert len(con_tls.pop("certificados")) == 2
    assert con_tls == original.informe
    assert recalcular([caso], [captura_caso], CORTE)[0]["decisiones"]["C"]["puntos"] == original.informe["puntos"]
    pasos = captura_caso["comprobaciones"]["inspeccion"]["pasos"]
    assert [p["certificado_tls"]["estado"] for p in pasos] == ["observado", "observado", "no_aplicable"]
    assert pasos[0]["certificado_tls"]["inicio_validez"] == "2026-11-22T13:20:00+00:00"
    assert pasos[0]["certificado_tls"]["sha256"] == sha256(b"/inicial").hexdigest()
    assert pasos[1]["certificado_tls"]["sha256"] == sha256(b"/segundo").hexdigest()
    assert pasos[0]["historial_ct"] == pasos[1]["historial_ct"]
    assert consultados == ["example.org"]
