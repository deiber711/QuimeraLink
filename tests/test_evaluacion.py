from collections import Counter
from contextlib import contextmanager
import csv
from datetime import timedelta
from pathlib import Path
import sqlite3
from urllib.parse import urlsplit

import pytest

from analyzers import reputation as rep
from analyzers.rdap_dns import ResultadoDNS, ResultadoDominio, ResultadoRDAP
from evaluacion import captura
from evaluacion.__main__ import main as cli
from evaluacion.archivos import escribir_json, escribir_jsonl, leer_json, sha256_archivo
from evaluacion.cache import cargar_cache, congelar
from evaluacion.dataset import cargar_dataset, cargar_particion, dividir, sugerir_grupos
from evaluacion.metricas import RATIOS, _estimar, recalcular
from evaluacion.protocolo import identidad
from tests.escenarios_evaluacion import CORTE, cargar_listas, escenarios, informes_originales
from motor.informe import dictaminar, recoger_evidencia
from tests.test_inspeccion import html, redireccion, simular


@pytest.fixture
def listas(monkeypatch, tmp_path):
    base = tmp_path / "original.sqlite3"
    monkeypatch.setattr(rep, "_ahora", lambda: CORTE)
    monkeypatch.setattr(rep, "_base_local", lambda: base)
    cargar_listas()
    return base


def fila(id_, url, label, *, campana=None, publicacion="2026-11-25", dificultad="ordinaria"):
    return dict(id=id_, url=url, label=label, fuente="Escenario sintético",
                referencia_etiqueta="Etiqueta definida para comprobar las métricas",
                fecha_publicacion=publicacion, fecha_captura="2026-11-26T00:00:00Z",
                campaign_id=campana or id_, dificultad=dificultad, nota="")


def main(args):
    return cli(list(map(str, args)))


def test_equivalencia_con_commit_original(listas):
    esperado = leer_json(Path(__file__).with_name("datos") / "dictamen_fee2273.json")
    actuales = informes_originales()
    assert actuales.keys() == esperado.keys()
    for nombre, informe in actuales.items():
        html_esperado = (dict(origen="https://nequi-premios.example", formularios_con_codigo_un_solo_uso=0,
                              origen_meta_refresh=None) if nombre == "sobre_tope_con_redireccion" else None)
        assert informe == esperado[nombre] | dict(version_reglas=16, marca_oficial=None, html=html_esperado, javascript=None)
    resultado, inspeccion = escenarios()["sobre_tope_con_redireccion"]
    evidencia = recoger_evidencia(resultado, inspeccion)
    assert sum(r["puntos"] for r in evidencia["reglas"]) == 155
    assert dictaminar(evidencia, omitir="marca")["puntos"] == 100
    assert dictaminar(evidencia, omitir="reputacion")["puntos"] == 85
    assert dictaminar(evidencia, "B")["puntos"] == 85
    assert dictaminar(evidencia, "A")["puntos"] == 70


def test_validador_y_sugerencias(tmp_path):
    dataset = tmp_path / "casos.jsonl"
    casos = [fila("p1", "https://tienda.example/A/156", "phish"),
             fila("p2", "https://tienda.example/A/321", "phish")]
    escribir_jsonl(dataset, casos)
    assert cargar_dataset(dataset) == casos
    assert sugerir_grupos(casos)[0]["ids"] == ["p1", "p2"]
    contradictorio = fila("l2", "https://TIENDA.example:443/A/156", "legit")
    escribir_jsonl(dataset, [casos[0], contradictorio])
    with pytest.raises(ValueError, match="Etiquetas contradictorias"):
        cargar_dataset(dataset)
    for cambio, mensaje in [
        ({"fecha_captura": "2026-11-26T00:00:00-05:00"}, "zona horaria"),
        ({"fecha_publicacion": "2026-11-27"}, "posterior"),
        ({"id": "p1"}, "ID repetido"),
        ({"url": casos[0]["url"]}, "URL duplicada"),
    ]:
        escribir_jsonl(dataset, [casos[0], casos[1] | cambio])
        with pytest.raises(ValueError, match=mensaje):
            cargar_dataset(dataset)
    escribir_jsonl(dataset, casos)
    with pytest.raises(ValueError, match="dos campañas por clase"):
        dividir(dataset, tmp_path / "inviable")


def test_cache_wal_y_consulta_tardia(listas, tmp_path):
    origen = sqlite3.connect(listas)
    try:
        origen.execute("PRAGMA journal_mode=WAL")
        origen.execute("UPDATE listas SET descarga=? WHERE fuente=?", (
            (CORTE + timedelta(seconds=1)).isoformat(), rep.PHISHTANK.nombre))
        origen.commit()
        carpeta = tmp_path / "cache"
        resumen = congelar(listas, carpeta, CORTE.isoformat())
        ruta, corte, _ = cargar_cache(carpeta)
        assert resumen["fuentes"][0]["estado"] == "posterior_al_corte"
        origen.execute("DELETE FROM indicadores")
        origen.commit()
        evidencias = rep.consultar_copia("https://nequi-premios.example/", ruta, corte, congelada=True).evidencias
        assert [(e.estado, e.vigente) for e in evidencias] == [("desconocido", False), ("observado", True)]
        with sqlite3.connect(ruta) as db:
            db.execute("UPDATE listas SET fecha_lista='alterada'")
        with pytest.raises(ValueError, match="no coincide"):
            cargar_cache(carpeta)
    finally:
        origen.close()


def test_reputacion_desconocida_en_destino_y_ausencia_acotada(listas, tmp_path, monkeypatch):
    cargar_listas(fecha=CORTE + timedelta(hours=25), descarga=CORTE + timedelta(hours=25))
    corte = CORTE + timedelta(hours=25)
    ruta_cache = tmp_path / "cache"
    congelar(listas, ruta_cache, corte.isoformat())
    caso = fila("p1", "https://inicio.example/", "phish")
    ruta, _, _ = cargar_cache(ruta_cache)
    with simular(redireccion("https://nequi-premios.example/"), TimeoutError()):
        coincidencia = captura.capturar_caso(caso, ruta, corte)
    assert coincidencia["reputacion"]["coincidencias"] == [{"fuente": "CERT Polska", "salto": 1}]
    assert coincidencia["dictamen_original"]["puntos"] == 100
    # Se conserva la fecha antigua de una fuente para un destino observado.
    with sqlite3.connect(listas) as db:
        db.execute("UPDATE listas SET fecha_lista=? WHERE fuente=?", (CORTE.isoformat(), rep.CERT_POLSKA.nombre))
    ruta_cache = tmp_path / "cache-vencida"
    congelar(listas, ruta_cache, corte.isoformat())
    ruta, _, _ = cargar_cache(ruta_cache)
    monkeypatch.setattr("motor.revision._renovar", lambda *_: pytest.fail("La evaluación intentó renovar las listas"))
    with simular(redireccion("https://nequi-premios.example/"), TimeoutError()):
        registro = captura.capturar_caso(caso, ruta, corte)
    assert registro["reputacion"]["estado"] == "desconocido"
    assert registro["reputacion"]["coincidencias"] == []
    assert registro["comprobaciones"]["reputacion"][1]["fuentes"][1]["estado"] == "observado"
    assert registro["comprobaciones"]["inspeccion"]["ultimo_paso"]["origen"] == "https://nequi-premios.example"
    assert registro["estado"] == "completada" and registro["errores"]
    decisiones = recalcular([caso], [registro], corte)[0]["decisiones"]
    assert decisiones["B"]["puntos"] == 35
    assert decisiones["A"]["nivel"] == "Inconcluso"

    with simular(TimeoutError()):
        registro = captura.capturar_caso(caso, tmp_path / "cache" / "reputacion.sqlite3", corte)
    assert registro["reputacion"]["estado"] == "ausencia_comprobada"
    assert recalcular([caso], [registro], corte)[0]["decisiones"]["A"]["cobertura"].startswith("completa")


def test_reanudacion_omite_ids_terminados(tmp_path, monkeypatch):
    casos = [{"id": "terminado"}, {"id": "interrumpido"}]
    llamadas = Counter()
    base = tmp_path / "copia"
    base.write_bytes(b"verificacion")
    plan = {"cache": {"sha256": sha256_archivo(base)}}
    destino = tmp_path / "captura"

    def capturar_uno(caso, *_):
        id_ = caso["id"]
        llamadas[id_] += 1
        if id_ == "interrumpido" and llamadas[id_] == 1:
            raise RuntimeError("Interrupción simulada")
        return dict(id=id_, estado="completada", inicio=CORTE.isoformat(), fin=CORTE.isoformat())

    monkeypatch.setattr(captura, "capturar_caso", capturar_uno)
    with pytest.raises(RuntimeError, match="Interrupción simulada"):
        captura.capturar(casos, destino, plan, base, CORTE, concurrencia=1)
    with pytest.raises(ValueError, match="interrumpida"):
        captura.cargar_evidencia(destino, casos)
    assert captura.capturar(casos, destino, plan, base, CORTE, concurrencia=1)["casos"] == 2
    assert llamadas == {"terminado": 1, "interrumpido": 2}


def test_remuestreo_conserva_juntos_los_casos_de_cada_campana():
    # Cada campaña contiene un acierto y un fallo. Su sensibilidad siempre es 1/2.
    grupos = {"uno": Counter({0: 1, 2: 1}), "dos": Counter({0: 1, 2: 1})}
    _, razones = _estimar(grupos, RATIOS, campanas=["dos", "uno"], semilla=7, remuestreos=200)
    assert razones["sensibilidad"] == dict(numerador=2, denominador=4, valor=0.5, ic95=[0.5, 0.5],
                                           remuestreos_validos=200)
    assert razones["tasa_falsos_positivos"]["ic95"] is None


def test_flujo_de_desarrollo_offline(listas, tmp_path, monkeypatch):
    dataset = tmp_path / "casos.jsonl"
    centro = tmp_path / "particiones"
    cache = tmp_path / "cache"
    desarrollo = tmp_path / "desarrollo"
    escribir_jsonl(dataset, [
        fila("p-1", "https://inicio.example/ruta?token=privado", "phish"),
        fila("p-2", "https://listado.example/ruta?x=1", "phish"),
        fila("p-3", "http://tienda.example/", "phish", publicacion=None),
        fila("l-1", "https://nequi-bono.example/", "legit", dificultad="pagos"),
        fila("l-2", "https://ordinario.example/", "legit"),
        fila("l-3", "https://caido.example/", "legit", dificultad="seguimiento_envios"),
        fila("r-1", "https://reservado.example/", "phish", campana="reservada"),
        fila("r-2", "https://reservado.example/otro", "legit", campana="reservada"),
    ])
    assert main(["validar", dataset]) == 0
    assert main(["dividir", dataset, centro]) == 0
    _, casos = cargar_particion(centro, "desarrollo")
    assert {c["id"] for c in casos} == {f"{clase}-{i}" for clase in ("p", "l") for i in range(1, 4)}
    assert main(["congelar-cache", cache, "--origen", listas, "--corte", CORTE.isoformat()]) == 0
    (centro / "reservada.jsonl").rename(centro / "reservada-no-disponible.jsonl")
    solicitudes = []

    @contextmanager
    def solicitar(url, tls, limite, al_conectar, *, al_validar_tls=None):
        host = urlsplit(url).hostname
        solicitudes.append(host)
        if host == "caido.example":
            raise TimeoutError
        al_conectar(host)
        if host == "inicio.example":
            respuesta = redireccion("https://bancolombia-premios.example/portal?token=otro")
        elif host == "bancolombia-premios.example":
            respuesta = html(b'<form action="http://externo.example/"><input type=password></form>')
        elif host == "nequi-bono.example":
            respuesta = html(b'<form><input type=password></form>')
        else:
            respuesta = html(b"<title>Pagina sintetica</title>")
        with respuesta:
            yield respuesta

    def registro(url):
        host = urlsplit(url).hostname
        rdap = (ResultadoRDAP(host, "error", "Fallo simulado.") if host == "listado.example" else
                ResultadoRDAP(host, "observado", antiguedad_dias=500))
        return ResultadoDominio(CORTE, ResultadoDNS(host, "resuelve", ""), rdap)

    monkeypatch.setattr("motor.inspeccion._solicitar", solicitar)
    monkeypatch.setattr("motor.revision.analizar_dns_rdap", registro)
    monkeypatch.setattr("motor.revision._renovar", lambda *_: pytest.fail("Se intentó renovar la caché"))
    args = ["capturar-desarrollo", centro, cache, desarrollo, "--entorno-aislado", "--concurrencia", "1"]
    assert main(args) == 0
    assert main(args) == 0
    assert len(solicitudes) == 7
    _, evidencia = captura.cargar_evidencia(desarrollo, casos)
    listado = next(e for e in evidencia if e["id"] == "p-2")
    assert listado["reputacion"]["coincidencias"] == [{"fuente": "PhishTank", "salto": 0}]
    assert listado["dictamen_original"]["cobertura"] == "parcial"
    observado = next(e for e in evidencia if e["id"] == "p-1")
    assert observado["comprobaciones"]["reputacion"][1]["url_consultada"].endswith("?token=otro")
    cache.rename(tmp_path / "cache-no-disponible")
    monkeypatch.setattr("motor.inspeccion._solicitar", lambda *_: pytest.fail("El informe intentó visitar una página"))
    assert main(["informar-desarrollo", centro, desarrollo]) == 0
    metricas = leer_json(desarrollo / "metricas.json")
    a40, _, b40, b70, c40, c70 = metricas["matrices"][6:]
    assert [a40[k] for k in ("VP", "FP", "FN", "VN")] == [1, 0, 2, 3]
    assert [b40[k] for k in ("VP", "FP", "FN", "VN")] == [1, 1, 2, 2]
    assert [b70[k] for k in ("VP", "FP", "FN", "VN")] == [1, 0, 2, 3]
    assert [c40[k] for k in ("VP", "FP", "FN", "VN")] == [2, 1, 1, 2]
    assert [c70[k] for k in ("VP", "FP", "FN", "VN")] == [2, 0, 1, 3]
    assert c40["alertas_parciales"] == 1
    assert metricas["matrices"][0]["n"] == 6
    assert metricas["matrices"][4]["n"] == 5
    assert metricas["aporte"]["40"]["ausencia_posterior"]["valor"] == 1
    assert metricas["aporte"]["70"]["ausencia_posterior"]["valor"] == 1
    assert metricas["aporte"]["40"]["reputacion_desconocida"]["valor"] is None
    assert metricas["coste"]["40"]["totales"]["adicionales"] == 1
    assert metricas["coste"]["70"]["totales"]["adicionales"] == 0
    ablacion = {(f["regla"], f["umbral"]): (f["delta_vp"], f["delta_fp"]) for f in metricas["ablacion"]}
    assert ablacion["reputacion", 40] == (-1, 0)
    assert ablacion["marca", 40] == (0, -1)
    assert ablacion["marca", 70] == (-1, 0)
    assert metricas["curvas"]["sin_alerta"]["C"][-1]["sensibilidad"] == 1
    assert metricas["curvas"]["sin_alerta"]["C"][-1]["tasa_falsos_positivos"] == 1
    assert "ausente en las listas congeladas" in (desarrollo / "informe.md").read_text(encoding="utf-8")
    assert "token=" not in (desarrollo / "informe.md").read_text(encoding="utf-8")
    with (desarrollo / "errores.csv").open(encoding="utf-8", newline="") as archivo:
        errores = list(csv.DictReader(archivo))
    assert errores and all(e["causa"] == "" for e in errores)
    assert any(e["url"].endswith("token=privado") for e in errores)
    recalculo = leer_json(desarrollo / "recalculo.json")
    assert main(["informar-desarrollo", centro, desarrollo]) == 0
    assert recalculo == leer_json(desarrollo / "recalculo.json")
    with (desarrollo / "errores.csv").open("w", encoding="utf-8", newline="") as archivo:
        salida = csv.DictWriter(archivo, fieldnames=list(errores[0]))
        salida.writeheader()
        salida.writerow(errores[0] | {"causa": "Prueba de revisión manual"})
        salida.writerows(errores[1:])
    assert main(["informar-desarrollo", centro, desarrollo]) == 0
    assert "Prueba de revisión manual" in (desarrollo / "errores.csv").read_text(encoding="utf-8")


def test_fijacion_requerida_antes_de_abrir_reserva(listas, tmp_path, monkeypatch):
    dataset = tmp_path / "casos.jsonl"
    particiones = tmp_path / "particiones"
    cache = tmp_path / "cache"
    protocolo = tmp_path / "protocolo.json"
    final = tmp_path / "final"
    escribir_jsonl(dataset, [fila(f"{etiqueta}-{i}", f"https://{etiqueta}-{i}.example/", etiqueta)
                             for etiqueta in ("phish", "legit") for i in range(2)])
    assert main(["dividir", dataset, particiones]) == 0
    assert main(["congelar-cache", cache, "--origen", listas, "--corte", CORTE.isoformat()]) == 0
    commit = identidad() | {"cambios_sin_commit": False}
    raiz = Path(__file__).resolve().parents[1]
    for ruta in ("motor/analisis.py", "motor/red.py", "analyzers/rdap_dns.py", "datos_dominios/marcas.json",
                 "dependencias/requirements.txt", "evaluacion/requirements.txt"):
        assert commit["archivos"][ruta] == sha256_archivo(raiz / ruta)
    monkeypatch.setattr("evaluacion.protocolo.identidad", lambda: commit | {"cambios_sin_commit": True})
    assert main(["fijar-final", particiones, cache, protocolo]) == 2
    monkeypatch.setattr("evaluacion.protocolo.identidad", lambda: commit)
    reserva = particiones / "reservada.jsonl"
    apartada = particiones / "apartada.jsonl"
    reserva.rename(apartada)
    assert main(["fijar-final", particiones, cache, protocolo]) == 0
    apartada.rename(reserva)
    base = leer_json(protocolo)
    modificado = leer_json(protocolo)
    modificado["plan"]["metodo"]["umbrales"] = [39, 70]
    escribir_json(protocolo, modificado)
    with monkeypatch.context() as temporal:
        temporal.setattr("evaluacion.__main__.cargar_particion",
                         lambda *_: pytest.fail("Se abrió la reserva con un protocolo alterado"))
        assert main(["evaluar-final", particiones, cache, protocolo, final, "--entorno-aislado"]) == 2
    escribir_json(protocolo, base)
    with simular(html(b"<title>Prueba</title>"), html(b"<title>Prueba</title>")) as solicitudes:
        assert main(["evaluar-final", particiones, cache, protocolo, final, "--entorno-aislado",
                     "--concurrencia", "1"]) == 0
    assert solicitudes.call_count == 2
    assert main(["informar-final", particiones, protocolo, final]) == 0
