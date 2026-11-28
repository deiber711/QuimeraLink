import csv

import pytest

from evaluacion.__main__ import main
from evaluacion.archivos import leer_json, sha256_archivo
from evaluacion.tranco import exportar_candidatos


def test_exporta_dominios_registrables_y_excluye_plataformas(tmp_path):
    entrada = tmp_path / "tranco.csv"
    entrada.write_text(
        "1,github.io\n2,usuario.github.io\n3,github.com\n4,pages.dev\n5,equipo.pages.dev\n"
        "6,blogspot.com\n7,usuario.blogspot.com\n8,entidad.com.co\n9,www.entidad.com.co\n"
        "10,ENTIDAD.COM.CO.\n11,192.0.2.1\n1001,café.cl\n1002,example.net\n10001,example.org\n",
        encoding="utf-8",
    )
    salida = tmp_path / "revision"
    assert main(["tranco-candidatos", str(entrada), str(salida), "--lista-id", "47AB2"]) == 0
    ruta_csv = salida / "candidatos.csv"
    with ruta_csv.open(encoding="utf-8", newline="") as archivo:
        filas = list(csv.DictReader(archivo))
    assert [f["dominio"] for f in filas] == ["github.com", "entidad.com.co", "xn--caf-dma.cl", "example.net"]
    for fila in filas:
        assert "label" not in fila
        assert fila["estado_revision"] == "pendiente"
        assert fila["url_propuesta"] == f"https://{fila['dominio']}/"
        assert fila["url_verificada"] == fila["referencia_etiqueta"] == fila["nota"] == ""

    manifiesto = leer_json(salida / "manifiesto.json")
    assert manifiesto["referencia_lista"] == "https://tranco-list.eu/list/47AB2"
    assert manifiesto["sha256_lista"] == sha256_archivo(entrada)
    assert manifiesto["sha256_candidatos"] == sha256_archivo(ruta_csv)
    assert manifiesto["rangos"][0]["exclusiones"] == dict(
        plataforma_compartida=6, fuera_del_dominio_registrable=1, duplicado=1, dominio_invalido=1)
    assert [rango["seleccionados"] for rango in manifiesto["rangos"]] == [2, 2]


def test_muestra_reproducible_por_rango(tmp_path):
    entrada = tmp_path / "tranco.csv"
    posiciones = (*range(1, 11), *range(1001, 1011))
    entrada.write_text("".join(f"{p},sitio{p}.com\n" for p in posiciones), encoding="utf-8")
    for numero, semilla in enumerate((1729, 1729, 73)):
        exportar_candidatos(entrada, tmp_path / str(numero), lista_id="47AB2", semilla=semilla, por_rango=3)
    for nombre in ("candidatos.csv", "manifiesto.json"):
        primero = (tmp_path / "0" / nombre).read_bytes()
        assert primero == (tmp_path / "1" / nombre).read_bytes()
        assert primero != (tmp_path / "2" / nombre).read_bytes()
    manifiesto = leer_json(tmp_path / "0" / "manifiesto.json")
    assert [r["seleccionados"] for r in manifiesto["rangos"]] == [3, 3]


def test_rechaza_lista_movil_y_rangos_invalidos(tmp_path):
    entrada = tmp_path / "tranco.csv"
    salida = tmp_path / "revision"
    entrada.write_text("1,example.com\n1,example.net\n", encoding="utf-8")
    with pytest.raises(ValueError, match="ID permanente"):
        exportar_candidatos(entrada, salida, lista_id="latest")
    with pytest.raises(ValueError, match="debe ser positivo"):
        exportar_candidatos(entrada, salida, lista_id="47AB2", por_rango=0)
    with pytest.raises(ValueError, match="positivas y ascendentes"):
        exportar_candidatos(entrada, salida, lista_id="47AB2")
    assert not salida.exists()
