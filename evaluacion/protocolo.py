"""Identidad de la implementación y configuración de la evaluación."""
from importlib.metadata import version
from pathlib import Path
import platform
import sqlite3
import ssl
import subprocess
import unicodedata

from dominios import DATOS
from evaluacion.archivos import ahora_utc, escribir_json, leer_json, sha256_archivo
from informe import PESOS, UMBRALES, VERSION_REGLAS


RAIZ = Path(__file__).resolve().parents[1]
DIRECTORIOS = ("analyzers", "datos_dominios", "evaluacion")
ARCHIVOS = ("analisis.py", "revision.py", "informe.py", "inspeccion.py", "red.py", "dominios.py",
            "requirements.txt")
DEPENDENCIAS = ("idna", "tldextract", "requests", "requests-file", "certifi", "charset-normalizer",
                "urllib3", "filelock", "matplotlib", "contourpy", "cycler", "fonttools", "kiwisolver",
                "numpy", "packaging", "pillow", "pyparsing", "python-dateutil", "six")
REMUESTREOS = 2000
VERSION_EVALUACION = 1
METODO = {
    "modos": ["A", "B", "C"],
    "umbrales": list(UMBRALES),
    "metricas": ["VP", "FP", "FN", "VN", "sensibilidad", "precision", "tasa_falsos_positivos",
                 "cobertura_parcial", "inconclusos", "aporte", "coste", "ablacion", "ROC", "PR"],
    "tratamiento_inconclusos": ["excluir", "sin_alerta"],
    "intervalos": "Percentiles 2.5 y 97.5 de remuestreo por campaign_id.",
    "remuestreos": REMUESTREOS,
    "inclusion": "Todos los casos validados de la partición. Aporte principal sobre phish con publicación "
                 "verificable posterior a T y ausencia comprobada en el recorrido observado.",
}


def _git(*argumentos):
    return subprocess.check_output(["git", *argumentos], cwd=RAIZ, text=True, encoding="utf-8").strip()


def identidad():
    rutas = [RAIZ / nombre for nombre in ARCHIVOS]
    rutas.extend(ruta for nombre in DIRECTORIOS for ruta in (RAIZ / nombre).glob("*")
                 if ruta.suffix in (".py", ".json", ".txt", ".dat") and ruta.is_file())
    return dict(
        commit=_git("rev-parse", "HEAD"),
        cambios_sin_commit=bool(_git("status", "--porcelain", "--untracked-files=all", "--",
                                    *ARCHIVOS, *DIRECTORIOS)),
        archivos={ruta.relative_to(RAIZ).as_posix(): sha256_archivo(ruta) for ruta in sorted(rutas)},
        python=platform.python_version(),
        dependencias={nombre: version(nombre) for nombre in DEPENDENCIAS},
        sqlite=sqlite3.sqlite_version,
        openssl=ssl.OPENSSL_VERSION,
        unicode=unicodedata.unidata_version,
        version_reglas=VERSION_REGLAS,
        pesos=PESOS.copy(),
        marcas=dict(fecha_revision=leer_json(DATOS / "marcas.json")["fecha_revision"],
                    sha256=sha256_archivo(DATOS / "marcas.json")),
        public_suffix_list=dict(sha256=sha256_archivo(DATOS / "public_suffix_list.dat")),
    )


def plan_ejecucion(indice, nombre, cache):
    seleccion = indice["particiones"][nombre]
    return dict(version=VERSION_EVALUACION, implementacion=identidad(), metodo=METODO,
                sha256_dataset=indice["sha256_dataset"], sha256_particion=seleccion["sha256"],
                particion=nombre, clases=seleccion["clases"], limitaciones=seleccion["limitaciones"],
                semilla=indice["semilla"], cache=cache)


def fijar_final(ruta, indice, cache):
    plan = plan_ejecucion(indice, "reservada", cache)
    if plan["implementacion"]["cambios_sin_commit"]:
        raise ValueError("La evaluación final requiere un commit con el código y los datos del detector.")
    if ruta.exists():
        raise FileExistsError("El protocolo final ya está fijado.")
    ruta.parent.mkdir(parents=True, exist_ok=True)
    escribir_json(ruta, dict(fijado_en=ahora_utc().isoformat(), plan=plan))
