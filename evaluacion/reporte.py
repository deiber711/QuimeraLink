"""Exportaciones reproducibles a partir de la evidencia guardada."""
import csv
import json

from evaluacion.archivos import escribir_json, escritura_atomica, fecha_utc, sha256_archivo
from evaluacion.captura import cargar_evidencia
from evaluacion.metricas import MODOS, POLITICAS, RATIOS, alerta, calcular, inconcluso, recalcular
from evaluacion.protocolo import VERSION_EVALUACION
from motor.informe import PESOS, UMBRALES, VERSION_REGLAS


TITULOS = {"excluir": "Excluyendo los inconclusos", "sin_alerta": "Inconclusos como casos sin alerta"}


def _errores(filas, ruta):
    campos = ("id", "alias_publico", "url", "label", "configuracion", "umbral", "error", "puntaje", "nivel",
              "motivos", "cobertura", "inconcluso", "limitaciones", "causa")
    ejemplos = []
    causas = {}
    if ruta.exists():
        with ruta.open(encoding="utf-8-sig", newline="") as archivo:
            causas = {(r["id"], r["configuracion"], r["umbral"]): r["causa"]
                      for r in csv.DictReader(archivo) if r.get("causa")}
    with escritura_atomica(ruta) as archivo:
        salida = csv.DictWriter(archivo, fieldnames=campos)
        salida.writeheader()
        for fila in filas:
            caso = fila["caso"]
            for modo, decision in fila["decisiones"].items():
                for umbral in UMBRALES:
                    if alerta(decision, umbral) == (caso["label"] == "phish"):
                        continue
                    tipo = "FP" if caso["label"] == "legit" else "FN"
                    motivos = [r["motivo"] for r in decision["reglas"]] + decision["observaciones"]
                    salida.writerow(dict(id=caso["id"], alias_publico=fila["alias"], url=caso["url"],
                                         label=caso["label"], configuracion=modo, umbral=umbral, error=tipo,
                                         puntaje=decision["puntos"], nivel=decision["nivel"],
                                         motivos=json.dumps(motivos, ensure_ascii=False),
                                         cobertura=decision["cobertura"],
                                         inconcluso=inconcluso(decision),
                                         causa=causas.get((caso["id"], modo, str(umbral)), ""),
                                         limitaciones=json.dumps(decision["limitaciones"], ensure_ascii=False)))
                    if modo == "C" and umbral == UMBRALES[0]:
                        ejemplos.append((fila["alias"], tipo, decision["puntos"], decision["cobertura"]))
    return ejemplos[:8]


def _grafico(curvas, ruta):
    from matplotlib import rc_context, rcParamsDefault
    from matplotlib.backends.backend_agg import FigureCanvasAgg
    from matplotlib.figure import Figure

    with rc_context(rc=rcParamsDefault):
        figura = Figure(figsize=(9, 7), layout="constrained", dpi=160)
        FigureCanvasAgg(figura)
        colores = {"A": "#0072B2", "B": "#D55E00", "C": "#009E73"}
        trazos = {"A": "--", "B": ":", "C": "-"}
        for politica, (roc, pr) in zip(POLITICAS, figura.subplots(2, 2)):
            roc.set(title=f"ROC · {TITULOS[politica]}", xlabel="Tasa de falsos positivos", ylabel="Sensibilidad")
            pr.set(title=f"Precisión–sensibilidad\n{TITULOS[politica]}", xlabel="Sensibilidad", ylabel="Precisión")
            for eje in (roc, pr):
                eje.set(xlim=(-0.03, 1.03), ylim=(-0.03, 1.03))
                eje.grid(color="#d9d9d9", linewidth=0.6)
            if not any(curvas[politica].values()):
                for eje in (roc, pr):
                    eje.text(0.5, 0.5, "No calculable", ha="center")
                continue
            roc.plot((0, 1), (0, 1), color="#a0a0a0", linewidth=0.8)
            for modo in reversed(MODOS):
                datos = curvas[politica][modo]
                if not datos:
                    continue
                estilo = dict(color=colores[modo], linestyle=trazos[modo], label=modo, marker=".", linewidth=1.8)
                roc.plot([p["tasa_falsos_positivos"] for p in datos], [p["sensibilidad"] for p in datos], **estilo)
                pr.step([p["sensibilidad"] for p in datos], [1.0, *[p["precision"] for p in datos[1:]]],
                        where="pre", **estilo)
            roc.legend(loc="lower right", title="Modo")
            pr.legend(loc="lower left", title="Modo")
        with escritura_atomica(ruta, binario=True) as archivo:
            figura.savefig(archivo, format="png", metadata={"Software": "QuimeraLink"})


def _porcentaje(valor):
    return "no calculable" if valor is None else f"{100 * valor:.1f} %".replace(".", ",")


def _medida(medida):
    num, den = medida["numerador"], medida["denominador"]
    resultado = f"{num}/{den} ({_porcentaje(medida['valor'])})"
    if medida["ic95"]:
        menor, mayor = map(_porcentaje, medida["ic95"])
        resultado += f" [{menor} a {mayor}]"
    return resultado


def _texto(m, manifiesto, ejemplos, *, grafico):
    plan = manifiesto["plan"]
    bajo, alto = UMBRALES
    a40, a70 = (m["aporte"][u]["ausencia_posterior"] for u in UMBRALES)
    f40, f70 = (m["coste"][u]["totales"] for u in UMBRALES)
    phish, legit = (m["clases"].get(c, 0) for c in ("phish", "legit"))
    elegibles = a40["denominador"]
    casos_elegibles = ("caso de phishing publicado después del corte y ausente" if elegibles == 1 else
                       "casos de phishing publicados después del corte y ausentes")
    enlaces_legitimos = "enlace legítimo" if legit == 1 else "enlaces legítimos"
    textos = [
        f"# Evaluación de QuimeraLink · {plan['particion']}",
        "",
        f"De **{elegibles}** {casos_elegibles} en las listas congeladas, las reglas propias detectaron "
        f"**{a40['numerador']}** al umbral de **{bajo}** y **{a70['numerador']}** al de **{alto}**. "
        f"Sobre **{legit}** {enlaces_legitimos}, añadir las "
        f"reglas produjo **{f40.get('adicionales', 0)}** y **{f70.get('adicionales', 0)}** falsas alarmas "
        "adicionales, respectivamente.",
        "",
        f"La muestra contiene {phish} enlaces de phishing y {legit} legítimos de {m['campanas']} campañas. "
        f"La proporción de phishing es {_porcentaje(phish / (phish + legit))}. "
        "La precisión depende de esa proporción.",
        "",
        f"Corte en UTC `{plan['cache']['corte']}`. Capturas desde `{manifiesto['primera_captura']}` "
        f"hasta `{manifiesto['ultima_captura']}`. Commit `{plan['implementacion']['commit']}`. "
        f"Versión de reglas {plan['implementacion']['version_reglas']}.",
        "",
        "A incluye reputación, B incluye reglas propias y C combina ambas. Una alerta alcanza o supera el "
        "umbral. Los intervalos entre corchetes son percentiles al 95 % de "
        f"{plan['metodo']['remuestreos']} remuestreos por campaña, omitiendo las réplicas sin denominador.",
    ]
    if plan["implementacion"]["cambios_sin_commit"]:
        textos.extend(["", "La prueba de desarrollo se ejecutó con cambios locales. El manifiesto "
                            "identifica los archivos evaluados mediante sus hashes."])
    for politica in POLITICAS:
        textos.extend(["", f"## {TITULOS[politica]}", "",
                       "| Modo | Umbral | N | VP | FP | FN | VN | Sensibilidad | Precisión | Tasa de FP |",
                       "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- |"])
        for fila in m["matrices"]:
            if fila["politica"] == politica:
                celdas = [str(fila[k]) for k in ("modo", "umbral", "n", "VP", "FP", "FN", "VN")]
                textos.append("| " + " | ".join(celdas + [_medida(fila[k]) for k in RATIOS]) + " |")
    textos.extend(["", "## Cobertura", "",
                   "| Modo | Umbral | Inconclusos phish / legit | Parciales phish / legit | Alertas parciales |",
                   "| --- | ---: | ---: | ---: | ---: |"])
    for fila in m["matrices"]:
        if fila["politica"] == "sin_alerta":
            inc, parcial = fila["inconclusos"], fila["cobertura_parcial"]
            textos.append(f"| {fila['modo']} | {fila['umbral']} | {inc.get('phish', 0)} / {inc.get('legit', 0)} | "
                          f"{parcial.get('phish', 0)} / {parcial.get('legit', 0)} | {fila['alertas_parciales']} |")
    textos.extend(["", "## Aporte y coste", "",
                   "| Umbral | Detecciones B con ausencia posterior a T | Detecciones B con reputación desconocida | "
                   "Falsas alarmas adicionales |",
                   "| ---: | --- | --- | --- |"])
    for umbral in UMBRALES:
        aporte = m["aporte"][umbral]
        textos.append(f"| {umbral} | {_medida(aporte['ausencia_posterior'])} | "
                      f"{_medida(aporte['reputacion_desconocida'])} | "
                      f"{_medida(m['coste'][umbral]['tasa_adicional'])} |")
    textos.extend(["", "| Umbral | Dificultad en legítimos | N | Alertas A | Alertas C | Adicionales |",
                   "| ---: | --- | ---: | ---: | ---: | ---: |"])
    for umbral in UMBRALES:
        coste = m["coste"][umbral]
        for dificultad, fila in [("Todos", coste["totales"]), *sorted(coste["por_dificultad_publica"].items())]:
            textos.append(f"| {umbral} | {dificultad} | {fila.get('n', 0)} | {fila.get('A', 0)} | "
                          f"{fila.get('C', 0)} | {fila.get('adicionales', 0)} |")
    textos.extend(["", "## Ablación del detector completo", "",
                   "Cada fila retira una regla, vuelve a sumar antes del tope y compara las alertas con C.",
                   "", "| Regla retirada | Umbral | Activaciones | ΔVP | ΔFP |",
                   "| --- | ---: | ---: | ---: | ---: |"])
    for fila in m["ablacion"]:
        textos.append(f"| {fila['regla']} | {fila['umbral']} | {fila['activaciones']} | "
                      f"{fila['delta_vp']} | {fila['delta_fp']} |")
    textos.extend(["", "## Curvas ROC y precisión–sensibilidad", ""])
    if grafico:
        textos.append("![Curvas ROC y precisión–sensibilidad por modo y tratamiento de inconclusos](curvas.png)")
        textos.extend(["", "En las curvas que incluyen inconclusos, estos ocupan la última posición."])
    sin_curva = [f"{m} ({TITULOS[p].lower()})" for p, modos in m["curvas"].items()
                 for m, datos in modos.items() if datos is None]
    if sin_curva:
        textos.extend(["", "No calculable con una sola clase o ninguna en " + ", ".join(sin_curva) + "."])
    if ejemplos:
        textos.extend(["", f"## Ejemplos redactados de errores de C a {bajo}", "",
                       "| Identificador público | Error | Puntos | Cobertura |",
                       "| --- | --- | ---: | --- |"])
        textos.extend(f"| {alias} | {tipo} | {puntos} | {cobertura} |" for alias, tipo, puntos, cobertura in ejemplos)
    estados = m["reputacion"]
    textos.extend(["", "## Limitaciones", "",
                   f"- La ausencia se refiere al enlace inicial y a los destinos observados según las copias de T. "
                   f"Hubo {estados.get('ausencia_comprobada', 0)} ausencias comprobadas, "
                   f"{estados.get('coincidencia', 0)} coincidencias y {estados.get('desconocido', 0)} "
                   "casos de reputación desconocida.",
                   f"- La muestra incluye {m['phish_sin_fecha_publicacion']} casos de phishing sin fecha de "
                   "publicación verificable. El aporte principal usa los casos confirmados como posteriores a T.",
                   "- Una nueva visita puede encontrar una respuesta distinta o seguir otro recorrido.",
                   *[f"- {nota}" for nota in plan["limitaciones"]], ""])
    return "\n".join(textos)


def informar(casos, carpeta, indice, particion, *, protocolo=None):
    manifiesto, evidencia = cargar_evidencia(carpeta, casos)
    plan = manifiesto["plan"]
    implementacion = plan["implementacion"]
    if (plan["particion"] != particion or plan["sha256_dataset"] != indice["sha256_dataset"]
            or plan["sha256_particion"] != indice["particiones"][particion]["sha256"]
            or (particion == "reservada" and plan != protocolo)):
        raise ValueError("El manifiesto no corresponde a la partición o al protocolo solicitado.")
    if (plan["version"] != VERSION_EVALUACION or implementacion["version_reglas"] != VERSION_REGLAS
            or implementacion["pesos"] != PESOS or plan["metodo"]["umbrales"] != list(UMBRALES)):
        raise ValueError("Se requiere la versión evaluada para reproducir este informe.")
    filas = recalcular(casos, evidencia, fecha_utc(plan["cache"]["corte"]))
    metricas = calcular(filas, semilla=plan["semilla"], remuestreos=plan["metodo"]["remuestreos"])
    ejemplos = _errores(filas, carpeta / "errores.csv")
    escribir_json(carpeta / "metricas.json", metricas)
    graficar = any(curva for modos in metricas["curvas"].values() for curva in modos.values())
    if graficar:
        _grafico(metricas["curvas"], carpeta / "curvas.png")
    ruta_informe = carpeta / "informe.md"
    with escritura_atomica(ruta_informe) as archivo:
        archivo.write(_texto(metricas, manifiesto, ejemplos, grafico=graficar))
    archivos = ["errores.csv", "metricas.json", "informe.md"]
    if graficar:
        archivos.append("curvas.png")
    escribir_json(carpeta / "recalculo.json", dict(sha256_evidencia=manifiesto["sha256_evidencia"],
                  sha256_salidas={nombre: sha256_archivo(carpeta / nombre) for nombre in archivos}))
    return ruta_informe
