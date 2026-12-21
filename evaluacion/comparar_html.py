"""Comparación reproducible de reglas con respuestas en memoria y sin listas."""
from analyzers.reputation import ResultadoReputacion
from motor.analisis import analizar
from motor.informe import VERSION_REGLAS, generar_informe
from motor.inspeccion import inspeccionar
from tests.test_inspeccion import html, simular


def medir():
    casos = {}
    for marca in ("nequi", "paypal", "apple", "netflix", "bancolombia"):
        acceso = "<input type=password>"
        formulario = f"<form>{acceso}</form>"
        salto = '<meta http-equiv="refresh" content="0;url=https://final.example">'
        for grupo, host, paginas in (
            ("formulario", marca + "-premios", [formulario]),
            ("independiente", marca + "-premios", [acceso]),
            ("intermedia", marca + "-premios", [formulario + salto, "Fin"]),
            ("otp", marca + "-premios", ["<input autocomplete=one-time-code>"]),
            ("control simple", "portal", [acceso]),
            ("control inerte", marca + "-premios", ["<input disabled type=password>"]),
            ("control contexto", marca + "-premios", [salto, formulario]),
            ("control editorial", "noticias-" + marca, ["Noticias"]),
        ):
            url = f"https://{host}.example"
            def sin_listas(_):
                return ResultadoReputacion(())

            with simular(*(html(p.encode()) for p in paginas)):
                revision = inspeccionar(url, consultar_reputacion=sin_listas, seguir_meta=True)
            informe = generar_informe(analizar(url, consultar_reputacion=sin_listas), revision)
            casos.setdefault(grupo, []).append(informe["puntos"])
    return casos


if __name__ == "__main__":
    print("Reglas", VERSION_REGLAS)
    for grupo, valores in medir().items():
        print(grupo, valores, "alertas", sum(v >= 40 for v in valores))
