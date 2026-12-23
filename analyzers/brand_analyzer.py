"""Comparación local de nombres y dominios con un catálogo revisado."""
from dataclasses import dataclass
from functools import cache
import json
from operator import eq
import re
from typing import Literal
from unicodedata import normalize
from urllib.parse import urlsplit

from analyzers.url_analyzer import ResultadoURL, analizar_url
from motor.dominios import DATOS, esqueleto_visual, separar_dominio


SUSTITUCIONES_VISUALES = str.maketrans({"0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})
REGIONES = frozenset({"colombia", "latam"})
CONTEXTO = frozenset({
    "acceso", "actualizacion", "actualizar", "auth", "autenticacion", "bono", "bonos", "cobro", "comparendo", "comparendos",
    "cuenta", "cuentas", "envio", "envios", "factura", "facturacion", "giro", "giros", "inicio", "login",
    "multa", "multas", "oferta", "ofertas", "pago", "pagos", "payment", "premio", "premios", "rastreo", "recarga", "recargas",
    "secure", "seguridad",
    "sesion", "signin", "soporte",
    "support", "tracking", "tramite", "validacion", "validar", "verifica", "verificacion", "verificar", "verify",
})
CONTEXTO_DOMINIO = CONTEXTO | {
    "account", "contrasena", "desbloquear", "desbloqueo", "password", "recover", "recovery", "recuperacion",
    "recuperar", "reset", "restablecer", "restablecimiento", "unlock", "verification",
}
SOLICITUD = frozenset({"digita", "escribe", "ingresa", "ingresar", "introduce", "numero", "linea", "inicia"})
EDITORIAL = frozenset({
    "blog", "community", "comunidad", "comparativa", "fan", "fans", "foro", "forum", "guide", "guia", "guias",
    "news", "noticias", "opiniones", "review", "reviews", "revista", "tutorial", "tutoriales", "wiki",
})
CODIGO_EN_DOMINIO = re.compile(r"[a-z]{2}|[b-df-hj-np-tv-z]{3,4}|(?=[a-z0-9]*[0-9])[a-z0-9]{2,4}")
TITULO_OFICIAL = tuple(re.compile(patron) for patron in (
    r"(?:sitio (?:web )?oficial de|web oficial de|official (?:website|site) (?:of|for)) (.+)",
    r"(.+) (?:sitio (?:web )?oficial|web oficial|official (?:website|site))",
    r"official (.+) (?:website|site)",
    r"(.+?)\s*(?:官方网站|官方網站|官网|官網)",
))
PUNTOS_SUPLANTACION = 35


@dataclass(frozen=True)
class CoincidenciaMarca:
    nombre: str
    tipo: Literal["dominio", "autenticacion", "infraestructura"]


@dataclass(frozen=True)
class ResultadoMarca:
    estado: Literal["ausente", "observado"]
    puntos_sugeridos: int
    marca: str | None
    explicacion: str
    coincidencias: tuple[CoincidenciaMarca, ...] = ()
    senales: tuple[str, ...] = ()
    solo_similitud: bool = False
    refuerzo_url: str | None = None


@dataclass(frozen=True)
class _Nombre:
    texto: str
    esqueleto: str
    visual: str


@dataclass(frozen=True)
class _Marca:
    nombre: str
    categoria: str
    distintivos: tuple[_Nombre, ...]
    contextuales: tuple[_Nombre, ...]
    dominios: frozenset[str]
    hosts: frozenset[str]
    autenticacion: frozenset[str]
    proveedores: frozenset[str]
    parecidos_verificados: frozenset[str]
    similitud_alias_cortos: bool


def _alias_contextuales(ficha):
    contextuales = ficha.get("contextuales", ())
    if not contextuales and not ficha.get("distintivos"):
        nombre = normalize("NFKD", ficha["nombre"].casefold())
        contextuales = ["".join(c for c in nombre if c.isalnum())]
    return tuple(_nombre(alias) for alias in contextuales if alias)


def normalizar_visual(texto: str) -> str:
    """Normaliza leetspeak y homoglifos. El 1 representa i o l en la comparación."""
    caracteres = (c if c.isascii() else esqueleto_visual(c) for c in texto.casefold())
    return "".join(caracteres).casefold().translate(SUSTITUCIONES_VISUALES).replace("rn", "m")


def _nombre(texto: str) -> _Nombre:
    return _Nombre(texto, esqueleto_visual(texto), normalizar_visual(texto))


_catalogo_escritorio = None


def activar_catalogo(datos):
    global _catalogo_escritorio
    _catalogo_escritorio = _preparar(datos)
    _catalogo.cache_clear()


@cache
def _catalogo():
    if _catalogo_escritorio:
        return _catalogo_escritorio
    with (DATOS / "marcas.json").open(encoding="utf-8") as archivo:
        return _preparar(json.load(archivo))


def _preparar(datos):
    marcas = tuple(
        _Marca(ficha["nombre"], ficha["categoria"],
               tuple(_nombre(alias) for alias in ficha.get("distintivos", ())),
               _alias_contextuales(ficha),
               frozenset(ficha.get("dominios", ())), frozenset(ficha.get("hosts", ())),
               frozenset(ficha.get("autenticacion", ())), frozenset(ficha.get("proveedores_autenticacion", ())),
               frozenset(ficha.get("parecidos_verificados", ())), ficha.get("similitud_alias_cortos", False))
        for ficha in datos["marcas"]
    )
    plataformas = tuple((ficha["sufijo"], ficha["proveedor"]) for ficha in datos["plataformas_autenticacion"])
    return marcas, plataformas


def _igual_visual(letra: str, referencia: str) -> bool:
    return letra == referencia or (letra == "1" and referencia in "il")


def _dentro_de_ediciones(nombre: str, alias: str, limite: int, *, iguales=eq, transposiciones=False) -> bool:
    if abs(len(nombre) - len(alias)) > limite:
        return False
    # Levenshtein por defecto. La regla complementaria admite transposiciones.
    anterior = list(range(len(alias) + 1))
    anteanterior = anterior
    for i, letra in enumerate(nombre, start=1):
        fila = [i]
        for j, referencia in enumerate(alias, start=1):
            coste = min(anterior[j] + 1, fila[j - 1] + 1, anterior[j - 1] + (not iguales(letra, referencia)))
            if (transposiciones and i > 1 and j > 1
                and iguales(letra, alias[j - 2]) and iguales(nombre[i - 2], referencia)):
                coste = min(coste, anteanterior[j - 2] + 1)
            fila.append(coste)
        if min(fila) > limite:
            return False
        anteanterior, anterior = anterior, fila
    return anterior[-1] <= limite


def _erratas_de_contexto():
    erratas = set()
    for palabra in CONTEXTO_DOMINIO:
        if len(palabra) < 5:
            continue
        for indice, letra in enumerate(palabra):
            inicio = palabra[:indice]
            resto = palabra[indice + 1:]
            if len(palabra) > 5:
                erratas.add(inicio + resto)
            erratas.add(inicio + letra + letra + resto)
            if resto:
                erratas.add(inicio + resto[0] + letra + resto[1:])
    return frozenset(erratas - CONTEXTO_DOMINIO)


ERRATAS_CONTEXTO = _erratas_de_contexto()
CONTEXTO_DOMINIO_CON_ERRATAS = CONTEXTO_DOMINIO | ERRATAS_CONTEXTO


def _nombres_sin_contexto(texto, indicadores):
    """Devuelve los tramos entre palabras de contexto y si cubren toda la etiqueta."""
    inicios = {0}
    finales = {len(texto)}
    for posicion in range(1, len(texto) + 1):
        if any(texto[inicio:posicion] in indicadores for inicio in inicios):
            inicios.add(posicion)
        final = len(texto) - posicion
        if any(texto[final:corte] in indicadores for corte in finales):
            finales.add(final)
    nombres = {texto[inicio:final] for inicio in inicios for final in finales
               if inicio < final and (inicio or final < len(texto))}
    return nombres, len(texto) in inicios


def _nombres_con_contexto(etiquetas, indicadores=CONTEXTO_DOMINIO, *, alias_completos=()):
    nombres = set()
    etiquetas_compactas = []
    for etiqueta in etiquetas:
        partes = etiqueta.split("-")
        compacto = "".join(partes)
        # Un alias completo conserva su clasificación en subdominios y plataformas compartidas.
        if compacto in alias_completos:
            etiquetas_compactas.append((compacto, False))
            continue
        contexto_separado = indicadores.intersection(partes)
        if contexto_separado:
            nombres.add("".join(parte for parte in partes if parte not in indicadores))
            for previa, proxima in zip(partes, partes[1:]):
                if previa in indicadores:
                    nombres.add(proxima)
                if proxima in indicadores:
                    nombres.add(previa)
        sin_contexto, contexto_compacto = _nombres_sin_contexto(compacto, indicadores)
        nombres.update(sin_contexto)
        etiquetas_compactas.append((compacto, bool(contexto_separado) or contexto_compacto))
    for (anterior, anterior_contextual), (siguiente, siguiente_contextual) in zip(
            etiquetas_compactas, etiquetas_compactas[1:]):
        if anterior_contextual:
            nombres.add(siguiente)
        if siguiente_contextual:
            nombres.add(anterior)
    nombres.discard("")
    return nombres


def _es_equivalente(nombre: _Nombre, alias: _Nombre) -> bool:
    return (nombre.texto == alias.texto or nombre.esqueleto == alias.esqueleto
            or (len(nombre.visual) == len(alias.visual)
                and all(map(_igual_visual, nombre.visual, alias.visual))))


def _es_similar(nombre: _Nombre, alias: _Nombre, *, con_contexto: bool, es_principal: bool,
                similitud_alias_cortos: bool) -> bool:
    longitud_minima = 4 if similitud_alias_cortos else 5
    if len(alias.texto) < longitud_minima:
        return False
    # La etiqueta completa y el contexto permiten conservar variantes con varios cambios.
    limite = 2 if (len(alias.texto) >= 8 and con_contexto) or (len(alias.texto) >= 10 and es_principal) else 1
    comparaciones = [(nombre.texto, alias.texto, eq)]
    if nombre.visual != nombre.texto or alias.visual != alias.texto or "1" in nombre.visual:
        comparaciones.append((nombre.visual, alias.visual, _igual_visual))
    return any(
        # Similitud de Levenshtein de al menos 0,85.
        _dentro_de_ediciones(n, a, 15 * max(len(n), len(a)) // 100, iguales=iguales)
        or _dentro_de_ediciones(n, a, limite, iguales=iguales, transposiciones=True)
        for n, a, iguales in comparaciones
    )


def _plataformas_del_host(host, plataformas):
    return [(sufijo, proveedor) for sufijo, proveedor in plataformas if host.endswith("." + sufijo)]


def _es_dominio_de_marca(marca, host, registrable, compartidas):
    return host in marca.hosts or (not compartidas and registrable in marca.dominios)


def _sufijo_ajeno(marca, sufijo):
    referencias = marca.dominios | marca.hosts | marca.autenticacion
    return bool(sufijo and referencias and all(separar_dominio(dominio).sufijo != sufijo for dominio in referencias))


def _nombres_delimitados(etiqueta):
    partes = etiqueta.split("-")
    if len(partes) < 2 or EDITORIAL.intersection(partes):
        return (), ()
    nombres = set()
    nombres_con_codigo = set()
    for inicio in range(len(partes)):
        for fin in range(inicio + 1, len(partes) + 1):
            adicionales = partes[:inicio] + partes[fin:]
            if not adicionales:
                continue
            nombre = "".join(partes[inicio:fin])
            if len(nombre) >= 4:
                nombres.add(nombre)
                if len(nombre) >= 5 and all(CODIGO_EN_DOMINIO.fullmatch(parte) for parte in adicionales):
                    nombres_con_codigo.add(nombre)
    formas = {texto: _nombre(texto) for texto in nombres}
    return tuple(formas.values()), tuple(formas[texto] for texto in nombres_con_codigo)


def _coincidencias_oficiales(marcas, host, registrable, compartidas):
    # Un host de acceso identifica el servicio con mayor precisión que su dominio matriz.
    for marca in marcas:
        if host in marca.autenticacion:
            yield CoincidenciaMarca(marca.nombre, "autenticacion")
    for marca in marcas:
        if host not in marca.autenticacion and _es_dominio_de_marca(marca, host, registrable, compartidas):
            yield CoincidenciaMarca(marca.nombre, "dominio")


@dataclass(frozen=True)
class _EtiquetaHost:
    nombre: _Nombre
    ubicacion: Literal["dominio registrable", "nombre del alojamiento", "subdominio",
                       "fragmento junto a una acción", "segmento del dominio registrable",
                       "nombre junto a un identificador numérico", "nombre repartido entre subdominios"]
    corroborada: bool


def _etiquetas_comparables(host, registrable, nombres, compartidas, contexto):
    """Solo incluye las etiquetas elegidas por el titular o cliente del alojamiento."""
    if not nombres:
        return ()
    alojamiento = bool(compartidas) or registrable != separar_dominio(host, incluir_privados=False).registrable
    raiz = nombres[-1]
    if EDITORIAL.intersection(raiz.split("-")):
        return ()
    digitos = sum(c.isdecimal() for c in raiz)
    raiz_numerada = digitos >= 4 and digitos * 2 >= len(raiz)
    etiquetas = []
    for indice, texto in enumerate(nombres):
        if EDITORIAL.intersection(texto.split("-")):
            continue
        if indice == len(nombres) - 1:
            ubicacion = "nombre del alojamiento" if alojamiento else "dominio registrable"
            corroborada = alojamiento
        else:
            ubicacion = "subdominio"
            corroborada = raiz_numerada
        etiquetas.append(_EtiquetaHost(_nombre(texto), ubicacion, corroborada))
        if indice == len(nombres) - 1:
            for numero in re.finditer(r"^[0-9]{4,}|[0-9]{4,}$", texto):
                if len(numero[0]) == 4 and 1900 <= int(numero[0]) <= 2099:
                    continue
                base = (texto[:numero.start()] + texto[numero.end():]).strip("-")
                if len(base) >= 4:
                    etiquetas.append(_EtiquetaHost(_nombre(base), "nombre junto a un identificador numérico", True))
    if raiz_numerada:
        for izquierda, derecha in zip(nombres[:-2], nombres[1:-1]):
            if min(len(izquierda), len(derecha)) >= 2:
                etiquetas.append(_EtiquetaHost(_nombre(izquierda + derecha), "nombre repartido entre subdominios", True))
    etiquetas.extend(_EtiquetaHost(_nombre(texto), "fragmento junto a una acción", True)
                     for texto in sorted(contexto) if len(texto) >= 4)
    if not compartidas:
        segmentos, con_codigo = _nombres_delimitados(raiz)
        codigos = set(con_codigo)
        etiquetas.extend(_EtiquetaHost(segmento, "segmento del dominio registrable", segmento in codigos)
                         for segmento in segmentos)
    return etiquetas


def _modificador_admisible(texto, minimo):
    texto = texto.replace("-", "")
    return len(texto) >= minimo and not any(texto.startswith(p) or texto.endswith(p) for p in EDITORIAL)


def _letras_intercambiadas(texto, alias):
    if len(texto) != len(alias):
        return False
    for i, (letra, referencia) in enumerate(zip(texto, alias)):
        if letra != referencia:
            return texto[i:i + 2] == alias[i:i + 2][::-1] and texto[i + 2:] == alias[i + 2:]
    return False


def _comparar_alias(etiqueta, alias, distintivo):
    """Compara el alias entero y su presencia dentro de una etiqueta con texto libre."""
    nombre = etiqueta.nombre
    longitud = len(alias.texto)
    subdominio = etiqueta.ubicacion == "subdominio"
    if subdominio and nombre.texto in {"admin", "api", "assets", "cdn", "correo", "email", "mail", "smtp", "static", "www"}:
        return None
    if subdominio and nombre.texto == alias.texto:
        return 0, "coincide con"
    if longitud < 4:
        return None
    if etiqueta.ubicacion == "nombre repartido entre subdominios":
        return (0, "coincide con") if _es_equivalente(nombre, alias) else None
    if etiqueta.ubicacion == "nombre junto a un identificador numérico":
        if _es_equivalente(nombre, alias):
            return 0, "coincide con"
        if (_letras_intercambiadas(nombre.texto, alias.texto) or
                (longitud >= 5 and _dentro_de_ediciones(nombre.visual, alias.visual, 1, iguales=_igual_visual, transposiciones=True))):
            return 1, "se parece a"
        return None
    if etiqueta.ubicacion == "segmento del dominio registrable":
        if (distintivo or etiqueta.corroborada) and _es_equivalente(nombre, alias):
            return 0, "coincide con"
        return None
    # Las marcas breves o ambiguas necesitan contexto independiente para aceptar una edición.
    # Una inserción conserva todas las letras del alias. Las sustituciones en alias
    # breves exigen una segunda señal, por su cercanía a muchas palabras ordinarias.
    insercion = len(nombre.texto) == longitud + 1
    admite_edicion = etiqueta.corroborada or (subdominio and (longitud >= 6 or insercion))
    if admite_edicion and nombre.texto != alias.texto and len(nombre.texto) >= 4:
        if _dentro_de_ediciones(nombre.visual, alias.visual, 1, iguales=_igual_visual, transposiciones=True):
            return 1, "se parece a"
    if etiqueta.ubicacion == "fragmento junto a una acción":
        return None
    if not etiqueta.corroborada and (not distintivo or longitud < 6):
        return None
    antes, encontrado, despues = nombre.texto.partition(alias.texto)
    if not encontrado:
        antes, encontrado, despues = nombre.visual.partition(alias.visual)
    minimo = 4 if etiqueta.corroborada or longitud >= 7 else 6
    if encontrado:
        if _modificador_admisible(antes + despues, minimo):
            return 0, "contiene"
        return None
    if etiqueta.corroborada and len(nombre.texto) >= longitud + minimo:
        for parte, resto in ((nombre.texto[:longitud], nombre.texto[longitud:]),
                             (nombre.texto[-longitud:], nombre.texto[:-longitud])):
            if _letras_intercambiadas(parte, alias.texto) and _modificador_admisible(resto, minimo):
                return 2, "incluye una variante ortográfica de"
    # Una sola edición en un alias largo, con un modificador libre a cualquiera de sus lados.
    if etiqueta.corroborada and longitud >= (6 if distintivo else 7):
        for largo in range(len(alias.visual) - 1, len(alias.visual) + 2):
            if len(nombre.visual) - largo < minimo:
                continue
            for candidato, resto in ((nombre.visual[:largo], nombre.visual[largo:]),
                                     (nombre.visual[-largo:], nombre.visual[:-largo])):
                if (_dentro_de_ediciones(candidato, alias.visual, 1, iguales=_igual_visual, transposiciones=True)
                        and _modificador_admisible(resto, minimo)):
                    return 2, "incluye una variante ortográfica de"
    return None


def _marcas_en_etiquetas(marcas, etiquetas, host, sufijo, compartidas, alias_completos):
    coincidencias = []
    for marca in marcas:
        if host in marca.parecidos_verificados:
            continue
        for distintivo, aliases in ((True, marca.distintivos), (False, marca.contextuales)):
            for alias in aliases:
                for etiqueta in etiquetas:
                    if etiqueta.nombre.texto in alias_completos and etiqueta.nombre.texto != alias.texto:
                        continue
                    coincidencia = _comparar_alias(etiqueta, alias, distintivo)
                    if coincidencia is None:
                        continue
                    orden, relacion = coincidencia
                    if compartidas and etiqueta.ubicacion == "subdominio" and relacion == "coincide con":
                        continue
                    requiere_sufijo_ajeno = ((relacion == "contiene" and not etiqueta.corroborada)
                                            or (etiqueta.ubicacion == "segmento del dominio registrable" and not distintivo))
                    if requiere_sufijo_ajeno and not _sufijo_ajeno(marca, sufijo):
                        continue
                    # Una instancia de acceso compartido puede usar el nombre del cliente.
                    if compartidas and orden == 1 and etiqueta.ubicacion != "fragmento junto a una acción":
                        continue
                    motivo = (f"El {etiqueta.ubicacion} «{etiqueta.nombre.texto}» {relacion} «{alias.texto}», "
                              f"un nombre de {marca.nombre}, fuera de sus dominios de referencia.")
                    if etiqueta.ubicacion == "subdominio" and relacion == "coincide con":
                        propietario = separar_dominio(host).registrable
                        motivo = (f"El subdominio usa el nombre de {marca.nombre}. El dominio registrable es "
                                  f"«{propietario}», fuera de las referencias de esa marca.")
                    coincidencias.append((orden, -len(alias.texto), marca, motivo))
    if not coincidencias:
        return []
    mejor = min(c[:2] for c in coincidencias)
    candidatas = {marca.nombre: (2 if orden == 0 else 4, marca, motivo) for orden, largo, marca, motivo in coincidencias
                  if (orden, largo) == mejor}
    return list(candidatas.values()) if len(candidatas) == 1 else []


def _evaluar(host: str, registrable: str | None, etiquetas: tuple[str, ...], *,
             sufijo: str = "", ruta_php: bool = False) -> ResultadoMarca:
    marcas, plataformas = _catalogo()
    compartidas = _plataformas_del_host(host, plataformas)
    oficiales = tuple(_coincidencias_oficiales(marcas, host, registrable, compartidas))
    if oficiales:
        marca = oficiales[0].nombre
        return ResultadoMarca(
            "ausente", 0, marca, f"El destino coincide con una referencia oficial de {marca}.", oficiales
        )

    if compartidas:
        # El contexto de una instancia compartida se busca antes del sufijo del proveedor.
        corte = max(sufijo.count(".") + 1 for sufijo, _ in compartidas)
    else:
        corte = registrable.count(".") if registrable else len(etiquetas)
    nombres = etiquetas[:-corte] if corte else ()
    alias_completos = {alias.texto for marca in marcas for alias in marca.distintivos + marca.contextuales}
    contexto = _nombres_con_contexto(nombres, alias_completos=alias_completos)
    contexto_con_erratas = _nombres_con_contexto(nombres, CONTEXTO_DOMINIO_CON_ERRATAS, alias_completos=alias_completos)
    guias = _nombres_con_contexto(nombres, {"guia", "guias"})
    contexto_edicion = set(contexto)
    distintivos = set(contexto)
    candidatos_edicion = set(contexto)
    principal = ""
    subdominios = ()
    if nombres and not compartidas:
        principal = nombres[-1].replace("-", "")
        partes = nombres[-1].split("-")
        sin_region = "".join(p for p in partes if p not in REGIONES)
        if sin_region and sin_region != principal:
            contexto_edicion.add(sin_region)
            candidatos_edicion.add(sin_region)
        distintivos.add(principal)
        candidatos_edicion.add(principal)
        subdominios = tuple(_nombre(etiqueta) for etiqueta in nombres[:-1])
    candidatos_edicion.discard("")

    coincidencias = tuple(CoincidenciaMarca(proveedor, "infraestructura")
                          for proveedor in dict.fromkeys(proveedor for _, proveedor in compartidas))
    formas = {texto: _nombre(texto) for texto in distintivos | guias | candidatos_edicion | contexto_con_erratas}
    host_delimitado = "." + host
    hallazgos = []
    for marca in marcas:
        sector = guias if marca.categoria == "envios" else frozenset()
        if any(f".{dominio}." in host_delimitado for dominio in marca.dominios | marca.hosts | marca.autenticacion):
            explicacion = f"El host incluye una dirección de {marca.nombre} dentro de otro dominio."
            hallazgos.append((0, marca, explicacion))
        elif (any(_es_equivalente(formas[n], alias) for n in distintivos | sector for alias in marca.distintivos)
              or any(_es_equivalente(formas[n], alias) for n in contexto | sector for alias in marca.contextuales)
              or any(n.texto != alias.texto and _es_equivalente(n, alias)
                     for n in subdominios for alias in marca.distintivos)):
            explicacion = f"La dirección usa un nombre de {marca.nombre} fuera de sus dominios de referencia."
            hallazgos.append((1, marca, explicacion))
        elif any(_es_equivalente(formas[n], alias) for n in contexto_con_erratas
                 for alias in marca.distintivos + marca.contextuales):
            explicacion = (f"La dirección usa un nombre de {marca.nombre} fuera de sus dominios de referencia, "
                           "junto a una palabra de soporte, acceso u otra acción que parece estar mal escrita.")
            hallazgos.append((2, marca, explicacion))
        elif host not in marca.parecidos_verificados and (any(_es_similar(formas[n], alias, con_contexto=n in contexto_edicion or n in sector,
                              es_principal=n == principal, similitud_alias_cortos=marca.similitud_alias_cortos)
                  for n in candidatos_edicion | sector for alias in marca.distintivos)
              or any(n.texto != alias.texto and _dentro_de_ediciones(n.texto, alias.texto,
                     15 * max(len(n.texto), len(alias.texto)) // 100)
                     for n in subdominios for alias in marca.distintivos)):
            explicacion = f"El host se parece a un nombre de {marca.nombre} y está fuera de sus dominios de referencia."
            hallazgos.append((3, marca, explicacion))

    if not any(prioridad < 3 for prioridad, _, _ in hallazgos):
        etiquetas_comparables = _etiquetas_comparables(host, registrable, nombres, compartidas, contexto)
        hallazgos.extend(_marcas_en_etiquetas(marcas, etiquetas_comparables, host, sufijo, compartidas, alias_completos))
    if hallazgos:
        hallazgos.sort(key=lambda hallazgo: hallazgo[0])
        prioridad, marca, explicacion = hallazgos[0]
        refuerzo_url = None
        if ruta_php and not compartidas and _sufijo_ajeno(marca, sufijo):
            refuerzo_url = (f"El enlace usa .{sufijo}, un sufijo ajeno a las referencias de {marca.nombre}, "
                            "y la ruta contiene una extensión .php.")
        return ResultadoMarca("observado", PUNTOS_SUPLANTACION, marca.nombre, explicacion, coincidencias,
                              tuple(senal for _, _, senal in hallazgos), solo_similitud=prioridad >= 2,
                              refuerzo_url=refuerzo_url)
    explicacion = ("El proveedor aloja accesos de varias organizaciones. La identidad del cliente sigue sin verificar."
                   if compartidas else "No se observó suplantación de las marcas del catálogo.")
    return ResultadoMarca("ausente", 0, None, explicacion, coincidencias)


def analizar_marca(url: str | ResultadoURL) -> ResultadoMarca:
    """Evalúa indicios de suplantación y devuelve el hallazgo con su puntuación sugerida."""
    resultado = analizar_url(url) if isinstance(url, str) else url
    if resultado.es_ip_literal:
        return ResultadoMarca("ausente", 0, None, "El destino es una IP literal y carece de nombre de dominio.")
    return _evaluar(resultado.dominio, resultado.dominio_registrable, resultado.etiquetas_unicode,
                    sufijo=resultado.sufijo, ruta_php=resultado.ruta_php)


def evaluar_marcas(host: str, registrable: str | None, etiquetas: tuple[str, ...]):
    sufijo = registrable.partition(".")[2] if registrable else ""
    resultado = _evaluar(host, registrable, etiquetas, sufijo=sufijo)
    return resultado.coincidencias, resultado.senales


def _nombres_en_texto(texto, contexto=None):
    ascii_ = normalize("NFKD", texto.casefold()).encode("ascii", "ignore").decode("ascii")
    palabras = re.findall(r"[a-z0-9]+", ascii_)
    nombres = set()
    for inicio in range(len(palabras)):
        if contexto and contexto.isdisjoint(palabras[max(0, inicio - 5):inicio + 7]):
            continue
        nombre = ""
        for palabra in palabras[inicio:inicio + 6]:
            nombre += palabra
            nombres.add(nombre)
    return nombres


def senales_identidad_oficial(host, registrable, titulo, *, https_estandar=False):
    """Contrasta el título que presenta el sitio como oficial con la identidad documentada."""
    texto = normalize("NFKC", titulo or "").casefold().strip()
    segmentos = re.split(r"\s+[\-–—|]\s*|\s*[:：|]\s*", texto, maxsplit=2)
    nombres = set()
    for frase in (" ".join(segmentos[:cantidad]) for cantidad in range(1, len(segmentos) + 1)):
        for patron in TITULO_OFICIAL:
            coincidencia = patron.fullmatch(frase)
            if coincidencia:
                nombre = normalize("NFKD", coincidencia[1])
                nombres.add("".join(letra for letra in nombre if letra.isalnum()))
    if not nombres:
        return
    marcas, plataformas = _catalogo()
    compartidas = _plataformas_del_host(host, plataformas)
    for marca in marcas:
        if (host in marca.autenticacion or _es_dominio_de_marca(marca, host, registrable, compartidas)
                or (https_estandar and host in marca.proveedores)):
            continue
        if any(alias.texto in nombres for alias in marca.distintivos + marca.contextuales):
            yield f"El título presenta el sitio como oficial de {marca.nombre} desde un dominio ajeno a sus referencias."


def cliente_de_proveedor(host_origen, registrable_origen, host_destino):
    """Identifica una relación documentada entre el sitio de origen y un host exacto de acceso."""
    marcas, plataformas = _catalogo()
    compartidas = _plataformas_del_host(host_origen, plataformas)
    for marca in marcas:
        if host_destino in marca.proveedores and (host_origen in marca.autenticacion
                or _es_dominio_de_marca(marca, host_origen, registrable_origen, compartidas)):
            return marca.nombre
    return None


def misma_entidad(host_origen, registrable_origen, host_destino, registrable_destino):
    marcas, plataformas = _catalogo()
    origen = {c.nombre for c in _coincidencias_oficiales(
        marcas, host_origen, registrable_origen, _plataformas_del_host(host_origen, plataformas))}
    return bool(origen) and any(c.nombre in origen for c in _coincidencias_oficiales(
        marcas, host_destino, registrable_destino, _plataformas_del_host(host_destino, plataformas)))


def es_opcion_de_proveedor(texto, href):
    """Reconoce la etiqueta de un enlace de acceso que lleva al proveedor mencionado."""
    opcion = re.fullmatch(r"(?:continuar con|iniciar? sesión con|acceder con|continue with|sign in with) (.+)",
                          " ".join(texto.casefold().split()))
    if not opcion or not href.lower().startswith("https://"):
        return False
    try:
        destino = analizar_url(href)
    except ValueError:
        return False
    if destino.senales or not destino.url_captura:
        return False
    if urlsplit(destino.url_captura).port not in (None, 443):
        return False
    nombre = opcion[1]
    marcas, _ = _catalogo()
    return any(destino.dominio in marca.autenticacion and nombre == marca.nombre.casefold() for marca in marcas)


def senales_marcas_en_pagina(host, registrable, titulo, texto, *, https_estandar=False):
    """Contrasta el nombre mostrado con el dominio de una página que solicita datos."""
    titulo = titulo or ""
    titulo_ascii = normalize("NFKD", titulo.casefold()).encode("ascii", "ignore").decode("ascii")
    titulo_completo = "".join(re.findall(r"[a-z0-9]+", titulo_ascii))
    con_contexto = _nombres_en_texto(titulo, CONTEXTO | SOLICITUD | {"sign", "password", "account"})
    distintivos = {titulo_completo} | con_contexto | _nombres_en_texto(texto, SOLICITUD)
    marcas, plataformas = _catalogo()
    compartidas = _plataformas_del_host(host, plataformas)
    proveedor = next((marca.nombre for marca in marcas if host in marca.autenticacion), None)
    if not proveedor and compartidas:
        proveedor = compartidas[0][1]
    for marca in marcas:
        if (host in marca.autenticacion or _es_dominio_de_marca(marca, host, registrable, compartidas)
                or (https_estandar and host in marca.proveedores)):
            continue
        if (any(alias.texto in distintivos for alias in marca.distintivos)
            or any(alias.texto in con_contexto for alias in marca.contextuales)):
            if proveedor:
                yield (f"La página solicita datos y menciona a {marca.nombre} en un acceso de {proveedor}. "
                       "El catálogo no confirma esa relación para este origen.")
            else:
                yield f"El HTML menciona a {marca.nombre} y solicita datos desde un dominio ajeno a su catálogo."


def lineas_catalogo(coincidencias: tuple[CoincidenciaMarca, ...]):
    etiquetas = {
        "dominio": "Dominio en el catálogo",
        "autenticacion": "Host de autenticación en el catálogo",
        "infraestructura": "Plataforma de acceso compartida (organización cliente sin verificar)",
    }
    return tuple(f"{etiquetas[c.tipo]} · {c.nombre}" for c in coincidencias)


def marcas_mencionadas(texto):
    """Alias distintivos completos del mensaje, excluyendo los nombres ambiguos."""
    nombres = _nombres_en_texto(texto[:50000])
    marcas, _ = _catalogo()
    return [m.nombre for m in marcas if any(a.texto in nombres for a in m.distintivos)][:12]
