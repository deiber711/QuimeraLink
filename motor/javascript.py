"""Observación pasiva del documento principal durante su carga inicial."""
import asyncio
from concurrent.futures import CancelledError
from http.client import HTTPException
import ssl
from time import monotonic
from urllib.parse import urlsplit

from playwright.async_api import Error as ErrorNavegador, TimeoutError as TiempoNavegador, async_playwright

from motor.captura import opciones_chromium
from motor.red import solicitar_publico


MAX_RECURSOS = 24
MAX_BYTES = 2 * 1024 * 1024
ESPERA_SEGUNDOS = 1.5
PLAZO_SEGUNDOS = 16
RESTRICCIONES = ("sandbox allow-scripts allow-same-origin; frame-src 'none'; "
                 "form-action 'none'; object-src 'none'; worker-src 'none'")
# Cada raíz conserva su propio espacio de identificadores de formulario y etiquetas.
MUESTRA_DOM = r"""(() => {
  // Resuelve etiquetas accesibles en una copia para no modificar el documento observado.
  function leer(raiz) {
    const selector = '[aria-labelledby]';
    const elementos = raiz.querySelectorAll(selector);
    if (!elementos.length) return raiz === document ? raiz.documentElement.outerHTML : raiz.innerHTML;
    const inerte = document.implementation.createHTMLDocument("");
    const copia = inerte.createElement("div");
    for (const nodo of (raiz === document ? [raiz.documentElement] : raiz.childNodes))
      copia.appendChild(inerte.importNode(nodo, true));
    const destinos = copia.querySelectorAll(selector);
    for (let i = 0; i < Math.min(elementos.length, 256); i++) {
      const ids = elementos[i].getAttribute('aria-labelledby').split(/\s+/).slice(0, 4);
      const texto = ids.map(id => (raiz.getElementById(id)?.textContent || "").slice(0, 128)).join(" ");
      if (texto.trim() && destinos[i]) destinos[i].setAttribute("aria-label", texto);
    }
    return copia.innerHTML;
  }
  const principal = leer(document);
  const raices = [document], componentes = [];
  let total = principal.length, nodos = 0;
  for (const raiz of raices) {
    const recorrido = document.createTreeWalker(raiz, NodeFilter.SHOW_ELEMENT);
    let nodo;
    while ((nodo = recorrido.nextNode())) {
      if (++nodos > 50000) return null;
      const sombra = nodo.shadowRoot;
      if (!sombra) continue;
      const html = leer(sombra);
      total += html.length;
      if (total > MAXIMO || componentes.length >= 64) return null;
      componentes.push(html);
      raices.push(sombra);
    }
  }
  return total <= MAXIMO ? [location.href, principal, componentes] : null;
})()""".replace("MAXIMO", str(MAX_BYTES))

PARCIAL = "Algunos scripts, recursos o solicitudes de la página quedaron bloqueados o incompletos."


def _descargar(url, tls, limite, al_conectar):
    with solicitar_publico(url, tls, limite, aceptar="*/*", al_conectar=al_conectar) as respuesta:
        if not 200 <= respuesta.status < 300 or respuesta.getheader("Content-Encoding", "identity").lower() != "identity":
            raise ValueError("Recurso no disponible.")
        cuerpo = respuesta.read(MAX_BYTES + 1)
        if len(cuerpo) > MAX_BYTES or respuesta.length:
            raise ValueError("Recurso incompleto.")
        cabeceras = {k: v for k, v in respuesta.getheaders() if k.lower() in (
            "content-type", "access-control-allow-origin", "x-content-type-options", "cross-origin-resource-policy")}
        return dict(status=respuesta.status, headers=cabeceras, body=cuerpo)


async def _observar(p, url, cuerpo, cabeceras, al_conectar, espera):
    tls = ssl.create_default_context()
    limite = monotonic() + PLAZO_SEGUNDOS
    parciales = set()
    recursos = 0
    principal_entregado = False
    turnos = asyncio.Semaphore(3)
    origen = urlsplit(url)
    async with await p.chromium.launch(chromium_sandbox=True, **opciones_chromium(),
            args=["--force-webrtc-ip-handling-policy=disable_non_proxied_udp"]) as navegador:
        contexto = await navegador.new_context(offline=True, accept_downloads=False, service_workers="block")
        pagina = await contexto.new_page()

        async def recurso(route):
            nonlocal principal_entregado, recursos
            solicitud = route.request
            if not principal_entregado and solicitud.is_navigation_request() and solicitud.frame == pagina.main_frame:
                principal_entregado = True
                await route.fulfill(status=200, headers=cabeceras, body=cuerpo)
                return
            tipo = solicitud.resource_type
            try:
                partes = urlsplit(solicitud.url)
                datos_locales = tipo in ("xhr", "fetch") and (partes.scheme, partes.netloc) == (origen.scheme, origen.netloc)
                if ((tipo not in ("script", "stylesheet") and not datos_locales)
                        or solicitud.method != "GET" or recursos >= MAX_RECURSOS
                        or partes.scheme not in ("http", "https") or partes.username is not None
                        or partes.port not in (None, 80, 443) or solicitud.frame != pagina.main_frame):
                    raise ValueError("Solicitud fuera del alcance del renderizado.")
                recursos += 1
                async with turnos:
                    datos = await asyncio.to_thread(_descargar, solicitud.url, tls, min(limite, monotonic() + 4), al_conectar)
            except (ValueError, OSError, HTTPException, ErrorNavegador, CancelledError):
                if tipo in ("script", "stylesheet", "xhr", "fetch", "document"):
                    parciales.add(PARCIAL)
                await route.abort()
                return
            await route.fulfill(**datos)

        await contexto.route("**/*", recurso)
        await contexto.route_web_socket("**/*", lambda ws: ws.close())
        pagina.on("pageerror", lambda _: parciales.add(PARCIAL))
        try:
            await pagina.goto(url, wait_until="load", timeout=7000)
        except TiempoNavegador:
            parciales.add("La página seguía cargando al tomar la muestra.")
        await asyncio.sleep(espera)
        # El mundo aislado permite leer el DOM con las funciones nativas del navegador.
        sesion = await contexto.new_cdp_session(pagina)
        arbol = await sesion.send("Page.getFrameTree")
        marco = arbol["frameTree"]["frame"]
        mundo = await sesion.send("Page.createIsolatedWorld", {"frameId": marco["id"], "worldName": "inspeccion"})
        muestra = await sesion.send("Runtime.evaluate", {
            "contextId": mundo["executionContextId"], "returnByValue": True,
            "expression": MUESTRA_DOM})
        valor = muestra["result"].get("value")
        if not valor or sum(len(t.encode("utf-8")) for t in [valor[1], *valor[2]]) > MAX_BYTES:
            return None, None, "El documento renderizado excedió el límite o quedó inaccesible."
        return (valor[1], valor[2]) if valor[2] else valor[1], valor[0], " ".join(sorted(parciales)) or None


def renderizar(url, cuerpo, cabeceras, al_conectar, *, espera=ESPERA_SEGUNDOS):
    async def ejecutar():
        async with async_playwright() as p:
            return await asyncio.wait_for(_observar(p, url, cuerpo, cabeceras, al_conectar, espera), PLAZO_SEGUNDOS)
    try:
        return asyncio.run(ejecutar())
    except (TimeoutError, asyncio.TimeoutError):
        return None, None, "Se agotó el tiempo de observación de JavaScript."
    except (ErrorNavegador, OSError, ValueError):
        return None, None, "Chromium no pudo completar la observación de JavaScript."
