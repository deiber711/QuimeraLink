# Guía técnica de QuimeraLink

[Volver al README](../README.md)

## Escritorio v2.0

Consulta [la guía de mensajes, QR, lotes, fuentes y calibración](version-2.md).

En el primer inicio se elige Local. La aplicación recuerda el modo y las preferencias mediante QSettings. No descarga listas al iniciar. La revisión de escritorio añade `modo` y `fecha` (UTC) al JSON. El motor mantiene las reglas v16.

- `analizar_completo(enlace, modo="Local")` compara la dirección, las marcas y las copias locales sin resolver nombres, actualizar fuentes ni visitar el destino. Tanto `inspeccion` como `dns_rdap` quedan en `None`.
- `modo="Estándar"` sigue el recorrido y examina el HTML sin ejecutar JavaScript. `modo="Profundo"` conserva el comportamiento anterior de la API y es el único modo de escritorio que permite la captura opcional.
- En modos web, `renovar=False`, `dns_publico=False` y `rdap=False` permiten omitir operaciones independientes. La resolución del sistema sigue siendo necesaria para establecer conexiones. Cuando se solicitan DNS público y RDAP, un hilo auxiliar ejecuta la consulta DNS mientras el hilo de análisis consulta RDAP para el destino final. El progreso cuenta fases, sin estimar cuánto durará cada una.
- El historial voluntario guarda resúmenes en QSettings del usuario, sin cifrado propio. La limpieza por antigüedad se realiza al iniciar, leer o escribir el historial y al modificar la retención. Incluye favoritos. Desactivar el registro conserva los resúmenes existentes hasta su vencimiento. Usa **Borrar todo** para eliminarlos antes. La comparación usa la revisión anterior del mismo dominio y modo. Se pueden comparar páginas diferentes.
- El PDF se genera en memoria con Qt a partir del dictamen. Omite las URL completas y el título proporcionado por el sitio. La pestaña **Evidencias** permite revelar las URL visitadas solo en pantalla. El mapa conserva únicamente orígenes y destinos anunciados.

## Inspección y captura

La inspección muestra los orígenes y estados HTTP del recorrido, el origen final, su dominio registrable, el título y los destinos declarados por los formularios del HTML. Sigue hasta cinco redirecciones y valida cada salto antes de conectarse. Señala los cambios de dominio registrable y los saltos de HTTPS a HTTP, así como los formularios sensibles que apuntan a otro origen o a una dirección HTTP. Si el recorrido se interrumpe, identifica el último origen que respondió y el destino anunciado cuando está disponible.

La revisión completa del escritorio y `--inspeccionar` comparan el HTML recibido con el documento principal renderizado si encuentran scripts o manejadores de eventos. Chromium recibe la misma respuesta HTML, la URL final y la política CSP del sitio. Usa un contexto temporal y peticiones GET sin cookies para scripts, estilos y datos del mismo origen (XHR o Fetch). Los scripts y estilos pueden provenir de otros orígenes públicos. La inspección permite hasta 24 recursos de 2 MiB, con tres descargas simultáneas. Bloquea el envío de formularios, navegaciones posteriores, descargas de archivos y WebSockets.

El navegador espera hasta siete segundos por la carga y observa 1,5 segundos más antes de tomar la muestra. La comparación incluye los campos, las etiquetas sensibles y los destinos declarados. Cuenta formularios repetidos y presenta juntos los nuevos o modificados. Las reglas se aplican a cada muestra y cada regla aporta puntos una sola vez. Los cambios transitorios entre muestras, los pasos que exigen interacción, los marcos y los árboles de sombra cerrados quedan fuera de esta observación. Un renderizado incompleto conserva la evidencia estática y su limitación aparece en el informe.

Para identificar campos sensibles, el inspector lee el tipo de control, las indicaciones de autocompletado, los nombres y las etiquetas. Reconoce, entre otros, números de tarjeta, códigos de seguridad e identificadores de cuenta bancaria. Comprueba el origen declarado por el formulario y las alternativas de sus botones, incluidos los controles asociados mediante `form`. Los formularios y destinos creados por JavaScript quedan fuera del análisis estático.

También reconoce códigos de un solo uso por `autocomplete="one-time-code"` y por nombres o etiquetas como «OTP», «clave dinámica» y «código de verificación». El informe cuenta los formularios que los piden y contrasta la marca de la página con el dominio que muestra el formulario. Se aplican las reglas de envío sensible al receptor principal y a los destinos alternativos de los botones. Un código solicitado en un formulario HTTPS del mismo origen, sin otros indicios, aporta cero puntos.

Cuando el HTML anuncia una navegación mediante `<meta http-equiv="refresh">`, el inspector resuelve el destino HTTP o HTTPS con la base declarada hasta ese punto y comprueba su marca y reputación localmente. El informe identifica el origen anunciado y los cambios de dominio o de HTTPS a HTTP. El escritorio en modos web y la consola con `--inspeccionar` siguen el destino dentro del límite conjunto de cinco saltos. La API con `seguir_meta=False` termina allí la visita. La evidencia del HTML intermedio se conserva por página. JavaScript se observa solo en el documento final y los scripts intermedios sin observar se indican como limitación. Una recarga temporizada sin destino explícito se trata como recarga de la propia página. [Estándar HTML, estado refresh](https://html.spec.whatwg.org/multipage/semantics.html#attr-meta-http-equiv-refresh)

La inspección distingue una página que el servidor no encuentra (HTTP 404 o 410) de un fallo de conexión o una respuesta que impide el acceso. El aviso de disponibilidad aparece en el dictamen y en la exportación JSON. Su resultado no suma puntos de phishing.

El informe de red enumera los dominios con los que se estableció una conexión TCP, en orden de primer contacto. Cada redirección muestra el origen anunciado, incluso si el siguiente salto quedó bloqueado. Si la validación del certificado falla, la inspección se detiene y muestra el origen afectado y el motivo disponible. HTTPS cifra la conexión. La legitimidad del sitio requiere evidencia adicional.

El sitio puede ver tu IP y recibir los identificadores presentes en el enlace. La inspección mantiene los resultados en memoria. El detalle del escritorio oculta rutas y parámetros salvo que se active su visualización. La salida de texto de la consola puede mostrar direcciones completas, incluidos parámetros privados. La exportación JSON omite rutas, consultas y fragmentos. El sitio proporciona el título mostrado.

La inspección también contrasta las marcas mencionadas en el título o en texto cercano a una solicitud con el dominio de la página. La señal requiere evidencia de un campo para datos personales o credenciales en la misma muestra que contiene la mención de marca.

La captura opcional vuelve a visitar la dirección desde tu conexión. El sitio puede ver tu IP y recibir identificadores incluidos en el enlace. La vista previa muestra una imagen en memoria. Usa un perfil temporal de Chromium con su sandbox, JavaScript habilitado para dibujar la página y descargas deshabilitadas. Solo solicita recursos HTTP o HTTPS públicos, incluidos estilos, fuentes e imágenes de otros dominios, sin seguir redirecciones HTTP ni pulsar botones. Algunas páginas se verán incompletas o no cargarán. Cierra la ventana para descartar la imagen.

## Alcance de las reglas

- `tldextract` separa el dominio registrable, la etiqueta principal, el subdominio y el sufijo. Usa la Public Suffix List incluida y una caché local en memoria. La lista incluye sufijos como `com.co` y `co.uk`, comodines, excepciones y plataformas como `github.io`. Cuando no hay una regla aplicable se usa la regla por defecto de la lista. [tldextract](https://pypi.org/project/tldextract/) · [Public Suffix List](https://publicsuffix.org/list/)
- Para nombres internacionales, el destino se muestra en Punycode y también se ofrece el nombre en Unicode. Las señales cubren caracteres visualmente confundibles y mezclas de escritura latina, griega y cirílica dentro de una etiqueta. [Unicode UTS #39](https://www.unicode.org/reports/tr39/)
- El catálogo local compara palabras distintivas de la etiqueta registrable y del subdominio, dominios oficiales incrustados y nombres acompañados de señales de contexto como `pagos`, `acceso` o `rastreo`. Las palabras ambiguas necesitan ese contexto y una mención en la ruta o en los parámetros no atribuye el destino a una marca.
- También se señalan HTTP sin cifrar, IP literales IPv4 e IPv6, credenciales antes de `@`, caracteres codificados con `%` en el nombre de host y otros dominios aparentes al comienzo de la ruta o dentro de un subdominio. Se rechazan los formatos IPv4 ambiguos. La longitud por sí sola no genera señales.
- Los acortadores conocidos incluyen `bit.ly`, `t.co`, `tinyurl.com` y los enlaces cortos de Google `share.google` y `search.app`. La ruta `/share.google` en `google.com` y `www.google.com` también activa el aviso de destino oculto. [Bitly](https://support.bitly.com/hc/en-us/articles/230897368-How-does-a-shortened-link-work) · [X](https://help.x.com/en/using-x/url-shortener) · [TinyURL](https://tinyurl.com/) · [Google](https://support.google.com/websearch/answer/7013866?hl=es)

Las observaciones del análisis local y de la inspección también pueden aparecer en sitios legítimos.

## Catálogo local de marcas

El archivo [datos_dominios/marcas.json](../datos_dominios/marcas.json) registra marcas y entidades de finanzas, trámites, envíos, telecomunicaciones, cuentas globales y autenticación. Cada dominio o host incluye su fuente y el catálogo lleva una fecha de revisión. Para priorizar la cobertura colombiana se consultaron alertas de suplantación y registros sectoriales. Para la cobertura internacional se usaron informes de actividad y avisos de los proveedores. [Alertas del CSIRT de la Policía](https://cc-csirt.policia.gov.co/alertas-tips.aspx) · [Entidades vigiladas por la Superfinanciera](https://www.superfinanciera.gov.co/publicaciones/61694/industrias-supervisadasentidades-vigiladas-por-la-superintendencia-financiera-de-colombialista-general-de-entidades-vigiladas-por-la-superintendencia-financiera-de-colombia-61694/) · [Operadores postales del MinTIC](https://www.mintic.gov.co/portal/inicio/Micrositios/Informacion-general/Empresas-postales-habilitadas/) · [Informe de Check Point Research](https://blog.checkpoint.com/research/which-brands-are-impersonated-most-inside-the-q2-2026-brand-phishing-report/amp/) · [Actividad agregada de OpenPhish](https://openphish.com/phishing_activity.html)

- `dominios` reúne dominios registrables verificados. `hosts` y `autenticacion` se limitan a la coincidencia exacta del nombre de host. Así se puede documentar un portal delegado, como la autenticación de GOV.CO en `autenticaciondigital.and.gov.co`. [Ministerio TIC](https://mintic.gov.co/micrositios/rendicion-cuentas/2021/787/w3-propertyvalue-377132.html)
- `plataformas_autenticacion` identifica infraestructura compartida, como Okta, Auth0 o Microsoft Entra. En esos sufijos el informe identifica al proveedor. Atribuir un host concreto a otra organización requiere una relación exacta documentada en el catálogo. Las demás señales de la URL siguen activas. [Okta](https://developer.okta.com/docs/guides/find-your-domain/) · [Auth0](https://support.auth0.com/center/s/article/Change-the-Tenant-Domain-Name) · [Microsoft Entra](https://learn.microsoft.com/en-us/azure/active-directory-b2c/b2clogin)
- `proveedores_autenticacion` documenta qué hosts de acceso externos admite cada entidad. Durante la inspección de un recorrido HTTPS, el informe identifica el salto desde la entidad al proveedor registrado. Un enlace aislado al proveedor identifica únicamente a ese proveedor. La aplicación que solicita acceso y los permisos solicitados siguen requiriendo verificación. [Acceso a Social Security](https://www.ssa.gov/myaccount/creating-an-account.html) · [Opciones de acceso de OpenAI](https://help.openai.com/en/articles/4936824-changing-your-account-sign-in-method)
- Una mención como `noticias-bancolombia.example` recibe cero puntos. La combinación de una marca y una acción como `nequi-premios.example`, una imitación visual o un dominio oficial incrustado dentro de otro puede recibir 35. En la inspección, una relación de acceso documentada conserva las advertencias sobre el envío de contraseñas a otro origen.
- `distintivos` contiene alias que admiten comparación visual y similitud de Levenshtein a partir de 0,85. También se comprueban cambios individuales y transposiciones. La regla complementaria admite dos cambios en etiquetas principales largas o nombres distintivos con contexto. `contextuales` contiene siglas y palabras comunes que se evalúan con señales adicionales. Las pruebas verifican las referencias y el alcance de cada entrada sin hacer consultas de red.
- Desde la versión 6, una palabra de contexto de al menos cinco letras puede conservar la señal de marca si tiene una letra duplicada, omitida o transpuesta. Se exige que el resto coincida con un alias del catálogo o su equivalente visual. Si la acción solo coincide mediante esta regla, la señal necesita corroboración en el contenido para sumar puntos por solicitud de credenciales.
- Desde la versión 7, un enlace con indicios de suplantación en el host suma 5 puntos adicionales cuando el sufijo no aparece en las referencias de esa marca y uno de los segmentos de la ruta termina en `.php`. Las dos señales deben pertenecer al mismo enlace. El ajuste se aplica una sola vez por recorrido y excluye las plataformas de acceso compartidas del catálogo. Por ejemplo, `apple-supportt.click/isignesp.php/` alcanza 40 puntos sin consultar la página.
- Desde la versión 8, el motor busca los alias distintivos dentro de segmentos delimitados por guiones en el dominio registrable. Los alias contextuales de cinco letras o más también pueden generar el aviso si el resto del nombre consiste en códigos cortos y el sufijo es ajeno a las referencias de la marca. Se excluyen las menciones editoriales en esta regla. El título del HTML puede activar la señal de marca y añadir 15 puntos si se presenta expresamente como sitio oficial de una marca desde un dominio ajeno a sus referencias. Se reconocen expresiones en español, inglés y chino, tanto en el HTML inicial como en el renderizado. La comprobación del título funciona aunque la página carezca de formularios.
- Desde la versión 9, el análisis de dominio reconoce secuencias de términos de acceso y recuperación aunque estén pegadas entre sí y al alias. Puede quitar términos completos de ambos lados y comparar el tramo restante con el catálogo. Por ejemplo, `applerecoverylogin.click` genera un aviso de Apple a partir de la secuencia `recovery` + `login`.
- Desde la versión 10, el análisis también compara los alias con texto libre en las etiquetas elegidas por el titular o el cliente de un alojamiento. Identifica los límites del alojamiento con la PSL local y el catálogo de plataformas. Evalúa la longitud y el tipo de alias, el texto que lo rodea y las ediciones ortográficas. En subdominios admite una inserción en alias de cuatro letras, y exige contexto adicional para otras ediciones de alias cortos. Las coincidencias de esta comparación aportan 35 puntos y necesitan corroboración para atribuir una solicitud de credenciales. Cuando dos marcas empatan en el mejor parecido, se omite esa atribución. Una ficha sin alias explícitos usa su nombre normalizado como alias contextual.

Desde la versión 11, el motor también compara el alias que queda al retirar un bloque inicial o final de cuatro o más dígitos. Excluye los años entre 1900 y 2099 de esa regla. Reconoce transposiciones adyacentes con contexto y contrasta la unión de dos subdominios consecutivos cuando cada parte tiene al menos dos caracteres y el nombre registrable contiene una proporción alta de dígitos.

En una prueba local reservada el 30 de noviembre de 2026 se usaron Xbox, Meta, Stripe, PayPal, Tesla y Nequi. Por cada alias se generaron cuatro variantes: transposición con prefijo numérico, transposición con texto libre en un alojamiento, división del alias entre subdominios bajo un dominio numerado y sustitución de la primera y la última letra bajo un dominio ordinario. El motor atribuyó correctamente las primeras tres familias (18 de 24 imitaciones) y dejó sin atribuir las seis de la cuarta. Los seis controles recibieron cero puntos de marca. Son resultados sobre nombres sintéticos.

## Reputación

- **PhishTank.** Compara la URL exacta con el CSV de URLs verificadas y activas, que la fuente publica cada hora. La comparación normaliza el host a ASCII, el puerto predeterminado y la ruta raíz. Conserva el esquema, la ruta, los parámetros y el fragmento. Los modos web intentan renovar las copias pendientes si se permite la actualización automática. Los intentos automáticos de cada fuente están separados por al menos 15 minutos dentro de la sesión. [Documentación de PhishTank](https://phishtank.org/developer_info.php) · [Términos de PhishTank](https://phishtank.org/terms.php)
- **CERT Polska.** Compara el nombre de host con la lista de dominios activos. Un dominio listado cubre sus subdominios por etiquetas completas. Una entrada `acceso.example.com` cubre `www.acceso.example.com`, y `example.com` requiere su propia entrada. La fuente se centra en campañas dirigidas a usuarios en Polonia. [Lista de advertencias de CERT Polska](https://cert.pl/en/warning-list/)
- **Otras fuentes evaluadas.** OpenPhish Community publica una selección limitada cada 12 horas bajo términos de uso personal. El CSIRT de la Policía Nacional de Colombia publica alertas e indicadores por campaña que sirven para revisar la cobertura local. [Planes de OpenPhish](https://www.openphish.com/phishing_feeds.html) · [Términos de OpenPhish](https://openphish.com/terms.html) · [Alertas del CSIRT-PONAL](https://cc-csirt.policia.gov.co/alertas-tips)

El informe registra la fecha de consulta, la fecha de la copia y, cuando la fuente la facilita, la fecha de verificación del indicador. Las fechas se muestran en UTC. El programa considera vigentes las copias de hasta **24 horas**, calculadas desde `Last-Modified` o, cuando falta esa cabecera, desde la descarga. Este límite define la vigencia de la evidencia de reputación. Una coincidencia vigente muestra **Alto riesgo por reputación** y aporta 70 puntos sugeridos en total aunque coincidan las dos fuentes. Una coincidencia en una copia vencida se conserva como antecedente con 0 puntos.

Si una copia falta o está vencida, una consulta sin coincidencia tiene estado `desconocido`. Si falla la lectura, tiene estado `error`. **La ausencia en una lista no confirma la legitimidad del enlace.** Durante una inspección web, el informe también muestra las coincidencias locales de los destinos anunciados por las redirecciones.

La caché de Windows se guarda en `%LOCALAPPDATA%\QuimeraLink\reputacion.sqlite3`. Conserva dominios de CERT Polska y huellas SHA-256 de las URLs publicadas por PhishTank. Cada fuente se actualiza de forma independiente y un fallo conserva su última copia. El programa mantiene en memoria la consulta del usuario y omite las rutas, parámetros y fragmentos en el informe de reputación.

## DNS y RDAP

- **DNS** consulta el host exacto por HTTPS. Busca un registro A y, si hace falta, AAAA. Distingue `NXDOMAIN`, un nombre o alias sin direcciones confirmadas y una consulta incompleta o fallida. Google Public DNS recibe el nombre de host y ve la IP de la conexión. La solicitud desactiva el envío de la subred del cliente a servidores autoritativos mediante EDNS Client Subnet. [API de Google Public DNS](https://developers.google.com/speed/public-dns/docs/doh/json) · [Respuestas negativas en DNS](https://www.rfc-editor.org/rfc/rfc2308.html)
- **RDAP** consulta el dominio registrable del registro público. En una plataforma compartida como `pages.dev`, las fechas describen el dominio de la plataforma. El informe muestra fecha de registro, antigüedad en días completos, vencimiento, último cambio, registrador y estados cuando están disponibles. Las fechas se muestran en UTC. La antigüedad parte del evento `registration` publicado por el registro. [Formato de consultas RDAP](https://www.rfc-editor.org/rfc/rfc9082.html) · [Eventos y objetos RDAP](https://www.rfc-editor.org/rfc/rfc9083.html)
- **Cobertura.** La aplicación incluye la copia del [directorio de IANA](https://data.iana.org/rdap/dns.json) publicada el 20 de noviembre de 2026. Para actualizar el directorio empaquetado, reemplaza `datos_dominios/rdap_dns.json` con la copia oficial. Para `.co` y sus categorías como `.com.co` se usa el servicio HTTPS del operador colombiano cuando falta la entrada en IANA. Las redirecciones RDAP mantienen el mismo servidor HTTPS y el dominio consultado. Si falta un servicio compatible o la consulta queda incompleta, el informe indica la limitación. [Descubrimiento de servicios RDAP](https://www.rfc-editor.org/rfc/rfc9224.html) · [Delegación de .co en IANA](https://www.iana.org/domains/root/db/.co.html) · [RDAP del operador .co](https://rdap.registry.co/co/domain/nic.co)

Una consulta DNS fallida deja disponible la evidencia RDAP y viceversa. Un registro antiguo o una respuesta positiva en DNS dejan la autenticidad del enlace por confirmar.

## Estructura del proyecto

| Ruta | Responsabilidad |
| --- | --- |
| [`motor/`](../motor/) | Coordina el análisis y la revisión completa, inspecciona el sitio, obtiene capturas y genera el dictamen. También contiene las utilidades de red y dominios. |
| [`analyzers/`](../analyzers/) | Analizadores de URL, marcas, reputación, DNS/RDAP y formularios HTML. |
| [`interfaz/`](../interfaz/) | Consola (`consola.py`) y aplicación de escritorio con Qt (`escritorio.py`). |
| [`datos_dominios/`](../datos_dominios/) | Catálogo de marcas, sufijos públicos, caracteres confundibles y directorio RDAP. |
| [`recursos/`](../recursos/) | Icono de la aplicación y materiales gráficos. |
| [`evaluacion/`](../evaluacion/) | Preparación de datos, captura de evidencia, métricas e informes de evaluación. |
| [`tests/`](../tests/) | Pruebas, escenarios compartidos y datos de prueba. |
| [`dependencias/`](../dependencias/) | Requisitos de la aplicación y de desarrollo. |
| `build/` y `dist/` | Archivos locales de compilación y ejecutables generados, respectivamente. |

Desde la raíz se ejecutan `iniciar.cmd`, `main.py` y `construir.ps1`. Los módulos `analisis.py`, `informe.py`, `inspeccion.py`, `marcas.py` y `revision.py` conservan los imports de versiones anteriores.

## Desarrollo y distribución

Para abrir el programa durante el desarrollo en Windows, haz doble clic en `iniciar.cmd`. El archivo usa el Python de `.venv` cuando ese entorno existe en la carpeta del proyecto.

La interfaz de escritorio usa Qt para Python (PySide6). El flujo de un clic se puede reutilizar con `motor.revision.analizar_completo(enlace)`. La consola conserva los modos de consulta seleccionados mediante sus opciones.

Desde Windows con Python 3.10 a 3.15:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r dependencias/requirements-dev.txt
.\.venv\Scripts\python.exe -m playwright install chromium
.\iniciar.cmd
.\.venv\Scripts\python.exe -m pytest -q
```

Para generar la descarga que se distribuye a los usuarios:

```powershell
.\.venv\Scripts\Activate.ps1
python -m pip install pyinstaller
.\construir.ps1
```

El archivo resultante es `dist/QuimeraLink.exe`. Incluye Python, la interfaz, Chromium y las tablas de sufijos y Unicode para el análisis sin conexión. El usuario solo necesita el ejecutable. La compilación usa la revisión de Chromium correspondiente a la versión de Playwright instalada y guarda la especificación de PyInstaller en `build/especificaciones/`.

Las tablas de `datos_dominios` corresponden a la revisión del 20 de noviembre de 2026 de la Public Suffix List y a la versión 16.0.0 de la tabla de caracteres confusos de Unicode. Los archivos incluyen las licencias correspondientes. [Revisión de la PSL](https://github.com/publicsuffix/list/commit/d7d7f1fd55166aaf73ad2f526e72634490acd9c8) · [Tabla Unicode 16.0.0](https://www.unicode.org/Public/security/16.0.0/confusables.txt)

## Consola

La consola y la función `motor.informe.generar_informe(resultado, inspeccion=None)` ofrecen el dictamen de las reglas v16. Para obtener el resumen en JSON, ejecuta `python main.py https://example.com --json`. Se puede combinar con `--dns-rdap` o `--inspeccionar`. El campo `html` describe el HTML inicial de la última página inspeccionada. Los controles sensibles sin propietario se agrupan por documento con destino desconocido y se identifican en `html.controles_independientes`. Los grupos renderizados incluyen el indicador `independiente`. Cada regla suma una sola vez y las credenciales requieren evidencia de marca en la misma página. El campo opcional `paginas_intermedias` resume las páginas anteriores por salto. El campo `javascript` indica el estado de la observación, el total de formularios renderizados y los campos sensibles y orígenes de envío de los formularios nuevos o modificados. Un total nulo indica que no se obtuvo una muestra renderizada. El JSON conserva los motivos, las fuentes y sus fechas, el alcance solicitado y las limitaciones.

En un enlace acortado, `acortador.dominio_alcanzado` muestra el host cuando la inspección llega a una respuesta HTTP exitosa fuera del acortador, sin otra redirección anunciada. Si el destino sigue sin confirmar, el valor es nulo. El informe conserva las alertas de los destinos anunciados durante el recorrido.

El puntaje suma una sola vez por análisis cada regla aplicable, hasta 100. Una coincidencia de reputación vigente aporta 70 puntos. Una posible suplantación de marca aporta 35. Si esa misma página pide una contraseña, un código de un solo uso o ambos, la regla de credenciales aporta 20. Un formulario sensible con destino en otro dominio sin relación documentada aporta 20. El uso de HTTP en la página que recoge esos datos o en su receptor aporta 10. Un dominio registrado hace menos de 30 días aporta 10 si RDAP informa la fecha y el registro corresponde al dominio evaluado. La reputación también cubre los destinos anunciados durante la inspección.

El dictamen evalúa también las señales léxicas de la URL inicial y de los destinos anunciados. Toma el mayor peso léxico del recorrido. El usuario delante de @ aporta 15, el dominio incrustado o los caracteres confundibles 12, el host codificado o un dominio aparente al inicio de la ruta 8, una IP literal 5 y un acortador conocido 3. Al observar suplantación de marca se excluyen del aporte léxico los caracteres confundibles y el dominio incrustado para reducir el doble conteo. Un certificado rechazado aporta 10. Un salto de HTTPS a HTTP aporta 8 cuando no se puntuó el certificado ni el envío sensible por HTTP.

La resolución DNS y la disponibilidad de la página aportan contexto y cobertura. Un dominio inexistente, una consulta fallida, HTTP por sí solo y la aparición de un formulario legítimo mantienen su peso en cero. La captura visual es una vista previa. El escritorio muestra puntos sobre 100 y presenta «sin estimar» con cero puntos y cobertura parcial. Al cancelar, descarta eventos tardíos y detiene las etapas siguientes. Las operaciones en curso pueden terminar en segundo plano. Cancelar la captura conserva el dictamen.

Desde la versión 5, un parecido ortográfico aislado conserva el aviso de marca. Para sumar además los 20 puntos por credenciales se necesita una señal de suplantación en el contenido de esa misma muestra o una coincidencia de marca más fuerte en el host. Los destinos HTTPS del catálogo que corresponden a la misma entidad o a su proveedor de acceso documentado conservan el recorrido en el informe. Las etiquetas de campos deben corresponder a controles editables para usarse como evidencia de solicitud de datos. Si RDAP publica varias fechas de registro válidas y distintas, la antigüedad queda sin determinar. La comparación por dominio de CERT Polska se detiene en el dominio registrable, incluidos los sufijos privados de la PSL.

[Revisión de falsos positivos del 29 de noviembre de 2026](revision-falsos-positivos.md)

Desde 40 puntos el nivel es **Sospechosa** y desde 70 es **Alto riesgo**. En Local, los indicios de marca activan **Sospechosa** desde 35 puntos. El resto de las señales por debajo de 40 dan **Precaución**. El campo `marca_oficial` identifica la marca si la página está disponible, la dirección inicial coincide con una referencia oficial y las redirecciones están documentadas. La identidad se muestra por separado. Sin indicios, el nivel es **Inconcluso** con limitaciones o **Sin indicadores detectados** con cobertura completa. Las fuentes `no_aplicable` quedan fuera de las comprobaciones pendientes. CERT Polska excluye IP literales y PhishTank excluye URL con credenciales. La cobertura se refiere a las comprobaciones solicitadas. Una lista aplicable ausente o vencida mantiene la cobertura parcial incluso si otra fuente activa la alerta. Los pesos son provisionales y requieren evaluación con enlaces etiquetados antes de interpretar el rendimiento del detector.

```powershell
python main.py --actualizar-reputacion
python main.py https://example.com
python main.py https://www.nic.co --dns-rdap
python main.py https://example.com --inspeccionar
python main.py https://example.com --captura
python main.py https://example.com capturas/ejemplo.png --full
```

Una URL sola solicita análisis. `--actualizar-reputacion` se ejecuta sin URL y devuelve `1` si falla alguna fuente. `--inspeccionar` imprime el informe y usa el código de salida `1` si la inspección queda incompleta. Una ruta de salida, `--captura` o `--full` solicita también la imagen. La consola puede conservar los argumentos en su historial. Para enlaces sensibles, utiliza la ventana de escritorio.

`--dns-rdap` añade el informe de consulta externa y muestra cualquier limitación por fuente, conservando los resultados locales.

## Reutilización

- `analyzers.url_analyzer.analizar_url(texto)` devuelve el destino normalizado, las partes del dominio y señales técnicas. La dirección apta para captura puede contener parámetros privados.
- `analyzers.brand_analyzer.analizar_marca(url)` acepta una dirección o el resultado del analizador de URL. Devuelve `estado`, `puntos_sugeridos`, `marca` y `explicacion`. Una referencia oficial del catálogo recibe `ausente` y 0 puntos de suplantación. Un indicio de imitación recibe `observado` y 35 puntos sugeridos. Las señales técnicas de la dirección se evalúan por separado.
- `analyzers.reputation.analizar_reputacion(url)` devuelve las evidencias por fuente y `puntos_sugeridos`. `actualizar_listas()` descarga las listas y devuelve el resultado de cada fuente.
- `motor.analisis.analizar(texto)` combina URL, marca y reputación para escritorio y consola. Expone la reputación en `reputacion` y el resultado de marca en `analisis_marca`.
- `motor.analisis.analizar(texto, consultar_dominio=True)` añade `dns_rdap` al resultado. `analyzers.rdap_dns.analizar_dns_rdap(url)` devuelve solo el informe de DNS y RDAP.

`motor.inspeccion.inspeccionar(url)` devuelve los pasos HTTP, el título, los formularios observados y el motivo si la inspección queda incompleta. `motor.inspeccion.describir(resultado)` genera el informe de texto para escritorio y consola.

`motor.inspeccion.analizar_html(html, url)` acepta el texto de un documento y la URL de la página. Devuelve la evidencia del documento y una posible limitación de lectura sin iniciar conexiones. La URL completa del meta refresh sirve para la comparación local de reputación y puede contener parámetros privados. Usa el informe para exportar solo el origen.
