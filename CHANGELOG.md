# Historial de cambios

## v2.0

- Revisión local de mensajes, correos EML, imágenes QR y lotes de hasta 500 enlaces con exportación JSON o CSV.
- Extracción y deduplicación de direcciones, indicios de ingeniería social en español e inglés y guía de actuación ante posibles fraudes.
- Actualización opcional del catálogo con restauración. Nuevas fuentes de reputación por host exacto, Phishing.Database y PhishDestroy.
- Inspección de Shadow DOM abierto, controles editables y etiquetas ARIA. Detalle TLS por salto y consulta opcional a crt.sh.
- Reglas v16 con alerta local por marca desde 35 puntos y referencia histórica. [Prueba reservada, límites y reproducción](docs/version-2.md).

## v1.9

- El escritorio empieza en modo Local y recuerda la última elección. Estándar visita el sitio sin ejecutar JavaScript y Profundo añade la observación en Chromium.
- El indicador muestra la etapa y el tiempo transcurrido. DNS público y RDAP se consultan en paralelo cuando ambos están activos.
- La pestaña **Dirección y recorrido** destaca el dominio registrable y muestra cada salto, su estado HTTP y el destino anunciado.
- El informe se puede exportar en PDF y JSON. Las rutas y los parámetros quedan ocultos por defecto en el detalle de escritorio.
- El historial local es voluntario. Permite buscar, filtrar, comparar puntuaciones, marcar favoritos, exportar y borrar resúmenes.
- Configuración permite desactivar por separado el DNS público, RDAP y las actualizaciones automáticas de listas. Se mantienen las reglas v15 y sus umbrales.

## v1.8

- El resultado separa el riesgo en puntos sobre 100, la identidad del dominio y la cobertura. Si faltan comprobaciones y no hay indicios, el dictamen es «Inconcluso», incluso en dominios reconocidos.
- Las reglas v15 detectan controles sensibles independientes y conservan la evidencia del HTML intermedio sin repetir puntos ni mezclar marcas y credenciales de páginas distintas.
- El escritorio permite cancelar el análisis y la captura opcional. Una operación de red en curso puede tardar en terminar.
- Las listas que no cubren una dirección aparecen como «no aplicable». Se corrige un error al cerrar el informe detallado.
- El JSON añade `marca_oficial`, el estado `no_aplicable` y, cuando corresponda, `paginas_intermedias` y `html.controles_independientes`. Se retira el nivel «Enlace oficial sin señales de peligro».

## v1.7

- La inspección sigue redirecciones HTTP y `meta refresh`, muestra el dominio alcanzado al abrir un enlace acortado y consulta DNS/RDAP para el destino final cuando está disponible.
- Se amplían el catálogo de marcas y las reglas que detectan indicios de suplantación en dominios, subdominios y el contenido de la página.
- El escritorio y la consola muestran más detalles del recorrido. La exportación JSON conserva los orígenes y omite las rutas y los parámetros.
- El dictamen distingue los enlaces del catálogo sin señales de peligro de los casos en que falta información para verificar el destino.

## v1.5

- La revisión de formularios compara el HTML inicial con el documento después de cargar JavaScript. Reconoce contraseñas, claves dinámicas y datos financieros.
- Las reglas reducen avisos de marca en accesos autorizados y requieren corroboración para combinar similitud ortográfica con solicitud de credenciales. El informe distingue un índice sin estimar de un puntaje de cero.
- Las pruebas y el protocolo de evaluación incorporan muestras reproducibles, candidatos de Tranco y consultas a registros públicos de certificados. La [revisión de falsos positivos](docs/revision-falsos-positivos.md) documenta el alcance de las muestras.
- El motor, la interfaz y las dependencias se organizan en carpetas separadas. El ejecutable para Windows incorpora el icono de QuimeraLink.

- El programa, el ejecutable de Windows y el repositorio adoptan el nombre QuimeraLink.

- Dictamen de riesgo en consola con salida JSON mediante `--json`. Incluye el puntaje, los motivos, las fuentes y las limitaciones del análisis.
- El informe de red muestra los dominios contactados por TCP, los destinos anunciados en las redirecciones y los errores de validación de certificados TLS.
- Se retira la guía de publicación inicial `GUIA_GITHUB.md`.

- Analizadores de URL y marca separados e integrados en escritorio y consola. La URL se analiza localmente con la lista de sufijos incluida, normalización IDNA y señales para IP literales, credenciales y acortadores.
- Catálogo local de 197 marcas, entidades y servicios, incluidas Agaval y Falabella Colombia. Registra 265 referencias de dominios y hosts y distingue 16 sufijos de plataformas de acceso compartidas.
- Relaciones documentadas entre entidades y proveedores de autenticación en hosts exactos. La inspección identifica el salto al proveedor y muestra las señales de marca de cada destino anunciado.
- El análisis de marca distingue menciones informativas, imitaciones del nombre y solicitudes de acceso. El informe identifica al proveedor de una plataforma compartida y aclara cuándo la organización cliente sigue sin verificarse.
- Detección de nombres parecidos y caracteres confusos en dominios y subdominios, con coincidencias oficiales verificadas y 35 puntos sugeridos por indicios de suplantación.
- La inspección compara dominios registrables en cada redirección, distingue el origen final del destino anunciado y señala HTML que menciona una marca y solicita datos desde un dominio ajeno a su catálogo.
- Reputación sin conexión con copias actualizables de PhishTank y CERT Polska. El informe registra la fuente, la fecha, el alcance de la coincidencia y la vigencia de la copia, también para destinos anunciados por redirecciones.
- Consulta opcional DNS/RDAP en escritorio y consola. Registra la respuesta DNS, los datos y la antigüedad disponibles para el dominio, con cobertura para `.co` a través de su operador.
- Lanzador de desarrollo `iniciar.cmd`, dependencias de pruebas y suite `pytest` para referencias oficiales, redirecciones, imitaciones y enlaces acortados.

## v1.2

- Inspección web opcional en escritorio y consola con `--inspeccionar`.
- Recorrido de redirecciones, estados HTTP, dominio final, título y destinos de formularios a partir del HTML estático.
- Señales de cambios de dominio, redirecciones de HTTPS a HTTP y formularios de contraseña con destinos de otro origen o sin cifrado.
- Validación de destinos públicos en cada salto, límites de tiempo y tamaño e informes parciales cuando la inspección se interrumpe.

## v1.1

- Aplicación de escritorio para Windows con análisis local y advertencias explicadas.
- Captura pasiva opcional y distribución como ejecutable con Chromium incluido.
- Reglas de análisis independientes de la interfaz.
- Análisis sin conexión del dominio, HTTP, direcciones IP, credenciales en enlaces, caracteres internacionales y similitud con marcas.
- Corregida la vista previa sin estilos en páginas que cargan recursos desde otros dominios. Se validan los destinos públicos y se permite JavaScript para renderizar contenido dinámico.
- La imagen se muestra a resolución original cuando cabe en la pantalla.

## v1.0

Primera versión preparada para control de versiones.

- Captura de páginas web con Python, Playwright y Chromium.
- Modo interactivo y ejecución con argumentos.
- Captura de ventana o página completa mediante `--full`.
- Intentos de cierre de banners de cookies y modales.
- Documentación de instalación y publicación, dependencia directa fijada y
  exclusiones de archivos locales para Git.

No incluye detección de phishing ni las medidas previstas para la v1.1.
