# QuimeraLink

Analiza enlaces sospechosos en Windows y consulta las señales que explican su nivel de riesgo. QuimeraLink reúne en un informe lo que encontró en la dirección, el dominio y la página.

**Versión local 2.0** · [Nuevas funciones y evaluación](docs/version-2.md) · [Versiones publicadas en GitHub](https://github.com/deiber711/QuimeraLink/releases)

## Mensajes, códigos QR y lotes

Usa **Mensajes y lotes** para pegar un SMS, texto de WhatsApp o varias direcciones. **Leer QR** permite seleccionar una imagen y **Pegar QR** usa el portapapeles. **Importar** admite correos EML, listas TXT, CSV y JSON. La revisión es local, admite 500 enlaces distintos y permite exportar resúmenes en JSON o CSV.

Si ya interactuaste con una posible estafa, abre **Ayuda ante un fraude** y selecciona lo que ocurrió.

## Primer análisis

1. Abre `QuimeraLink.exe`. El ejecutable incluye Python y Chromium.
2. Pega el enlace, elige un modo y pulsa **Analizar enlace**. La primera vez se selecciona **Local**. El escritorio recuerda el último modo elegido.
3. Revisa el riesgo, el tiempo empleado y la cobertura. La cobertura se refiere a las comprobaciones activas del modo elegido.
4. En **Ver informe detallado** puedes consultar las evidencias, abrir **Dirección y recorrido** o exportar un PDF o JSON. Los archivos omiten rutas, parámetros y fragmentos de las direcciones.

| Modo | Comprobaciones | Red |
| --- | --- | --- |
| Local | Dirección, marcas y copias de reputación disponibles | Sin conexiones |
| Estándar | Añade hasta cinco redirecciones, certificados, HTML inicial y consultas de dominio | Visita el sitio sin ejecutar JavaScript |
| Profundo | Añade la comparación del documento final con la página renderizada en Chromium | Puede solicitar scripts, estilos y datos adicionales |

Puedes cancelar la revisión o la captura mientras se ejecutan. La interfaz queda disponible al instante. Una operación ya iniciada puede terminar en segundo plano.

En Profundo, la captura de la página es opcional y se activa desde **Configuración → Incluir una captura de la página**.

## Qué comprueba

| Comprobación | Qué busca |
| --- | --- |
| Dirección y marca | Dominios que imitan marcas, caracteres confusos, IP literales y enlaces acortados. |
| Reputación | PhishTank y CERT Polska. Puedes activar también Phishing.Database y PhishDestroy. |
| DNS y RDAP | Resolución del host y datos de registro del dominio, incluida su antigüedad cuando está disponible. |
| Redirecciones y certificados | Cambios de dominio, saltos de HTTPS a HTTP y errores de validación del certificado. |
| Formularios | Contraseñas, claves dinámicas, datos financieros y destinos de envío en el HTML inicial y tras cargar JavaScript. |

## Cómo leer el resultado

- El **índice de riesgo observado** se expresa en puntos sobre 100. Su valor resume las señales detectadas. **Sospechosa** empieza en 40 puntos y **Alto riesgo** en 70. En Local, un indicio de suplantación de marca activa **Sospechosa** desde 35 puntos. [La evaluación con direcciones etiquetadas](docs/version-2.md) muestra que el análisis de URL por sí solo tiene una sensibilidad baja. El índice no representa una probabilidad.
- La **identidad** indica si el dominio y el recorrido coinciden con referencias del catálogo. La **cobertura** indica si se completaron las comprobaciones aplicables. Sin indicios y con cobertura parcial, verás **Inconcluso** y el riesgo sin estimar. Una marca reconocida por sí sola no acredita el contenido de la página.

## Privacidad y alcance

- **Conexiones.** Estándar y Profundo visitan el enlace desde tu conexión. En **Configuración** puedes desactivar por separado Google Public DNS, RDAP y la actualización automática de listas. Los modos web requieren la resolución DNS del sistema. Para renovar las listas manualmente, elige un modo web y abre **Configuración**. El sitio puede ver tu IP y recibir los identificadores incluidos en la dirección. Puedes habilitar por separado la consulta de certificados en crt.sh, que comparte el host, y la actualización del catálogo desde GitHub. Ambas opciones empiezan desactivadas.
- **Inspección.** La revisión completa conserva los indicios del HTML de las páginas intermedias. En la página final compara los formularios y los controles sensibles independientes del HTML inicial con los del documento principal después de cargar JavaScript en Chromium. Puede solicitar scripts y estilos públicos, y datos del mismo origen mediante GET. El informe muestra los formularios nuevos o modificados durante la observación. La captura de imagen sigue siendo opcional.
- **Datos locales.** La comparación con las listas se hace en tu equipo. El historial está desactivado inicialmente. En **Historial** puedes guardar hasta 100 resúmenes durante 1, 7, 30 o 90 días. El valor inicial es 30 días. Se conserva el dominio registrable o el host cuando no hay dominio registrable, la fecha, el modo, la puntuación, el nivel, la cobertura, la versión de reglas y la marca de favorito. **Usar dominio** prepara la raíz HTTPS para otro análisis. La página original puede ser distinta.

## Desarrollo

En Windows, usa Python **3.10 a 3.15** y ejecuta estos comandos en PowerShell desde la carpeta del proyecto:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r dependencias/requirements-dev.txt
.\.venv\Scripts\python.exe -m playwright install chromium
.\iniciar.cmd
```

Para ejecutar las pruebas o probar la salida JSON:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe main.py https://example.com --json
```

- [Documentación técnica](docs/guia-tecnica.md) — estructura del proyecto, reglas, fuentes, consola, compilación y reutilización.
- [Evaluación de las reglas y listas de reputación](evaluacion/README.md)
- [Historial de cambios](CHANGELOG.md)
- [Política de seguridad](SECURITY.md)
- [Licencia MIT](LICENSE)
