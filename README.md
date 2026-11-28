# QuimeraLink

Analiza enlaces sospechosos en Windows y consulta las señales que explican su nivel de riesgo. QuimeraLink reúne en un informe lo que encontró en la dirección, el dominio y la página.

**[⬇ Descargar QuimeraLink.exe para Windows (v1.2 · 215 MB)](https://github.com/deiber711/QuimeraLink/releases/download/v1.2/QuimeraLink.exe)**

[Ver notas de la versión v1.2](https://github.com/deiber711/QuimeraLink/releases/tag/v1.2)

## Primer análisis

1. Descarga y abre `QuimeraLink.exe`. El ejecutable incluye Python y Chromium.
2. Pega el enlace en la aplicación y pulsa **Analizar enlace**.
3. Revisa el nivel de riesgo, los motivos y las comprobaciones que quedaron pendientes.
4. Abre **Ver informe detallado** para consultar las evidencias o guardar el dictamen como JSON.

La captura de la página es opcional y se activa desde **Configuración → Incluir una captura de la página**.

## Qué comprueba

| Comprobación | Qué busca |
| --- | --- |
| Dirección y marca | Dominios que imitan marcas, caracteres confusos, IP literales y enlaces acortados. |
| Reputación | Coincidencias con copias locales de PhishTank y CERT Polska. |
| DNS y RDAP | Resolución del host y datos de registro del dominio, incluida su antigüedad cuando está disponible. |
| Redirecciones y certificados | Cambios de dominio, saltos de HTTPS a HTTP y errores de validación del certificado. |
| Formularios | Campos sensibles y señales de que sus datos podrían enviarse a un destino externo o por HTTP. |

## Cómo leer el resultado

- El puntaje va de **0 a 100** y refleja el peso de los indicios. **Sospechosa** empieza en 40 puntos y **Alto riesgo** en 70.
- Revisa también la cobertura. Una comprobación incompleta puede dejar el resultado **Inconcluso**. Cero puntos o ninguna coincidencia en las listas dejan la legitimidad del enlace por confirmar.

## Privacidad y alcance

- **Conexiones.** El análisis de escritorio consulta DNS y RDAP y visita el enlace desde tu conexión. El sitio puede ver tu IP y recibir los identificadores incluidos en la dirección.
- **Inspección.** Lee el HTML con solicitudes GET. La revisión de formularios cubre los que aparecen en ese HTML. La captura opcional hace una visita adicional con Chromium y JavaScript.
- **Datos locales.** La comparación con las listas se hace en tu equipo. El resultado se mantiene en memoria y se guarda como JSON si eliges exportarlo.

## Desarrollo

En Windows, usa Python **3.10 a 3.15** y ejecuta estos comandos en PowerShell desde la carpeta del proyecto:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m playwright install chromium
.\iniciar.cmd
```

Para ejecutar las pruebas o probar la salida JSON:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe main.py https://example.com --json
```

- [Documentación técnica](docs/guia-tecnica.md) — reglas, fuentes, consola, compilación y reutilización.
- [Evaluación de las reglas y listas de reputación](evaluacion/README.md)
- [Historial de cambios](CHANGELOG.md)
- [Política de seguridad](SECURITY.md)
- [Licencia MIT](LICENSE)
