# Evaluación de QuimeraLink

El evaluador comparte la puntuación de QuimeraLink y usa los umbrales de 40 y 70. La evaluación conserva una copia de las listas al corte y guarda la evidencia para recalcular los tres modos desde disco.

## Datos de entrada

Entrega un archivo JSONL UTF-8 con un objeto por línea. Conserva el archivo y las salidas privadas en `evaluacion/privado/`, que está excluido de Git.

| Campo | Formato |
| --- | --- |
| `id`, `campaign_id` | Identificadores de 1 a 80 caracteres. Empiezan con una letra ASCII o un número y admiten puntos, guiones y guiones bajos. |
| `url` | URL HTTP o HTTPS exacta, incluidas la ruta y la consulta cuando correspondan. |
| `label` | `phish` o `legit`. |
| `fuente`, `referencia_etiqueta` | Procedencia y evidencia independiente que fundamenta la etiqueta para el enlace y flujo concretos. |
| `fecha_publicacion` | Fecha y hora ISO 8601 en UTC, fecha ISO `AAAA-MM-DD` o `null`. Una fecha sin hora cuenta como posterior al corte si el día completo empieza después de T. |
| `fecha_captura` | Fecha y hora ISO 8601 en UTC en que se recogió el enlace para el dataset. |
| `dificultad`, `nota` | Categoría y contexto para la revisión. La nota admite una cadena vacía. El informe público agrupa dificultades y reconoce `ordinaria`, `pagos`, `autenticacion_delegada`, `seguimiento_envios`, `dificil` y `otra`. |

Agrupa bajo el mismo `campaign_id` las variantes de una campaña de phishing o de un mismo sitio o flujo legítimo. El validador puede sugerir grupos por marca, dominio registrable y ruta normalizada. Revisa esas sugerencias y unifica manualmente las campañas que abarcan varios dominios antes de dividir.

Prioriza evidencia de phishing independiente de PhishTank y CERT Polska. Para los legítimos, combina sitios ordinarios con flujos colombianos de pagos, autenticación delegada y seguimiento de envíos. Tranco puede aportar candidatos. Comprueba la etiqueta de cada flujo y registra el criterio de selección en `nota`.

## Candidatos de Tranco

`tranco-candidatos` lee un CSV local de una lista fija con filas `posición,dominio` y sin encabezado. Por defecto toma hasta 50 candidatos en cada rango (1–1.000 y 1.001–10.000) con la semilla 1729. Puedes ajustar esos valores con `--por-rango` y `--semilla`. Usa una carpeta de salida nueva para conservar las revisiones anteriores.

```powershell
$py = ".\.venv\Scripts\python.exe"
$priv = "evaluacion/privado"
New-Item -ItemType Directory -Path $priv -Force | Out-Null
curl.exe --fail --location "https://tranco-list.eu/download/947L2/10000" --output "$priv/tranco-947L2.csv"
& $py -m evaluacion tranco-candidatos "$priv/tranco-947L2.csv" "$priv/revision-tranco-947L2" --lista-id 947L2
```

El comando conserva únicamente dominios registrables, deduplica los nombres normalizados y usa la sección privada de la PSL para excluir plataformas compartidas y sus subdominios. `manifiesto.json` registra el ID de Tranco, los hashes de la lista, la PSL y el CSV exportado, la semilla y los conteos por rango. [Lista fija 947L2 de Tranco](https://tranco-list.eu/list/947L2)

Cada fila de `candidatos.csv` empieza en estado `pendiente`. `url_propuesta` sugiere una portada HTTPS. Revisa el sitio y su recorrido, anota la URL que verificaste y la evidencia que sustenta la etiqueta, y traslada al JSONL únicamente los candidatos confirmados como legítimos. Dedica especial atención a las entradas fuera del top 1.000. Incorpora los flujos difíciles mediante la misma revisión manual de su URL exacta.

## Desarrollo

Desde PowerShell en un checkout de Git y con las dependencias de desarrollo instaladas:

```powershell
$py = ".\.venv\Scripts\python.exe"
$priv = "evaluacion/privado"
& $py -m evaluacion validar "$priv/dataset.jsonl" --sugerencias "$priv/sugerencias.json"
& $py -m evaluacion dividir "$priv/dataset.jsonl" "$priv/particiones"
& $py -m evaluacion congelar-cache "$priv/cache"
```

`dividir` usa la semilla 1729 y una fracción reservada objetivo del 25 %. El tamaño efectivo depende de las campañas y de la presencia de ambas clases. El índice conserva los IDs, campañas, conteos y hashes de ambas particiones. Requiere al menos dos campañas que contengan cada clase.

`congelar-cache` toma como corte el instante actual. Si ya existe una copia de la fecha elegida, indica su ruta con `--origen` y el instante UTC con `--corte`. El comando usa la caché local de la app por defecto. La orden `main.py --actualizar-reputacion` permite preparar una caché para un corte futuro. Una fuente descargada después de T queda fuera de las comprobaciones vigentes en T. Para medir el aporte posterior a un corte histórico, usa la copia preservada en ese momento.

Para reanudar una captura o ejecutar una prueba reservada ya fijada, usa el checkout con el que se creó su plan. El plan registra las rutas y los hashes del código y los datos.

Desde un entorno aislado para visitas a enlaces de phishing:

```powershell
& $py -m evaluacion capturar-desarrollo "$priv/particiones" "$priv/cache" "$priv/desarrollo" --entorno-aislado
& $py -m evaluacion informar-desarrollo "$priv/particiones" "$priv/desarrollo"
```

La captura usa el analizador profundo. El límite predeterminado es de dos casos simultáneos y se puede fijar con `--concurrencia` entre 1 y 4. Los plazos de las comprobaciones son 4 s para DNS del sistema, 7 s para DNS externo, 8 s para RDAP y 15 s para la inspección. Para reanudar una captura interrumpida, repite la orden con la misma configuración y carpeta. Un caso que termina con error de red conserva sus evidencias y se considera capturado.

La ausencia se limita a fuentes aplicables para la URL inicial y a los destinos HTTP o HTTPS observados. Una coincidencia vigente indica en qué salto se detectó. Si una comprobación aplicable falta, falla o está vencida, la reputación queda como desconocida salvo que exista otra coincidencia vigente. PhishTank no cubre URL con credenciales y CERT Polska solo cubre nombres de dominio. El fin del recorrido queda en la evidencia, incluso si el último destino se anunció y no llegó a responder.

En las reglas v2, un paso con `redireccion_html=true` contiene el origen anunciado por un meta refresh. La inspección consulta su reputación local y conserva como último contacto la página que publicó el HTML. El certificado y los formularios corresponden a esa página. Cada formulario indica si solicita un código de un solo uso.

### Certificados e historial CT

La evidencia de cada salto HTTPS incluye la hora de observación, la huella SHA-256 del certificado presentado y su inicio de validez (`notBefore`). El evaluador toma esos datos de la conexión TLS ya validada. Después consulta crt.sh con el nombre público exacto del host y guarda el registro CT más antiguo encontrado en la respuesta. Los saltos HTTP y los destinos anunciados sin una conexión TLS observada tienen su propio estado.

La consulta comparte el límite de concurrencia de la captura. Usa hasta 5 s por host y 10 s por caso, lee hasta 1 MiB por respuesta y reutiliza el resultado para saltos repetidos al mismo host del caso. La consulta transmite el nombre del host. El evaluador conserva los plazos agotados, las respuestas inválidas y las búsquedas sin coincidencia exacta como historial desconocido. La salida JSON de crt.sh carece de un contrato estable. [Nota del mantenedor de crt.sh](https://groups.google.com/g/crtsh/c/IIb3h_v-P20/m/PJfiOc5PFQAJ)

El inicio de validez del certificado y su registro en CT son fechas distintas. El registro más antiguo que devuelve crt.sh describe el historial observado por esa consulta. Los comodines y registros de otros hosts se excluyen de esa comparación. La evidencia es descriptiva y el dictamen usa las reglas vigentes. [X.509](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.5) · [Certificate Transparency](https://www.rfc-editor.org/rfc/rfc9162.html)

## Prueba reservada

Una vez revisado el desarrollo, fija en Git la versión que se evaluará. El comando de fijación sella el commit, los datos, las reglas, los umbrales, los criterios de inclusión y el método antes de abrir la prueba reservada.

```powershell
& $py -m evaluacion fijar-final "$priv/particiones" "$priv/cache" "$priv/protocolo.json"
& $py -m evaluacion evaluar-final "$priv/particiones" "$priv/cache" "$priv/protocolo.json" "$priv/final" --entorno-aislado
& $py -m evaluacion informar-final "$priv/particiones" "$priv/protocolo.json" "$priv/final"
```

`evaluar-final` captura y genera el informe. `informar-final` y `informar-desarrollo` recalculan desde los archivos guardados y funcionan sin la copia SQLite. El recálculo verifica que C reproduce los puntos, nivel, motivos, observaciones, limitaciones y cobertura originales.

## Salidas

- `informe.md` y `curvas.png` contienen las métricas, los intervalos por campaña, los cambios por ablación y ejemplos con identificadores públicos. Se pueden compartir juntos.
- `errores.csv` relaciona los identificadores públicos con los casos y URL exactos. La columna `causa` empieza vacía y puede completarse durante la revisión privada.
- `evidencia.jsonl` y `manifiesto.json` conservan las comprobaciones, dictámenes y datos de la ejecución. `metricas.json` contiene denominadores, coordenadas de las curvas y desgloses. `recalculo.json` registra los hashes de las salidas.

Para verificar el flujo sin conexión, ejecuta `python -m pytest -q tests/test_evaluacion.py`. La prueba de desarrollo usa casos sintéticos en dominios reservados y respuestas simuladas. Puedes conservar sus artefactos indicando una carpeta nueva con `--basetemp`.
