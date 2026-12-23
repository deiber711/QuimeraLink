# QuimeraLink 2.0 · Límites y validación

## Revisión privada de mensajes y archivos

**Mensajes y lotes** procesa texto pegado, correos EML y direcciones de archivos TXT, CSV y JSON. **Leer QR** abre imágenes PNG, JPEG, BMP o WebP. También puedes pegar una imagen desde el portapapeles. El código se lee dentro del equipo con Qt y [ZXing-C++](https://github.com/zxing-cpp/zxing-cpp). La aplicación omite datos de conexión Wi-Fi, contactos y otros contenidos que no son direcciones web.

- Hasta 500 direcciones distintas, 2 MB de texto o correo y 12 MB por archivo de imagen, con un máximo de 16 megapíxeles. Los archivos de texto deben estar en UTF-8. El análisis lingüístico considera los primeros 50.000 caracteres y la extracción de enlaces recorre el texto completo.
- En CSV se usa la columna URL, enlace o link, o la primera cuando falta cabecera. JSON admite listas de cadenas, listas de objetos con `url` y objetos con `urls`. En TXT y texto pegado se buscan direcciones HTTP(S) y nombres de dominio. Las rutas relativas y los formatos ambiguos pueden quedar fuera.
- El lector EML revisa el asunto, el texto y los enlaces del HTML en memoria. Omite adjuntos y evita cargar recursos remotos. Compara el remitente declarado, el dominio de respuesta y los enlaces. No verifica firmas ni la autenticidad del correo.
- El contexto del mensaje se presenta por separado. Los patrones en español e inglés detectan urgencia, amenazas de bloqueo, premios, pagos, verificación, solicitudes sensibles, problemas de entrega y peticiones de secreto. Varias señales juntas justifican una advertencia, aunque también pueden aparecer en mensajes legítimos.
- El lote no guarda entradas en el historial. El JSON exporta motivos y limitaciones. El CSV resume la fila, el host, el nivel, los puntos y la cobertura. Ambos omiten las rutas y el mensaje original. Un host puede contener información identificativa. **Llevar al analizador** recupera la dirección completa en memoria y selecciona Local. Para visitar un destino hay que seleccionar un modo web y solicitar el análisis.

Desde el código fuente se puede obtener el mismo resumen JSON con `python main.py --archivo ejemplo.eml`, `python main.py --archivo lista.csv` o `python main.py --mensaje "Texto de prueba"`. Evita escribir mensajes privados en el historial de la consola.

**Ayuda ante un fraude** ofrece orientación según lo ocurrido. Se basa en las guías de la FTC sobre [mensajes de phishing](https://consumidor.ftc.gov/articulos/como-reconocer-y-evitar-las-estafas-de-phishing) y [medidas tras una estafa](https://consumer.ftc.gov/articles/what-do-if-you-were-scammed). No envía denuncias ni gestiona cuentas.

## Fuentes y catálogo

Las dos fuentes nuevas requieren activación en Configuración. [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) publica una lista de dominios activos y [PhishDestroy](https://github.com/PhishDestroy/destroylist) aporta su selección activa en formato hosts. Los datos se descargan desde sus proveedores, sin enviar el enlace. En ambos casos la regla exige coincidencia exacta de host. Una copia vencida deja de puntuar a las 24 horas y una coincidencia en varias listas suma 70 puntos una sola vez. Las fuentes pueden compartir datos. Para obtenerlas desde consola usa `python main.py --actualizar-reputacion --listas-extra` y para consultarlas usa `--listas-extra` con un mensaje o archivo.

El catálogo de escritorio admite actualizaciones desde `datos_dominios/marcas.json` en la rama main de deiber711/QuimeraLink. La comprobación manual y la automática requieren un modo web. La automática está desactivada inicialmente y se intenta como máximo una vez cada 24 horas. La aplicación autentica el servidor mediante HTTPS, comprueba el identificador Git del contenido y valida nombres, referencias, dominios y fecha de revisión. Solo admite una revisión posterior que conserve las entidades existentes. El identificador de Git no sustituye una firma independiente del autor. Se conserva una copia anterior que permite volver atrás. La caché reside en `%LOCALAPPDATA%/QuimeraLink/catalogo.json`. La consola y la evaluación utilizan el catálogo integrado. Las métricas corresponden a sus 201 entidades.

## Inspección web

Profundo examina Shadow DOM abierto, incluso anidado o declarativo. Se procesa cada raíz por separado para evitar que coincidan identificadores de formularios entre componentes. Se admiten hasta 64 raíces abiertas y 50.000 elementos, con un límite combinado de 2 MiB de HTML renderizado. Los controles editables, los cuadros de texto ARIA y las etiquetas accesibles se interpretan sin introducir datos. Los árboles cerrados, los marcos y los pasos que requieren interacción quedan fuera de la muestra.

Los modos web incluyen datos de los certificados de las conexiones HTTPS observadas. El detalle muestra emisor, fechas, protocolo TLS, huella SHA-256 y estado. No se desactiva la validación TLS para obtener campos ausentes. La opción independiente de transparencia envía el host HTTPS a [crt.sh](https://crt.sh/) una vez por análisis y host validado, con un presupuesto conjunto de diez segundos. La primera aparición observada no mide la antigüedad real del dominio. Estos datos descriptivos no aportan puntos adicionales.

## Calibración de las reglas v16

El conjunto [PhiUSIIL, UCI 967](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) de Prasad y Chandra se usó exclusivamente para analizar URL y marca, sin visitas, DNS ni listas. La etiqueta 0 corresponde a phishing y la 1 a legítima. De 235.795 registros, el parser admitió 235.794. La partición determinista por dominio registrable asignó 166.581 a ajuste y 69.213 a prueba. Agrupar por dominio limita el solapamiento de hosts. Todavía puede haber campañas relacionadas en ambas particiones.

Se compararon dos decisiones de alerta. La alternativa considera sospechosa una señal de marca de 35 puntos ya en Local. A efectos de cruzar el umbral equivale a ensayar un peso de 40, manteniendo el índice original en pantalla. El criterio de selección establecido antes de la prueba exigía aumentar la sensibilidad y añadir como máximo una falsa alerta por mil direcciones legítimas de ajuste. En ajuste se pasó de 42 a 2.235 positivos detectados, con 89 falsas alertas más entre 94.395 direcciones legítimas.

| Prueba reservada | Detectados | Omitidos | Falsas alertas | Legítimos sin alerta |
| --- | ---: | ---: | ---: | ---: |
| Decisión previa | 68 | 28.690 | 0 | 40.455 |
| Decisión v16 en Local | 941 | 27.817 | 36 | 40.419 |

La sensibilidad en esta prueba pasó del 0,24 % al 3,27 %. La tasa de falsas alertas fue del 0,089 %. La mayoría de los ejemplos de phishing no se detectaron mediante la dirección sola. Estas cifras no miden el rendimiento del análisis con reputación, contenido web ni mensajes. Se mantienen los umbrales 40 y 70 en modos web. Un mismo enlace puede cambiar de nivel al cambiar de modo aunque los puntos coincidan.

Por separado se ajustó una regresión isotónica sobre una submuestra determinista de 24.006 direcciones con la misma separación por dominio. De ellas, 16.977 se usaron para ajustar y 7.029 para comprobar. La puntuación de Brier bajó de 0,24297 para la frecuencia constante a 0,23598 para el ajuste isotónico. La mejora es modesta. El informe local muestra conteos históricos solo si el bloque tiene al menos 100 casos y no hay una alerta por reputación. El bloque de 40 puntos solo tenía dos casos. Las proporciones de esta muestra no representan las probabilidades de una dirección individual.

Para repetir las mediciones, conserva en la carpeta privada el ZIP original con SHA-256 `0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a` y ejecuta ambos comandos.

```powershell
.\.venv\Scripts\python.exe -m evaluacion.calibrar evaluacion/privado/uci.zip
.\.venv\Scripts\python.exe -m evaluacion.frecuencias evaluacion/privado/uci.zip
```

El perfil agregado se incluye en `datos_dominios/calibracion.json`. La evaluación separada de campañas y los informes de versiones anteriores conservan sus propios protocolos.
