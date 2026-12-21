# Revisión de falsos positivos

## Versión 1.8 · Comparación de reglas v14 y v15

Ejecuta `python -m evaluacion.comparar_html` desde la raíz con las dependencias de desarrollo. El ensayo usa respuestas simuladas en memoria, sin reputación ni visitas web. El umbral de alerta es 40. Se utilizaron cinco marcas en ocho escenarios por marca.

| Escenario | Alertas v14 | Alertas v15 |
| --- | ---: | ---: |
| Indicios de marca y contraseña en formulario | 5/5 | 5/5 |
| Indicios de marca y contraseña independiente | 0/5 | 5/5 |
| Contraseña en página con indicios de marca antes de una redirección HTML | 0/5 | 5/5 |
| Indicios de marca y OTP independiente | 0/5 | 5/5 |
| Controles sin marca, inertes, de contexto separado y editoriales | 0/20 | 0/20 |

Las dos versiones produjeron la misma distribución en las primeras 1.000 raíces HTTPS de Tranco 947L2 con el análisis local de URL y marca. Se obtuvieron 989 resultados de cero puntos, cuatro de tres puntos y siete de 35. Ninguno alcanzó 40. Se excluyeron las consultas de reputación y las visitas.

Los escenarios están diseñados para comprobar las correcciones. Algunas entradas de control se repiten y las raíces de Tranco carecen de etiquetas verificadas. Estos resultados no estiman el rendimiento en campañas reales.

## 29 de noviembre de 2026 · Reglas v5 de QuimeraLink

Una alerta positiva del dictamen comienza en 40 puntos («Sospechosa»). «Alto riesgo» comienza en 70. También se revisaron avisos por debajo de 40 porque pueden inducir a abandonar un sitio legítimo. «Inconcluso» se contabiliza por separado.

## Resultados observados

| Muestra | Qué se midió | Resultado |
| --- | --- | --- |
| Primeros 1.000 dominios de Tranco 947L2 | URL raíz HTTPS, motor local de URL y marca, sin consultar reputación ni visitar páginas | Las raíces con 35 puntos por marca bajaron de 26 a 5. En ambas versiones, tres acortadores conocidos obtuvieron 3 puntos y ninguna raíz alcanzó 40. |
| 100 candidatos de la selección por rangos de esa misma lista | La misma comprobación local | Los avisos de marca bajaron de 2 a 0. Ambas muestras se revisaron durante el desarrollo y pueden solaparse. |
| 14 páginas públicas legítimas seleccionadas | Revisión profunda con la caché local de reputación, DNS, RDAP, TLS, HTML y JavaScript cuando estuvo disponible | Ninguna llegó a 40 ni a 70. Dos terminaron con cobertura completa y cero puntos. Doce terminaron inconclusas, también con cero puntos. |

Las ocho direcciones de la comparación inicial fueron la sección de dominios reservados de IANA, las portadas de Python, W3C y Mozilla, SSA My Account, la documentación de OAuth para aplicaciones web de Google y las portadas de Nequi y Bancolombia. Se añadieron los accesos de Google, Microsoft, Login.gov y PyPI, además de las portadas regionales de Google en Turquía y Burundi. IANA y el acceso de Google completaron las comprobaciones. Las visitas se hicieron sin introducir credenciales. La cobertura y los resultados pueden cambiar entre visitas.

Tranco ordena dominios por popularidad. Las etiquetas de legitimidad de sus páginas no están verificadas y sus raíces no ejercitan formularios, rutas ni campañas. Los cinco avisos locales pendientes corresponden a `tiktokv.com`, `tiktokv.us`, `tiktokv.eu`, `tiktokw.us` y `netflix.net`. Siguen sujetos a revisión de titularidad y alcance. Las muestras actuales permiten identificar regresiones concretas. Estimar una tasa poblacional requiere una muestra independiente etiquetada, con suficientes casos completos y medición de sensibilidad sobre phishing.

## Revisión por técnica

| Técnica | Riesgo de falso positivo y decisión |
| --- | --- |
| Listas y reputación | PhishTank conserva la coincidencia por URL exacta y vigencia. En CERT Polska, la búsqueda de dominios ascendientes ahora se detiene en el dominio registrable del usuario. Una entrada para un sufijo compartido conserva su coincidencia exacta y deja de extenderse a clientes independientes. |
| Análisis léxico | IP literal, acortador y host codificado siguen siendo señales débiles. Se conserva el mayor peso léxico por recorrido. En las pruebas de raíces, los tres acortadores explican todos los resultados de 3 puntos. |
| Marca en el dominio | Se incorporaron dominios regionales y de servicio con referencias del titular, incluida la lista de Google. Las excepciones de semejanza para Mail y mobile.de son por pareja de marca y host exacto. El resto de las técnicas se sigue evaluando. [Dominios de Google](https://www.google.com/supported_domains) · [Dominios de Mail](https://help.mail.ru/mail/faq/security/) · [Titular de mobile.de](https://www.mobile.de/en/service/agbPublic) |
| Marca y credenciales | Un parecido ortográfico aislado podía pasar de 35 a 55 por un formulario de acceso ordinario. Ahora se conserva el indicio de 35 y se requiere corroboración de contenido para sumar credenciales en ese caso. La suplantación corroborada sigue pudiendo alcanzar 55. |
| DNS y disponibilidad | Un fallo de resolución, acceso o disponibilidad se trata como una limitación. Se mantiene su aporte de cero puntos. |
| RDAP | Si el registro publica dos fechas de creación válidas que discrepan, se deja la edad sin determinar. Un registro antiguo con datos contradictorios podía recibir 10 puntos por la fecha más reciente. Las fechas de plataformas compartidas siguen excluidas de esa regla. |
| TLS y transporte | Un certificado rechazado mantiene la advertencia técnica y detiene la conexión. HTTPS válido no acredita a la marca. Se conserva el peso de transporte y la protección existente contra duplicar el descenso a HTTP y el envío sensible sin cifrar. |
| Redirecciones HTTP y meta refresh | El recorrido conserva los destinos. Un cambio HTTPS entre dominios verificados de la misma entidad o hacia su proveedor de acceso documentado deja de activar «Precaución» por sí solo. Se siguen comprobando reputación, marca y descensos a HTTP. |
| Formularios y contenido HTML | Una etiqueta que dice «Celular» junto a un buscador podía activar marca aunque apuntara a un control inexistente. Se comprueba su asociación con un campo editable y se analizan por separado los atributos de cada campo. Las relaciones HTTPS documentadas también se comprueban para el receptor del formulario y sus botones. |
| Formularios creados por JavaScript | Se aplican las mismas correcciones al documento renderizado. Un cambio de formulario es evidencia descriptiva. El descuento de señales duplicadas y el estado parcial ante un fallo del navegador se mantienen. |
| Captura visual | Es una vista previa para el usuario. Su apariencia y los errores al capturarla aportan cero puntos al dictamen. |
