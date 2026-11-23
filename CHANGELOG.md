# Cambios de CyberScanner

## v0.1.0-rc.30 · 2026-11-23

- Al importar un XML o guardar un escaneo, CyberScanner indica cuándo el volumen del historial carece de espacio.

- Las copias del historial distinguen un fallo por falta de espacio en la carpeta temporal o en el destino de recuperación.

## v0.1.0-rc.29 · 2026-11-23

- El estado de un escaneo muestra el tiempo transcurrido estimado. El detalle de las ejecuciones cerradas muestra la duración registrada.

- Las comparaciones se pueden descargar en JSON con las referencias de los informes, su alcance y las diferencias observadas.

- Las comparaciones se pueden limitar a una dirección IP, también desde dos observaciones consecutivas del seguimiento de equipos. El PDF incluye la dirección comparada.

## v0.1.0-rc.28 · 2026-11-23

- La recuperación por terminal admite cancelación con Ctrl+C durante la copia o la validación y retira el destino temporal.

- Si falla la escritura de resultados, la página de ejecución permite descargar un ZIP con la evidencia temporal que queda en la sesión.

- Si se elimina un informe generado por un escaneo, la ejecución indica que el informe ya no está disponible y permite descargar los datos y el diagnóstico que conserva.

- Si un perfil se elimina mientras está abierto para editar, el formulario conserva los cambios y ofrece guardarlos como un perfil nuevo.

## v0.1.0-rc.27 · 2026-11-23

- Los perfiles se pueden exportar en JSON e importar como borradores editables entre instalaciones.

- Cambiar configuración conserva el destino y las opciones de la revisión como borrador editable. Los cambios requieren una nueva revisión y confirmación. Cuando una comprobación previa impide iniciar, se recuperan los valores para revisarlos de nuevo.

- El estado del escaneo se anuncia sin recargar la página ni interrumpir el uso del teclado. Al finalizar, el enlace permite abrir el resultado.

## v0.1.0-rc.26 · 2026-11-23

- Las ejecuciones muestran el tamaño de sus evidencias guardadas en el historial, el detalle y la confirmación de eliminación.

- El historial puede ordenar los informes por el tamaño combinado de su HTML y XML y conserva ese orden al filtrar y cambiar de página.

- Copia del historial muestra la ruta y el tamaño del archivo SQLite activo, el espacio disponible en el volumen, el espacio interno reutilizable y los tamaños de los informes, los XML parciales y los diagnósticos guardados.

## v0.1.0-rc.25 · 2026-11-23

- El PDF del inventario incluye el DNS revisado, las direcciones resueltas, la versión comprobada de Nmap y la revisión del perfil cuando están guardados.

- SQLite usa índices para consultar informes y ejecuciones por fecha, localizar ejecuciones por IP y relacionarlas con sus informes.

- Perfiles muestra la fecha de guardado y revisa que la edición o la eliminación correspondan a la versión que se abrió. Cada ejecución conserva la revisión del perfil utilizado.

- Windows reintenta retirar una copia temporal del historial si otro proceso la mantiene abierta durante un instante.

## v0.1.0-rc.24 · 2026-11-23

- Los perfiles y el formulario personalizado admiten rangos cortos de puertos. La revisión los convierte en una lista explícita de hasta 32 puertos distintos.

- La comparación de puertos conserva la IP elegida si cambia el orden de las direcciones del XML y muestra los cambios en direcciones secundarias.

- Las ejecuciones se pueden filtrar por el perfil registrado. El JSON conserva el identificador del perfil usado al confirmar.

- Desde una ejecución finalizada puedes cargar su IP y sus opciones en un borrador editable para una nueva revisión.

- El historial y la comparación también buscan por el nombre DNS revisado y el perfil registrado en el escaneo.

## v0.1.0-rc.23 · 2026-11-23

- Las rutas con sesión comprueban el origen también al leer informes y evidencias. Los POST desde otro puerto local se rechazan si el navegador los marca como procedentes de otro origen del mismo sitio.

- Comparar informes permite buscar y paginar el historial sin perder los informes seleccionados, incluso si están en páginas distintas.

- Perfiles ofrece las plantillas editables TCP rápido y Saludos SSH y SMTP. Puedes revisar los parámetros antes de guardar el perfil.

- CyberScanner registra la huella del XML parcial y la verifica al descargarlo. Si el archivo falta o cambió, el ZIP de la ejecución conserva el diagnóstico disponible e indica el problema.

## v0.1.0-rc.22 · 2026-11-23

- SQLite aplica los filtros y la paginación del historial de informes. La aplicación carga solo las filas de la página visible.

## v0.1.0-rc.21 · 2026-11-23

- Diagnóstico de Nmap muestra las opciones de inventario, los avisos de la comprobación de versión y la guía oficial de instalación para la plataforma.

- Copia del historial muestra el tamaño de cada base recuperada y el espacio total de esas bases.

- Si falla la escritura del XML de un escaneo, CyberScanner intenta guardar su estado y diagnóstico. La ejecución indica qué información faltó.

## v0.1.0-rc.20 · 2026-11-23

- El historial divide los informes en páginas de 25 y conserva la búsqueda y los filtros al navegar.

- Configuración permite restringir los escaneos a una lista de direcciones IP. Si el alcance cambia antes de iniciar, la revisión caduca.

## v0.1.0-rc.19 · 2026-11-23

- Los perfiles y escaneos personalizados admiten un límite de 5 a 60 segundos. La revisión y las evidencias conservan el límite elegido.

- En Linux, el cierre forzado de CyberScanner termina el grupo de procesos de Nmap, incluido el ejecutable con capacidades de archivo de Kali.

## v0.1.0-rc.18 · 2026-11-23

- El historial de ejecuciones filtra por nombre DNS, IP, estado y fechas de inicio UTC, y muestra hasta 25 filas por página.

- El formulario acepta nombres DNS y permite elegir una sola dirección resuelta. Si la resolución cambia antes de confirmar, la revisión caduca.

- La revisión comprueba la versión de Nmap. Si la instalación ya no responde igual al confirmar, CyberScanner pide una nueva revisión.

- El navegador verifica un ZIP de evidencias contra su manifiesto SHA-256 y muestra qué archivos coinciden, difieren o faltan.

## v0.1.0-rc.17 · 2026-11-23

- La apertura y la descarga directa detectan informes o XML ausentes y comprueban sus huellas guardadas. La comparación y el seguimiento comprueban la huella del XML antes de usarlo.

- El editor de perfiles muestra una vista previa de los argumentos de Nmap con ejemplos IPv4 e IPv6.

- **Copia del historial** permite cargar un respaldo SQLite desde el navegador y abrirlo en una sesión separada. Las copias recuperadas se pueden volver a abrir desde la misma pantalla.

- La comparación de informes y el seguimiento por IP detectan certificados TLS distintos por su huella SHA-256. El PDF de comparación incluye las dos huellas.

- Las ejecuciones guardan los argumentos revisados de Nmap, la plataforma y el momento en que el usuario declaró tener permiso. Los datos se pueden consultar en el detalle, el informe y el JSON de evidencias.

- El selector de certificados TLS y el diagnóstico muestran los requisitos, categorías NSE y disponibilidad de `ssl-cert`. Los perfiles que pierden compatibilidad requieren revisión.
- La revisión previa muestra los parámetros efectivos que se pasarán a Nmap.
- Los perfiles y los escaneos personalizados pueden leer certificados TLS con `ssl-cert`. La revisión muestra la opción y los informes incluyen los datos del certificado observado.
- Los perfiles y los escaneos personalizados permiten reconocer SSH y SMTP leyendo su saludo inicial. El informe distingue esta observación de la estimación por puerto y conserva el XML original de Nmap.

## v0.1.0-rc.16

- La opción `-restore` valida una copia descargada del historial y arranca CyberScanner en una carpeta nueva con los informes, ejecuciones y perfiles recuperados.

## v0.1.0-rc.15

- El seguimiento acepta el nombre exacto de un equipo y muestra las IP observadas para elegir su historial.
- La vista ordena todos los informes de una IP por fecha de observación y permite recorrerlos en páginas de 20.

## v0.1.0-rc.14

- Exportación local a PDF de informes de inventario y comparaciones de puertos y servicios.

## v0.1.0-rc.13

- El seguimiento de equipos reúne las observaciones históricas de una IP y compara sus puertos abiertos y sus servicios entre los dos informes más recientes de la vista.

## v0.1.0-rc.12

- El historial permite descargar una copia SQLite con los informes, las ejecuciones y los perfiles. La pantalla explica cómo abrirla en una carpeta separada.

## v0.1.0-rc.11

- Los escaneos completados permiten incluir el diagnóstico de Nmap en el ZIP mediante una opción desmarcada de inicio.

## v0.1.0-rc.10

- Los escaneos cerrados sin completar se pueden exportar como ZIP con su estado, diagnóstico y XML parcial disponible, junto a un manifiesto SHA-256.

## v0.1.0-rc.9 · 2026-11-14

- El detalle de cada ejecución conserva el código de salida disponible y hasta 2 KiB de mensajes de diagnóstico de Nmap. Si se alcanza ese límite, la interfaz lo indica.

## v0.1.0-rc.8 · 2026-11-14

- El historial de ejecuciones permite combinar filtros por IP y estado. Muestra la duración de las ejecuciones cerradas y enlaza sus evidencias o el XML parcial disponible.

## v0.1.0-rc.7 · 2026-11-14

- El HTML del ZIP incluye enlaces relativos al XML, al inventario JSON y al manifiesto SHA-256 para consultarlos sin conexión tras extraer el paquete.

## v0.1.0-rc.6 · 2026-11-14

- El historial encuentra informes por dirección IPv4, IPv6 y nombre de equipo. Al actualizar, la búsqueda se habilita también para los informes anteriores.

## v0.1.0-rc.5 · 2026-11-14

- Los informes HTML nuevos incluyen el inicio, el fin, el estado y la duración que registra CyberScanner.
- El JSON exportado de un escaneo incluye su objetivo, perfil, puertos solicitados y marcas de tiempo. También está disponible al exportar escaneos ya guardados.

## v0.1.0-rc.4 · 2026-11-14

- El historial permite eliminar una ejecución finalizada y sus evidencias locales en una sola operación, previa confirmación.

## v0.1.0-rc.3 · 2026-11-14

- CyberScanner guarda la huella SHA-256 del HTML al crear el informe y verifica el HTML y el XML antes de exportar el ZIP.
- Los informes anteriores conservan sus archivos. Para esos informes, la aplicación verifica la huella histórica del XML y calcula la del HTML al exportar.

## v0.1.0-rc.2 · 2026-11-12

- Licencia MIT para el código de CyberScanner, con atribución a Daniel Serrano Rodríguez.
- Paquetes de Windows y Linux con el texto de la licencia y los avisos de terceros.

## v0.1.0-rc.1 · 2026-11-12

- Escaneo TCP manual con Nmap sobre una dirección IP revisada y confirmada. Incluye perfiles reutilizables, cancelación y diagnóstico de la instalación.
- Registro persistente de ejecuciones, recuperación de estados interrumpidos y descarga de XML parcial cuando esté disponible.
- Importación de XML, informes HTML, búsqueda y gestión del historial y comparación de puertos y servicios observados.
- Exportación de evidencias en ZIP con XML, HTML, inventario JSON y manifiesto SHA-256.
- Paquetes portátiles x86-64 para Windows y Linux, con guía de instalación, ejemplos y avisos de terceros.
