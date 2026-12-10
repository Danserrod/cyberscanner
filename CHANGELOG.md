# Cambios de CyberScanner

## v0.1.0-rc.182 · 2026-12-10

- La comparación presenta las estimaciones de sistema operativo que difieren entre dos inventarios XML para la misma IP. El HTML, el PDF y el JSON conservan los porcentajes de ambos informes.
- El cierre libera explícitamente el bloqueo de un escaneo para que la recuperación pueda adquirirlo en cuanto termine el titular.

## v0.1.0-rc.181 · 2026-12-10

- El diagnóstico, la revisión y las evidencias muestran el SHA-256 del ejecutable de Nmap. Si se reemplaza el ejecutable por otra compilación con la misma versión, CyberScanner pide revisar de nuevo el escaneo.

## v0.1.0-rc.180 · 2026-12-10

- El inventario de un XML recién importado muestra las coincidencias de sistema operativo informadas por Nmap. El HTML, el PDF y el JSON presentan los porcentajes como estimaciones y la evidencia conserva el XML original.

## v0.1.0-rc.179 · 2026-12-10

- El acta de validación identifica los ZIP y el ejecutable probados por su SHA-256 y registra la plataforma y la fecha UTC. Cuando se coteja un candidato anterior, conserva también sus huellas.

## v0.1.0-rc.178 · 2026-12-10

- El verificador de paquetes comprueba la lectura opcional de saludos SSH y SMTP en bucle local y que los informes conserven la identificación del servicio tras reiniciar.

## v0.1.0-rc.177 · 2026-12-10

- La lectura TLS comprueba que Nmap responde también al abrir el editor, previsualizar y guardar un perfil. La revisión de un escaneo TLS muestra la huella del script que se conservará en las evidencias.

## v0.1.0-rc.176 · 2026-12-10

- El verificador de paquetes comprueba el rechazo de una revisión cuando Nmap falta, devuelve una versión no reconocida o falla por un permiso simulado. El recorrido en bucle local comprueba que editar y eliminar un perfil conserva sus ejecuciones anteriores.

## v0.1.0-rc.175 · 2026-12-10

- La lectura de certificados TLS admite también la copia revisada de `ssl-cert` que distribuye Linux Mint 22.1 con Nmap 7.94SVN. Los informes calculan la huella SHA-256 cuando esa copia devuelve el certificado y omite la huella.
- Las nuevas ejecuciones TLS conservan la huella del script en la revisión y en las evidencias. El verificador de paquetes coteja el certificado informado con el de un servicio creado en bucle local.

## v0.1.0-rc.174 · 2026-12-10

- El verificador de paquetes comprueba la protección de las solicitudes locales, los enlaces del informe sin conexión y la detección de un XML modificado en un ZIP de evidencias.
- La compactación indica si queda pendiente consolidar el WAL cuando una lectura mantiene abierta su instantánea.

## v0.1.0-rc.173 · 2026-12-10

- El verificador de paquetes comprueba la terminación de un proceso simulado al cancelar, vencer el plazo o cerrar CyberScanner a la fuerza. También comprueba la recuperación del historial y del turno de ejecución.

## v0.1.0-rc.172 · 2026-12-10

- Perfiles y Nuevo escaneo incluyen una plantilla editable de certificados TLS e indican cuándo la instalación requiere revisar `ssl-cert`.

## v0.1.0-rc.171 · 2026-12-10

- El verificador de paquetes prueba la selección de una IP directa, de una lista y de un bloque CIDR con Nmap en bucle local. Comprueba que cada ejecución conserva su propio informe y ZIP al reiniciar.

## v0.1.0-rc.170 · 2026-12-10

- Nuevo escaneo permite elegir una IP de un bloque CIDR IPv4 o IPv6 de hasta 16 direcciones. La revisión y las evidencias conservan el bloque normalizado y el destino efectivo.

## v0.1.0-rc.169 · 2026-12-10

- Nuevo escaneo admite listas de hasta 16 direcciones individuales. Indica los duplicados, aplica la política del historial y permite revisar y confirmar una dirección para la ejecución.

## v0.1.0-rc.168 · 2026-12-10

- El verificador de paquetes puede probar Nmap con un servicio TCP temporal en bucle local. Registra la versión de Nmap y comprueba el perfil, las huellas y el historial tras reiniciar.

## v0.1.0-rc.167 · 2026-12-10

- Nuevo escaneo permite cargar una plantilla en el borrador editable, conservando el destino escrito y el paso de confirmación.

## v0.1.0-rc.166 · 2026-12-10

- Perfiles añade las plantillas editables **Descubrimiento básico** e **Inventario de puertos TCP** para una dirección confirmada.

## v0.1.0-rc.165 · 2026-12-09

- `-run-out` guarda el listado de ejecuciones en un archivo JSON o CSV nuevo. El CSV se escribe por filas y solo queda disponible si la consulta termina correctamente.

## v0.1.0-rc.164 · 2026-12-09

- La auditoría web permite reconstruir el índice y sus metadatos cuando todos los XML se pueden verificar y leer. La aplicación comprueba de nuevo las huellas al aplicar la reconstrucción.

## v0.1.0-rc.163 · 2026-12-09

- Al verificar o recuperar una copia en la interfaz puedes elegir el cotejo del índice con los XML originales. La vista y el acta muestran por separado las discrepancias del índice, los metadatos y los XML.

## v0.1.0-rc.162 · 2026-12-09

- `-backup-check-index-from-xml` permite cotejar los metadatos y el índice de una copia con sus XML verificados antes de guardarla o recuperarla. El acta indica cuando el esquema es anterior al índice.

## v0.1.0-rc.161 · 2026-12-09

- La auditoría del seguimiento en la interfaz compara el índice con los XML originales verificados cuando se elige esa referencia. La descarga JSON conserva los recuentos y los informes afectados.

## v0.1.0-rc.160 · 2026-12-09

- `-audit-host-index-from-xml` coteja el índice y los metadatos de seguimiento con los XML originales tras verificar sus huellas. El acta distingue las diferencias del índice de las evidencias que no se pudieron comprobar.

## v0.1.0-rc.159 · 2026-12-09

- `-protect-report` y `-protect-run` guardan una protección de caducidad desde terminal. `-retention-reason` añade o actualiza su motivo y se conserva la fecha original si la protección ya existía.

## v0.1.0-rc.158 · 2026-12-09

- Uso del historial permite revisar el espacio reutilizable y compactar SQLite. La página muestra el tamaño anterior, el posterior y si queda pendiente consolidar el WAL.

## v0.1.0-rc.157 · 2026-12-09

- `-retention-settings` consulta el plazo de caducidad sugerido. `-set-retention-days` guarda la misma preferencia que Configuración para el historial indicado.

## v0.1.0-rc.156 · 2026-12-09

- `-retention-out` guarda la vista previa de caducidad en JSON o CSV en un archivo nuevo. El archivo queda disponible tras completar la consulta.

## v0.1.0-rc.155 · 2026-12-09

- `-report-html -report-out` reutiliza el búfer de la consulta al guardar el HTML original. La huella se comprueba antes de confirmar el archivo de salida.

## v0.1.0-rc.154 · 2026-12-09

- `-compact-history` recupera espacio en disco después de retirar registros y muestra el uso de SQLite antes y después. Si el WAL sigue en uso, el resultado indica que queda pendiente consolidarlo.

## v0.1.0-rc.153 · 2026-12-09

- Copia del historial permite comprobar el índice de equipos al verificar o recuperar un archivo. En Copias recuperadas, la misma opción añade los resultados del índice a la vista y al acta JSON.

## v0.1.0-rc.152 · 2026-12-09

- `-backup-check-index` comprueba también el índice de equipos con `-verify-recovery`, `-restore` y `-save-recovery`. Si hay diferencias, la recuperación se detiene antes de instalar la copia.

## v0.1.0-rc.151 · 2026-12-09

- `-verify-recovery` y `-export-recovery` aceptan carpetas del historial relativas al directorio de trabajo. Las instantáneas de SQLite resuelven también las carpetas temporales relativas.

## v0.1.0-rc.150 · 2026-12-09

- La migración y la reconstrucción del índice de equipos reutilizan la sentencia SQLite de inserción durante la operación.

## v0.1.0-rc.149 · 2026-12-09

- Las copias ZIP completas y selectivas admiten destinos relativos. `-verify-temp-dir` también admite carpetas relativas para comprobar un ZIP.

## v0.1.0-rc.148 · 2026-12-09

- `-backup-limit` permite elegir cuánto detalle incluyen las actas de `-verify-backup` y `-verify-recovery`. Mantiene los totales y permite solicitar todas las discrepancias de una recuperación guardada.

## v0.1.0-rc.147 · 2026-12-09

- `-verify-backup -backup-check-index` comprueba también la coherencia del índice de equipos de una copia y guarda sus diferencias en el acta cuando se solicita.

## v0.1.0-rc.146 · 2026-12-09

- El listado JSON incremental codifica los informes en grupos de 128 filas y conserva los bytes de la exportación.

## v0.1.0-rc.145 · 2026-12-09

- Copia del historial ofrece una auditoría del índice de equipos con los totales y enlaces a los informes afectados. El resultado se puede descargar en JSON.

## v0.1.0-rc.144 · 2026-12-09

- `-rebuild-host-index-from-xml` recupera los metadatos de seguimiento con los XML originales cuyas huellas coinciden. El índice y los metadatos se guardan en la misma transacción.

## v0.1.0-rc.143 · 2026-12-09

- `-rebuild-host-index` reconstruye en una transacción los términos del seguimiento a partir de los metadatos guardados y devuelve los recuentos en JSON.

## v0.1.0-rc.142 · 2026-12-09

- `-audit-host-index` comprueba los términos del seguimiento de equipos y registra en JSON los que faltan, sobran o hacen referencia a informes ausentes. La auditoría conserva los totales cuando se limita el detalle.

## v0.1.0-rc.141 · 2026-12-09

- `-list-reports -report-out` guarda un listado JSON de forma incremental, con todos los filtros y la paginación solicitada. El archivo queda disponible al completarse la consulta.

## v0.1.0-rc.140 · 2026-12-09

- `-report-xml` y `-report-html` exportan desde terminal los archivos guardados de un informe. `-report-out` permite guardar también la comparación en JSON.

## v0.1.0-rc.139 · 2026-12-09

- `-verify-backup` admite `-backup-receipt` para guardar un acta JSON con la fecha UTC, los recuentos, el resultado y la huella de una copia. También guarda el acta cuando hay discrepancias de evidencias.

## v0.1.0-rc.138 · 2026-12-09

- Las copias SQLite guardadas o recuperadas sincronizan el archivo con el volumen antes de instalarlo. El manifiesto y la procedencia se sincronizan antes de que la copia aparezca en el destino.

## v0.1.0-rc.137 · 2026-12-09

- `-save-recovery` registra una copia externa en Copias recuperadas. Devuelve su identificador, tamaño y procedencia en JSON y deja la copia lista para abrirse más tarde.

## v0.1.0-rc.136 · 2026-12-09

- `-verify-temp-dir` permite verificar una copia ZIP en otro volumen temporal y retira el archivo de trabajo al terminar o rechazar la copia.

## v0.1.0-rc.135 · 2026-12-09

- `-retention-zip` guarda el respaldo de una selección de caducidad revisada en un ZIP nuevo. Comprueba la clave antes de preparar la copia y conserva el historial de origen.

## v0.1.0-rc.134 · 2026-12-09

- La vista previa de caducidad exporta todas sus páginas en CSV. Conserva el orden, la clave de selección, los totales y el plazo comparado cuando se indica.

## v0.1.0-rc.133 · 2026-12-09

- Uso del historial muestra el tamaño del WAL y otros archivos auxiliares de SQLite. `-history-storage` ofrece en JSON el desglose en bytes, el espacio reutilizable y el espacio disponible en el volumen.

## v0.1.0-rc.132 · 2026-12-09

- `-backup-zip` guarda una copia completa del historial en un ZIP nuevo con un manifiesto SHA-256. La instantánea incluye las escrituras de SQLite ya confirmadas y se prepara en el volumen del destino.

## v0.1.0-rc.131 · 2026-12-09

- El CSV incremental de informes agrupa escrituras en bloques de hasta 64 KiB antes de confirmar el archivo.

## v0.1.0-rc.130 · 2026-12-09

- La lista de copias recuperadas se descarga en CSV con el filtro vigente. Incluye el archivo de origen y su SHA-256 cuando están disponibles. La terminal ofrece el mismo CSV con `-list-recoveries -recovery-list-csv`.

## v0.1.0-rc.129 · 2026-12-09

- `-audit-out` guarda la auditoría en JSON o CSV. `-verify-recovery` admite `-recovery-out` para guardar el acta JSON. Si hay discrepancias, el archivo queda guardado y la terminal devuelve el estado de error.

## v0.1.0-rc.128 · 2026-12-09

- El CSV de la lista de informes se escribe fila a fila cuando se guarda con `-report-out`. El archivo completo se instala al terminar y conserva los mismos filtros y formato.

## v0.1.0-rc.127 · 2026-12-09

- Los archivos de exportación de terminal aparecen en su destino una vez completos. Si la escritura se interrumpe o dos exportaciones compiten por la misma ruta, CyberScanner conserva el archivo existente.

## v0.1.0-rc.126 · 2026-12-09

- La auditoría de evidencias se descarga en CSV. El archivo conserva los recuentos completos y distingue las discrepancias incluidas del número de detalles omitidos.

## v0.1.0-rc.125 · 2026-12-09

- Protecciones guardadas exporta a CSV todas las coincidencias, con sus motivos y fechas UTC. Desde terminal se puede añadir `-retention-hold-csv` al listado y aplicar la misma búsqueda.

## v0.1.0-rc.124 · 2026-12-09

- Los detalles de un informe o ejecución muestran el motivo de su protección y enlazan con las protecciones que se aplican por registros vinculados.

## v0.1.0-rc.123 · 2026-12-09

- Seguimiento de equipos puede descargar en un solo CSV todas las observaciones de una IP dentro del intervalo elegido. Conserva los vínculos históricos y el recuento de informes que no se pudieron verificar.

## v0.1.0-rc.122 · 2026-12-09

- Seguimiento de equipos filtra por fechas UTC al consultar una IP o un nombre. La paginación, los enlaces a direcciones y las descargas conservan el intervalo.

## v0.1.0-rc.121 · 2026-12-09

- Protecciones guardadas permite buscar por identificador, nombre o motivo. El listado JSON y `-list-retention-holds -retention-hold-query` aplican la misma búsqueda.

## v0.1.0-rc.120 · 2026-12-09

- Puedes anotar el motivo de una protección de caducidad guardada. El motivo se conserva al respaldar el historial y figura en el JSON de protecciones.

## v0.1.0-rc.119 · 2026-12-09

- La auditoría lee las evidencias pequeñas junto con sus huellas guardadas. Las evidencias grandes se siguen leyendo por fragmentos para acotar la memoria.

## v0.1.0-rc.118 · 2026-12-09

- El esquema 18 indexa las direcciones y los nombres exactos del seguimiento de equipos. Las copias anteriores reconstruyen los términos al abrirse y las copias selectivas conservan los términos de sus informes.

## v0.1.0-rc.117 · 2026-12-09

- La exportación CSV del historial escribe cada fila al leerla de SQLite. La descarga conserva los filtros, el orden y las columnas.

## v0.1.0-rc.116 · 2026-12-09

- La importación web de varios XML ya puede completar un lote cuando la carpeta temporal del sistema no está disponible. Conserva los límites de tamaño y el guardado en una sola transacción.

## v0.1.0-rc.115 · 2026-12-08

- `-export-recovery ID -recovery-out RUTA` exporta una copia recuperada como ZIP con manifiesto SHA-256. Incluye los cambios confirmados en SQLite y falla si el destino ya existe.

## v0.1.0-rc.114 · 2026-12-08

- `-verify-recovery ID` comprueba una copia guardada sin abrir otra sesión. El acta JSON incluye el identificador, la fecha, la huella de la instantánea y las discrepancias detectadas.

## v0.1.0-rc.113 · 2026-12-08

- `-save-local-backup` guarda una copia completa verificada en Copias recuperadas. Devuelve los datos de la copia en el mismo formato que una entrada de `-list-recoveries`.

## v0.1.0-rc.112 · 2026-12-08

- Si dos instancias intentan guardar un nombre distinto para la misma copia, solo se aplica el primer cambio. La otra instancia conserva el nombre guardado y puede volver a consultarlo antes de editar.

## v0.1.0-rc.111 · 2026-12-08

- **Guardar copia local verificada** guarda una instantánea completa del historial en Copias recuperadas y comprueba su estructura y evidencias antes de mostrarla en la lista. La operación conserva la sesión recuperada que esté abierta.

## v0.1.0-rc.110 · 2026-12-08

- La comprobación de caducidad reutiliza los datos temporales de cada fila al calcular la revisión. Conserva el valor de la revisión para selecciones idénticas.

## v0.1.0-rc.109 · 2026-12-08

- Ejecuciones descarga una lista CSV con todas las coincidencias de los filtros. Conserva el nombre registrado, los tiempos en UTC, el estado, la duración conocida y los datos de las evidencias.

## v0.1.0-rc.108 · 2026-12-08

- El historial descarga la lista filtrada de informes en CSV con identificador, origen, fecha UTC, recuentos y tamaño de evidencias. La terminal ofrece el mismo listado con `-list-reports -report-list-csv`.

## v0.1.0-rc.107 · 2026-12-08

- El verificador de paquetes acepta `--full` para activar toda la batería funcional disponible. Conserva los indicadores individuales para comprobar candidatos anteriores.

## v0.1.0-rc.106 · 2026-12-08

- Seguimiento de equipos ofrece un CSV con una fila por observación de la página actual al consultar por IP y una fila por dirección observada al consultar por nombre. El archivo conserva el número de informes que no se pudieron verificar.

## v0.1.0-rc.105 · 2026-12-08

- La comparación de informes se puede descargar en CSV. Incluye la IP elegida, las direcciones que solo figuran en uno de los informes y las diferencias de puertos, servicios y certificados.

## v0.1.0-rc.104 · 2026-12-08

- El inventario se puede descargar en CSV desde Evidencias o con `-report-csv`. Incluye los puertos, los recuentos agrupados y las huellas TLS observadas.

## v0.1.0-rc.103 · 2026-12-08

- **Descargar lista JSON** exporta las protecciones guardadas de todas las páginas. `-list-retention-holds` genera el mismo archivo desde terminal.

## v0.1.0-rc.102 · 2026-12-08

- Puedes guardar y quitar protecciones desde las evidencias de un informe y el detalle de una ejecución. La pantalla indica cuándo se aplica la protección de otro registro vinculado.

## v0.1.0-rc.101 · 2026-12-08

- **Guardar protección** conserva un informe o una ejecución en las revisiones de caducidad posteriores. Las protecciones se guardan por historial desde el esquema 17 y se incluyen en las copias completas.

## v0.1.0-rc.100 · 2026-12-08

- La copia comprobada de caducidad se prepara en el volumen de Copias recuperadas. La selección se escribe y verifica en un único SQLite antes de instalarlo.

## v0.1.0-rc.99 · 2026-12-08

- **Guardar copia comprobada** guarda la selección de caducidad en Copias recuperadas, con su huella de origen. La revisión sigue abierta para que el usuario decida si confirma la retirada.

## v0.1.0-rc.98 · 2026-12-08

- La revisión de caducidad caduca si cambia una huella registrada de las evidencias, un diagnóstico, el estado de una ejecución o el informe al que está vinculada. Se vuelve a pedir la revisión aunque los recuentos y tamaños sean iguales.

## v0.1.0-rc.97 · 2026-12-03

- Al crear o recuperar una copia, CyberScanner conserva el SQLite y el manifiesto que otra operación haya creado en el destino mientras se preparaba la copia.

## v0.1.0-rc.96 · 2026-12-03

- La recuperación en el navegador confirma el guardado después de escribir el nombre y la huella de origen. Si falla esa escritura, la copia incompleta queda fuera de la lista y se puede reintentar.

## v0.1.0-rc.95 · 2026-12-03

- **Descargar lista JSON** exporta las copias recuperadas que coinciden con la búsqueda, incluidas las de otras páginas. `-list-recoveries` genera el mismo JSON desde la terminal.

## v0.1.0-rc.94 · 2026-12-03

- Puedes asignar un nombre a una copia recuperada y usarlo para buscarla. El nombre se guarda junto a la copia y permanece después de reiniciar.

## v0.1.0-rc.93 · 2026-12-03

- `-restore-only` verifica y prepara una copia en una carpeta nueva sin iniciar una sesión. Admite ZIP, archivos SQLite y carpetas de respaldo.

## v0.1.0-rc.92 · 2026-12-03

- Puedes preparar otra recuperación y verificar o descargar copias mientras una sesión recuperada sigue abierta. Para abrir otra sesión, cierra la anterior.

## v0.1.0-rc.91 · 2026-12-03

- **Copias recuperadas** permite buscar por nombre de origen, SHA-256 o identificador. El filtro se conserva al paginar y al verificar una copia.

## v0.1.0-rc.90 · 2026-12-03

- **Copias recuperadas** muestra las copias de 25 en 25. Si acabas de guardar o verificar una, la interfaz muestra la página donde aparece. Abrir, descargar o verificar una copia consulta su carpeta directamente.

## v0.1.0-rc.89 · 2026-12-03

- Las copias recuperadas se pueden verificar sin abrir. El acta JSON identifica la copia y registra la huella de la instantánea y las discrepancias encontradas en sus evidencias.

## v0.1.0-rc.88 · 2026-12-03

- **Copias recuperadas** permite descargar una copia guardada como ZIP con manifiesto SHA-256 sin abrir una sesión. El ZIP incluye los cambios confirmados en SQLite.

## v0.1.0-rc.87 - 2026-12-03 (candidato local)

- **Recuperar sin abrir** valida la copia y la guarda en un historial separado sin iniciar una sesión. La interfaz señala la copia guardada y permite abrirla tras reiniciar.
- El verificador de paquetes puede comprobar ese recorrido, incluido el rechazo de una huella incorrecta y la conservación del historial principal.

## v0.1.0-rc.86 - 2026-12-03 (candidato local)

- La interfaz permite descargar un acta JSON de la verificación de una copia sin recuperarla. Incluye la fecha UTC, el SHA-256, los recuentos y si hubo discrepancias o evidencias antiguas sin huella.
- El verificador de paquetes comprueba el historial tras reiniciar, el rechazo de copias dañadas y, cuando se solicita, la equivalencia del acta web con la verificación en terminal.

## v0.1.0-rc.85 · 2026-12-02

- El empaquetador coteja las entradas de Windows y Linux antes de compilar y antes de sustituir los archivos. Si detecta un cambio de código, recursos o documentos, conserva la distribución anterior.

## v0.1.0-rc.84 · 2026-12-02

- En Configuración se puede guardar un plazo de caducidad sugerido para el historial abierto. El historial conserva el ajuste al recuperarlo desde una copia completa o selectiva.

## v0.1.0-rc.83 · 2026-12-02

- El navegador verifica y recupera directamente los ZIP de copia de CyberScanner. Comprueba el manifiesto y conserva el nombre del archivo y la huella de la base al abrir la sesión recuperada.

## v0.1.0-rc.82 · 2026-12-02

- La terminal puede verificar y recuperar directamente el ZIP de una copia de CyberScanner. Comprueba el manifiesto incluido antes de instalar el historial.

## v0.1.0-rc.81 · 2026-12-02

- El navegador puede descargar la copia completa del historial o una selección de caducidad como ZIP con `historial.db` y `SHA256SUMS`.

## v0.1.0-rc.80 · 2026-12-02

- El empaquetado sustituye los ejecutables sueltos, los ZIP y el manifiesto en una misma operación. Si falla una sustitución, repone los archivos anteriores de las dos carpetas.

## v0.1.0-rc.79 · 2026-12-02

- La vista previa de caducidad y su descarga JSON calculan los recuentos y la clave de la selección en una sola lectura de los registros.

## v0.1.0-rc.78 · 2026-12-02

- La vista previa de caducidad permite proteger un informe o una ejecución desde su fila y quitar esa protección sin volver a introducir el plazo ni el corte.
- El verificador de paquetes comprueba los enlaces para conservar un informe y quitar su protección. Puede cotejar los ejemplos y la documentación de los ZIP con la fuente.

## v0.1.0-rc.77 · 2026-12-02

- La vista previa de caducidad sugiere 90 días. Permite conservar registros por identificador y retirar la selección mediante una confirmación manual que comprueba que siga vigente.

## v0.1.0-rc.76 · 2026-11-26

- La comprobación de compilación coteja los binarios de los ZIP con una compilación directa de la fuente y conserva los finales de línea de las plantillas incrustadas.

## v0.1.0-rc.75 · 2026-11-26

- El acta de la batería compilada registra la duración, las pruebas omitidas y las que quedaron sin finalizar al interrumpirse una tanda.

## v0.1.0-rc.74 · 2026-11-26

- Reabrir un historial recuperado tiene en cuenta las transacciones confirmadas en WAL. Las comprobaciones de SQLite usan una misma instantánea.

## v0.1.0-rc.73 · 2026-11-26

- El verificador de paquetes confirma la arquitectura de los dos ejecutables y comprueba que se incluyan avisos para cada módulo declarado y para las fuentes integradas.

## v0.1.0-rc.72 · 2026-11-26

- La verificación y la recuperación rechazan fechas ilegibles en los informes, las ejecuciones y los perfiles antes de instalar una copia SQLite.

## v0.1.0-rc.71 · 2026-11-26

- Copia del historial puede descargar la auditoría en JSON. Conserva todos los recuentos y el detalle de hasta 100 discrepancias.

## v0.1.0-rc.70 · 2026-11-26

- El seguimiento por IP enlaza la primera observación legible de la página siguiente. Ordena los candidatos con sus metadatos y lee el XML individual al comprobar cada observación.

## v0.1.0-rc.69 · 2026-11-26

- Descargar una comparación PDF o JSON consulta los dos informes elegidos. El selector y sus recuentos se consultan al navegar por el historial.

## v0.1.0-rc.68 · 2026-11-26

- El verificador de paquetes comprueba que el navegador y la terminal exportan el mismo perfil, la misma página de ejecuciones y el mismo ZIP de una ejecución guardada con evidencias parciales.

## v0.1.0-rc.67 · 2026-11-26

- La verificación web de evidencias ZIP deja de leer el archivo cuando se cancela la solicitud. La terminal y el navegador comparten la misma comprobación de cancelación.

## v0.1.0-rc.66 · 2026-11-26

- Los inventarios PDF y JSON se generan con el XML guardado y los metadatos del informe. La consulta evita cargar el HTML al exportar estos formatos.

## v0.1.0-rc.65 · 2026-11-26

- La terminal verifica archivos y carpetas de respaldo indicados con rutas relativas. Al seguir un enlace simbólico también comprueba los registros SQLite asociados al archivo de destino.

## v0.1.0-rc.64 · 2026-11-26

- El último informe visible en Seguimiento de equipos enlaza la comparación con la observación anterior cuando esta abre la siguiente página y su XML supera las comprobaciones de integridad.

## v0.1.0-rc.63 · 2026-11-26

- La terminal detecta un registro WAL con datos o un journal de reversión activo antes de verificar o recuperar el archivo principal de SQLite y remite a la creación de una instantánea completa.

## v0.1.0-rc.62 · 2026-11-26

- Las auditorías de evidencias del navegador conservan todos los recuentos y acotan el listado de discrepancias. La terminal admite un límite explícito para su JSON.

## v0.1.0-rc.61 · 2026-11-26

- La batería de pruebas de Go se puede ejecutar fuera del repositorio. El repositorio incluye un comando portable para repetir tandas con semillas y conservar un acta de la validación.

## v0.1.0-rc.60 · 2026-11-26

- El seguimiento por IP o nombre guardado se exporta en JSON desde el navegador o desde terminal. Incluye referencias a los informes, cambios observados y recuentos de informes con evidencias que requieren revisión.

## v0.1.0-rc.59 · 2026-11-26

- El inventario normalizado se descarga directamente en JSON desde Evidencias o desde terminal.
- El listado de informes de terminal permite consultar una página con los mismos filtros, recuentos y orden que el historial web.

## v0.1.0-rc.58 · 2026-11-26

- Las compilaciones en paralelo usan archivos temporales independientes. El empaquetado conserva los artefactos anteriores si falla su sustitución.

## v0.1.0-rc.57 · 2026-11-26

- La terminal verifica y recupera carpetas de respaldo comprobando el manifiesto SHA-256 que generó CyberScanner.

## v0.1.0-rc.56 · 2026-11-26

- La copia selectiva se construye con los registros elegidos en una lectura consistente de SQLite y usa espacio temporal proporcional al archivo seleccionado.

## v0.1.0-rc.55 · 2026-11-26

- La recuperación permite verificar las huellas de las evidencias antes de instalar la copia. El navegador indica los registros afectados cuando detecta discrepancias.

## v0.1.0-rc.54 · 2026-11-26

- El repositorio incluye un verificador de los paquetes de Windows y Linux con acta JSON y recuperación reproducible de una versión anterior.

## v0.1.0-rc.53 · 2026-11-26

- El historial abierto admite comprobar todas las huellas guardadas desde el navegador o con `-audit-history`. El resultado indica qué evidencias faltan o difieren.

## v0.1.0-rc.52 · 2026-11-25

- La terminal puede listar los perfiles guardados y exportar un perfil en el mismo formato JSON que el navegador.

## v0.1.0-rc.51 · 2026-11-25

- El listado de informes desde terminal usa los filtros de fechas y puertos del historial. Incluye el tamaño de cada informe y permite ordenar por tamaño.

## v0.1.0-rc.50 · 2026-11-25

- La terminal comprueba las combinaciones de operaciones antes de abrir el historial y rechaza argumentos sueltos. La guía de instalación reúne ejemplos de consulta y exportación.

## v0.1.0-rc.49 · 2026-11-25

- La terminal permite guardar una selección de la vista previa de caducidad como SQLite con un manifiesto SHA-256.

## v0.1.0-rc.48 · 2026-11-25

- La vista previa de caducidad con sus filtros y el plazo comparado también está disponible como JSON desde terminal.

## v0.1.0-rc.47 · 2026-11-25

- La copia selectiva comprueba qué registros se revisaron. Si la selección cambió aunque coincidan los recuentos, solicita actualizar la vista previa.

## v0.1.0-rc.46 · 2026-11-25

- La terminal permite exportar el ZIP de una ejecución guardada sin informe asociado.

## v0.1.0-rc.45 · 2026-11-25

- La lista paginada de ejecuciones admite descarga JSON con los filtros aplicados desde el navegador y desde terminal.

## v0.1.0-rc.44 · 2026-11-25

- Los PDF de inventario y comparación se pueden generar desde terminal en un archivo nuevo.

## v0.1.0-rc.43 · 2026-11-25

- Desde terminal se pueden exportar las evidencias de un informe y verificar un ZIP contra su manifiesto SHA-256.

## v0.1.0-rc.42 · 2026-11-25

- La terminal puede listar informes y comparar dos identificadores en JSON. La comparación usa la misma validación de huellas y los mismos resultados que el navegador.

## v0.1.0-rc.41 · 2026-11-25

- Se pueden importar XML de Nmap en lote desde la terminal y obtener los identificadores guardados en JSON.

## v0.1.0-rc.40 · 2026-11-25

- Se pueden importar hasta ocho XML de Nmap en una sola operación. Un lote con un archivo inválido se rechaza completo.

## v0.1.0-rc.39 · 2026-11-25

- La lista de copias recuperadas muestra el nombre y el SHA-256 del archivo de origen.
- La terminal permite crear una copia SQLite con su manifiesto SHA-256 en una carpeta nueva.

## v0.1.0-rc.38 · 2026-11-25

- La verificación desde el navegador y la terminal puede contrastar las huellas guardadas del XML, el HTML y el XML parcial dentro de una copia.

## v0.1.0-rc.37 · 2026-11-25

- Al verificar una copia se pueden consultar el esquema, el tamaño y los recuentos de informes, ejecuciones y perfiles. La verificación por terminal admite salida JSON.
- Si cambian los recuentos tras mostrar la vista previa, la descarga de la copia de registros pide actualizarla.

## v0.1.0-rc.36 · 2026-11-25

- La vista previa compara dos plazos de conservación con la misma fecha de referencia y conserva ambos totales en el JSON.
- La carga, la verificación y la preparación de copias disponen de un plazo específico para transferencias largas.

## v0.1.0-rc.35 · 2026-11-25

- La vista previa de caducidad permite descargar una copia SQLite restaurable con los registros del corte.

## v0.1.0-rc.34 · 2026-11-25

- Al verificar o recuperar una copia, puedes indicar su SHA-256 esperado. Una diferencia impide instalar la copia.

## v0.1.0-rc.33 · 2026-11-25

- La verificación de copias del historial muestra el SHA-256 del archivo. La opción `-verify-backup` permite comprobar copias desde terminal, incluidas las de más de 256 MiB.
- La vista previa de caducidad permite ordenar por tamaño y conserva el orden en el JSON descargado.

## v0.1.0-rc.32 · 2026-11-25

- La vista previa de caducidad se puede descargar como JSON versionado con el corte UTC, el desglose del tamaño y el listado completo de registros afectados.
- Copia del historial permite verificar la compatibilidad y la integridad de una copia antes de abrir una recuperación.

## v0.1.0-rc.31 · 2026-11-25

- En Copia del historial, la vista previa de caducidad lista los informes y las ejecuciones afectados y desglosa los tamaños del HTML y el XML de informes, los XML parciales y los diagnósticos. La fecha de corte se conserva al paginar.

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
