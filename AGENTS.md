# CyberScanner

## Estado del proyecto

Actualizado el 23 de noviembre de 2026.

- **Versión previa publicada.** `v0.1.0-rc.30` está disponible en GitHub desde el 23 de noviembre de 2026 con los ZIP x86-64 de Windows y Linux y el manifiesto `SHA256SUMS`. Se descargaron los tres archivos públicos y se verificaron sus huellas. [Versión previa en GitHub](https://github.com/Danserrod/cyberscanner/releases/tag/v0.1.0-rc.30)
- **Fuente y compilación.** La etiqueta `v0.1.0-rc.30` apunta a `c1ac394`, el commit usado para compilar los ZIP en `codex/consolidar-rc16`. Dos compilaciones independientes coincidieron. Los paquetes locales están en `dist/paquetes/v0.1.0-rc.30` del espacio de entregas.

### Funcionalidades disponibles

- **Escaneo y perfiles.** Importa XML de Nmap y permite escanear puertos TCP de una IP revisada. Los perfiles se pueden crear a partir de plantillas, exportar en JSON e importar como borradores. Los argumentos efectivos se muestran antes de confirmar. Se puede recuperar la configuración de una revisión o una ejecución anterior. El estado y el tiempo transcurrido se actualizan conservando el foco del teclado. El historial conserva la cancelación, el diagnóstico y las ejecuciones interrumpidas.
- **Historial y comparación.** Los informes y las ejecuciones tienen búsqueda, filtros y paginación. Los informes se pueden ordenar por el tamaño del HTML y el XML. El seguimiento por IP o nombre exacto enlaza observaciones consecutivas. La comparación conserva la selección al cambiar de página, puede limitarse a una IP secundaria y detecta certificados TLS distintos cuando hay dos huellas SHA-256 para el mismo puerto abierto.
- **Informes y evidencias.** Los informes se descargan en HTML, XML original, PDF y ZIP con JSON y manifiesto SHA-256. La interfaz verifica el ZIP y la comparación se descarga en PDF o JSON. El PDF del inventario incluye los datos disponibles de la ejecución. Si una ejecución termina sin informe asociado, el ZIP conserva su estado, diagnóstico y XML parcial disponible. Ante un fallo de escritura, la última ejecución puede ofrecer los datos temporales que queden en memoria.
- **Copias y almacenamiento.** El historial se descarga como una instantánea de SQLite. La recuperación desde el navegador abre un historial separado en `recuperaciones`. Por terminal, `-restore` abre la copia en un directorio nuevo indicado mediante `-data-dir`. Puedes cancelar la operación con Ctrl+C. La interfaz indica el espacio disponible y distingue la falta de espacio al crear o recuperar copias, importar o guardar resultados.

### Validación de rc.30

- Pasaron 67 pruebas en Windows 11 Pro 26H2 x64 y 66 en Kali Rolling x86-64. Seis tandas con semillas independientes sumaron 402 pruebas aprobadas en Windows con Kali apagado y 396 en Kali. Los registros completos se guardaron en `qa/rc30` del espacio local de entregas.
- Los ZIP extraídos recuperaron copias de `rc.29` en ambos sistemas. Se comprobó el inventario IPv4 e IPv6 de bucle local con Nmap 7.991 y que la huella TLS del ZIP coincide con la del certificado de prueba. También pasaron la edición de revisiones, el traslado de perfiles, las exportaciones, la comparación por IPv6 y el ZIP de sesión tras un fallo de escritura simulado.
- La falta de espacio se comprobó con un límite de páginas de SQLite en una base de prueba. Las copias distinguen el volumen temporal del de recuperación y el historial informa del motivo cuando falla una importación o el guardado de un escaneo.

### Validación de rc.29

- Pasaron 65 pruebas en Windows 11 Pro 26H2 x64 y 64 en Kali Rolling x86-64. En los ZIP extraídos se verificaron el seguimiento, la comparación limitada a una IPv6 secundaria en HTML, PDF y JSON, la duración registrada y la recuperación de `rc.28`.
- En Chrome se comprobó que el tiempo estimado avanza sin perder el foco y deja de mostrarse cuando termina el escaneo. Con 3001 informes y 3000 ejecuciones sintéticos, las consultas de informes recientes y ejecuciones canceladas devolvieron las mismas filas y orden que `rc.25` en ambos sistemas. También se comprobaron la paginación por tamaño y los bytes del resumen de almacenamiento. Los registros están en `qa/rc29` del espacio local de entregas.

### Validación de rc.28

- Pasaron 65 pruebas en Windows 11 Pro 26H2 x64 y 64 en Kali Rolling x86-64. Seis tandas aleatorias por plataforma sumaron 390 pruebas aprobadas en Windows con Kali apagado y 384 en Kali. Los registros completos están en `qa/rc28` del espacio local de entregas.
- Los ZIP extraídos recuperaron copias de `rc.27` desde navegador y terminal. En ambos sistemas se verificaron Nmap 7.991 en bucle local, los PDF, el intercambio de perfiles y las huellas de evidencias. Se simuló un fallo al guardar un resultado para comprobar el ZIP de sesión y se comprobó la exportación de una ejecución tras eliminar su informe.

### Validación de rc.27

- Pasaron 63 pruebas en Windows 11 Pro 26H2 x64 y 62 en Kali Rolling x86-64. El JSON de perfil exportado en Windows conservó la misma huella al importarlo, editarlo y guardarlo como perfil nuevo en Kali.
- Los ZIP extraídos recuperaron copias de `rc.26` desde navegador y terminal. Se verificaron el borrador de la revisión, el inventario TCP en bucle local con Nmap 7.991, los PDF, el ZIP de evidencias y el resumen de almacenamiento. Registros en `qa/rc27/resultado-windows.json` y `qa/rc27/resultado-kali.json` del espacio local de entregas.

### Validación de rc.26

- Pasaron 60 pruebas en Windows 11 Pro 26H2 x64 y 59 en Kali Rolling x86-64. Los ZIP extraídos abrieron copias de `rc.25` desde el navegador y la terminal. Se comprobaron el orden de informes por tamaño, el resumen de almacenamiento, ambos PDF, las huellas y la verificación del ZIP de evidencias y el tamaño de un informe producido por Nmap 7.991 en bucle local.
- Los resultados y las huellas de los paquetes probados están en `qa/rc26/resultado-windows.json` y `qa/rc26/resultado-kali.json` del espacio local de entregas. [Cambios de rc.26](CHANGELOG.md#v010-rc26--2026-11-23)

### Validación de rc.25

- Los ZIP extraídos pasaron 60 pruebas en Windows 11 Pro 26H2 x64 y 59 en Kali Rolling x86-64. Con Nmap 7.991 se verificó el recorrido en bucle local IPv4 e IPv6. En ambos sistemas se recuperaron copias de `rc.24` desde el navegador y la terminal, se comprobaron los borradores de perfil obsoletos y se repitieron cinco cierres forzados, tres cancelaciones y dos límites de 5 segundos. En Windows también se comprobó el PDF con 16 direcciones y se compararon con `rc.24` las filas y páginas de un historial sintético de 3001 informes y 3000 ejecuciones.
- **Incidencia de Windows.** La primera tanda en orden aleatorio falló mientras corrían las pruebas de Kali. El registro no permitió aislar la causa. Las seis repeticiones posteriores pasaron en el Windows principal con Kali apagado (360 ejecuciones de prueba). Kali también completó seis repeticiones en orden aleatorio (354 ejecuciones de prueba).
- Los registros de los paquetes y las repeticiones están en `qa/rc25` del espacio local de entregas. Consulta `resultado-windows.json`, `resultado-kali.json`, `repeticion-windows-intento-inicial.json`, `repeticion-windows.json` y `repeticion-kali.json`. [Matriz de compatibilidad](README.md#pruebas-y-compatibilidad) · [Cambios de rc.25](CHANGELOG.md#v010-rc25--2026-11-23)

## Decisiones técnicas

- **Aplicación local.** Go 1.26 o posterior, servidor HTTP en `127.0.0.1`, plantillas HTML, CSS y JavaScript integrados en el binario. El arranque imprime el enlace de sesión. Conserva las comprobaciones de sesión, origen y CSRF, especialmente al añadir rutas que modifican el historial.
- **Persistencia.** SQLite mediante `modernc.org/sqlite`, con esquema 15. `historial.db` guarda el historial y sus evidencias, con índices por fecha, IP y relación entre ejecución e informe. Las migraciones son transaccionales y el informe se registra en la misma transacción que la finalización del escaneo. La copia usa `VACUUM INTO` y la recuperación valida el esquema, los índices esperados y la integridad de la base antes de instalarla.
- **Perfiles y trazabilidad.** La edición y la eliminación comprueban la revisión del perfil para evitar aplicar formularios obsoletos. Cada ejecución conserva su configuración revisada, incluidos los argumentos de Nmap, el destino efectivo, la versión de Nmap, la plataforma, la declaración de permiso en UTC y, si procede, el DNS resuelto y el identificador y la revisión del perfil. Los perfiles importados se abren como borradores y pasan por la validación al guardarse.
- **Alcance de escaneo.** Cada ejecución revisa y confirma manualmente una IPv4 o IPv6 y hasta 32 puertos TCP distintos. Las listas y los rangos cortos se convierten en puertos individuales. En un destino DNS se elige una única IP y se comprueba la resolución otra vez al confirmar. En Configuración se puede guardar una lista de IP permitidas para el historial, que se aplica antes de iniciar.
- **Ejecución de Nmap.** CyberScanner genera los argumentos a partir de las opciones revisadas y los pasa al proceso directamente. Se permite una ejecución activa por carpeta de datos. El límite configurable va de 5 a 60 segundos y el valor por defecto es 60 segundos. El diagnóstico se guarda con un máximo de 2 KiB. Windows usa un objeto de trabajo. En Linux, un supervisor termina el grupo privado de la ejecución al cerrarse el canal de la aplicación.
- **Inventario opcional.** Los saludos SSH y SMTP se identifican a partir del primer renglón que envía un servicio en un puerto TCP abierto del alcance confirmado. Para certificados TLS, la opción de inventario usa la copia revisada de `ssl-cert`, identificada por SHA-256 y con un límite de 6 segundos por intento. Ambas opciones están desactivadas por defecto y cuentan dentro del límite global.
- **Exportación.** El XML original se conserva byte a byte. El ZIP verifica las huellas guardadas y genera un manifiesto para sus archivos. Cuando incluye una copia HTML, sus enlaces son relativos. Los JSON de perfiles, comparaciones y evidencias están versionados. Los PDF se generan en Go mediante `fpdf` con fuentes Go incrustadas.
- **Distribución.** El código propio está bajo MIT. `scripts/package.ps1` compila para Windows y Linux x86-64 con `CGO_ENABLED=0` y empaqueta los avisos de terceros. Nmap y Npcap se instalan por separado. Consulta [las licencias](docs/LICENCIAS.md) al cambiar dependencias o el contenido de los paquetes.

## Desarrollo y validación

- La matriz activa del PRD para este ciclo es **Windows 11 Pro 26H2 x64 en el equipo principal** y **Kali GNU/Linux Rolling x86-64 en la VM existente**. Cuando ambas plataformas pasen, continúa con el siguiente trabajo acordado y reúne los avances hasta el siguiente hito relevante.
- Desde la raíz, usa `go test ./...`, `go vet ./...` y `go mod verify` según el cambio. En la VM de Kali se puede ejecutar la batería compilada para Linux desde Windows. Una compilación cruzada confirma que el código compila, y el resultado en Kali se registra al ejecutar la batería dentro de la VM.
- Para las pruebas del ejecutable, usa `-port 0`, una carpeta temporal con `-data-dir` y los archivos de `examples/`. Para verificar Nmap de extremo a extremo, usa un servicio temporal en `127.0.0.1` dentro de la plataforma de prueba.
- Para generar los paquetes, sigue [la guía de publicación](docs/PUBLICACION.md). Registra la versión probada, el sistema, la versión de Nmap y el resultado. Usa [el README](README.md) para el uso de la aplicación y [el changelog](CHANGELOG.md) para los cambios por candidato.

### Cambios de almacenamiento incluidos en rc.26

- **Uso del historial actual.** En Copia del historial se pueden consultar la ruta del SQLite activo, el tamaño del archivo, el espacio interno reutilizable y los tamaños de los informes, los XML parciales y los diagnósticos. Pasaron 60 pruebas en Windows y 59 en Kali. La prueba de recuperación verifica los tamaños antes y después de borrar registros en una copia separada.

- **Informes por tamaño.** Desde el historial o el resumen de almacenamiento se pueden localizar los informes con mayor tamaño combinado de HTML y XML. El orden se aplica antes de paginar y conserva los filtros. Pasaron 60 pruebas en Windows y 59 en Kali con comprobaciones de orden, desempate y paginación.

- **Evidencias por ejecución.** La lista, el detalle y la confirmación de eliminación muestran el tamaño guardado de los informes asociados, los XML parciales y el diagnóstico. Pasaron 60 pruebas en Windows y 59 en Kali con casos de ejecuciones completadas y parciales.

- **Espacio del volumen.** Copia del historial muestra el espacio disponible en el volumen que contiene el archivo SQLite activo. Se probó la consulta nativa y la vista en Windows y Kali.

### Perfiles y accesibilidad incluidos en rc.27

- **Seguimiento con teclado.** Los cambios de estado del escaneo se anuncian conservando el foco. Una vez finalizado, el enlace permite abrir el resultado. Pasaron 60 pruebas en Windows y 59 en Kali. En Chrome se comprobó con Tab y Enter el foco visible, el anuncio de los estados intermedio y final y la apertura del resultado.

- **Volver a editar una revisión.** Cambiar configuración recupera el destino y las opciones como borrador, invalida la revisión anterior y solicita una nueva confirmación. Si cambió el perfil, conserva sus valores revisados en modo personalizado. Pasaron 61 pruebas en Windows y 60 en Kali. En Chrome se comprobó que Tab y Enter abren el borrador antes de declarar el permiso.

- **Revisión rechazada.** Si una comprobación impide iniciar, el formulario recupera el borrador de la revisión válida que se intentó confirmar. Pasaron 61 pruebas en Windows y 60 en Kali, incluidos cambios simulados de Nmap y del alcance.

- **Intercambio de perfiles.** Perfiles exporta un JSON versionado con opciones de inventario estructuradas. La importación valida el documento y abre un borrador editable. Guardar aplica las comprobaciones habituales de nombre, puertos y capacidad TLS. Pasaron 63 pruebas en Windows y 62 en Kali.

### Recuperación y evidencias incluidas en rc.28

- **Edición de un perfil eliminado.** Si un perfil desaparece mientras está abierto, el formulario conserva los valores para que el usuario decida si quiere guardar un perfil nuevo. Pasaron 63 pruebas en Windows y 62 en Kali.

- **Ejecuciones sin informe asociado.** Al retirar un informe generado, la ejecución conserva su estado, datos y diagnóstico. La interfaz indica que falta el informe y el ZIP de ejecución lo registra en el resumen. Pasaron 64 pruebas en Windows y 63 en Kali, incluida la verificación de las huellas del ZIP.

- **Evidencias de sesión ante un fallo de escritura.** La última ejecución conservada en memoria ofrece un ZIP con el XML y el diagnóstico disponibles. Se libera al iniciar otro escaneo o cerrar la aplicación. Pasaron 64 pruebas en Windows y 63 en Kali, incluidos fallos simulados al persistir solo el XML o todo el resultado.

- **Registro de tandas en Windows.** `scripts/test-windows.ps1` conserva la salida completa, la semilla y el resultado de cada tanda. Una prueba del script conservó el nombre y la salida del fallo simulado. Pasaron seis tandas en el Windows principal con Kali apagado, con 384 pruebas aprobadas en total.

- **Cancelación de recuperación.** Ctrl+C cancela la copia o validación por terminal. Se retiran los temporales de una recuperación que no llegó a completarse. Pasaron 65 pruebas en Windows y 64 en Kali, incluido el caso en que se cancela la primera lectura de la copia.

### Comparación y duración incluidas en rc.29

- **Comparación por dirección.** Se puede limitar una comparación y su PDF a una IP, incluidas las direcciones secundarias. El seguimiento enlaza cada observación con la anterior disponible en la página. Pasaron 65 pruebas en Windows y 64 en Kali.

- **Comparación en JSON.** El documento conserva los informes de referencia, la IP comparada cuando se acota la vista, los recuentos y las observaciones de cada diferencia. Pasaron 65 pruebas en Windows y 64 en Kali.

- **Duración en el detalle.** Durante un escaneo se muestra el tiempo transcurrido estimado. Al consultar el resultado se muestra la duración registrada. Pasaron 65 pruebas en Windows y 64 en Kali, y Chrome confirmó que el contador avanza conservando el foco.

### Diagnóstico de almacenamiento incluido en rc.30

- **Falta de espacio al crear o recuperar copias.** CyberScanner distingue el volumen temporal del destino de recuperación cuando el sistema o SQLite notifica que se agotó el espacio. Pasaron 66 pruebas en Windows y 65 en Kali, con un límite de páginas en una base de prueba para simular el error.

- **Historial sin espacio al importar o guardar un escaneo.** El usuario recibe el motivo del fallo y puede descargar el XML temporal que quedó en memoria. Pasaron 67 pruebas en Windows y 66 en Kali, con un límite de páginas para simular el historial lleno.

### Historial de validaciones anteriores

- En `rc.16` pasaron las 30 pruebas automatizadas en Windows y Kali. En ambos se restauró con el ejecutable empaquetado una copia creada con `rc.12`. En Kali Rolling x86-64, Nmap 7.991 detectó un servicio local y el diagnóstico persistió tras reiniciar. El 15 de noviembre pasaron tres pruebas de cierre forzado en Kali Rolling x86-64 con el kernel `7.2.15+kali-amd64`. El proceso hijo simulado terminó, el reinicio recuperó la ejecución como interrumpida y se pudo iniciar y cancelar otra ejecución.
- El 19 de noviembre se validó el ZIP de `rc.16` en el equipo principal con Windows 11 Pro 26H2 x64 (compilación `26300.9974`) y Nmap 7.991. Pasaron la importación, el escaneo de bucle local, los dos PDF, la comprobación de huellas del ZIP de evidencias, la persistencia y la restauración desde `rc.12`. Consulta [la matriz](README.md#pruebas-y-compatibilidad) y [la guía para contribuir](CONTRIBUTING.md).
- En desarrollo, el 19 de noviembre pasaron 35 pruebas en Windows 11 26H2 y Kali Rolling. Con Nmap 7.991 y un servicio TLS en bucle local se verificaron la selección manual y por perfil, la ausencia de scripts por defecto, la huella del certificado y la conservación del XML en el ZIP. La comprobación de disponibilidad de NSE amplió la batería a 36 pruebas por plataforma. Se validaron el diagnóstico con Nmap 7.991, la invalidación de una revisión y el escaneo TLS local desde un perfil.
- El 20 de noviembre pasaron 36 pruebas por plataforma con la instantánea de ejecución. En Windows 11 26H2 y Kali Rolling, Nmap 7.991 detectó un servicio TLS local y se verificó que el registro de argumentos se conserva tras reiniciar y restaurar una copia SQLite.
- El 22 de noviembre pasaron 37 pruebas en Windows 11 26H2 y Kali Rolling. Se verificaron la comparación TLS, el seguimiento por IP y el PDF con dos XML sintéticos. El PDF se revisó visualmente en Windows.
- El 23 de noviembre pasaron 38 pruebas en Windows 11 26H2 y Kali Rolling. Se verificaron la carga de copias válidas e inválidas, las sesiones separadas, la reapertura tras reiniciar y la recuperación por terminal.
- El 23 de noviembre, 39 pruebas por plataforma cubrieron la vista previa de perfiles. En Windows 11 26H2 y Kali Rolling, los argumentos calculados con Nmap y `ssl-cert` disponibles coincidieron con la revisión del perfil guardado.
- El candidato `rc.17` pasó el recorrido con ambos ZIP extraídos en Windows 11 26H2 y Kali Rolling. Pasaron 39 pruebas por plataforma y ocho rondas por plataforma en orden aleatorio. Con Nmap 7.991 se probaron el cambio de certificado y la cancelación en bucle local. Se comprobaron las huellas de las evidencias, la restauración de una copia generada por `rc.16` y la recuperación sin Nmap.
- La verificación de un ZIP desde la interfaz pasó 41 pruebas por plataforma en Windows 11 26H2 y Kali Rolling. Se comprobó un paquete exportado y otro con archivos de prueba cambiados o ausentes.
- La validación de Nmap al revisar y confirmar pasó 42 pruebas en Windows 11 26H2 y Kali Rolling. En ambos, el informe de un escaneo de bucle local conservó la versión comprobada de Nmap 7.991 en sus evidencias.
- Los objetivos DNS pasaron 44 pruebas en Windows 11 26H2 y Kali Rolling. Se verificó la elección de una sola IP, la caducidad al cambiar una resolución simulada y la ejecución real contra 127.0.0.1 al elegir localhost.
- La paginación de ejecuciones y los filtros por DNS y fecha UTC pasaron 45 pruebas en Windows 11 26H2 y Kali Rolling. Se comprobó el filtro con el historial de un escaneo de bucle local.
- Los ZIP de `rc.18` pasaron 45 pruebas y se validaron con Nmap 7.991 en Windows 11 26H2 y Kali Rolling. La prueba posterior de cierre forzado detectó que Nmap podía seguir activo en Kali con `rc.18`. La rama de desarrollo incorpora la corrección y pasó cinco cierres forzados y tres cancelaciones reales por plataforma, con identificación del proceso hijo y verificación del estado tras reiniciar.
- El límite configurable de los escaneos pasó 46 pruebas en Windows 11 26H2 y Kali Rolling. En ambos se verificaron dos ejecuciones de bucle local que agotaron un límite de 5 segundos y conservaron el estado y el límite tras reiniciar.
- Los ZIP extraídos de `rc.19` pasaron 46 pruebas por plataforma, cinco cierres forzados, tres cancelaciones y dos límites reales de cinco segundos. Configuración añadió después la lista de IP permitidas y pasó 47 pruebas por plataforma, incluida la recuperación de esa política desde una copia SQLite.
- La paginación del historial de informes pasó 48 pruebas por plataforma. Se importaron 27 informes de prueba en Windows 11 26H2 y Kali Rolling y se verificaron ambas páginas.
- Los ZIP extraídos de `rc.20` pasaron 48 pruebas en Windows 11 26H2 y Kali Rolling. En ambas plataformas, Nmap 7.991 pasó el recorrido de bucle local, cinco cierres forzados, tres cancelaciones y dos límites reales de 5 segundos. Se comprobaron la lista de IP permitidas, la paginación y las huellas del ZIP de evidencias.
- Las pruebas de escritura fallida elevaron la batería a 49 casos por plataforma. Con SQLite se simuló un rechazo del XML que admite guardar los metadatos y otro que impide registrar el resultado. Se verificaron las evidencias disponibles y la recuperación tras reiniciar.
- Los ZIP extraídos de `rc.21` pasaron 49 pruebas por plataforma y repitieron las pruebas de bucle local con Nmap 7.991, cinco cierres forzados, tres cancelaciones y dos límites de 5 segundos. En Windows 11 26H2 y Kali Rolling se recuperó una copia de `rc.19` desde el navegador y la terminal. También se verificaron el tamaño de las copias recuperadas y el enlace al manual de instalación de Nmap de cada sistema.
- La paginación de informes pasó 49 pruebas en Windows 11 26H2 y Kali Rolling con los filtros aplicados en SQLite. En Windows se compararon con `rc.21` las filas y los recuentos en un historial sintético de 2501 informes, incluida una búsqueda con tilde.
- Los ZIP extraídos de `rc.22` pasaron 49 pruebas en Windows 11 26H2 y Kali Rolling. Pasaron los recorridos con Nmap 7.991 en bucle local, la recuperación de `rc.19` desde navegador y terminal, cinco cierres forzados, tres cancelaciones y dos límites de 5 segundos por plataforma. Una comprobación puntual de temporales de copia falló en Windows. Se repitieron 29 rondas de copia, reapertura y verificación con una espera de hasta un segundo para observar el cierre de la operación. El fallo no se reprodujo.
- La comprobación del XML parcial pasó 50 pruebas en Windows 11 26H2 y Kali Rolling. Se detectaron cambios y archivos ausentes, se exportó el diagnóstico disponible y se restauró una copia del esquema 12 con su XML histórico.
- Las plantillas de perfiles pasaron 51 pruebas en Windows 11 26H2 y Kali Rolling. Se comprobó que abrir, editar y revisar el borrador no cambia el historial hasta guardar el perfil.
- La búsqueda paginada para comparar informes pasó 52 pruebas en Windows 11 26H2 y Kali Rolling. Se verificó que los informes elegidos se conservan al cambiar de página o buscar, incluso si quedan fuera del filtro actual.
- La comprobación de origen en rutas con sesión pasó 53 pruebas en Windows 11 26H2 y Kali Rolling. Se rechazaron lecturas y escrituras de otro origen con una sesión de prueba, y la navegación local conservó el acceso.
- Los ZIP de `rc.23` pasaron 53 pruebas por plataforma. En Windows 11 26H2 y Kali Rolling, Nmap 7.991 detectó servicios temporales en `127.0.0.1` y `::1` y conservó los resultados con el alcance revisado. Se recuperaron copias del esquema 12 generadas por `rc.22` desde navegador y terminal. Se repitieron cinco cierres forzados, tres cancelaciones y dos límites de 5 segundos por plataforma.
- La búsqueda por DNS y perfil registrados pasó 54 pruebas en Windows 11 26H2 y Kali Rolling. El historial y el selector de comparación encontraron el informe usando los datos guardados de la ejecución.
- Cargar la configuración de una ejecución anterior pasó 55 pruebas en Windows 11 26H2 y Kali Rolling. El borrador recuperó la IP efectiva y las opciones registradas, y el envío volvió a comprobar la lista de IP permitidas y la disponibilidad del certificado antes de mostrar la revisión.
- El filtro de ejecuciones por perfil y la instantánea del identificador pasaron 55 pruebas en Windows 11 26H2 y Kali Rolling. Editar o eliminar el perfil mantuvo el nombre, su identificador y la duración de la ejecución revisada.
- La comparación con varias IP por equipo pasó 56 pruebas en Windows 11 26H2 y Kali Rolling. Cambiar el orden de las direcciones conservó el resultado de puertos y las diferencias incluyeron las direcciones secundarias.
- Los rangos de puertos pasaron 57 pruebas en Windows 11 26H2 y Kali Rolling. Se verificaron duplicados, extremos válidos, rangos invertidos y el límite efectivo de 32 puertos.
- Los ZIP de `rc.24` pasaron 57 pruebas por plataforma, la comprobación de rangos de puertos, el borrador desde una ejecución y la recuperación de una copia de `rc.23` desde navegador y terminal. Nmap 7.991 pasó el recorrido IPv4 e IPv6, cinco cierres forzados, tres cancelaciones y dos límites de 5 segundos en cada plataforma.
- La retirada de copias temporales pasó 58 pruebas en Windows y 57 en Kali. En Windows se mantuvo abierto un archivo sintético sin permiso de eliminación compartida y se verificó que CyberScanner pudo retirarlo al liberarse.
- La revisión de perfiles pasó 59 pruebas en Windows y 58 en Kali. Una edición o eliminación iniciada sobre un perfil anterior conservó los cambios guardados, y la ejecución original mantuvo la revisión que se confirmó. Se comprobaron copias de los esquemas 6 a 13.
- La indexación del historial pasó 60 pruebas en Windows y 59 en Kali. Se comprobó el plan de consulta para la paginación por fecha y el filtro por IP. La recuperación aceptó índices del esquema y rechazó una definición cambiada.
- El PDF con datos de ejecución pasó 60 pruebas en Windows y 59 en Kali. Se revisaron visualmente en Windows dos PDF de pruebas, incluido uno con un DNS de 253 caracteres, 16 direcciones y la revisión del perfil publicada en el informe.

## Tareas pendientes

1. **Habilitar los reportes privados antes de la primera versión estable.** GitHub confirmó que están desactivados al publicar `rc.30`. Tras habilitarlos, comprueba que el formulario esté disponible. El canal actual está descrito en la [política de seguridad](SECURITY.md).
2. **Definir la caducidad automática de evidencias.** El `PRD-revisado.md` deja pendiente esta política. El historial permite consultar el tamaño de los datos y eliminar registros individualmente.
3. **Confirmar si se necesita ampliar el inventario NSE.** El PRD condiciona la ampliación a que los usuarios confirmen la necesidad. Las opciones de inventario disponibles se describen en el [README](README.md).

Antes de la primera versión estable, vuelve a validar los paquetes en las plataformas acordadas y registra los resultados. [Guía de publicación](docs/PUBLICACION.md)
