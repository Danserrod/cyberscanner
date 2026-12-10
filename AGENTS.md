# CyberScanner

## Estado del proyecto

Actualizado el 10 de diciembre de 2026.

- **Versión previa publicada.** `v0.1.0-rc.77` está disponible en GitHub desde el 2 de diciembre de 2026 con los ZIP x86-64 de Windows y Linux y el manifiesto `SHA256SUMS`. Se descargaron los tres archivos públicos y se verificaron sus huellas. [Versión previa en GitHub](https://github.com/Danserrod/cyberscanner/releases/tag/v0.1.0-rc.77)
- **Fuente y compilación.** La etiqueta `v0.1.0-rc.77` apunta a `75c65b6` en la rama de desarrollo `codex/consolidar-rc16`. Los 129 archivos del commit coincidieron con la fuente validada. Los ZIP se reprodujeron con la caché vacía. Los paquetes locales están en `dist/paquetes/v0.1.0-rc.77` del espacio de entregas.


### Preparación de la siguiente versión preliminar

- **Base validada.** `v0.1.0-rc.181` corresponde al commit de código `bec26e3` de `codex/consolidar-rc16`. El recorrido completo del paquete pasó en Windows 11 Pro 26H2, Kali Rolling y Linux Mint 22.1 Xfce. También pasaron seis tandas de Go por plataforma, con 119 pruebas por tanda en Windows y 118 en cada sistema Linux.
- **Candidato validado.** `v0.1.0-rc.182` tiene ZIP x86-64 y manifiesto SHA-256 en `dist/paquetes/v0.1.0-rc.182`. Pasaron el recorrido completo y seis tandas de 120 pruebas en Windows, Kali y Mint. Los recorridos de Kali y Mint pasaron en la repetición tras agotarse el plazo HTTP de la importación. La semilla `444399676` de Mint también pasó al repetirla. Las actas y el cotejo de huellas están en `qa/rc182`.
- **Primera versión estable.** Sigue supeditada a resolver los objetivos pendientes del PRD.

### Decisiones que delimitan el candidato

- La aplicación se ejecuta en Go con interfaz HTML y API en `127.0.0.1`. SQLite guarda historial, perfiles, configuración y evidencias. La revisión fija una IP y hasta 32 puertos TCP por ejecución.
- La ejecución directa usa TCP Connect. Los perfiles permiten elegir puertos, duración, saludos SSH y SMTP, y lectura de certificados TLS. Se conserva la huella del ejecutable de Nmap y, cuando se usa, la del script TLS revisado. Nmap y Npcap se instalan por separado.
- Los informes de nuevas importaciones conservan las estimaciones de sistema aportadas por Nmap y el XML original. `rc.182` compara los candidatos y porcentajes para la misma IP cuando ambos informes aportan estimaciones. La política de caducidad sugiere 90 días y mantiene la revisión y la confirmación manual.

### Funcionalidades disponibles

- **Escaneo y perfiles.** Importa XML de Nmap y permite escanear puertos TCP de una IP revisada. Los perfiles se pueden crear a partir de plantillas, exportar en JSON e importar como borradores. Los argumentos efectivos se muestran antes de confirmar. Se puede recuperar la configuración de una revisión o una ejecución anterior. El estado y el tiempo transcurrido se actualizan conservando el foco del teclado. El historial conserva la cancelación, el diagnóstico y las ejecuciones interrumpidas.
- **Historial y comparación.** Los informes y las ejecuciones tienen búsqueda, filtros y paginación. Los informes se pueden ordenar por el tamaño del HTML y el XML. El seguimiento por IP o nombre exacto enlaza observaciones consecutivas. La comparación conserva la selección al cambiar de página, puede limitarse a una IP secundaria y detecta certificados TLS distintos cuando hay dos huellas SHA-256 para el mismo puerto abierto.
- **Informes y evidencias.** Los informes se descargan en HTML, XML original, PDF y ZIP con JSON y manifiesto SHA-256. La interfaz verifica el ZIP y la comparación se descarga en PDF o JSON. El PDF del inventario incluye los datos disponibles de la ejecución. Si una ejecución termina sin informe asociado, el ZIP conserva su estado, diagnóstico y XML parcial disponible. Ante un fallo de escritura, la última ejecución puede ofrecer los datos temporales que queden en memoria.
- **Copias y almacenamiento.** El historial se descarga como una instantánea de SQLite. La recuperación desde el navegador abre un historial separado en `recuperaciones`. Por terminal, `-restore` abre la copia en un directorio nuevo indicado mediante `-data-dir`. Puedes cancelar la operación con Ctrl+C. La interfaz indica el espacio disponible y distingue la falta de espacio al crear o recuperar copias, importar o guardar resultados.

### Caducidad y reportes privados

- La vista previa sugiere 90 días. Los identificadores que se protejan en una revisión excluyen también sus registros vinculados. La retirada exige una revisión y confirmación web vigentes y se aplica en una transacción. La interfaz mantiene disponible la copia selectiva.
- GitHub confirmó la activación del canal privado y mostró el botón de reporte en la página pública. El formulario requiere iniciar sesión. El 1 de diciembre se comprobó que la cuenta `Danserrod` tiene marcada la opción **Watch → Custom → Security alerts** en el repositorio.

### Candidato local rc.182

- La comparación muestra las diferencias entre estimaciones de sistema operativo cuando los dos XML aportan coincidencias para la misma IP. Usa la IP estable del equipo o la dirección que el usuario filtra. Los empates de porcentaje conservan su significado aunque cambie el orden.
- El cierre libera explícitamente el bloqueo del escaneo. Una prueba de Linux comprueba que la recuperación puede adquirirlo aunque quede abierto un descriptor duplicado.

### Candidato local rc.181

- El diagnóstico comprueba la huella SHA-256 del ejecutable de Nmap antes y después de consultar la versión. La revisión muestra esa huella y exige otra confirmación si cambia el ejecutable. Las nuevas evidencias conservan la huella junto a la versión.
- El recorrido del paquete cotejó la huella del ejecutable instalado con la registrada en Windows, Kali y Mint. Pasaron seis tandas de 119 pruebas en Windows y seis de 118 en cada sistema Linux.

### Candidato local rc.180

- Los informes de nuevas importaciones muestran las estimaciones de sistema operativo que aporta el XML de Nmap. El nombre y el porcentaje de coincidencia se conservan en HTML, PDF y JSON. Las evidencias de importaciones anteriores conservan la interpretación con la que se guardaron.
- El recorrido del paquete comprueba la importación, el escape del nombre, las exportaciones y el ZIP tras reiniciar. La prueba usa estimaciones y un puerto UDP ficticios del archivo local.
- El recorrido completo pasó en Windows, Kali y Mint. Se cubrieron seis semillas con 118 pruebas por tanda en Windows y 117 por tanda en Linux. Una semilla de Kali se repitió tras un fallo en la prueba de recuperación de un escaneo.

### Candidato local rc.179

- El acta del verificador registra las huellas SHA-256 de los ZIP y del ejecutable utilizado. Incluye la plataforma, la fecha UTC y las huellas del candidato anterior cuando se prueba la recuperación.
- La validación completa del paquete pasó en Windows, Kali y Mint. Se cotejaron las huellas del acta con los ZIP y sus ejecutables, y se comprobó el rechazo de un manifiesto modificado.

### Candidato local rc.178

- `scripts/verify-packages.py --local-greetings` comprueba la identificación de SSH y SMTP al activar la lectura de saludos en un perfil. Cada servicio es ficticio y escucha en bucle local. El recorrido comprueba también los perfiles con la opción desactivada, el contenido de la evidencia y la persistencia tras reiniciar.
- El recorrido del paquete pasó en Windows, Kali y Mint. Se repitió la verificación de Mint tras agotarse el plazo HTTP del primer intento.

### Candidato local rc.177

- Nuevo escaneo, Perfiles y el diagnóstico comprueban que Nmap responde antes de ofrecer la lectura TLS. Un perfil con esa opción puede corregirse aunque Nmap deje de estar disponible.
- La revisión muestra la huella SHA-256 de `ssl-cert`. El verificador la coteja con la evidencia y comprueba que una instalación no disponible bloquee la vista previa y el guardado de perfiles TLS.
- El recorrido completo pasó en Windows 11 Pro 26H2, Kali Rolling y Linux Mint 22.1 Xfce instalado. Pasaron seis tandas de 117 pruebas por tanda en Windows y 116 por tanda en Kali y Mint.

### Candidato local rc.176

- El verificador aísla la búsqueda de Nmap para comprobar su ausencia, una respuesta de versión no reconocida y un fallo de permisos simulado. Los tres casos deben explicar la causa y rechazar la revisión sin registrar una ejecución.
- El inventario en bucle local coteja las evidencias del perfil tras editarlo, eliminarlo y reiniciar CyberScanner.
- Los paquetes de Windows y Kali comprobaron los tres modos del diagnóstico, la revisión del perfil, las evidencias TLS y la recuperación de una copia de rc.175.
- El recorrido del paquete de Mint pasó con Nmap 7.94SVN y conservó la configuración de los perfiles editados y eliminados.

### Candidato local rc.175

- Se incorpora la huella revisada de `ssl-cert` del paquete de Nmap 7.94SVN de Mint. La revisión pierde vigencia si cambia la copia. Las evidencias nuevas identifican la copia y el analizador calcula desde el certificado la huella ausente cuando corresponde.
- `scripts/verify-packages.py --tls-fixture` coteja el certificado contra un servicio propio de bucle local y compara las evidencias recuperadas tras reiniciar.
- El recorrido del paquete cotejó el certificado, el XML y la copia restaurada en Windows y Kali con Nmap 7.991, y en Mint con Nmap 7.94SVN. Pasaron seis tandas de 117 pruebas en Windows y de 116 en Kali.
- En Mint se completaron las seis semillas con 116 pruebas cada una. Tres semillas se repitieron con `GOMAXPROCS=2` tras agotar el plazo inicial.

### Candidato local rc.174

- `scripts/verify-packages.py --local-protection` verifica la sesión, el origen, el Host y CSRF del ejecutable empaquetado. Comprueba el HTML sin conexión, sus enlaces relativos y la detección de un XML modificado dentro del ZIP.
- La compactación reserva un plazo breve para consolidar el WAL tras confirmar la operación. Si un lector conserva una instantánea, el historial informa de que queda un WAL pendiente. El recorrido completo del paquete pasó en Windows 11 y Linux Mint 22.1 instalado en disco.
- Kali Rolling completó también el recorrido integral del paquete y la recuperación de una copia de rc.173.

### Candidato local rc.173

- `scripts/verify-packages.py --process-fixture` comprueba la cancelación, el tiempo agotado y el cierre forzado del proceso padre con un ejecutable simulado. Verifica el XML parcial, la recuperación del estado interrumpido y la capacidad de iniciar otra ejecución.
- En Windows pasaron las comprobaciones adicionales del paquete, los tres casos de bucle local con Nmap 7.991 y el ciclo del proceso simulado.
- En Kali Rolling con Nmap 7.991 y Linux Mint 22.1 Xfce instalado en disco con Nmap 7.94SVN pasaron seis tandas de 115 pruebas por sistema. Los dos completaron las comprobaciones del paquete, el inventario en bucle local, el ciclo del proceso y la restauración de una copia de rc.172.

### Candidato local rc.172

- La plantilla Certificados TLS usa la comprobación de inventario existente. Perfiles y Nuevo escaneo indican cuándo la instalación de Nmap requiere revisión de `ssl-cert`.
- En Windows pasaron las pruebas de la plantilla y la verificación completa del paquete con tres ejecuciones de Nmap 7.991 en bucle local. En Linux Mint, Nmap 7.94SVN incluye una copia de `ssl-cert` cuya huella difiere de la revisada.

### Candidato local rc.171

- `scripts/verify-packages.py --local-scope` verifica el recorrido con una IP directa, una lista y un bloque CIDR. Las tres ejecuciones eligen el mismo servicio de bucle local. El verificador comprueba los datos del alcance, las huellas y la persistencia de los tres informes y sus ZIP por separado.
- En Windows pasaron las comprobaciones adicionales de paquetes con Nmap 7.991 y la recuperación de una copia de rc.170. El nuevo verificador también repitió el recorrido de una IP directa con los ZIP de rc.168.

### Candidato local rc.170

- Nuevo escaneo admite bloques CIDR IPv4 e IPv6 de hasta 16 direcciones. Muestra el bloque normalizado, comprueba los límites y la política del historial, y conserva el bloque revisado junto a la IP elegida en la ejecución y sus evidencias.
- En Windows pasaron seis tandas de 116 pruebas. El recorrido del paquete comprobó tres ejecuciones independientes sobre el mismo servicio de bucle local con Nmap 7.991.

### Candidato local rc.169

- Nuevo escaneo permite introducir una lista de hasta 16 direcciones IP y elegir una para la revisión. Aplica la política del historial, muestra los recuentos y conserva las direcciones introducidas en los datos de la ejecución.
- Pasaron seis tandas en Windows y seis en el entorno en vivo de Mint, con 114 y 113 pruebas por tanda. En Mint, la primera tanda alcanzó el plazo global de 45 segundos y la repetición de esa misma semilla pasó. El verificador de paquetes pasó en Windows y Mint con Nmap real en bucle local.

### Candidato local rc.168

- `scripts/verify-packages.py --local-inventory` prueba el ejecutable de Nmap contra un servicio TCP temporal en bucle local. Comprueba el perfil tras reiniciar, los argumentos confirmados, la observación del puerto y la persistencia del ZIP y del inventario.
- El recorrido del paquete pasó en Windows con Nmap 7.991 y en un entorno en vivo de Linux Mint 22.1 Xfce x86-64 con Nmap 7.94SVN, kernel `6.8.0-51-generic` y un usuario ordinario. En Mint también pasaron seis tandas de 112 pruebas y se verificó el diagnóstico antes de instalar Nmap.

### Candidato local rc.167

- Nuevo escaneo carga las plantillas en un borrador editable, conserva el destino escrito y solicita revisar el alcance antes de confirmar. La prueba funcional cubre la protección CSRF, la plantilla desconocida, la conservación de los perfiles y la revisión de los valores editados.
- Pasaron seis tandas en Windows y Kali, con 113 y 112 pruebas por tanda. El verificador de paquetes pasó en ambos sistemas y recuperó una copia de rc.166.

### Candidato local rc.166

- Perfiles añade Descubrimiento básico e Inventario de puertos TCP como borradores editables para una dirección confirmada. La prueba funcional comprueba que abrirlos conserva los perfiles guardados. La batería pasó en Windows y en seis tandas en Kali. El verificador de paquetes en Windows comprobó los ZIP, sus huellas y la recuperación desde rc.165.

### Candidato local rc.165

- `-run-out` guarda el listado JSON o CSV de ejecuciones en un archivo nuevo. El CSV conserva los bytes y se escribe por filas. Con 240.003 ejecuciones ficticias en Windows, la mediana del mayor heap de Go pasó de 119 a 4 MiB y el tiempo de guardado se mantuvo cerca de 1,07 s.

### Candidato local rc.164

- La auditoría web permite reconstruir el índice desde los XML cuando todos son verificables. El recorrido comprueba el rechazo por una evidencia distinta y el resultado después de reconstruir. El plazo exterior de la prueba de transferencias largas admite cargas de la VM y conserva la comprobación del plazo de página de 50 ms.

### Candidato local rc.163

- Al verificar o recuperar una copia, la interfaz permite elegir la referencia del índice entre los metadatos guardados y los XML originales. El verificador coteja las actas web y de terminal, el rechazo antes de guardar y el aviso en copias anteriores al índice.

### Candidato local rc.162

- `-backup-check-index-from-xml` aplica el cotejo desde XML al verificar, guardar o recuperar una copia. El recorrido comprueba el rechazo antes de instalar, el acta de una copia ya guardada y la indicación de esquema anterior al índice.

### Candidato local rc.161

- La auditoría web del seguimiento permite cotejar los términos con XML verificados. El informe enlaza los registros y distingue los metadatos cambiados de los XML que no se pudieron usar. La descarga coincide con la salida de terminal.

### Candidato local rc.160

- `-audit-host-index-from-xml` coteja el índice y los metadatos de seguimiento con cada XML verificado. El acta explica los XML que faltan, carecen de huella, cambiaron, son ilegibles o superan el límite. Las pruebas detectan un índice y unos metadatos que coinciden entre sí con datos distintos del XML y comprueban su reparación posterior.

### Candidato local rc.159

- `-protect-report` y `-protect-run` guardan una protección desde terminal y devuelven su fecha UTC. El motivo se guarda en la misma operación si se indica. Se comprueba que al repetir se conserve la fecha, que la protección de una ejecución se aplique a su informe y que el ZIP restaurado mantenga ambas protecciones.

### Candidato local rc.158

- Uso del historial ofrece una revisión de solo lectura y una acción para compactar SQLite. La página de resultado muestra los tamaños antes y después y el estado del WAL. El recorrido comprueba el rechazo por CSRF, la respuesta cuando otra escritura mantiene el bloqueo y las huellas después de compactar.

### Candidato local rc.157

- `-retention-settings` devuelve el plazo de caducidad sugerido y sus límites. `-set-retention-days` guarda la preferencia del historial existente. El verificador coteja ambos medios durante una sesión abierta, rechaza valores inválidos y recupera el plazo desde ZIP.

### Candidato local rc.156

- `-retention-out` guarda en un archivo nuevo la vista previa de caducidad en JSON o CSV. El verificador coteja ambos formatos con la salida existente y comprueba la limpieza si se rechaza una exclusión.

### Candidato local rc.155

- Al guardar el HTML original desde terminal se usa el búfer de la consulta hasta verificar la huella y completar el archivo. Con 96 MiB ficticios en Windows, la mediana de memoria residente pasó de 305 a 208 MiB y el archivo conservó su huella.

### Candidato local rc.154

- `-compact-history` devuelve en JSON el espacio reutilizable y los tamaños de SQLite antes y después de compactar. Las pruebas conservan informes, huellas y protecciones, bloquean la operación cuando otra escritura está activa y permiten consolidar el WAL pendiente en un reintento.

### Candidato local rc.153

- Al verificar o recuperar archivos desde Copia del historial se puede comprobar el índice de equipos. La misma opción está disponible junto a cada copia guardada. El resultado web y el acta muestran los recuentos separados de las huellas. Los datos inválidos de un formulario con sesión reciben el mensaje completo en Windows.

### Candidato local rc.152

- `-backup-check-index` comprueba copias guardadas con `-verify-recovery` y aplica la comprobación antes de instalar una copia con `-restore` o `-save-recovery`. El verificador compara el acta con una discrepancia confirmada en WAL y comprueba la compatibilidad con el esquema 17.

### Candidato local rc.151

- `-verify-recovery` y `-export-recovery` resuelven la carpeta del historial y los temporales relativos. El contraste con rc.150 reprodujo el error de apertura SQLite. El verificador coteja el acta y el ZIP con las rutas absolutas durante una escritura en WAL.

### Candidato local rc.150

- La migración del índice de equipos y las dos formas de reconstruirlo reutilizan la sentencia SQLite de inserción dentro de la transacción. En la medición de Windows con 30.000 informes, reconstruir desde el XML verificado pasó de 6,78 a 5,90 segundos de mediana y conservó los 150.000 términos. Una huella alterada dejó el historial sin cambios.

### Candidato local rc.149

- Los ZIP completos y selectivos aceptan nombres y carpetas relativos al directorio de trabajo. La verificación de ZIP acepta también una ruta relativa en `-verify-temp-dir`. Se comprueba que las rutas relativas conservan los mismos bytes, respetan destinos existentes y retiran los temporales.

### Candidato local rc.148

- `-backup-limit` permite elegir cuánto detalle guardan las actas de verificación de una copia externa o recuperada. Se conservan los totales y el código de salida cuando hay discrepancias.
- Pasaron seis tandas en Windows y Kali, con 112 y 111 pruebas por tanda. Se cotejaron actas con 112 diferencias ficticias, con límite y con el detalle completo. Los ZIP y su manifiesto se reprodujeron con caché vacía.

### Candidato local rc.147

- `-verify-backup -backup-check-index` verifica el índice de equipos de una copia de esquema 18 o posterior. El acta separa las diferencias del índice de las comprobaciones de huellas.
- Pasaron seis tandas en Windows y Kali, con 112 y 111 pruebas por tanda. Se detectó un término ausente en una copia cuyas dos evidencias conservaban sus huellas. El acta y la salida de terminal coincidieron. Se reprodujeron ambos ZIP y su manifiesto.

### Candidato local rc.146

- El listado JSON incremental codifica grupos de 128 informes. En 480.003 registros ficticios, las tres estrategias generaron exactamente el mismo archivo.
- Frente a rc.145, la mediana al guardar bajó de 1.087 a 964 ms en Windows y de 3,53 a 2,58 s en Kali. El mayor heap observado fue de 4 MiB en ambos sistemas. Pasaron seis tandas en Windows y Kali, con 112 y 111 pruebas por tanda. Se reprodujeron ambos ZIP y su manifiesto.

### Candidato local rc.145

- Desde Copia del historial se puede auditar el índice de equipos, consultar los totales y abrir los informes con diferencias. El resultado se descarga en JSON.
- Pasaron seis tandas en Windows y Kali, con 112 y 111 pruebas por tanda. Se comprobó el control de solicitud, el resultado con y sin diferencias y la coincidencia del acta web y de terminal. Ambos ZIP y su manifiesto se reprodujeron con caché vacía.

### Candidato local rc.144

- `-rebuild-host-index-from-xml` comprueba las huellas XML y reconstruye los metadatos y el índice en una sola transacción.
- Pasaron seis tandas en Windows y Kali, con 112 y 111 pruebas por tanda. Se restablecieron metadatos y términos en una copia de prueba y se comprobó la reversión completa si una evidencia tenía otra huella. Los ZIP y su manifiesto se reprodujeron con caché vacía.

### Candidato local rc.143

- `-rebuild-host-index` vuelve a generar los términos de seguimiento a partir de los metadatos de informes en una transacción. Devuelve los recuentos en JSON.
- Pasaron seis tandas en Windows y Kali, con 112 y 111 pruebas por tanda. Se restablecieron los términos, se repitió la operación y un texto ilegible provocó la reversión de todos los cambios. Ambos ZIP y su manifiesto se reprodujeron con caché vacía.

### Candidato local rc.142

- `-audit-host-index` comprueba en modo de lectura los términos del seguimiento. El acta JSON conserva recuentos de términos ausentes, adicionales y sin informe aunque se limite el detalle.
- Pasaron seis tandas en Windows y Kali, con 112 y 111 pruebas por tanda. Se distinguieron tres casos ficticios y se verificó que la auditoría conservara las evidencias y el archivo SQLite. Los ZIP y su manifiesto se reprodujeron con caché vacía.

### Candidato local rc.141

- `-list-reports -report-out` guarda el JSON por filas y conserva el formato de la salida de terminal. El archivo queda disponible al completarse la consulta.
- El JSON de 480.000 informes ficticios coincidió byte a byte. El mayor heap observado pasó de 191 a 3 MiB en Windows y de 191 a 4 MiB en Kali. En la primera medición de Kali el guardado con confirmación tardó 6,74 s, frente a 4,52 s al redirigir la salida en rc.140.
- Pasaron seis tandas en Windows y Kali, con 112 y 111 pruebas por tanda. Se comprobaron los listados filtrados, la paginación y la retirada del archivo temporal si falla una consulta. Se reprodujeron ambos ZIP y el manifiesto con caché vacía.

### Candidato local rc.140

- `-report-xml` y `-report-html` exportan los originales con las comprobaciones de la descarga web. `-report-out` admite también comparaciones en JSON.
- Pasaron seis tandas en Windows y Kali, con 112 y 111 pruebas por tanda. Se cotejaron los originales y dos comparaciones con la descarga y se rechazaron huellas distintas sin dejar archivos pendientes. Los dos ZIP y el manifiesto se reprodujeron con caché vacía.

### Candidato local rc.139

- `-backup-receipt` guarda el acta de una copia verificada en un archivo JSON nuevo. Conserva la hora UTC, la huella y un resultado con discrepancias, con el código de salida correspondiente.
- Pasaron seis tandas en Windows y Kali, con 112 y 111 pruebas por tanda. Se cotejaron las actas de terminal y del navegador y se comprobó el rechazo de un destino existente. Los ZIP y su manifiesto se reprodujeron con caché vacía.

### Candidato local rc.138

- Las copias SQLite guardadas o recuperadas sincronizan el archivo antes de instalarlo. El manifiesto y la procedencia también se sincronizan antes de que la copia aparezca en el destino.
- En cuatro tandas con un historial ficticio de 128 MiB se conservaron el manifiesto y los bytes restaurados. Las medianas de guardado y restauración fueron 0,72 y 3,81 s en Windows y 1,65 y 4,90 s en Kali. Pasaron seis tandas en ambos sistemas, con 112 y 111 pruebas por tanda. Se reprodujeron ambos ZIP y el manifiesto.

### Candidato local rc.137

- `-save-recovery` guarda las copias externas en Copias recuperadas, conserva su procedencia y devuelve su identificador en JSON. Permite indicar la huella esperada y comprobar las evidencias.
- Pasaron seis tandas en Windows y Kali, con 112 y 111 pruebas por tanda. Se registraron un ZIP, un SQLite y una carpeta de respaldo. Se verificaron los bytes, el historial principal y el rechazo de una copia con evidencia modificada. Los ZIP de distribución se reprodujeron con caché vacía.

### Candidato local rc.136

- `-verify-temp-dir` permite dedicar una carpeta de otro volumen a la verificación de ZIP. La copia SQLite directa se comprueba por archivo.
- Pasaron seis tandas en Windows y Kali, con 112 y 111 pruebas por tanda. Se obtuvo el mismo acta al verificar con la carpeta temporal habitual ausente y se comprobó la retirada del archivo de trabajo tras una discrepancia. Ambos ZIP y su manifiesto se reprodujeron con caché vacía.

### Candidato local rc.135

- `-retention-zip` guarda los registros de una selección de caducidad en un ZIP nuevo. Comprueba en la misma lectura la clave de la revisión y los datos incluidos.
- Pasaron seis tandas en Windows y Kali, con 112 y 111 pruebas por tanda. El ZIP coincidió con la descarga web, se restauró y conservó el destino existente. Una clave anterior se rechazó sin dejar un ZIP ni archivos de preparación. Ambos paquetes se reprodujeron con caché vacía.

### Candidato local rc.134

- La vista previa de caducidad descarga en CSV todos los registros del corte. Conserva los totales, el plazo comparado, la clave de la selección y las exclusiones introducidas.
- Pasaron seis tandas en Windows y Kali, con 112 y 111 pruebas por tanda. Se cotejaron 32 registros de prueba con el JSON y la salida de terminal. Ambos ZIP y su manifiesto se reprodujeron con caché vacía.

### Candidato local rc.133

- El uso del historial incluye el tamaño de los archivos auxiliares de SQLite. `-history-storage` ofrece en JSON el archivo principal, WAL, memoria compartida, diario de reversión y espacio disponible en el volumen.
- Pasaron seis tandas en Windows y Kali, con 112 y 111 pruebas por tanda. Se cotejaron los tamaños con un WAL activo y se comprobó que la consulta no cambiara los bytes del historial. Los ZIP y el manifiesto se reprodujeron con caché vacía.

### Candidato local rc.132

- `-backup-zip` escribe una copia completa del historial en un ZIP nuevo con SHA-256. Prepara la instantánea en el volumen del destino y conserva las escrituras confirmadas en SQLite.
- Pasaron seis tandas en Windows y Kali, con 112 y 111 pruebas por tanda. Se cotejaron los bytes con la descarga web, se restauró la copia y el historial de origen conservó su huella. Los ZIP y su manifiesto de distribución se reprodujeron con caché vacía.

### Candidato local rc.131

- El CSV de informes guarda los datos por bloques de 64 KiB antes de confirmar el archivo. Con 480.000 registros ficticios, las tres versiones de la prueba produjeron exactamente el mismo CSV.
- La mediana frente a rc.130 pasó de 861 a 804 ms en Windows y se mantuvo alrededor de 2,4 s en Kali. El mayor heap observado quedó cerca de 3 MiB en Windows y 4 MiB en Kali, frente a 86 MiB en rc.127.
- Pasaron seis tandas en Windows y Kali, con 112 y 111 pruebas por tanda. Se reprodujeron ambos ZIP y el manifiesto con caché vacía.

### Candidato local rc.130

- Copias recuperadas descarga en CSV todos los resultados que coinciden con la búsqueda y conserva la procedencia disponible. La terminal ofrece `-list-recoveries -recovery-list-csv`.
- Pasaron seis tandas en Windows y Kali, con 112 y 111 pruebas por tanda. Se cotejaron 31 registros, una búsqueda vacía, una copia sin origen y un nombre preparado para hojas de cálculo. Se reprodujeron ambos ZIP y el manifiesto con caché vacía.

### Candidato local rc.129

- La auditoría guarda JSON o CSV con `-audit-out`. La verificación de una copia recuperada guarda el acta JSON con `-recovery-out`. Los comandos guardan un documento completo si hay discrepancias y devuelven un código de error. Los destinos existentes se conservan.
- Pasaron seis tandas en Windows y Kali, con 112 y 111 pruebas por tanda. Se cotejaron los archivos con la salida de terminal antes y después de modificar una evidencia ficticia. Las ocho restauraciones históricas, las pruebas concurrentes y la copia de más de 128 MiB volvieron a pasar en ambas plataformas. Se reprodujeron ambos ZIP y el manifiesto con caché vacía.

### Candidato local rc.128

- `-report-out` escribe el CSV de informes de forma incremental y confirma el archivo completo al terminar. Las otras salidas conservan su comportamiento.
- En 480.000 informes ficticios, el CSV guardado conservó la misma huella. La mediana del mayor heap observado pasó de 86 a 3 MiB en Windows y de 86 a 4 MiB en Kali. La exportación tardó de 861 a 911 ms en Windows y de 2,84 a 3,55 s en Kali.
- Pasaron seis tandas en Windows y Kali, con 112 y 111 pruebas por tanda. Se comprobó el fallo de escritura y se reprodujeron ambos ZIP y el manifiesto con caché vacía.

### Candidato local rc.127

- Los archivos exportados desde terminal se instalan de forma atómica si el destino sigue libre. Las cancelaciones y los fallos de escritura retiran el archivo temporal. Se conserva cualquier archivo creado por otra exportación.
- Pasaron seis tandas en Windows y Kali, con 111 y 110 pruebas por tanda. Una tanda inicial de Windows agotó el tiempo de arranque de procesos de prueba. Pasaron la misma semilla y seis tandas nuevas con concurrencia reducida. Ambos ZIP y su manifiesto se reprodujeron con caché vacía.
- En cada plataforma se restauraron ocho copias históricas y se verificó una copia de más de 128 MiB. Dos procesos compitieron en 36 rondas de exportación con cambios simultáneos de SQLite. Los originales conservaron sus huellas.

### Candidato local rc.126

- La auditoría ofrece CSV en la interfaz y con `-audit-history -audit-csv`. Conserva los recuentos completos y avisa de las entradas omitidas por el límite. La terminal mantiene el código de salida de error si hay evidencias ausentes o modificadas.
- Pasaron seis tandas en Windows y Kali, con 110 y 109 pruebas por tanda. Se cotejaron los CSV y JSON de auditorías limpias y con cambio de huella. Los ZIP y el manifiesto se reprodujeron con caché vacía.

### Candidato local rc.125

- Las protecciones guardadas se descargan en CSV con el filtro vigente, todos los resultados, su fecha UTC y su motivo. La terminal ofrece `-retention-hold-csv`.
- Pasaron seis tandas en Windows y Kali, con 110 y 109 pruebas por tanda. Se cotejaron los CSV completos y filtrados con el JSON y se comprobó el texto destinado a hojas de cálculo. Los ZIP y el manifiesto se reprodujeron con caché vacía.

### Candidato local rc.124

- El detalle de un informe o ejecución muestra el motivo de su propia protección y hasta tres protecciones vinculadas con acceso al registro completo.
- Pasaron seis tandas en Windows y Kali, con 110 y 109 pruebas por tanda. Se comprobaron motivos directos y heredados, enlaces y compatibilidad con una copia anterior. Los ZIP y el manifiesto se reprodujeron con caché vacía.

### Candidato local rc.123

- El CSV completo reúne todas las observaciones verificables de una IP y conserva fechas, recuentos, referencias y avisos. La opción de terminal es `-host-history DIRECCIÓN -host-csv -host-all`.
- Pasaron seis tandas en Windows y Kali, con 110 y 109 pruebas por tanda. Se cotejaron la descarga y la terminal y se probó un historial de varias páginas con una evidencia modificada. Los ZIP y el manifiesto se reprodujeron con caché vacía.

### Candidato local rc.122

- Seguimiento de equipos filtra por fechas UTC inclusivas usando la fecha de observación o la de registro cuando falta la primera. Los enlaces a direcciones, la paginación y las descargas conservan el filtro.
- Pasaron seis tandas en Windows y Kali, con 110 y 109 pruebas por tanda. Se cotejaron las consultas por IP y nombre, el paso de medianoche y ambos formatos de descarga. Los ZIP y el manifiesto se reprodujeron con caché vacía.

### Candidato local rc.121

- Protecciones guardadas busca por identificador, nombre o motivo. El filtro se conserva en la paginación y la descarga JSON incluye todas las coincidencias. La terminal ofrece el mismo filtro.
- Pasaron seis tandas en Windows y Kali, con 109 y 108 pruebas por tanda. Se cotejaron búsquedas con tildes, una segunda página y un resultado vacío. Ambos ZIP y su manifiesto se reprodujeron con caché vacía.

### Candidato local rc.120

- El esquema 19 conserva un motivo opcional para cada protección. La edición comprueba el motivo anterior y la fecha en que se guardó la protección para detectar formularios antiguos.
- Pasaron seis tandas en Windows y Kali, con 108 y 107 pruebas por tanda. Se comprobaron la edición simultánea, el texto con tildes y la recuperación del motivo. La migración añade una columna y pasó ocho repeticiones adicionales de la prueba de WAL que había fallado con la reconstrucción de tabla. Se reprodujeron ambos ZIP y el manifiesto con caché vacía.

### Candidato local rc.119

- La auditoría lee las evidencias pequeñas junto con las huellas y prepara una vez la consulta de los fragmentos. En 30.000 informes ficticios con tres estados de verificación, el JSON coincidió byte a byte. La mediana pasó de 947 a 246 ms en Windows y de 3.076 a 752 ms en Kali.
- Pasaron seis tandas en Windows y Kali, con 107 y 106 pruebas por tanda. Se comprobó el límite de lectura por fragmentos con texto multibyte y se reprodujeron ambos ZIP y el manifiesto con caché vacía.

### Candidato local rc.118

- El esquema 18 indexa los nombres exactos y las IP del seguimiento. Las copias anteriores reconstruyen los términos a partir de los metadatos de cada informe. Las copias selectivas los conservan y la eliminación retira los términos relacionados.
- Con 120.001 informes ficticios, la búsqueda por nombre pasó de 34,43 a 0,73 ms en Windows y de 69,21 a 2,25 ms en Kali, con el mismo JSON. La base de prueba pasó de 22,8 a 42,6 MB y la primera apertura tardó 2,1 s en Windows y 5,5 s en Kali.
- Pasaron seis tandas en Windows y Kali, con 106 y 105 pruebas por tanda. Se probaron las migraciones de los esquemas 6 a 17 y se reprodujeron ambos ZIP y el manifiesto con caché vacía.

### Candidato local rc.117

- La exportación CSV del historial consume las filas de SQLite de una en una. Con 240.000 informes ficticios, los bytes exportados coincidieron con rc.116. El máximo de memoria del heap observado bajó de 77 a 43 MiB en Windows y de 78 a 43 MiB en Kali.
- Pasaron seis tandas en Windows y Kali, con 106 y 105 pruebas por tanda. Se reprodujeron ambos ZIP y el manifiesto con caché vacía. Las mediciones están en `qa/rc117`.

### Candidato local rc.116

- La importación web conserva los límites de ocho archivos y 4 MiB por XML. Un lote ficticio de 6 MiB pasó con la carpeta temporal ausente. Las solicitudes inválidas dejaron el historial intacto y se cotejaron los XML devueltos.
- Pasaron seis tandas en Windows y Kali, con 106 y 105 pruebas por tanda. Se reprodujeron ambos ZIP y el manifiesto con caché vacía. La comprobación de contraste con rc.115 se guardó en `qa/rc116`.

### Candidato local rc.115

- `-export-recovery` genera el ZIP de una copia recuperada y solo lo instala si el archivo de destino sigue libre. La instantánea incorpora cambios confirmados en SQLite y coincide con la descarga web.
- Pasaron seis tandas en Windows y Kali, con 106 y 105 pruebas por tanda. En cada plataforma, dos procesos compitieron por el mismo destino durante 36 exportaciones y se emitieron 12 actas con escrituras simultáneas. También se copiaron y abrieron los historiales ficticios de rc.30, rc.87 y rc.103 sin cambiar los originales. Paquetes en `dist/paquetes/v0.1.0-rc.115` y actas en `qa/rc115`.

### Candidato local rc.114

- `-verify-recovery` emite el acta de una copia guardada sin iniciar otra sesión. La instantánea incorpora cambios confirmados en el WAL y la terminal devuelve un estado de error cuando detecta una discrepancia.
- Pasaron seis tandas en Windows y Kali, con 106 y 105 pruebas por tanda. Se cotejaron las actas de los dos medios antes y después de corregir una evidencia ficticia. Los ZIP y el manifiesto se reprodujeron con caché vacía.

### Candidato local rc.113

- `-save-local-backup` prepara una copia completa verificada y devuelve la entrada JSON que aparece en Copias recuperadas. La terminal rechazó una huella cambiada y un historial ausente.
- Pasaron seis tandas en Windows y Kali, con 106 y 105 pruebas por tanda. La primera verificación funcional del ZIP en Kali agotó el tiempo y pasó al repetirla en solitario. Los ZIP y el manifiesto se reprodujeron con caché vacía.

### Candidato local rc.112

- Las instancias coordinan los cambios de nombre en las copias recuperadas. Un formulario anterior conserva el primer cambio confirmado. Windows vuelve a intentar el reemplazo si el archivo del nombre está abierto brevemente.
- La prueba nativa de rc.111 reprodujo que dos instancias aceptaban el mismo nombre anterior. Con rc.112, doce cambios simultáneos por plataforma conservaron un solo resultado y la huella del SQLite. Pasaron seis tandas en Windows y Kali, con 106 y 105 pruebas por tanda. Se reprodujeron los ZIP y el manifiesto.

### Candidato local rc.111

- **Guardar copia local verificada** escribe una instantánea completa en el volumen del historial. Comprueba los datos antes de instalarla y registra su origen y SHA-256. Tanto el guardado como el rechazo por una evidencia modificada conservan las sesiones recuperadas ya abiertas.
- Pasaron seis tandas en Windows y Kali, con 105 y 104 pruebas por tanda. Se verificaron la protección guardada, la huella y la ausencia de archivos pendientes. Los ZIP y el manifiesto se reprodujeron con caché vacía.

### Candidato local rc.110

- El cálculo de la revisión reutiliza una fila al recorrer la selección. En nueve mediciones sobre 60.000 informes y 60.000 ejecuciones ficticios, coincidió el JSON completo con rc.109. La mediana de la descarga bajó de 797 a 760 ms en Windows.
- Pasaron seis tandas en Windows y Kali, con 105 y 104 pruebas por tanda. Se reprodujeron ambos ZIP y el manifiesto con caché vacía. Actas y mediciones en `qa/rc110`.

### Candidato local rc.109

- Ejecuciones ofrece el CSV de todas las coincidencias e incluye la duración disponible, el estado, el nombre registrado y los datos de las evidencias. La terminal puede exportar la lista o una página.
- Pasaron seis tandas en Windows y Kali, con 105 y 104 pruebas por tanda. Se cotejaron los CSV y ambos ZIP se reprodujeron con caché vacía. El recorrido comprueba los filtros de fecha, estado, IP y perfil con tilde.

### Candidato local rc.108

- El historial exporta la lista de informes en CSV con el orden y los filtros vigentes. La descarga recoge las coincidencias de todas las páginas y permite consultar una página concreta desde terminal.
- Pasaron seis tandas en Windows y Kali, con 105 y 104 pruebas por tanda. Se cotejaron la descarga, el archivo guardado y la salida de terminal. Las pruebas incluyen resultados de dos páginas y un filtro sin coincidencias. Ambos ZIP y su manifiesto se reprodujeron con caché vacía.

### Candidato local rc.107

- `--full` ejecuta la batería funcional completa del verificador. El modo individual sigue disponible para reproducir una comprobación o verificar candidatos anteriores.
- Windows y Kali emitieron actas completas equivalentes. Pasaron seis tandas en cada plataforma, con 105 y 104 pruebas por tanda. Se reprodujeron ambos ZIP y el manifiesto con caché vacía.
- Con paquetes de las versiones 30, 77, 87, 97, 100 y 103 se crearon copias ficticias y se recuperaron en Windows y Kali. Se verificaron los bytes antes de abrirlas, la migración al esquema 17, el plazo de caducidad y la protección guardada cuando correspondía. Actas en `qa/rc107`.

### Candidato local rc.106

- Seguimiento de equipos ofrece un CSV por IP o nombre exacto. Conserva la página, la fecha de referencia, el informe anterior y el recuento de informes que no se pudieron verificar.
- Pasaron seis tandas en Windows y Kali, con 105 y 104 pruebas por tanda. Se cotejaron las descargas con la terminal, incluida una página con evidencia modificada. Los ZIP y el manifiesto se reprodujeron con caché vacía.

### Candidato local rc.105

- Comparar informes puede exportar un CSV con direcciones, cambios de puertos y observaciones de servicio y TLS. La consulta puede limitarse a una IPv6 secundaria y la terminal reproduce el archivo descargado.
- Pasaron seis tandas en Windows y Kali, con 105 y 104 pruebas por tanda. Se cotejaron las diferencias del CSV con el JSON y una recompilación con caché vacía reprodujo los ZIP y el manifiesto.

### Candidato local rc.104

- Evidencias ofrece el inventario CSV con puertos, equipos, recuentos agrupados y huellas TLS. La terminal produce los mismos bytes con `-report-csv`.
- El inventario se cotejó con el JSON de origen y con los bytes guardados en disco. Pasaron seis tandas en Windows y Kali, con 104 y 103 pruebas por tanda. Una compilación con caché vacía reprodujo los ZIP y el manifiesto.

### Candidato local rc.103

- Las protecciones guardadas se descargan en JSON desde Caducidad y se consultan con `-list-retention-holds`. El documento recoge los identificadores, las fechas UTC y las referencias históricas.
- Pasaron seis tandas en Windows y Kali, con 103 y 102 pruebas por tanda. Se cotejó el JSON web con el de terminal y se reprodujeron ambos ZIP con caché vacía. En Kali se conservó el intento interrumpido en `qa/rc103/kali-primer-intento`. La repetición de las mismas semillas pasó.

### Candidato local rc.102

- El detalle de informes y ejecuciones muestra el estado de su protección de caducidad y permite activarla o retirarla desde distintos puntos del historial. La vista distingue las protecciones directas de las heredadas.
- Pasaron seis tandas en Windows y Kali, con 103 y 102 pruebas por tanda, y la validación del paquete y la reproducción con caché vacía. Las repeticiones de Kali usaron las mismas semillas y conservaron los intentos interrumpidos en `qa/rc102`.

### Candidato local rc.101

- **Guardar protección** conserva el informe o la ejecución en revisiones futuras. La protección se aplica a los registros vinculados, se guarda por historial y se restaura con una copia completa.
- La migración al esquema 17 se probó con los esquemas 6 a 16. Pasaron seis tandas en Windows y Kali, con 103 y 102 pruebas por tanda. Se verificaron la protección tras reiniciar y restaurar, el rechazo de una revisión anterior y la reproducción con caché vacía. Paquetes y actas en `dist/paquetes/v0.1.0-rc.101` y `qa/rc101`.

### Candidato local rc.100

- **Guardar copia comprobada** prepara un único SQLite en el volumen de Copias recuperadas. La selección se comprueba antes de instalar el archivo y guardar su procedencia.
- Pasaron seis tandas en Windows y Kali, con 102 y 101 pruebas por tanda. Se guardó un informe ficticio de 16 MiB observando los temporales de la instancia. Se recuperó una copia de rc.99 y se reprodujeron ambos ZIP con la caché vacía. Paquetes y actas en `dist/paquetes/v0.1.0-rc.100` y `qa/rc100`.

### Candidato local rc.99

- **Guardar copia comprobada** guarda la selección de caducidad en Copias recuperadas y vuelve a la revisión. Comprueba las huellas antes de instalar el SQLite y muestra un enlace que corresponde a la revisión.
- Pasaron seis tandas en Windows y Kali, con 102 y 101 pruebas por tanda. Se conservó el registro de un primer intento interrumpido en Kali y se repitió con la misma semilla. Los paquetes verificaron una copia de rc.98, el rechazo de evidencias alteradas y la reproducción con caché vacía. Paquetes y actas en `dist/paquetes/v0.1.0-rc.99` y `qa/rc99`.

### Candidato local rc.98

- La revisión de caducidad incluye las huellas registradas de las evidencias y el diagnóstico, estado y vínculo de cada ejecución seleccionada. Cambiar cualquiera de ellos invalida la clave aunque el tamaño y los recuentos se mantengan.
- Se reprodujo el caso con rc.97. Los paquetes rc.98 rechazaron la retirada y la descarga de la selección anterior. Pasaron seis tandas en Windows y Kali, con 102 y 101 pruebas por tanda, y se reprodujeron ambos ZIP con la caché vacía. Paquetes y actas en `dist/paquetes/v0.1.0-rc.98` y `qa/rc98`.

### Candidato local rc.97

- La creación y recuperación instalan el SQLite, el manifiesto y el origen sin sustituir archivos que ya estén en el destino. Una prueba con rc.96 reprodujo la sustitución en tres casos. rc.97 conservó los archivos de la otra operación y retiró los propios al rechazar el destino.
- Las seis tandas en Windows y Kali aprobaron 101 y 100 pruebas por tanda. Se probó una ruta de más de 300 caracteres y se prepararon copias reales de paquetes `rc.30`, `rc.77`, `rc.83`, `rc.87`, `rc.93` y `rc.96` con datos ficticios. Los ZIP se reprodujeron con la caché vacía. Paquetes y actas en `dist/paquetes/v0.1.0-rc.97` y `qa/rc97`.

### Candidato local rc.96

- El navegador guarda la procedencia antes de instalar el SQLite recuperado. Si falla la escritura del nombre o la huella de origen, la copia no aparece en la lista y un reintento puede completar la recuperación.
- Las seis tandas en Windows y Kali aprobaron 99 y 98 pruebas por tanda. Se comprobó el fallo de escritura de procedencia, su reintento y la recuperación de una copia de rc.95. Los ZIP se reprodujeron con la caché vacía. Paquetes y actas en `dist/paquetes/v0.1.0-rc.96` y `qa/rc96`.

### Candidato local rc.95

- **Descargar lista JSON** incluye todas las copias recuperadas que coinciden con la búsqueda. `-list-recoveries` y `-recovery-query` generan el mismo documento sin iniciar una sesión.
- Las seis tandas en Windows y Kali aprobaron 98 y 97 pruebas por tanda. Se cotejaron listados completos, filtrados y vacíos, se recuperó una copia de rc.94 y se reprodujeron ambos ZIP con la caché vacía. Paquetes y actas en `dist/paquetes/v0.1.0-rc.95` y `qa/rc95`.

### Candidato local rc.94

- Puedes asignar, editar y quitar el nombre de una copia recuperada. Se conserva al reiniciar, aparece en la búsqueda y se guarda junto al SQLite. Un formulario anterior conserva el nombre más reciente.
- Las seis tandas en Windows y Kali aprobaron 98 y 97 pruebas por tanda. Se comprobó el guardado de nombres, su búsqueda y la conservación del SQLite y del origen. Los paquetes recuperaron una copia de rc.93 y se reprodujeron con la caché vacía. Paquetes y actas en `dist/paquetes/v0.1.0-rc.94` y `qa/rc94`.

### Candidato local rc.93

- `-restore-only` guarda una copia comprobada en una carpeta nueva y termina sin abrir una sesión. Los ZIP, SQLite y carpetas de respaldo conservan sus bytes hasta que se abra la copia.
- Las seis tandas en Windows y Kali aprobaron 98 y 97 pruebas por tanda. Se preparó una copia de rc.30 en esquema 15 y se actualizó a 16 al abrirla. En ambos sistemas se comprobó también un ZIP ficticio de 288 MiB, con 18 informes y 36 huellas. Los ZIP de distribución se reprodujeron con la caché vacía. Paquetes y actas en `dist/paquetes/v0.1.0-rc.93` y `qa/rc93`.

### Candidato local rc.92

- Puedes preparar, verificar y descargar copias mientras una sesión recuperada sigue abierta. Abrir otra sesión exige cerrar la anterior. Al rechazar una carga por una sesión abierta, el navegador recibe el mensaje completo sin que se guarde el archivo.
- Las seis tandas en Windows y Kali aprobaron 98 y 97 pruebas por tanda. Se guardó y auditó una segunda copia manteniendo la primera sesión, se recuperó una copia de rc.91 y se reprodujeron ambos ZIP con la caché vacía. Paquetes y actas en `dist/paquetes/v0.1.0-rc.92` y `qa/rc92`.

### Candidato local rc.91

- **Copias recuperadas** busca por nombre y SHA-256 de origen o por identificador. Se conservaron las coincidencias al paginar y tras verificar una copia.
- Las seis tandas en Windows y Kali aprobaron 98 y 97 pruebas por tanda. Se probaron tres páginas, búsquedas sin resultados y la recuperación de una copia de rc.90. Los ZIP y el manifiesto se reprodujeron con la caché vacía. Paquetes y actas en `dist/paquetes/v0.1.0-rc.91` y `qa/rc91`.

### Candidato local rc.90

- **Copias recuperadas** muestra las copias de 25 en 25 y lleva a la página de una copia recién guardada o verificada. Las operaciones sobre una copia leen su carpeta sin recorrer las demás.
- Con 1.200 copias ficticias, la mediana de la lista pasó de 332 a 183 ms en Windows y de 133 a 22 ms en Kali. La descarga pasó de 330 a 10 ms en Windows y de 48 a 18 ms en Kali, con la misma huella en cada sistema.
- Las seis tandas en Windows y Kali aprobaron 98 y 97 pruebas por tanda. Los paquetes recuperaron una copia de rc.89, verificaron tres páginas ficticias y se reprodujeron con la caché vacía. Paquetes y actas en `dist/paquetes/v0.1.0-rc.90` y `qa/rc90`.

### Candidato local rc.89

- **Verificar** comprueba la estructura y las huellas de una copia recuperada sin iniciar una sesión. El acta JSON identifica la copia, la hora UTC, el SHA-256 de la instantánea y las discrepancias encontradas.
- Las seis tandas en Windows y Kali aprobaron 98 y 97 pruebas por tanda. La interfaz y el acta detectaron un cambio confirmado en el WAL y, tras repararlo, el acta coincidió con la verificación del ZIP en terminal. Los paquetes recuperaron una copia de rc.88 y se reprodujeron con la caché vacía. Paquetes y actas en `dist/paquetes/v0.1.0-rc.89` y `qa/rc89`.

### Candidato local rc.88

- **Descargar ZIP** en Copias recuperadas guarda una instantánea con SHA-256 sin abrir una sesión. Incluye los cambios confirmados en SQLite aunque estén en el WAL.
- Las seis tandas en Windows y Kali aprobaron 98 y 97 pruebas por tanda. Los paquetes verificaron la descarga, el rechazo de una fecha ilegible del WAL y la recuperación de una copia de rc.87. Los dos ZIP y el manifiesto se reprodujeron con la caché vacía. Paquetes y actas en `dist/paquetes/v0.1.0-rc.88` y `qa/rc88`.

### Candidatos locales rc.86 y rc.87

- rc.86 permite descargar un acta JSON de la comprobación de una copia. rc.87 permite recuperarla en una carpeta nueva y abrirla más tarde. Las carpetas siguen disponibles tras reiniciar.
- Los archivos de ambos candidatos recuperados de Dot coinciden con los commits `7e9c0cb` y `790ae81`. rc.87 pasó seis tandas de 98 pruebas en Windows y 97 en Kali, recuperó una copia de rc.86 y reprodujo ambos ZIP con caché vacía. Paquetes y actas en `dist/paquetes/v0.1.0-rc.87` y `qa/rc87`.

### Candidato local rc.85

- El empaquetador coteja las entradas de ambos sistemas antes de compilar y antes de sustituir la distribución. Una prueba cambió una plantilla después de compilar Windows y reprodujo la diferencia en el empaquetador anterior. El nuevo detectó el cambio, conservó los cinco artefactos anteriores y permitió reintentar.
- Pasaron seis tandas de 96 pruebas en Windows y seis de 95 en Kali. Ambos ZIP pasaron el verificador y recuperaron copias reales de paquetes `rc.30`, `rc.77`, `rc.83` y `rc.84` hasta el esquema 16. Paquetes y actas en `dist/paquetes/v0.1.0-rc.85`, `qa/rc85` y `qa/deriva-empaquetado`.

### Candidato local rc.84

- En Configuración se guarda el plazo sugerido de caducidad para el historial abierto. El valor inicial es 90 días. La migración al esquema 16 conserva los datos y las copias completas o selectivas conservan el ajuste.
- Pasaron seis tandas de 96 pruebas en Windows y seis de 95 en Kali. Ambos paquetes recuperaron una copia de `rc.83` y mantuvieron el ajuste al reiniciar y restaurar el ZIP. En las dos plataformas se verificaron y recuperaron por terminal copias ZIP ficticias de unos 288 MiB con 36 huellas. Paquetes y actas en `dist/paquetes/v0.1.0-rc.84` y `qa/rc84`.

### Candidato local rc.83

- El navegador verifica y recupera copias ZIP completas o selectivas. Comprueba el manifiesto y conserva el nombre del archivo original junto con el SHA-256 de `historial.db` en la recuperación.
- Pasaron seis tandas de 95 pruebas en Windows y seis de 94 en Kali. Ambos paquetes verificaron la recuperación del ZIP por navegador y terminal y recuperaron una copia de `rc.82`. Paquetes y actas en `dist/paquetes/v0.1.0-rc.83` y `qa/rc83`.

### Candidato local rc.82

- La terminal recupera y verifica los ZIP de copia de CyberScanner sin extraerlos previamente. Comprueba el manifiesto y admite las copias anteriores por archivo SQLite o carpeta.
- Pasaron seis tandas de 95 pruebas en Windows y seis de 94 en Kali. Ambos paquetes verificaron y recuperaron las copias ZIP completas y selectivas y recuperaron una copia de `rc.81`. Paquetes y actas en `dist/paquetes/v0.1.0-rc.82` y `qa/rc82`.

### Candidato local rc.81

- El navegador puede descargar la copia completa o la de caducidad en un ZIP con `historial.db` y `SHA256SUMS`. El manifiesto corresponde a los bytes enviados. Ambas copias se verificaron y recuperaron una vez extraídas.
- Pasaron seis tandas de 94 pruebas en Windows y seis de 93 en Kali. El verificador probó ambos tipos de ZIP y recuperó una copia de `rc.80`. Paquetes y actas en `dist/paquetes/v0.1.0-rc.81` y `qa/rc81`.

### Candidato local rc.80

- Si un archivo bloquea el empaquetado, se reponen tanto los ZIP y el manifiesto como los ejecutables sueltos. En Windows se reprodujo el fallo anterior y se comprobaron dos bloqueos, el reintento y tres compilaciones concurrentes.
- Los ZIP se reprodujeron con la caché vacía. Ambos pasaron el verificador con recuperación de una copia de `rc.79`. Paquetes y actas en `dist/paquetes/v0.1.0-rc.80`, `qa/rc80` y `qa/paquetes-atomicos`.

### Candidato local rc.79

- La vista previa y el JSON de caducidad obtienen los recuentos y la clave en una sola lectura. Con 60.000 informes y 60.000 ejecuciones ficticias, la mediana de la vista pasó de 1.183 a 912 ms en Windows y de 650 a 464 ms en Kali. El JSON mantuvo la misma huella en ambas plataformas.
- Pasaron seis tandas de 92 pruebas en Windows y 91 en Kali. Los paquetes verificaron la protección desde la tabla y recuperaron una copia de `rc.78`. Paquetes y actas en `dist/paquetes/v0.1.0-rc.79` y `qa/rc79`.

### Candidato local rc.78

- La tabla de caducidad permite usar **Conservar** junto a un informe o una ejecución y **Quitar protección** desde la misma vista. Se mantienen el corte, el plazo comparado, el orden y la página cuando sigue disponible. Pasaron seis tandas en Windows y Kali, con 92 y 91 pruebas por tanda. Actas en `qa/proteccion-desde-tabla`.
- Los dos paquetes pasaron el recorrido con los enlaces de protección, el cotejo de documentación y ejemplos, y la recuperación de una copia de `rc.77`. Paquetes y actas en `dist/paquetes/v0.1.0-rc.78` y `qa/rc78`.

### Versión previa rc.77

- Los ZIP de Windows y Linux incluyen la retirada manual de evidencias con el plazo de 90 días sugerido. El verificador de paquetes comprueba la confirmación, el rechazo de una revisión obsoleta, la copia previa y la conservación de un informe protegido sobre datos ficticios.
- Pasaron seis tandas de 92 pruebas en Windows y seis de 91 en Kali. Ambos paquetes recuperaron una copia de `rc.76` y los ejecutables coincidieron con una compilación directa del repositorio. Paquetes y actas en `dist/paquetes/v0.1.0-rc.77` y `qa/rc77` del espacio de entregas.

### Candidato local rc.76

- El cotejo confirmó que los ejecutables en los ZIP son idénticos a los compilados directamente desde la fuente, con los mismos finales de línea en las plantillas incrustadas.

### Candidato local rc.75

- El acta de la batería registra duración, pruebas omitidas, interrupciones y `GOMAXPROCS` cuando se fija. Distingue el plazo agotado en Go del límite del proceso y usa la lista de Go cuando está disponible. Se verificaron ambos casos, una omisión y un subtest fallido en Windows y Kali.
- Pasaron seis tandas de 91 pruebas en Windows y 90 en Kali. Ambos paquetes recuperaron copias generadas por seis versiones desde `rc.16`, con esquemas 7, 11, 13 y 15. Se comprobaron el límite web de 256 MiB, la consistencia durante escrituras concurrentes y los dos ZIP reproducidos con caché vacía.

### Candidato local rc.74

- Al reabrir una recuperación desde el navegador, las comprobaciones leen el historial en modo de solo lectura con sus cambios confirmados en WAL. La estructura, las fechas, la integridad y los recuentos se consultan en la misma instantánea.
- Pasaron seis tandas de 91 pruebas en Windows y 90 en Kali. Los paquetes rechazaron una fecha dañada que solo estaba en el WAL y reabrieron el historial tras corregirla. Se verificaron el archivo principal y la copia de origen durante la prueba.

### Candidato local rc.73

- El verificador de paquetes revisa las cabeceras de Windows y Linux y exige los avisos de cada módulo declarado y el de las fuentes Go. Conserva la comprobación del manifiesto y el CRC.
- Pasaron seis tandas de 90 pruebas en Windows y 89 en Kali. En ambos sistemas el verificador rechazó tres copias ficticias de la distribución con un aviso de módulo ausente, el aviso de fuentes ausente o una arquitectura distinta. Windows recuperó también una copia de `rc.30`.

### Candidato local rc.72

- La verificación de copias exige fechas SQLite legibles y exportables en los registros de informes, ejecuciones y perfiles. Comprueba el tipo y el intervalo UTC que admite JSON. Las fechas opcionales pueden estar ausentes.
- Pasaron seis tandas de 90 pruebas en Windows y 89 en Kali. Los paquetes de ambos sistemas rechazaron siete casos con texto, fracciones o fechas fuera del intervalo, conservaron las copias de origen y retiraron el destino incompleto. Se guardaron las actas del candidato anterior que aceptaba los mismos casos.

### Candidato local rc.71

- Copia del historial descarga la auditoría en JSON. Conserva los recuentos completos y hasta 100 discrepancias, con un contador para las omitidas. Aplica las mismas comprobaciones de sesión y token que la vista.
- Pasaron seis tandas de 89 pruebas en Windows y 88 en Kali. El JSON de la auditoría de una copia ficticia coincidió byte a byte con el de terminal en los paquetes. La prueba automatizada conserva 234 discrepancias en los recuentos.

### Candidato local rc.70

- El seguimiento por IP enlaza con la primera observación válida de la página siguiente y cuenta las evidencias dañadas en su propia página. Selecciona y ordena los metadatos antes de leer cada XML en la misma instantánea SQLite.
- Pasaron seis tandas de 89 pruebas en Windows y 88 en Kali. En 30 informes con XML de 2 MiB, ambas plataformas conservaron el JSON original con evidencias válidas y saltaron el XML dañado en el límite de página. El pico mediano pasó de 76 a 42 MiB en Windows y de 60 a 52 MiB en Kali.

### Candidato local rc.69

- Las descargas PDF y JSON consultan los dos informes elegidos. En la prueba con 110.000 filas adicionales, la mediana del JSON en Windows pasó de 191 ms a menos de 1 ms. La respuesta fue idéntica y la descarga funcionó aun cuando un informe ajeno tenía una fecha ilegible.
- Pasaron seis tandas de 89 pruebas en Windows y 88 en Kali, `go vet` y la validación de ambos paquetes. Se conservó el registro de un primer intento de medición en Kali que agotó el plazo con el candidato anterior.

### Candidato local rc.68

- La validación de paquetes coteja el perfil exportado, el listado filtrado de ejecuciones y el ZIP de una ejecución ficticia cancelada entre navegador y terminal. Verifica la revisión del perfil, el diagnóstico y la huella del XML parcial.
- Windows pasó seis tandas de 88 pruebas. Una tanda inicial de Kali agotó el plazo y se conservó en las actas. La matriz repetida con `GOMAXPROCS=2` pasó las seis tandas de 87 pruebas. La guía indica dónde guardar los registros del huésped antes de copiarlos a Windows.

### Candidato local rc.67

- La comprobación de ZIP de evidencias cancela las lecturas y el cálculo de huellas si se cierra la solicitud web. La terminal emplea la misma comprobación.
- Windows completó seis tandas de 88 pruebas. Una tanda inicial en Kali agotó el plazo en una prueba de PDF mientras escribía el registro en la carpeta compartida. En disco local pasaron seis tandas de 87 pruebas y ocho repeticiones adicionales de la semilla anterior. Se guardaron los dos intentos y se verificaron ambos ZIP.

### Candidato local rc.66

- La descarga del inventario en JSON o PDF consulta el XML y los metadatos sin cargar el HTML guardado. El ZIP y la vista de evidencias mantienen el acceso al HTML y la comprobación de su huella.
- Windows y Kali completaron seis tandas de 87 y 86 pruebas. Con 96 MiB de HTML ficticio, el pico mediano del JSON pasó de unos 305 MiB a 13 MiB en ambos sistemas, con salida idéntica. El PDF pasó de 310 a 21 MiB en Windows y de 314 a 26 MiB en Kali. Paquetes y actas en `dist/paquetes/v0.1.0-rc.66` y `qa/rc66`.

### Candidato local rc.65

- `-verify-backup` resuelve las rutas relativas de archivos y carpetas. La verificación y la recuperación por archivo comprueban los registros SQLite también al seguir enlaces simbólicos.
- Windows principal y Kali Rolling completaron seis tandas de 87 y 86 pruebas, respectivamente. Los paquetes comprobaron las rutas relativas, la recuperación de una copia de `rc.30`, el rechazo de WAL y journals activos y la consistencia de las instantáneas mientras se escribía en el historial. Kali comprobó los enlaces simbólicos con WAL activo.

### Candidato local rc.64

- La última observación visible de Seguimiento de equipos puede enlazar con la primera observación válida de la siguiente página. El enlace web y la referencia JSON usan las mismas comprobaciones, y una evidencia modificada se cuenta en su página.
- Pasaron seis tandas de 86 pruebas en Windows y 85 en Kali. Las pruebas de rc.63 con escrituras concurrentes comprobaron 32 auditorías, 16 copias selectivas y 16 copias completas por sistema. Cada copia conservó en la misma revisión el informe, el perfil y la política del historial.

### Estado local v0.1.0-rc.63 (2026-11-26)

- La verificación y la restauración por archivo comprueban el origen y los registros SQLite asociados antes y después de la lectura. Se rechaza un WAL con datos o un journal de reversión activo y se propone una instantánea con `-backup-dir`. Una cabecera de journal invalidada por SQLite y un WAL vacío permiten seguir verificando el archivo.
- Windows principal y Kali Rolling completaron seis tandas de 86 y 85 pruebas, respectivamente. En los dos paquetes se reprodujeron y comprobaron los casos de WAL y journal de reversión con transacciones reales sobre datos ficticios. Se validaron SHA-256, ZIP, las copias anteriores y la ausencia de destino tras rechazar el archivo.

### Candidato local rc.62

- Las comprobaciones web conservan todos los recuentos de evidencias y guardan el detalle de las primeras 100 discrepancias. `-audit-limit` permite fijar el máximo de detalles del JSON y comunica los omitidos.
- Pasaron seis tandas de 84 pruebas en Windows 11 y 83 en Kali Rolling, `go vet` y el verificador de ZIP. Se comprobaron 234 discrepancias con recuentos completos y un HTML ficticio que ocupa más de un fragmento de lectura. Paquetes y actas en `dist/paquetes/v0.1.0-rc.62` y `qa/rc62` del espacio de entrega.

### Candidato local rc.61

- La batería compilada incluye el XML de comparación y puede ejecutarse desde otra carpeta. `scripts/test-suite.py` guarda el sistema, SHA-256 del binario, semilla, recuentos y nombres de las pruebas fallidas.
- Pasaron seis tandas de 83 pruebas en Windows 11 y 82 en Kali Rolling, `go vet` y el verificador de ZIP. Se usó el nuevo corredor en Kali, se probaron dos tandas adicionales desde una carpeta vacía de Windows y se comprobó el acta de un fallo simulado. Paquetes y actas ampliadas en `dist/paquetes/v0.1.0-rc.61` y `qa/rc61` del espacio de entrega.

### Candidato local rc.60

- El seguimiento de equipos puede descargarse en JSON o consultarse con `-host-history`. La búsqueda usa las direcciones y nombres de los informes guardados. La exportación por IP conserva la página, las fechas de referencia y los cambios observados.
- Pasaron seis tandas de 83 pruebas en Windows 11 y 82 en Kali Rolling, `go vet` y el verificador de ZIP. Las consultas por IPv6 y por nombre coincidieron byte a byte entre navegador y terminal. Paquetes y actas en `dist/paquetes/v0.1.0-rc.60` y `qa/rc60` del espacio de entrega.

### Candidato local rc.59

- El inventario normalizado puede descargarse en Evidencias o con `-report-json`. Se comprueba el XML original y el contenido coincide con `evidencias.json` del ZIP sin diagnóstico.
- `-report-page` aplica la misma página, filtros y orden que el historial web y conserva el formato del listado completo cuando se omite.
- Pasaron seis tandas de 83 pruebas en Windows 11 y 82 en Kali Rolling, `go vet` y el verificador de ZIP. El inventario JSON de las tres rutas fue idéntico byte a byte. Paquetes y actas en `dist/paquetes/v0.1.0-rc.59` y `qa/rc59` del espacio de entrega.

### Candidato local rc.58

- Las compilaciones preparan binarios independientes. El script coordina la sustitución de los archivos finales y repone los artefactos anteriores si una sustitución falla.
- Se reprodujo un ZIP con el binario de otra versión antes del cambio. Tras el cambio, dos compilaciones simultáneas conservaron sus versiones. Se bloqueó un ZIP ficticio, se comprobaron las tres huellas anteriores y el reintento produjo manifiestos válidos.
- Pasaron seis tandas de 81 pruebas en Windows 11 y 80 en Kali Rolling, `go vet` y el verificador de ZIP. Paquetes y actas ampliadas en `dist/paquetes/v0.1.0-rc.58` y `qa/rc58` del espacio de entrega.

### Candidato local rc.57

- `-verify-backup` y `-restore` aceptan carpetas de respaldo con `historial.db` y `SHA256SUMS`. El archivo debe coincidir con el manifiesto y con la huella indicada por el usuario cuando la aporta.
- Pasaron seis tandas de 81 pruebas en Windows 11 y 80 en Kali Rolling, `go vet` y el verificador de ZIP. Se recuperó una carpeta del candidato anterior, se rechazó una copia alterada y se comprobó que la discrepancia no dejara un destino a medio preparar. Paquetes y actas en `dist/paquetes/v0.1.0-rc.57` y `qa/rc57` del espacio de entrega.

### Candidato local rc.56

- La copia selectiva inserta en SQLite los informes y ejecuciones de la selección, junto con sus perfiles y ajustes. El origen se adjunta en modo de solo lectura y la comprobación de la selección comparte su instantánea. Se conservan los desempates, las revisiones y los diagnósticos.
- Pasaron seis tandas de 80 pruebas en Windows 11 y 79 en Kali Rolling, `go vet` y el verificador de ZIP. La primera ejecución de Kali agotó el plazo de VirtualBox. Las seis tandas con límite individual completaron la misma semilla inicial y el resto de la serie.
- Con un historial ficticio de 134.422.528 bytes en ambos sistemas, el máximo observado en la carpeta de preparación pasó de 134.574.888 bytes en rc.55 a 65.615 bytes en rc.56. Ambas copias finales midieron 65.536 bytes y conservaron el informe seleccionado. Paquetes y actas en `dist/paquetes/v0.1.0-rc.56` y `qa/rc56` del espacio de entrega.

### Candidato local rc.55

- Recuperar una copia permite exigir la comprobación de evidencias con la casilla de la interfaz o con `-restore -backup-evidence`. Las discrepancias detienen la instalación y el navegador indica los registros afectados. Se contabilizan las evidencias históricas sin huella.
- Pasaron seis tandas de 79 pruebas en Windows 11 y 78 en Kali Rolling, `go vet` y el verificador de ZIP. Se recuperó una copia de rc.54 con la opción activada y se rechazó otra con un XML ficticio modificado sin dejar un destino parcial. Paquetes y actas en `dist/paquetes/v0.1.0-rc.55` y `qa/rc55` del espacio de entrega.

### Candidato local rc.54

- `scripts/verify-packages.py` comprueba los manifiestos, miembros y metadatos de ambos ZIP. Ejecuta el binario nativo con inventarios ficticios, comprueba la comparación, el PDF, el ZIP de evidencias, la auditoría y la recuperación de una versión anterior. La guía de publicación recoge el comando.
- Pasaron seis tandas de 78 pruebas en Windows 11 y 77 en Kali Rolling, `go vet` y el verificador nuevo en ambos sistemas, con recuperación directa de rc.30. Una alteración ficticia del ZIP de Linux se rechazó por su SHA-256. Paquetes y actas en `dist/paquetes/v0.1.0-rc.54` y `qa/rc54` del espacio de entrega.

### Candidato local rc.53

- **Comprobar evidencias del historial actual** y `-audit-history` verifican las huellas guardadas del XML, HTML y XML parcial sin crear una copia. La vista web enlaza los registros afectados. La terminal devuelve también la lista completa en JSON.
- Pasaron seis tandas de 78 pruebas en Windows 11 y 77 en Kali Rolling, además de `go vet`. Los ZIP verificaron dos huellas válidas de una copia de rc.52, señalaron una huella distinta, una evidencia ausente y un archivo histórico sin huella, y conservaron el SQLite intacto. Paquetes y actas en `dist/paquetes/v0.1.0-rc.53` y `qa/rc53` del espacio de entrega.

### Candidato local rc.52

- `-list-profiles` muestra los perfiles guardados y sus revisiones. `-export-profile` genera el mismo JSON portable que la descarga del navegador.
- Pasaron seis tandas de 77 pruebas en Windows 11 Pro 26H2 y 76 en Kali Rolling, además de `go vet`. Se comprobó la exportación de perfiles sin sobrescribir un destino existente.
- Las importaciones simultáneas de tres lotes conservaron la atomicidad en las copias completas y la copia selectiva. La verificación y recuperación web funcionaron con una copia de exactamente 256 MiB. La verificación rechazó un byte adicional en ambos sistemas. Con caché nueva se obtuvieron ZIP idénticos y los binarios coincidieron con una compilación directa del repositorio. Paquetes y actas ampliadas en `dist/paquetes/v0.1.0-rc.52` y `qa/rc52` del espacio de entrega.


### Candidato local rc.51

- `-list-reports` admite fechas de registro UTC, resultado de puertos y orden por tamaño. Comparte los filtros y el orden del historial web e incluye el tamaño del XML y el HTML guardados.
- Pasaron seis tandas de 77 pruebas en Windows 11 Pro 26H2 y 76 en Kali Rolling, además de `go vet`. Se cotejaron el orden de los identificadores y los filtros de ambos sistemas con la vista web. Paquetes y actas en `dist/paquetes/v0.1.0-rc.51` y `qa/rc51` del espacio de entrega.


### Candidato local rc.50

- La terminal valida las operaciones incompatibles y los argumentos sueltos antes de abrir el historial. El registro de cambios y la guía de instalación incluyen las opciones añadidas en los candidatos locales.
- Pasaron seis tandas de 77 pruebas en Windows 11 Pro 26H2 y 76 en Kali Rolling, `go vet` y `go mod verify`. Los dos ZIP coincidieron al recompilar con caché nueva.
- Ambos sistemas recuperaron directamente una copia de rc.30 en una ruta con espacios y caracteres especiales. Con 24.000 informes ficticios, archivaron los 12.000 anteriores al corte y verificaron 24.001 huellas. Paquetes y actas ampliadas en `dist/paquetes/v0.1.0-rc.50` y `qa/rc50` del espacio de entrega.


### Candidato local rc.49

- `-retention-archive` guarda en una carpeta nueva la selección revisada de caducidad con su `SHA256SUMS`. Usa el corte y el valor `archive_key` del JSON. Si la selección cambió, retira la preparación temporal y conserva el historial.
- Pasaron seis tandas de 77 pruebas en Windows 11 Pro 26H2 y 76 en Kali Rolling, además de `go vet`. Los paquetes archivaron los registros correctos en una ruta con espacios y acentos y rechazaron una clave obsoleta sin dejar una copia parcial. Paquetes y actas en `dist/paquetes/v0.1.0-rc.49` y `qa/rc49` del espacio de entrega.


### Candidato local rc.48

- `-retention-days` genera la vista previa de caducidad en JSON desde terminal. Admite un segundo plazo, fecha de corte UTC y orden por tamaño. La vista web y la terminal publican `archive_key` para identificar los registros y tamaños de la selección.
- Pasaron seis tandas de 77 pruebas en Windows 11 Pro 26H2 y 76 en Kali Rolling, además de `go vet`. Los paquetes produjeron el mismo JSON byte por byte desde el navegador y terminal y conservaron el historial. Paquetes y actas en `dist/paquetes/v0.1.0-rc.48` y `qa/rc48` del espacio de entrega.


### Candidato local rc.47

- La descarga de una copia de caducidad comprueba la huella de los identificadores, fechas y tamaños de los registros de la vista previa. Si se reemplaza un registro por otro con los mismos recuentos, pide volver a cargar la vista.
- Pasaron seis tandas de 77 pruebas en Windows 11 Pro 26H2 y 76 en Kali Rolling, además de `go vet`. Se verificó el rechazo de una selección obsoleta y la recuperación de la copia actualizada. Paquetes y actas en `dist/paquetes/v0.1.0-rc.47` y `qa/rc47` del espacio de entrega.


### Candidato local rc.46

- `-export-run-evidence` genera el ZIP de una ejecución guardada que terminó sin informe asociado. Conserva el diagnóstico disponible y documenta los problemas detectados al verificar el XML parcial. El manifiesto se verifica con el comando existente `-verify-evidence`.
- Pasaron seis tandas de 76 pruebas en Windows 11 Pro 26H2 y 75 en Kali Rolling, además de `go vet`. Los paquetes generaron un ZIP idéntico al del navegador y verificaron las huellas. Paquetes y actas en `dist/paquetes/v0.1.0-rc.46` y `qa/rc46` del espacio de entrega.


### Candidato local rc.45

- La lista de ejecuciones puede descargar la página visible como JSON. `-list-runs` usa la misma lista, los mismos filtros y la misma paginación de 25 filas desde terminal.
- El JSON registra duración y fin cuando están disponibles, tamaño de evidencias, informe asociado y presencia de XML parcial. Las fechas se expresan en UTC.
- Pasaron seis tandas de 76 pruebas en Windows 11 Pro 26H2 y 75 en Kali Rolling, además de `go vet`. Los paquetes generaron el mismo JSON desde el navegador y terminal. Paquetes y actas en `dist/paquetes/v0.1.0-rc.45` y `qa/rc45` del espacio de entrega.


### Candidato local rc.44

- La exportación PDF desde terminal usa las mismas comprobaciones de las evidencias y el mismo generador que la descarga web. El inventario usa `-report-pdf` y la comparación usa `-compare-pdf` con los dos identificadores y, opcionalmente, una IP.
- `-report-out` escribe en un archivo nuevo. Se ordenan los recursos PDF de forma estable para poder comparar el contenido ignorando la fecha de generación.
- Pasaron seis tandas de 75 pruebas en Windows 11 Pro 26H2 y 74 en Kali Rolling, además de `go vet`. La validación de paquetes cotejó los dos PDF con el navegador y comprobó que un destino existente conserva su contenido. Paquetes y actas en `dist/paquetes/v0.1.0-rc.44` y `qa/rc44` del espacio de entrega.


### Candidato local rc.43

- La terminal exporta el mismo ZIP que el navegador con `-export-evidence`. El modificador `-include-diagnostic` incluye el diagnóstico disponible y `-evidence-out` crea un archivo nuevo.
- `-verify-evidence` muestra la verificación de cada archivo en JSON y devuelve un estado de error si falla alguna comprobación.
- Se ejecutaron seis tandas aleatorias de 74 pruebas en Windows 11 Pro 26H2 y 73 en Kali Rolling, además de `go vet`. Los paquetes coincidieron con la descarga web y detectaron un XML ficticio alterado. Paquetes y actas en `dist/paquetes/v0.1.0-rc.43` y `qa/rc43` del espacio de entrega.


### Candidato local rc.42

- `-list-reports` lista los informes en JSON y `-report-query` aplica la búsqueda del historial. `-compare-base` y `-compare-with` comparan dos informes con la misma salida JSON del navegador.
- Pasaron seis tandas con 73 pruebas en Windows 11 26H2 y 72 en Kali Rolling por tanda. Los ZIP produjeron la misma comparación por navegador y terminal y conservaron intacta la base. Los registros están en `qa/rc42`.

### Candidato local rc.41

- Desde terminal, `-import-xml` admite varios archivos y `-import-json` identifica los informes guardados. La importación comparte la transacción del navegador.
- Pasaron seis tandas con 72 pruebas en Windows 11 26H2 y 71 en Kali Rolling por tanda. Los ZIP importaron por terminal con el historial abierto y rechazaron un lote truncado sin añadir informes. Se recuperó una copia de rc.40 en ambos sistemas. Los registros están en `qa/rc41`.

### Candidato local rc.40

- Importar resultados admite hasta ocho archivos XML de Nmap de 4 MiB cada uno. Los informes se guardan juntos y conservan el XML original.
- Pasaron seis tandas con 71 pruebas en Windows 11 26H2 y 70 en Kali Rolling por tanda. Los ZIP importaron un lote de dos informes y rechazaron otro con un XML truncado sin guardar datos parciales. Se comprobó también la recuperación de una copia de rc.39. Los registros están en `qa/rc40`.

### Candidato local rc.39

- La lista de recuperaciones muestra el nombre y la huella SHA-256 del archivo de origen. Las copias anteriores se pueden abrir con sus datos de fecha y tamaño.
- `-backup-dir` crea una instantánea SQLite y `SHA256SUMS` en una carpeta nueva. El historial de origen puede estar abierto.
- Pasaron seis tandas con 70 pruebas en Windows 11 26H2 y 69 en Kali Rolling por tanda. Los ZIP crearon copias con el historial abierto, verificaron sus manifiestos y conservaron la huella de origen al reabrir una recuperación. Los registros están en `qa/rc39`.

### Candidato local rc.38

- La verificación de una copia puede contrastar las huellas SHA-256 guardadas del XML original, del HTML y de los XML parciales. Indica los archivos modificados, los ausentes y los que carecen de huella registrada.
- Pasaron seis tandas con 69 pruebas en Windows 11 26H2 y 68 en Kali Rolling por tanda. Los ZIP comprobaron 57 huellas de una copia de rc.37 y localizaron un XML modificado en una copia sintética, tanto en terminal como en navegador. Los registros están en `qa/rc38`.

### Candidato local rc.37

- Al verificar una copia, el navegador muestra su esquema, tamaño, recuentos y SHA-256. Desde terminal, `-backup-json` entrega el resultado en JSON versionado.
- En la vista de caducidad, el archivo SQLite de la selección comprueba que los recuentos coincidan con los mostrados al revisar el corte.
- Pasaron seis tandas con 69 pruebas en Windows 11 26H2 y 68 en Kali Rolling por tanda. Los ZIP verificaron en ambos sistemas el resumen JSON de una copia de rc.36, la recuperación y el rechazo de un recuento obsoleto antes de archivar. Los registros están en `qa/rc37`.

### Candidato local rc.36

- La vista previa compara dos plazos con la misma fecha de referencia. El JSON conserva ambos totales y la lista de registros del plazo principal.
- Las operaciones de carga, verificación y descarga de copias disponen de un plazo de cinco minutos. Una prueba comprueba que una copia puede terminar aunque la preparación supere el plazo habitual de escritura del servidor.
- Pasaron seis tandas con 69 pruebas en Windows 11 26H2 y 68 en Kali Rolling por tanda. Los ZIP recuperaron una copia de rc.35 y comprobaron ambos plazos y los tamaños del JSON en cada plataforma. Los registros están en `qa/rc36`.

### Candidato local rc.35

- La vista previa permite descargar una copia SQLite restaurable con los informes y ejecuciones seleccionados por el corte. La copia conserva los perfiles y los ajustes de alcance.
- Pasaron seis tandas con 68 pruebas en Windows 11 26H2 y 67 en Kali Rolling por tanda. Los ZIP restauraron una copia de rc.34 y generaron una base de la selección. Ambos recorridos comprobaron que la base de origen conservó su huella. Los registros están en `qa/rc35`.

### Candidato local rc.34

- Se puede indicar el SHA-256 esperado al verificar o recuperar una copia, tanto en la terminal como en el navegador. Si la huella difiere, CyberScanner descarta la copia preparada.
- Pasaron seis tandas con 68 pruebas en Windows 11 26H2 y 67 en Kali Rolling por tanda. Ambos ZIP verificaron una copia sintética de 261 MiB por terminal y recuperaron una copia de rc.33 con su huella correcta. Las huellas incorrectas se rechazaron sin instalar la recuperación. Los registros están en `qa/rc34`.

### Candidato local rc.33

- La verificación muestra la huella SHA-256 tanto en navegador como con `-verify-backup` en terminal. La comprobación por terminal admite copias de más de 256 MiB.
- La vista previa de caducidad puede ordenar por tamaño y conserva ese orden al paginar y exportar el JSON.
- Pasaron seis tandas con 68 pruebas en Windows 11 26H2 y 67 en Kali Rolling por tanda. Los ZIP verificaron por terminal una copia sintética de 273350656 bytes y recuperaron una copia de rc.32 en ambos sistemas. Los registros están en `qa/rc33`.

### Candidato local rc.32

- La vista previa de caducidad exporta un JSON versionado con todas las páginas, los totales en bytes y el corte UTC.
- En Copia del historial, Verificar copia comprueba la compatibilidad, la estructura y la integridad SQLite antes de restaurar.
- Pasaron seis tandas con 68 pruebas en Windows 11 26H2 y 67 en Kali Rolling por tanda. Ambos ZIP verificaron y restauraron por navegador y terminal una copia de rc.31. Los registros están en `qa/rc32` y los paquetes en `dist/paquetes/v0.1.0-rc.32` del espacio de entregas.

### Candidato local rc.31

- **Vista previa de caducidad.** En Copia del historial se puede indicar una antigüedad y consultar los informes y las ejecuciones afectados. La fecha de corte UTC se conserva al paginar. La vista desglosa los bytes de informes, XML parciales y diagnósticos y señala los informes que dejarían de poder compararse. Es una consulta de solo lectura.
- Pasaron seis tandas en Windows 11 Pro 26H2 x64 y Kali Rolling x86-64, con 68 y 67 pruebas aprobadas por tanda, respectivamente. En ambas plataformas, los ZIP extraídos restauraron una copia de rc.30 por terminal y navegador. Las huellas de la copia y de las bases se conservaron tras consultar la vista.
- La prueba con 3001 informes y 3000 ejecuciones sintéticos comprobó el orden, los registros y los totales de las 96 páginas en ambos sistemas. Una reconstrucción desde el repositorio con una caché vacía reprodujo las huellas de los ZIP. La prueba de concurrencia comprobó 500 consultas por plataforma durante escrituras desde otra instancia SQLite. Los ZIP están en `dist/paquetes/v0.1.0-rc.31` y los registros en `qa/rc31` del espacio de entregas.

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
- **Persistencia.** SQLite mediante `modernc.org/sqlite`, con esquema 19. `historial.db` guarda el historial, sus evidencias y las protecciones de caducidad. Las migraciones son transaccionales y el informe se registra en la misma transacción que la finalización del escaneo. La copia usa `VACUUM INTO` y la recuperación valida el esquema, los índices esperados y la integridad de la base antes de instalarla.
- **Perfiles y trazabilidad.** La edición y la eliminación comprueban la revisión del perfil para evitar aplicar formularios obsoletos. Cada ejecución conserva su configuración revisada, incluidos los argumentos de Nmap, el destino efectivo, la versión de Nmap, la plataforma, la declaración de permiso en UTC y, si procede, el DNS resuelto y el identificador y la revisión del perfil. Los perfiles importados se abren como borradores y pasan por la validación al guardarse.
- **Alcance de escaneo.** Cada ejecución revisa y confirma manualmente una IPv4 o IPv6 y hasta 32 puertos TCP distintos. Las listas y los rangos cortos de puertos se convierten en puertos individuales. Las listas y los bloques CIDR de destinos admiten hasta 16 direcciones y requieren elegir una. En un destino DNS se elige una única IP y se comprueba la resolución otra vez al confirmar. En Configuración se puede guardar una lista de IP permitidas para el historial, que se aplica antes de iniciar.
- **Ejecución de Nmap.** CyberScanner genera los argumentos a partir de las opciones revisadas y los pasa al proceso directamente. Se permite una ejecución activa por carpeta de datos. El límite configurable va de 5 a 60 segundos y el valor por defecto es 60 segundos. El diagnóstico se guarda con un máximo de 2 KiB. Windows usa un objeto de trabajo. En Linux, un supervisor termina el grupo privado de la ejecución al cerrarse el canal de la aplicación.
- **Inventario opcional.** Los saludos SSH y SMTP se identifican a partir del primer renglón que envía un servicio en un puerto TCP abierto del alcance confirmado. Para certificados TLS, la opción de inventario usa la copia revisada de `ssl-cert`, identificada por SHA-256 y con un límite de 6 segundos por intento. Ambas opciones están desactivadas por defecto y cuentan dentro del límite global.
- **Exportación.** El XML original se conserva byte a byte. El ZIP verifica las huellas guardadas y genera un manifiesto para sus archivos. Cuando incluye una copia HTML, sus enlaces son relativos. Los JSON de perfiles, comparaciones y evidencias están versionados. Los PDF se generan en Go mediante `fpdf` con fuentes Go incrustadas.
- **Distribución.** El código propio está bajo MIT. `scripts/package.ps1` compila para Windows y Linux x86-64 con `CGO_ENABLED=0` y empaqueta los avisos de terceros. Nmap y Npcap se instalan por separado. Consulta [las licencias](docs/LICENCIAS.md) al cambiar dependencias o el contenido de los paquetes.

## Desarrollo y validación

- Prioriza las pruebas funcionales de interfaz con HTTP local. Si un cambio o una incidencia requiere revisión visual, usa Chrome.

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

**Siguiente hito.** Cerrar la matriz de métodos y requisitos del PRD. Conserva las actas de las plataformas y los límites declarados de cada opción.

1. **Cotejar los criterios de aceptación del PRD.** La primera versión estable queda pendiente hasta comprobar la cobertura de los objetivos. Ejecuta el recorrido del paquete en las plataformas acordadas y conserva el acta de cada prueba.
2. **Completar la matriz de métodos de Nmap.** Registra el alcance, los requisitos y el estado de cada opción. El PRD pide evaluar TCP SYN, UDP y detección de sistema operativo antes de declararlos compatibles.
3. **Confirmar si se necesita ampliar el inventario NSE.** El PRD condiciona la ampliación a que los usuarios confirmen la necesidad. Las opciones disponibles se describen en el [README](README.md).

Antes de la primera versión estable, vuelve a validar los paquetes en las plataformas acordadas y registra los resultados. [Guía de publicación](docs/PUBLICACION.md)
