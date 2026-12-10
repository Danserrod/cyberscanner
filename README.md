# CyberScanner

Aplicación web local en Go para comprobar puertos TCP con Nmap, importar XML y conservar informes en SQLite. Incluye un inventario ficticio con dos equipos y tres puertos abiertos.

## Arrancar en Windows

Desde la carpeta del proyecto, ejecuta el binario si está disponible:

```powershell
.\dist\cyberscanner.exe
```

Para compilar o ejecutar el código fuente necesitas Go 1.26 o posterior. La primera compilación descarga las dependencias declaradas en `go.mod`. SQLite se integra mediante un controlador Go. [Descargas oficiales de Go](https://go.dev/dl/)

```powershell
go run .
```

## Arrancar en Linux x86-64

En x86-64 puedes probar el binario compilado desde Windows. Desde la carpeta del proyecto, dale permiso de ejecución y arráncalo:

```sh
chmod +x dist/cyberscanner-linux-amd64
./dist/cyberscanner-linux-amd64
```

Con Go 1.26 o posterior también puedes ejecutar `go run .`. Para generar un ejecutable local, usa `go build -o cyberscanner .` y luego `./cyberscanner`.

## Guardar y reutilizar perfiles

En **Perfiles**, puedes crear, editar, duplicar y eliminar listas de puertos TCP. La primera vez aparecen **Web** (80, 443) y **Acceso remoto** (22, 3389), que también se pueden editar. Cada perfil guarda su nombre, sus puertos, el límite de duración y qué comprobaciones opcionales están activadas. Pulsa **Ver parámetros** en el editor para calcular los argumentos de Nmap con ejemplos IPv4 e IPv6 antes de guardar.

En **Crear perfil → Plantillas de perfiles**, puedes elegir **Descubrimiento básico**, **TCP rápido**, **Inventario de puertos TCP**, **Saludos SSH y SMTP** o **Certificados TLS**. Todas se aplican a una IP confirmada. **Descubrimiento básico** comprueba los puertos habituales de SSH y HTTPS. **Inventario de puertos TCP** añade puertos habituales de acceso remoto, correo y web. **Certificados TLS** selecciona los puertos 443 y 8443 y avisa si la instalación necesita revisar `ssl-cert`. Puedes cambiar los puertos, el límite de duración y las comprobaciones antes de guardar.

Usa **Exportar** para descargar un perfil en JSON y **Importar perfil** para abrirlo como borrador en otra instalación. Puedes editar el nombre, los puertos, la duración y las comprobaciones de inventario antes de seleccionar **Guardar perfil**. Si ya existe un perfil con ese nombre, puedes cambiar el nombre del borrador. CyberScanner comprueba la disponibilidad de la lectura de certificados al guardar.

Desde terminal, `-list-profiles` muestra los identificadores y las revisiones de los perfiles guardados. `-export-profile ID -profile-out "perfil.json"` guarda el mismo JSON que **Exportar**. Puedes abrirlo como borrador en **Importar perfil** en otra instalación.

La tabla indica el último guardado en UTC. Si un perfil cambió después de abrir el editor, el formulario conserva el borrador y ofrece abrir el perfil actual. Si el perfil se eliminó mientras estaba abierto, puedes guardar el borrador como un perfil nuevo. Si se editó un perfil mientras estaba abierta la confirmación de eliminación, la interfaz vuelve a mostrar los datos actuales. Las ejecuciones nuevas registran la revisión del perfil que se utilizó.

Selecciona el perfil en **Nuevo escaneo** e indica la IP para esa ejecución. La revisión muestra el nombre, los puertos y la versión de Nmap junto con el SHA-256 de su ejecutable. CyberScanner comprueba la instalación al revisar y de nuevo al confirmar. Si cambia el ejecutable, la versión, la ruta o la plataforma, debe prepararse una nueva revisión. El informe conserva la configuración y la huella aunque el perfil se edite o se elimine después.

Al abrir una versión nueva, CyberScanner actualiza el esquema SQLite. Los perfiles anteriores conservan sus puertos y tienen desactivadas las comprobaciones que se añadieron después de guardarlos. Usa los ejecutables actualizados para abrir el historial una vez migrado.

## Iniciar un escaneo TCP

En **Configuración** puedes limitar este historial a una lista de direcciones IP. La restricción también se aplica al elegir una dirección resuelta por DNS. Si cambia el alcance configurado antes de iniciar, vuelve a revisar el escaneo. La lista forma parte de la copia SQLite.

El límite de duración admite valores enteros de 5 a 60 segundos. Con el campo vacío se aplican 60 segundos. La revisión muestra el límite efectivo y las evidencias lo conservan.

Puedes introducir una dirección IP o un nombre DNS completo. Si el DNS devuelve varias direcciones, elige una. La revisión muestra el nombre y la IP seleccionada. Nmap recibe esa IP como objetivo. CyberScanner consulta de nuevo la resolución al confirmar y pide una nueva revisión si cambia el conjunto de direcciones.

Puedes introducir hasta 16 direcciones IPv4 o IPv6 individuales separadas por comas. CyberScanner muestra cuántas son únicas, cuántas se pueden elegir según la política del historial y cuántas están duplicadas. Selecciona una dirección, revisa sus parámetros y confirma el permiso para esa dirección. El historial conserva la lista normalizada y la IP efectiva.

También puedes introducir un bloque CIDR IPv4 o IPv6 de hasta 16 direcciones. Se muestra el bloque normalizado y las direcciones que admite la política del historial. Selecciona una para revisar y confirmar el escaneo. El historial conserva el bloque revisado y la IP efectiva.

1. Abre **Diagnóstico de Nmap** para comprobar el ejecutable, la versión y la plataforma detectados. Allí aparecen las opciones de inventario, los avisos de la comprobación y la guía oficial de instalación para el sistema. CyberScanner busca primero en `PATH`. En Windows, también comprueba la carpeta de instalación habitual en Archivos de programa.
2. Abre el enlace de sesión que imprime CyberScanner y selecciona **Nuevo escaneo**.
3. Introduce una IP propia o autorizada. Elige un perfil guardado o selecciona **Personalizado** para indicar puertos o rangos cortos separados por comas. Por ejemplo, `443,8000-8003`. La revisión enumera los puertos efectivos y aplica el mismo límite de 32 puertos distintos. Para una primera prueba en tu propio equipo puedes usar `127.0.0.1`. Los puertos abiertos dependen de los servicios que tengas en ejecución.

   En **Plantillas de escaneo**, puedes cargar una configuración en el borrador conservando el destino que escribiste. La plantilla rellena los puertos, la duración y las comprobaciones. Puedes editarlos antes de revisar el escaneo.
4. Pulsa **Revisar escaneo** y abre **Parámetros efectivos de Nmap** para consultar los argumentos generados. Confirma el permiso para la IP mostrada y pulsa **Iniciar escaneo**.

   Si pulsas **Cambiar configuración** en la revisión, se recuperan el destino y las opciones revisadas. Después de editar el borrador, vuelve a revisar y confirmar. Si el perfil cambió, sus valores revisados se recuperan como escaneo personalizado. Si cambia Nmap, el DNS o una restricción de alcance antes de iniciar, el formulario conserva el borrador para una nueva revisión.

5. Desde la pantalla de estado puedes cancelar la ejecución y consultar el tiempo transcurrido estimado. Al abrir un resultado terminado, el detalle muestra la duración registrada. Cuando cambie el estado, la página lo anunciará sin recargarse ni mover el foco. Selecciona **Ver resultado** para consultar el detalle o abrir el informe. Los informes completados quedan en el mismo historial que las importaciones.

   Si CyberScanner encuentra un fallo de escritura al terminar, la página de estado ofrece un ZIP con los datos que todavía conserva en memoria e indica cuándo se agotó el espacio del historial. Descárgalo antes de iniciar otro escaneo o cerrar la aplicación. El ZIP indica si incluye XML de la sesión o un estado que no pudo guardarse.

Cada ejecución usa una IP IPv4 o IPv6 confirmada y hasta 32 puertos TCP. Se permite un escaneo activo por carpeta de datos y CyberScanner aplica un límite de 60 segundos. Se usa TCP Connect y los nombres de servicio pueden estar estimados por puerto. [Documentación de TCP Connect](https://nmap.org/book/scan-methods-connect-scan.html)

**Leer certificado TLS** está desactivado por defecto. Puedes activarlo en un escaneo personalizado o guardarlo en un perfil. En la revisión verás el script `ssl-cert` y los parámetros efectivos. Nmap intenta leer el certificado de los servicios TLS compatibles en los puertos abiertos de la IP confirmada. Los informes HTML, PDF y JSON muestran el nombre común, el emisor, las fechas de validez y la huella SHA-256 cuando están disponibles. La lectura registra el certificado que presenta el servicio, incluida la información de certificados autofirmados.

La opción requiere una instalación de Nmap que responda al diagnóstico y una copia revisada de `ssl-cert.nse`. El formulario, el editor de perfiles y **Diagnóstico de Nmap** muestran si está disponible y describen sus categorías y requisitos. Si un perfil guardado requiere revisión, puedes resolver el diagnóstico o editar el perfil y desmarcar **Leer certificado TLS**. La revisión muestra la huella del script que conservarán las evidencias. Si la instalación cambia antes de confirmar, debes generar una nueva revisión. Con la copia de Linux Mint 22.1, la aplicación puede calcular la huella SHA-256 del certificado presentado a partir de los datos devueltos por Nmap.

**Identificar servicios por saludo** es opcional en los perfiles y en los escaneos personalizados. CyberScanner intenta reconocer SSH y SMTP a partir del primer mensaje que envía el servicio tras conectarse. Solo comprueba los puertos TCP abiertos de la IP revisada y espera un tiempo breve dentro del límite del escaneo. Si no reconoce el saludo, conserva el nombre estimado por Nmap. El informe, el PDF y el JSON marcan las observaciones identificadas **por saludo inicial**. El XML original se conserva tal como lo generó Nmap.

## Consultar ejecuciones y recuperar estados

En **Ejecuciones** puedes combinar la IP o el nombre DNS exacto con el estado y las fechas de inicio en UTC. Cada página muestra hasta 25 ejecuciones. Usa **Descargar página en JSON** para guardar las filas que ves y los recuentos de la consulta.

Desde terminal, `-list-runs` genera el mismo JSON con una página de hasta 25 filas. Usa `-run-page` para recorrer las páginas. Puedes combinar `-run-target`, `-run-state`, `-run-profile`, `-run-from` y `-run-to`. Las fechas son inclusivas, se refieren al inicio de la ejecución en UTC y usan el formato `AAAA-MM-DD`.

**Descargar lista de ejecuciones en CSV** incluye todas las filas que coinciden con los filtros y conserva el estado, las fechas, la duración y las referencias de evidencias. La opción `-list-runs -run-list-csv` genera el mismo archivo desde terminal. Añade `-run-page N` para obtener una sola página y `-run-out RUTA` para guardar el CSV o el JSON en un archivo nuevo.

Desde **Historial → Ejecuciones** puedes volver al estado de un escaneo tras reiniciar CyberScanner. Se guardan la IP, los puertos revisados, el perfil, la fecha y el resultado. Los completados enlazan con su informe. En cancelaciones, errores y tiempos agotados puedes descargar el XML parcial si Nmap llegó a producir salida y CyberScanner pudo guardarla.

En una ejecución finalizada, **Cargar configuración** abre un borrador con la IP efectiva, los puertos y las opciones guardadas. Es una configuración personalizada editable. Para usarla, revisa el alcance y confirma el permiso de nuevo.

Para eliminar una ejecución finalizada, pulsa **Eliminar** en **Ejecuciones** y revisa la IP, la fecha y los archivos asociados antes de confirmar. Se borran juntos el registro y su informe o XML parcial guardado. Las copias descargadas se gestionan desde la carpeta de destino. Para los escaneos en curso está disponible **Cancelar escaneo**.

En **Ejecuciones**, puedes combinar los filtros de IP o DNS, estado, fechas UTC y nombre completo del perfil registrado. La lista muestra la duración registrada al cerrar cada ejecución, el tamaño de las evidencias guardadas y acceso directo a los archivos disponibles. El tamaño también se muestra antes de eliminar una ejecución e incluye el informe asociado, el XML parcial y el diagnóstico cuando están guardados.

Abre **Ver estado** para consultar el código de salida registrado y los primeros 2 KiB de mensajes de diagnóstico de Nmap. Se guardan con la ejecución y la interfaz indica si la salida se recortó. Esta información se registra a partir de `v0.1.0-rc.9`.

Para una ejecución fallida, cancelada, interrumpida o con tiempo agotado, pulsa **Descargar evidencias ZIP** en su página de estado. El ZIP incluye `ejecucion.json` con el resultado y los datos de la ejecución, más `hashes.sha256`. Si hay salida guardada, añade `nmap/diagnostico.txt` o `nmap/resultado-parcial.xml`. Las ejecuciones nuevas guardan el SHA-256 del XML parcial. La página de estado y la descarga comprueban esa huella. Si el archivo falta o difiere, el ZIP conserva el diagnóstico disponible y `ejecucion.json` describe el problema. Las ejecuciones anteriores permiten descargar el XML parcial y muestran que se guardó sin huella original.

Desde terminal, `-export-run-evidence ID -evidence-out "ejecucion.zip"` genera el ZIP de una ejecución guardada que terminó sin informe asociado. Consulta los identificadores con `-list-runs` y verifica el manifiesto con `-verify-evidence`. Los problemas que afectaron al XML parcial en origen figuran en `ejecucion.json`.

Al iniciar, CyberScanner marca como **interrumpidas** las ejecuciones que quedaron activas de una instancia que ya no está en ejecución. Los escaneos siempre empiezan con una revisión y confirmación manual. La migración añade el registro de ejecuciones al historial existente. Los informes anteriores siguen disponibles desde **Historial**.

En Windows, CyberScanner usa un objeto de trabajo para que Windows termine sus procesos de Nmap al cerrar la aplicación. En Linux, un proceso supervisor espera el cierre de un canal privado de CyberScanner y termina el grupo de la ejecución. Esto cubre Nmap instalado con capacidades de archivo, como en la instalación probada de Kali. Nmap conserva un límite adicional por objetivo de 75 segundos. [Objetos de trabajo de Windows](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) · [Señales a grupos de procesos en Linux](https://www.man7.org/linux/man-pages/man2/kill.2.html) · [Límite por objetivo de Nmap](https://nmap.org/book/man-performance.html)

Para comprobar la instalación en Linux, abre **Diagnóstico de Nmap** y verifica que aparezcan la ruta y la versión. Después ejecuta un escaneo de prueba contra `127.0.0.1` y abre su resultado en **Historial → Ejecuciones**.

## Probar la importación y el historial

1. Abre en el navegador el enlace de sesión que imprime la terminal. El servidor escucha únicamente en `127.0.0.1`.
2. Pulsa **Cargar ejemplo** o selecciona `examples/nmap-ejemplo.xml` en **Importar resultado**. Puedes seleccionar hasta ocho XML de 4 MiB cada uno. Un lote válido se guarda en una sola operación y abre el historial con los informes importados.
3. Comprueba que el informe muestra `web.example.test`, `archivos.example.test` y tres puertos abiertos. Se distingue un servicio identificado por sondeo de uno estimado por el número de puerto.
4. Regresa al historial para descargar el informe HTML y el XML original. El HTML descargado se puede abrir sin conexión.
5. Cierra con `Ctrl+C`, vuelve a arrancar con la misma carpeta de datos y abre el nuevo enlace de sesión. El informe debe aparecer en el historial.

Si el puerto está ocupado, usa `go run . -port 0` para elegir uno libre. El historial se guarda por defecto en `%LOCALAPPDATA%\CyberScanner\historial.db` en Windows y en `$XDG_DATA_HOME/cyberscanner/historial.db` o `~/.local/share/cyberscanner/historial.db` en Linux. Puedes usar `-data-dir` para probar con una carpeta separada. El XML original y el HTML se guardan en una sola operación de SQLite junto con el resumen y las huellas SHA-256. El enlace de sesión da acceso a ese historial mientras se ejecuta la aplicación.

Desde terminal, usa `-import-xml "ruta-del-informe.xml"` y repite la opción para incluir varios archivos. Añade `-import-json` para obtener los identificadores y nombres guardados. El lote usa el historial indicado en `-data-dir` o el historial local por defecto.

## Buscar y gestionar el historial

El historial muestra hasta 25 informes por página y conserva los filtros al navegar entre páginas.

En **Historial**, busca por nombre del informe, ID, dirección IPv4 o IPv6, nombre del equipo o perfil. Los informes de escaneos también aparecen al buscar el nombre DNS que se revisó al iniciar. Una IP completa se compara con las direcciones del inventario. Puedes combinar la búsqueda con un intervalo de fechas de registro (UTC) y con el filtro de puertos abiertos. Las fechas inicial y final se incluyen en el intervalo.

El resumen muestra el número de informes guardados, cuánto ocupan sus HTML y XML y el tamaño del archivo SQLite. En **Copia del historial → Uso del historial actual** puedes ver la ruta de la base activa, el tamaño del SQLite y sus archivos auxiliares, el espacio disponible en su volumen, el espacio reutilizable dentro de SQLite y el tamaño de los informes, los XML parciales y los diagnósticos. `-history-storage` consulta esos tamaños en bytes y separa el archivo principal, el WAL, la memoria compartida y el diario de reversión. Cada fila indica el tamaño de sus archivos. Con **Orden → Más grandes primero** puedes localizar los informes cuyo HTML y XML más ocupan. Para borrar un informe, pulsa **Eliminar**, comprueba el nombre y la fecha y confirma **Eliminar informe**. Se borran el registro del informe y sus archivos almacenados en CyberScanner. Si salió de un escaneo, puedes consultar la ejecución y descargar sus datos y diagnóstico disponibles desde **Ejecuciones**. Gestiona las copias que hayas descargado desde la carpeta donde las guardaste. SQLite puede reutilizar espacio interno de la base, por lo que el tamaño del archivo SQLite puede conservarse tras borrar un informe. Al crear o recuperar una copia, CyberScanner indica si falta espacio en el volumen temporal o de recuperación.

Tras retirar registros, abre **Copia del historial → Uso del historial actual → Revisar compactación** para consultar el espacio reutilizable. **Compactar historial** ejecuta la operación y muestra los tamaños antes y después, incluidos los archivos auxiliares. También puedes usar `-compact-history -data-dir RUTA` para obtener los mismos recuentos en JSON. La compactación conserva los registros y las evidencias que siguen en el historial. Necesita espacio temporal y puede esperar a otras operaciones de SQLite. Si queda pendiente consolidar el WAL, repite la operación cuando terminen las otras lecturas.

## Guardar y abrir una copia del historial

En **Historial → Copia del historial**, pulsa **Descargar copia del historial**. El archivo SQLite incluye los informes, las ejecuciones y los perfiles guardados hasta ese momento. Si hay un escaneo activo, espera a que cierre para que su resultado entre en la copia.

**Guardar copia local verificada** crea una instantánea completa directamente en **Copias recuperadas**, comprueba sus evidencias y registra la huella SHA-256. La copia queda disponible para abrirla o exportarla en ZIP. Desde terminal, `-save-local-backup` prepara la misma copia y devuelve sus datos en JSON, con el identificador, el tamaño y la huella de origen.

Desde la terminal puedes crear la copia con `-backup-dir "ruta-de-la-carpeta-nueva"`. Usa `-data-dir` para indicar el historial de origen. La carpeta nueva contiene `historial.db` y `SHA256SUMS`.

En esa pantalla, **Verificar copia** comprueba la compatibilidad, la estructura y la integridad de un archivo SQLite y muestra su huella SHA-256, el esquema y los recuentos de informes, ejecuciones y perfiles. **Verificar copia y evidencias** también contrasta las huellas guardadas de los informes y los XML parciales. Usa **Recuperar copia** cuando quieras abrir la base en una sesión separada. CyberScanner verifica la base SQLite y guarda los datos en una carpeta nueva dentro de `recuperaciones`, en la carpeta del historial. Pulsa **Abrir historial recuperado** para abrir esa sesión en otra pestaña. Puedes cerrar la sesión y volver a abrir la carpeta desde **Copias recuperadas**. Las copias nuevas muestran el nombre y el SHA-256 del archivo que se cargó. El historial recuperado tiene sus propios informes y perfiles. La página indica cuánto ocupan los archivos SQLite de las copias recuperadas en conjunto y cuánto ocupa cada uno.

Para verificar una copia desde la terminal, ejecuta CyberScanner con `-verify-backup "ruta-del-archivo.db"`. Esta opción lee la copia y muestra su SHA-256. Puedes usarla con archivos de más de 256 MiB. Para verificar un ZIP usando espacio en otro volumen, añade `-verify-temp-dir RUTA` con una carpeta existente. Añade `-backup-json` para obtener el resultado en JSON. Con `-backup-evidence` también se verifican las huellas guardadas del XML original, el HTML y los XML parciales. Las huellas que faltan en copias antiguas se contabilizan y el comando devuelve un estado de error si encuentra una evidencia ausente o modificada. Si conservas la huella original, añade `-backup-sha256 HUELLA` a `-verify-backup` o `-restore`. En el navegador, escribe la huella en **SHA-256 esperado** antes de verificar o recuperar.

Con `-backup-receipt ACTA.json` puedes guardar la fecha UTC, el resultado y la huella de la misma comprobación en un archivo nuevo. Si se detectan discrepancias en las evidencias, se conserva el acta y la terminal devuelve un estado de error.

Añade `-backup-check-index` a `-verify-backup` o `-verify-recovery` para cotejar el índice de equipos de la copia con los metadatos que contiene. El acta distingue las diferencias del índice de las huellas de evidencias. En `-restore` y `-save-recovery`, la opción detiene la recuperación si hay diferencias. Se aplica a las copias con esquema 18 o posterior. Las copias anteriores reconstruyen el índice al abrirse por primera vez.

Usa `-backup-check-index-from-xml` con cualquiera de esas operaciones para cotejar el índice y los metadatos con los XML verificados. Los XML que no se pueden usar como referencia quedan identificados en el acta y bloquean la recuperación cuando eliges esta comprobación. En copias anteriores al índice, el acta indica `index_unavailable`.

En la interfaz, selecciona **Cotejar con los metadatos** o **Cotejar con los XML originales** en **Comprobación del índice de equipos** antes de verificar o recuperar el archivo. La misma opción está disponible junto a cada copia guardada y se aplica a **Verificar** y **Descargar acta JSON**.

Con `-backup-limit N` puedes fijar cuántas discrepancias detalla cada comprobación al usar `-verify-backup` o `-verify-recovery`. Se conservan todos los totales. Usa `-backup-limit 0` para incluir el detalle completo. De forma predeterminada, `-verify-recovery` incluye las primeras 100 discrepancias.

Si solo quieres dejar la copia preparada, usa **Recuperar sin abrir**. CyberScanner aplica la misma comprobación y guarda la base en una carpeta nueva, pero no inicia una sesión. La copia aparece en **Copias recuperadas** y sigue disponible tras reiniciar. Puedes pulsar **Abrir** ahí cuando quieras consultarla. El historial actual no se sustituye. Si no quieres guardar otra base, usa **Verificar copia**.

Desde **Copias recuperadas**, usa **Descargar ZIP** para guardar fuera de CyberScanner una instantánea del historial recuperado, con sus cambios confirmados y un manifiesto SHA-256. La descarga genera una huella para la instantánea. La huella que aparece en **Copia de origen** corresponde al archivo que cargaste al recuperar.

Usa **Verificar** junto a la copia para comprobar la base y las huellas de sus evidencias, o **Descargar acta JSON** para guardar el resultado con la fecha UTC y el identificador de la copia. La verificación usa una instantánea temporal, incluidos los cambios confirmados en el historial recuperado.

**Copias recuperadas** ordena las copias de más recientes a más antiguas en páginas de 25. Al guardar o verificar una, CyberScanner muestra la página que contiene esa copia.

Puedes buscar por una parte del nombre de origen, del SHA-256 de origen o del identificador. La búsqueda distingue las copias recuperadas a partir de archivos con el mismo nombre si sus huellas son distintas.

Usa **Poner nombre** en una copia recuperada para identificarla en la lista y encontrarla después con el buscador. El nombre se guarda junto a la copia recuperada. Para quitarlo, deja el campo en blanco y pulsa **Guardar nombre**.

**Descargar lista JSON** y **Descargar lista CSV** guardan el identificador, la fecha UTC, el tamaño, el nombre asignado y los datos de origen disponibles de cada copia que coincida con la búsqueda. Incluyen todas las páginas del resultado. En la terminal, usa `-list-recoveries`, añade `-recovery-list-csv` para el CSV y usa `-recovery-query "nombre o huella"` para filtrar. Puedes indicar el historial con `-data-dir`.

Usa `-backup-zip RUTA.zip` para guardar desde terminal una copia completa del historial activo con su manifiesto SHA-256. Durante el guardado se necesitan espacio para la instantánea SQLite y para el ZIP en el volumen de destino. El archivo queda disponible al terminar y puedes verificarlo con `-verify-backup`.

Usa `-verify-recovery ID` para comprobar una copia guardada desde terminal mediante su identificador de `-list-recoveries`. El comando emite el acta JSON y devuelve un código de error si hay discrepancias. Añade `-recovery-out RUTA` para guardar el acta en un archivo nuevo, incluso si hay discrepancias. La instantánea incluye los cambios de SQLite ya confirmados.

`-export-recovery ID -recovery-out RUTA` guarda esa instantánea como ZIP con su manifiesto SHA-256 en un archivo nuevo.

Con una sesión recuperada abierta, puedes seguir guardando copias con **Recuperar sin abrir**, descargarlas o comprobar sus evidencias. La sesión abierta sigue disponible. Cierra esa sesión cuando quieras abrir otra.

Después de seleccionar la copia, pulsa **Descargar acta de verificación (JSON)** para guardar la fecha UTC, el SHA-256 de la base, los recuentos y las discrepancias detectadas. El acta no restaura la copia ni incluye las evidencias. Si detecta ausencias o cambios, el resultado figura como `discrepancies` aunque el archivo se descargue correctamente. Una copia antigua con huellas no registradas indica `unrecorded_fingerprints` en vez de indicar que todas se comprobaron. El acta no es una firma digital ni acredita la procedencia de la copia.

Activa **Comprobar las huellas de las evidencias antes de abrir** o añade `-backup-evidence` a `-restore` para detener la recuperación si faltan evidencias o alguna huella guardada difiere. La comprobación también contabiliza las evidencias antiguas sin huella. La recuperación instala la copia después de completar las comprobaciones seleccionadas.

Puedes pasar a `-verify-backup` o `-restore` la carpeta creada con `-backup-dir` o `-retention-archive`. CyberScanner comprueba `historial.db` contra el `SHA256SUMS` de esa carpeta. Si indicas además `-backup-sha256`, ambas huellas deben coincidir. La verificación incluye las fechas de los informes, ejecuciones y perfiles. Cuando el archivo indicado tiene un registro WAL con datos o un journal de reversión activo, genera primero una instantánea con `-backup-dir` para conservar el estado confirmado.

Para cargas de más de 256 MiB, o para elegir otra ubicación, arranca CyberScanner con `-port 0 -restore "ruta-del-archivo.db" -data-dir "ruta-de-la-carpeta-nueva"`. La carpeta de destino debe ser nueva y su carpeta superior debe existir. Durante la recuperación por terminal, pulsa Ctrl+C para cancelarla y retirar la copia temporal. Para volver a abrirla desde la terminal, usa `-port 0 -data-dir "ruta-de-la-carpeta-nueva"`.

Añade `-restore-only` junto con `-restore` y `-data-dir` para preparar la copia sin abrir una sesión. Puedes exigir la comprobación de evidencias con `-backup-evidence` y aportar el SHA-256 esperado con `-backup-sha256`. Las copias antiguas se actualizan cuando abras la carpeta recuperada.

Usa `-save-recovery RUTA` si quieres que el ZIP, SQLite o carpeta de respaldo se guarde en **Copias recuperadas** sin abrir otra sesión. `-data-dir` indica el historial al que pertenece la lista de copias. La terminal devuelve un JSON con el identificador, nombre de origen y SHA-256. Admite `-backup-evidence` y `-backup-sha256`.

En **Copia del historial → Vista previa de caducidad**, el plazo sugerido inicial es de **90 días**. En **Configuración → Caducidad de evidencias** puedes guardar otro valor para el historial abierto. Ajusta la antigüedad para consultar los registros anteriores a la medianoche UTC de la fecha calculada. Como referencia, puedes usar 30 días en laboratorio, 90 para inventario operativo y 180 o más para auditorías según la política de tu organización. La lista incluye los informes importados por su fecha de importación y las ejecuciones cerradas junto a sus informes por la fecha de finalización. Muestra qué informes dejarían de estar disponibles para comparar y desglosa el tamaño de los informes, los XML parciales y los diagnósticos afectados. La fecha de corte se mantiene al pasar de página y se vuelve a calcular al enviar el formulario. Introduce un segundo plazo para comparar sus totales con la misma fecha de referencia. El JSON incluye los totales del plazo comparado cuando lo solicitas. La vista es de solo lectura. SQLite contabiliza por separado las páginas reutilizables de la base. **Descargar vista previa en JSON** guarda el corte UTC, los totales en bytes y el listado completo de registros con sus identificadores y fechas de referencia. Puedes ordenar por antigüedad o por tamaño. La descarga conserva el corte y el orden de la vista e incluye todas las páginas. **Descargar copia de estos registros** genera una base SQLite restaurable con los informes y las ejecuciones del corte, los perfiles y los ajustes. La preparación escribe los registros seleccionados en una base temporal. El espacio necesario depende del tamaño de la selección y de sus índices. Si los registros o los tamaños de la selección cambiaron desde la vista previa, vuelve a cargarla antes de descargar.

Para proteger evidencias de un incidente, usa **Conservar** junto al informe o la ejecución en la tabla. También puedes introducir sus identificadores. Se conservan los registros vinculados. Puedes retirar cada protección con **Quitar protección**. Usa **Revisar retirada** para comprobar el corte y los totales. Puedes descargar una copia y confirmar la retirada de forma explícita. Si cambió la selección, vuelve a revisarla. La caducidad se aplica mediante confirmación manual.

En la revisión, **Guardar copia comprobada** verifica las huellas de las evidencias disponibles y guarda la selección en **Copias recuperadas**. Puedes abrirla más tarde. La retirada se confirma por separado en la revisión.

**Descargar vista previa en CSV** incluye el corte UTC, los totales de cada plazo comparado, las exclusiones introducidas y los registros de todas las páginas. En terminal, añade `-retention-csv` a `-retention-days`. Usa `-retention-out RUTA` para guardar el JSON o el CSV en un archivo nuevo. La clave de la selección figura en la fila de resumen.

Usa `-retention-settings` para consultar en JSON el plazo sugerido y los límites admitidos. `-set-retention-days N` guarda el plazo que aparecerá en Configuración y en la próxima vista previa. La retirada de registros conserva su revisión y confirmación web.

En terminal, usa `-retention-zip RUTA.zip` para guardar un solo ZIP con los registros de la selección revisada. Indica los mismos días, el corte, las exclusiones y la clave con `-retention-key`. Si la selección cambia, vuelve a generar la vista previa antes de guardar el ZIP.

Para conservar un registro en futuras revisiones de caducidad, pulsa **Guardar protección** en su fila. La protección se aplica a los registros vinculados, permanece al reiniciar y se conserva en las copias completas del historial. Se puede quitar en **Protecciones guardadas**.

También puedes guardar la protección desde **Evidencias** o el detalle de una ejecución aunque el registro sea reciente. Si ya está protegido por otro registro, la pantalla muestra el vínculo.

En **Protecciones guardadas**, **Editar motivo** permite anotar por qué quieres conservar un registro. Puedes quitar el texto dejando vacío el campo y guardándolo. El detalle del informe o de la ejecución muestra el motivo guardado y enlaza las protecciones de los registros vinculados. También puedes buscar por identificador, nombre o motivo. **Descargar lista JSON** incluye todas las coincidencias, con sus identificadores, nombres, tipos, fechas UTC y motivos disponibles. El mismo listado está disponible con `-list-retention-holds` y puedes filtrarlo con `-retention-hold-query "texto"`. Usa `-data-dir` para elegir otro historial.

**Descargar lista CSV** aplica la misma búsqueda. En terminal puedes elegir ese formato añadiendo `-retention-hold-csv`.

Desde terminal, `-protect-report ID` o `-protect-run ID` guarda una protección y devuelve su fecha UTC en JSON. Puedes añadir `-retention-reason "Motivo"` en el mismo comando. Repetir el comando conserva la fecha de protección. Si omites el motivo, se conserva el texto guardado. Usa `-retention-reason=` para vaciarlo.

**Descargar ZIP con SHA-256** guarda el historial completo y **Descargar ZIP de la selección** guarda solo los registros del corte. Puedes abrir el ZIP desde **Verificar copia** o **Recuperar copia** en el navegador, o pasarlo a `-verify-backup` o `-restore`. CyberScanner coteja la huella de `historial.db` con `SHA256SUMS`.

El manifiesto del ZIP comprueba la integridad de la base, pero no identifica quién creó la copia. Para evidencias de un incidente, conserva la huella SHA-256 de historial.db por separado junto a la fecha, el origen y la persona que hizo la copia. Comprueba esa huella al recuperar y mantén una copia fuera de la carpeta de trabajo. Una copia selectiva no sustituye al respaldo completo.

Desde terminal, `-retention-days 90` genera la misma vista previa en JSON. Añade `-retention-exclude ID1,ID2` para excluir esos registros y sus vínculos de la consulta o de la copia selectiva. Usa `-retention-compare 60` para incluir otro plazo y `-retention-sort-size` para ordenar por tamaño. Con `-retention-cutoff AAAA-MM-DD` puedes repetir la consulta con la fecha de corte UTC de una vista previa guardada.

Para guardar una copia de esa selección desde terminal, ejecuta `-retention-days 30 -retention-cutoff AAAA-MM-DD -retention-key CLAVE -retention-archive "carpeta-nueva"`. Usa la antigüedad, la fecha de corte y el valor `archive_key` del JSON. La carpeta contiene `historial.db` y `SHA256SUMS`. Puedes comprobar la copia con `-verify-backup` y abrirla en otra carpeta con `-restore`.

La clave de selección incluye las huellas registradas de los informes y XML parciales, y los diagnósticos, estados y vínculos de las ejecuciones seleccionadas. Si alguno cambia o actualizas CyberScanner, genera otra vista previa antes de descargar o retirar los registros.

## Seguir una dirección IP en el historial

Abre **Historial → Seguimiento de equipos** e introduce una IPv4, una IPv6 o el nombre exacto de un equipo. La búsqueda por nombre consulta los informes guardados y muestra sus IP observadas. Elige una para abrir su historial.

La vista de la IP muestra 20 informes por página, ordenados por fecha de escaneo. Si falta esa fecha, usa la fecha de registro. En la primera página se muestran los cambios en los puertos abiertos y sus servicios entre los dos informes más recientes. Despliega cualquier informe para ver sus observaciones o pulsa **Informes anteriores** para recorrer el historial.

Un puerto que no aparece individualmente puede estar agrupado por Nmap o fuera del alcance del informe. Una dirección IP puede corresponder a equipos distintos con el tiempo.

`-audit-host-index` comprueba en modo de lectura que los términos del seguimiento de equipos coincidan con los metadatos de los informes. Informa en JSON de términos ausentes, adicionales y asociados a informes que faltan. Devuelve un estado de error si encuentra diferencias y admite `-audit-limit` y `-audit-out`.

`-audit-host-index-from-xml` usa el XML original verificado para cotejar también los metadatos guardados. El acta identifica los informes cuyos XML faltan, carecen de huella, fueron modificados, son ilegibles o exceden el límite de lectura. Los términos se comparan solo cuando el XML supera la comprobación. Puedes usar `-audit-limit` y `-audit-out` con las dos auditorías.

En la interfaz, abre **Comprobar el índice de equipos** desde Uso del historial y elige **Cotejar con los XML originales**. Puedes descargar el acta JSON de esa comprobación desde el resultado.

Si el cotejo encuentra diferencias y todos los XML se verificaron, elige **Reconstruir el índice desde los XML verificados**. CyberScanner comprueba de nuevo las huellas y aplica los cambios del índice y los metadatos en una sola transacción.

En **Copia del historial → Uso del historial actual → Comprobar el índice de equipos**, puedes consultar los mismos totales y abrir los informes con diferencias. La descarga web incluye el detalle de los primeros 100 informes afectados. Los totales cubren todo el historial.

`-rebuild-host-index` reconstruye los términos a partir de los metadatos guardados en el historial abierto. La operación usa una sola transacción SQLite y conserva los informes y sus evidencias. La terminal indica cuántos informes y términos se reconstruyeron.

`-rebuild-host-index-from-xml` vuelve a calcular también los metadatos con el XML original de cada informe. La reconstrucción aplica todos los cambios al terminar la verificación de huellas. Si una evidencia falta o difiere de su huella, la operación se revierte.

## Comparar dos informes

En **Historial**, abre **Comparar informes**, elige un informe base y otro para comparar y pulsa **Comparar**. Puedes usar los mismos términos de búsqueda del historial y recorrer las páginas sin perder la selección. La vista muestra diferencias en puertos abiertos, cambios en los datos de servicio, certificados TLS distintos y direcciones presentes en un solo informe. Se puede usar con informes de escaneos e importaciones anteriores. La comparación y el seguimiento por IP muestran un cambio de certificado cuando dos huellas SHA-256 son distintas en el mismo puerto TCP abierto en ambos informes. Si falta una huella, esa pareja queda fuera de la comparación de certificados.

Para probarlo con datos ficticios, pulsa **Cargar ejemplo** e importa `examples/nmap-ejemplo-comparacion.xml`. Compara `nmap-ejemplo.xml` como base con el segundo archivo. En el segundo informe figura abierto el puerto 8080/TCP, el 445/TCP figura cerrado y OpenSSH cambia de 9.6 a 9.7. El 443/TCP coincide.

Puedes limitar la comparación a una IP concreta, incluida una dirección secundaria. En **Seguimiento de equipos**, abre una observación y elige **Comparar con la observación anterior** para rellenar la dirección y los dos informes. Si la observación anterior queda en la siguiente página, el enlace usa la primera que supera las comprobaciones de integridad. Puedes descargar la vista de seguimiento en JSON desde el navegador o con `-host-history DIRECCIÓN_O_NOMBRE`. Usa `-host-page N` para consultar una página del historial de una IP. El CSV del navegador y la opción `-host-csv` presentan una fila por observación de esa página, con la fecha UTC y el informe anterior. Al consultar por nombre, presentan una fila por dirección observada en los informes guardados. La vista, el PDF y el JSON identifican la dirección comparada. Usa **Descargar comparación en JSON** para conservar los dos informes de origen, los recuentos y las observaciones que cambiaron.

El seguimiento admite **Desde (UTC)** y **Hasta (UTC)**, ambos inclusive. Se usa la fecha de observación del XML o la de registro cuando falta la primera. En terminal puedes indicar las mismas fechas mediante `-host-from AAAA-MM-DD` y `-host-to AAAA-MM-DD`.

Si hay varias páginas para una IP, **Descargar todas las observaciones en CSV** genera un archivo con el intervalo completo. Desde terminal, combina `-host-history DIRECCIÓN -host-csv -host-all` con las fechas que necesites. La columna `pagina` vale 0 cuando el archivo incluye todas las observaciones.

**Descargar comparación en CSV** genera una tabla con las direcciones que aparecen en un único informe y las diferencias de puertos, productos y huellas TLS. En terminal, añade `-compare-csv -report-out "comparacion.csv"` a `-compare-base ID -compare-with ID`. `-compare-ip` conserva la misma restricción por IP en la tabla.

En una comparación completa, CyberScanner usa la dirección IPv4 de menor valor de cada equipo o, si solo tiene IPv6, la IPv6 de menor valor. Así, reordenar las direcciones en el XML conserva la comparación de puertos. Las diferencias de direcciones incluyen todas las IP válidas del inventario. Los puertos comparados son los TCP, UDP o SCTP que el XML enumera individualmente. Un puerto ausente puede haberse omitido del alcance o estar agrupado por Nmap. Si el XML indica un estado individual, la comparación lo muestra.

Desde terminal, `-list-reports` lista los identificadores y nombres en JSON. Añade `-report-query` para buscar con los mismos términos del historial. Combina `-report-from` y `-report-to` con fechas de registro UTC en formato `AAAA-MM-DD`, `-report-ports abiertos` o `-report-ports sin-abiertos` para filtrar por puertos y `-report-sort-size` para ordenar por tamaño. Cada fila incluye `evidence_bytes` con la suma del XML y el HTML guardados. Añade `-report-page N` para obtener la página del historial y los recuentos del filtro en `pagination`. `-compare-base ID -compare-with ID` genera la comparación JSON y `-compare-ip DIRECCIÓN` acota su alcance. Las consultas leen el historial indicado en `-data-dir` o el historial local por defecto.

**Descargar lista de informes en CSV** aplica los filtros y el orden del historial a todas las páginas. En terminal, añade `-report-list-csv` a `-list-reports` y usa `-report-page N` si necesitas una página concreta. Con `-report-out RUTA`, la terminal escribe las filas de forma incremental en JSON o CSV y confirma el archivo al terminar.

Usa `-report-xml ID` o `-report-html ID` para obtener los archivos guardados con las mismas comprobaciones que realiza la descarga web. `-report-out RUTA` guarda el resultado en un archivo nuevo. También se puede usar con `-compare-base ID -compare-with ID` para guardar la comparación JSON.

## Compartir informes en PDF

En **Historial**, pulsa **PDF** en la fila de un informe para descargar el inventario de equipos, puertos y servicios. En **Comparar informes**, elige los dos informes y pulsa **Descargar comparación en PDF** para compartir el resumen de diferencias. CyberScanner genera ambos archivos localmente. En informes de escaneos, el PDF incluye el nombre DNS revisado, las direcciones resueltas, la versión de Nmap comprobada y la revisión del perfil cuando se registraron.

Desde terminal, usa `-report-pdf ID -report-out "inventario.pdf"` para exportar un inventario. Añade `-compare-pdf -report-out "comparacion.pdf"` a `-compare-base ID -compare-with ID` para exportar la comparación. `-compare-ip` conserva el alcance por dirección. El destino debe ser un archivo nuevo. Si omites `-report-out`, CyberScanner escribe el PDF en la salida estándar.

## Descargar y verificar evidencias

En **Copia del historial**, pulsa **Comprobar evidencias del historial actual** para verificar de una vez el XML original, el HTML y los XML parciales guardados. La comprobación trabaja sobre una vista consistente del historial y enlaza las evidencias con discrepancias. Las descargas de auditoría en JSON y CSV conservan los recuentos. El navegador incluye las primeras 100 discrepancias e indica cuántas quedan fuera del listado. Desde terminal, `-audit-history` devuelve el resultado completo en JSON y termina con estado de error si detecta evidencias modificadas o ausentes. Añade `-audit-csv` para exportar en CSV y `-audit-limit N` para limitar el detalle a N discrepancias y conservar los recuentos totales. Usa `-audit-out RUTA` para guardar el resultado en un archivo nuevo con el mismo código de salida.

En **Historial**, pulsa **Evidencias** en la fila del informe. CyberScanner compara el SHA-256 del XML y del HTML con las huellas registradas al guardar el informe. Si un archivo falta o alguna huella guardada difiere, **Evidencias** indica qué archivo está afectado y bloquea la descarga del ZIP. CyberScanner aplica la comprobación al abrir o descargar un archivo y usa XML verificables para el PDF, la comparación y el seguimiento por equipo. Los informes creados antes de `v0.1.0-rc.3` conservan su huella original del XML. En esos informes, la del HTML se calcula al exportar.

Usa **Descargar inventario JSON** en la página de evidencias o `-report-json ID -report-out "inventario.json"` para guardar el inventario normalizado directamente. La exportación comprueba la huella del XML y genera el mismo `evidencias.json` que el ZIP sin diagnóstico.

Si una nueva importación contiene coincidencias de sistema operativo, el HTML, el PDF y `os_estimates` en el JSON muestran el nombre y el porcentaje que indica Nmap para cada equipo. Las coincidencias se ordenan por porcentaje y, si un nombre se repite, se muestra su porcentaje más alto. El ZIP conserva el XML completo. [Formato XML de Nmap](https://nmap.org/book/nmap-dtd.html)

Al comparar dos informes que contienen esas estimaciones para la misma IP, la comparación muestra los candidatos y porcentajes de ambos cuando difieren. Puedes delimitarla a la IP que te interesa. El JSON presenta el resultado en `os_estimate_differences`.

**Descargar inventario CSV** y `-report-csv ID -report-out "inventario.csv"` ofrecen una tabla en UTF-8 separada por comas. La tabla incluye una fila por puerto observado, los recuentos agrupados y los equipos sin puertos detallados. Se verifica la huella del XML antes de descargar.

**Descargar ZIP** entrega `informe.html`, `nmap/resultado.xml`, `evidencias.json` y `hashes.sha256`. El JSON incluye la versión del formato, las fechas disponibles y las observaciones de equipos, puertos y servicios. El manifiesto contiene las huellas de los archivos exportados. En **Historial → Verificar ZIP** puedes comprobar un paquete de hasta 20 MiB y consultar el resultado por archivo.

Si el escaneo completado tiene diagnóstico guardado, puedes marcar **Incluir diagnóstico de Nmap** antes de descargar el ZIP. Esta opción añade al JSON el código de salida disponible y si se recortó el diagnóstico. Cuando hay mensajes guardados, añade también `nmap/diagnostico.txt`, su enlace en el HTML y su huella SHA-256.

Extrae el ZIP completo y abre `informe.html` para acceder sin conexión al XML, al JSON y al manifiesto desde **Archivos de evidencias**. Esa sección se añade a la copia del ZIP, por lo que su huella HTML corresponde al archivo exportado.

Para escaneos iniciados en CyberScanner, el JSON añade el campo opcional `execution` con la IP revisada, los puertos TCP solicitados, el perfil si se usó uno y los tiempos registrados por la aplicación. Las ejecuciones nuevas guardan también `invocation`, que reúne el instante UTC en que el usuario declaró tener permiso, la plataforma de ejecución, el identificador del perfil cuando se usó uno y los argumentos que CyberScanner entrega al lanzador instalado de Nmap. Estos datos aparecen en el detalle de la ejecución, el informe HTML y el PDF. En las ejecuciones incompletas, `ejecucion.json` conserva la información registrada antes de arrancar Nmap. El XML original refleja lo que registró Nmap, incluidas las opciones que pueda añadir el lanzador de la distribución. El historial conserva las copias HTML anteriores y sus huellas originales.

Desde terminal, `-export-evidence ID -evidence-out "archivo-nuevo.zip"` exporta las evidencias. Añade `-include-diagnostic` si quieres incluir el diagnóstico disponible. `-verify-evidence "archivo.zip"` devuelve el resultado por archivo en JSON y señala con su estado de salida las huellas discordantes.

Para comprobar la copia extraída en Linux, abre una terminal en la carpeta extraída y ejecuta:

```sh
sha256sum -c hashes.sha256
```

En Windows, desde PowerShell en la carpeta extraída:

```powershell
Get-Content -LiteralPath .\hashes.sha256 | ForEach-Object {
    $expectedHash, $evidencePath = $_ -split '  ', 2
    $actualHash = (Get-FileHash -LiteralPath $evidencePath -Algorithm SHA256).Hash
    [pscustomobject]@{ Archivo = $evidencePath; Coincide = ($actualHash -eq $expectedHash) }
}
```

## Pruebas y compatibilidad

```sh
go test ./...
go vet ./...
```

Las pruebas cubren la importación y reapertura del historial, los perfiles, el flujo de escaneo, la comparación y el ZIP de evidencias. También comprueban que el informe y su estado se guarden en una misma transacción, que se reconozca una ejecución interrumpida y que una segunda instancia no marque como interrumpido un escaneo activo. Los casos automatizados de cancelación, fallo y tiempo límite usan un proceso simulado.

El paquete `v0.1.0-rc.182` se comprobó en las tres plataformas de la tabla. En cada una se probaron TCP, saludos SSH y SMTP, certificados TLS, el diagnóstico de Nmap, la cancelación, el cierre forzado, la comparación de estimaciones importadas y la recuperación de una copia de `rc.181`.

| Plataforma x86-64 | Nmap | Pruebas por tanda |
|---|---|---|
| Windows 11 Pro 26H2 | 7.991 | 120 en seis tandas |
| Kali GNU/Linux Rolling | 7.991 | 120 en seis tandas |
| Linux Mint 22.1 Xfce instalado en disco | 7.94SVN | 120 en seis tandas |

El escaneo directo usa TCP Connect. La lectura de certificados requiere una copia revisada de `ssl-cert`. Desde `rc.175`, se incluyen las huellas revisadas de las copias de Nmap 7.991 y del paquete 7.94SVN de Mint. TCP SYN, UDP y detección de sistema operativo siguen pendientes de evaluación en la matriz. [Guía de publicación](docs/PUBLICACION.md)

### Validaciones anteriores

| Plataforma | Estado de validación |
|---|---|
| Windows 11 Pro 26H2 x64 | El 19 de noviembre de 2026, el ZIP de `v0.1.0-rc.16` pasó en el equipo principal (compilación `26300.9974`). Nmap 7.991 detectó un servicio temporal en `127.0.0.1` y el resultado persistió tras reiniciar. Pasaron la importación, los PDF de informe y comparación, la verificación del ZIP de evidencias y la restauración de una copia de `rc.12`. En validaciones anteriores pasaron las pruebas automatizadas, `go vet` y el cierre forzado con un proceso simulado. |
| Kali GNU/Linux Rolling x86-64 | El 14 de noviembre de 2026, `v0.1.0-rc.16` pasó las 30 pruebas automatizadas en VirtualBox. Se verificaron la restauración de una copia de `rc.12`, la importación, el seguimiento, las evidencias y la persistencia tras reiniciar. Nmap 7.991 detectó un servicio temporal en el bucle local. El 15 de noviembre, con el kernel `7.2.15+kali-amd64`, pasaron tres pruebas de cierre forzado del paquete del commit `46965a0`. En cada prueba, SIGKILL detuvo CyberScanner y el proceso hijo simulado. Al reiniciar se recuperó la ejecución como interrumpida, se pudo iniciar otra y se comprobó su cancelación. |

La referencia de validación para Windows es Windows 11 Pro 26H2 x64 en el equipo principal. Como antecedente, el 15 de noviembre de 2026, Windows 11 Pro 25H2 x64 (compilación `26200.6584`) pasó 30 pruebas automatizadas, el arranque desde el ZIP, la importación del ejemplo y el aviso de que faltaba Nmap.

Para cada validación, registra la versión y edición del sistema, la arquitectura y la versión de Nmap. La importación de XML y el ejemplo integrado funcionan aunque Nmap no esté instalado.

El 23 de noviembre, `v0.1.0-rc.17` pasó las 39 pruebas en Windows 11 Pro 26H2 x64 y Kali Rolling x86-64. Con los ZIP extraídos se probaron Nmap 7.991 en bucle local, la cancelación, el cambio de certificado TLS, los PDF, la verificación de evidencias y la recuperación de una copia de `rc.16` desde el navegador y la terminal. La recuperación también pasó con Nmap ausente en el entorno de prueba.

El 23 de noviembre, `v0.1.0-rc.20` pasó las 48 pruebas en Windows 11 Pro 26H2 x64 y Kali Rolling x86-64. Los ZIP extraídos permitieron verificar la configuración del alcance, las evidencias y la paginación del historial. En cada plataforma se hicieron cinco cierres forzados, tres cancelaciones y dos pruebas con un límite de 5 segundos usando Nmap 7.991 en el bucle local.

Ese mismo día, `v0.1.0-rc.21` pasó 49 pruebas por plataforma en Windows 11 Pro 26H2 x64 y Kali Rolling x86-64. Se recuperó una copia de `rc.19` desde navegador y terminal, y se repitieron las pruebas de cancelación, cierre forzado y límite con Nmap 7.991 en el bucle local.

`v0.1.0-rc.22` pasó las 49 pruebas y el recorrido completo de los ZIP en las dos plataformas. Se compararon los resultados de los filtros de informes con `rc.21` sobre un historial de 2501 registros sintéticos, incluida una búsqueda con tilde.

`v0.1.0-rc.23` pasó 53 pruebas en Windows 11 Pro 26H2 x64 y Kali Rolling x86-64. En ambas plataformas se probaron servicios de bucle local IPv4 e IPv6 con Nmap 7.991 y se recuperó una copia de `rc.22` desde el navegador y la terminal.

`v0.1.0-rc.24` pasó 57 pruebas en Windows 11 Pro 26H2 x64 y Kali Rolling x86-64. Se comprobaron la revisión de rangos, el borrador desde una ejecución, la recuperación de `rc.23` y el escaneo de bucle local con Nmap 7.991.

`v0.1.0-rc.30` pasó 67 pruebas en Windows 11 Pro 26H2 x64 y 66 en Kali Rolling x86-64. Los ZIP extraídos recuperaron copias de `rc.29` y pasaron el inventario IPv4 e IPv6 de bucle local con Nmap 7.991. La huella del certificado TLS exportado coincidió con el certificado de prueba. Seis tandas con semillas independientes pasaron en cada sistema.

`v0.1.0-rc.29` pasó 65 pruebas en Windows 11 Pro 26H2 x64 y 64 en Kali Rolling x86-64. Los ZIP extraídos recuperaron copias de `rc.28` y conservaron la IP seleccionada en la comparación web, PDF y JSON. Se comprobó la duración registrada en ambos sistemas y el contador con teclado en Chrome.

`v0.1.0-rc.28` pasó 65 pruebas en Windows 11 Pro 26H2 x64 y 64 en Kali Rolling x86-64. Los ZIP extraídos recuperaron copias de `rc.27`. En ambos sistemas se comprobó el ZIP de sesión con un fallo de escritura simulado, la exportación de una ejecución cuyo informe se eliminó y el inventario local con Nmap 7.991. También pasaron seis tandas con semillas independientes por sistema.

`v0.1.0-rc.27` pasó 63 pruebas en Windows 11 Pro 26H2 x64 y 62 en Kali Rolling x86-64. Se validó el traslado de un perfil JSON de Windows a Kali, la edición de una revisión, la recuperación de `rc.26` y el inventario de bucle local con Nmap 7.991 en los ZIP extraídos.

`v0.1.0-rc.26` pasó 60 pruebas en Windows 11 Pro 26H2 x64 y 59 en Kali Rolling x86-64. Los ZIP extraídos recuperaron el historial de `rc.25` desde el navegador y la terminal. Se comprobaron el almacenamiento, el orden por tamaño, ambos PDF, el ZIP de evidencias y un inventario TCP en bucle local con Nmap 7.991 en ambos sistemas.

`v0.1.0-rc.25` pasó 60 pruebas en Windows 11 Pro 26H2 x64 y 59 en Kali Rolling x86-64. Los ZIP extraídos completaron el recorrido de bucle local con Nmap 7.991 y recuperaron una copia de `rc.24` desde navegador y terminal. En Windows se verificó el PDF con los datos de ejecución y el historial sintético de 3001 informes.

## Paquetes de publicación

Los candidatos se empaquetan con instrucciones, ejemplos, licencia y avisos de terceros. El procedimiento de compilación y verificación está en la [guía de publicación](docs/PUBLICACION.md).

## Contribuir

Consulta cómo preparar el entorno, verificar los cambios y comunicar problemas. [Guía para contribuir](CONTRIBUTING.md)

## Licencia

El código de CyberScanner está bajo licencia MIT. La revisión de dependencias detalla los avisos de terceros y la instalación independiente de Nmap. [Licencia MIT](LICENSE) · [Revisión de licencias](docs/LICENCIAS.md)
