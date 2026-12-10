# Preparar una publicación de CyberScanner

## Construir el candidato

Desde la carpeta del proyecto, con PowerShell 7 y Go instalados, ejecuta:

```powershell
go mod verify
go test ./...
go vet ./...
$version = 'v0.1.0-rc.182'
pwsh -File ./scripts/package.ps1 -Version $version -OutputDirectory "./dist/paquetes/$version"
```

El script genera dos ZIP x86-64 y `SHA256SUMS` en `dist/paquetes`. Puedes pasar `-GoCommand` con la ruta de un compilador concreto y `-OutputDirectory` con otra carpeta. Se registra la versión de Go y la lista de módulos por plataforma dentro de cada paquete. Cada compilación prepara sus propios binarios y ZIP. Al guardar el conjunto, coordina las sustituciones en ambas carpetas y repone los archivos anteriores si alguna falla.

Para cotejar compilaciones, usa los mismos bytes de origen. Las plantillas incrustadas conservan los finales de línea definidos en `.gitattributes`. El script coteja el código, los recursos incrustados y los archivos incluidos antes de compilar y antes de sustituir la distribución.

## Repetir la batería en Windows

```powershell
pwsh -File ./scripts/test-windows.ps1 -Runs 6 -OutputDirectory ./qa/windows
```

Cada tanda usa una semilla independiente. La carpeta de resultados contiene la salida completa de Go por tanda y un `resultado.json` con las semillas, los recuentos y el nombre de las pruebas que fallaron. Usa `-GoCommand` si el compilador está en una ruta distinta.

## Ejecutar la batería compilada en Kali

Usa Go para generar el binario de pruebas y Python 3.11 o posterior para ejecutar las tandas y conservar el acta. En Kali puedes ejecutar:

```sh
go test -c -o /tmp/cyberscanner.test .
python3 scripts/test-suite.py /tmp/cyberscanner.test qa/kali --runs 6
```

Para compilar la batería desde Windows, establece `GOOS=linux`, `GOARCH=amd64` y `CGO_ENABLED=0` antes de `go test -c`. Traslada el binario y `scripts/test-suite.py` a Kali y da permiso de ejecución al binario con `chmod +x`. La prueba de comparación lleva su XML integrado y la batería se puede ejecutar desde otra carpeta.

Si el binario viene de una carpeta compartida con VirtualBox, ejecuta las tandas y guarda sus registros en el disco de Kali antes de copiarlos al anfitrión. El acta `resultado.json` registra el sistema, la huella del binario, las semillas, los recuentos, la duración de cada tanda y los nombres de las pruebas fallidas u omitidas. Si una tanda se interrumpe, el acta registra si agotó el plazo y las pruebas que Go dejó en ejecución. Si el proceso terminó antes de emitir ese listado, el acta usa el registro parcial. También conserva `GOMAXPROCS` cuando se fija en el entorno. Puedes fijar cada semilla con `--seed` y el recuento esperado con `--expected`.

## Verificar los ZIP en Windows y Linux

Con Python 3.11 o posterior, pasa al verificador la carpeta que contiene ambos ZIP y su manifiesto. Ejecuta el recorrido en cada plataforma de la matriz.

```sh
python scripts/verify-packages.py dist/paquetes/v0.1.0-rc.182 --version v0.1.0-rc.182 --previous dist/paquetes/v0.1.0-rc.181 --previous-version v0.1.0-rc.181 --full --source .
```

Coteja el candidato con la batería completa mediante `--full`. Las opciones individuales de esta sección permiten repetir una comprobación concreta junto con el recorrido básico. `--source` y la comparación con el paquete anterior necesitan las rutas correspondientes.

`--import-without-temp` prueba un lote de seis MiB con la carpeta temporal ausente y comprueba que un lote inválido se descarte completo.

`--imported-os` verifica las estimaciones de sistema operativo de inventarios ficticios al importarlos, exportarlos y reiniciar CyberScanner. Comprueba el escape del texto, los porcentajes de ambos informes en la comparación, el estado del puerto UDP declarado y la huella del XML original.

Cambia las rutas por las carpetas de los paquetes que estás comprobando. Si omites `--previous` y `--previous-version`, el recorrido usa únicamente el candidato. El verificador comprueba los manifiestos, la integridad de los archivos ZIP, la arquitectura de ambos ejecutables y los avisos de cada módulo declarado. Ejecuta el binario nativo en una carpeta temporal con XML ficticios y verifica la importación, la comparación, los PDF, las evidencias y las copias. También coteja la salida del navegador y la terminal al exportar perfiles, listados de ejecuciones y evidencias parciales. Emite un acta JSON al completar las comprobaciones.

Usa `archivos_verificados` para vincular el acta a los ZIP y al ejecutable comprobados. El acta registra `fecha_utc` y `entorno`. Si se incluye un candidato anterior, `archivos_verificados.anterior` identifica los paquetes usados para probar la recuperación.

El recorrido también arranca el binario desde el ZIP extraído con un historial vacío, importa el ejemplo desde la interfaz web, reinicia el proceso y comprueba que siguen intactos el identificador del informe y los bytes del XML. No hace escaneos ni abre el historial de uso. El acta JSON identifica esta comprobación como "arranque_limpio_y_persistencia". La prueba usa HTTP local y no sustituye una revisión visual del navegador.

Con Nmap instalado, `--local-inventory` añade una comprobación real contra un servicio TCP temporal que el propio verificador crea en `127.0.0.1`. Comprueba la reutilización del perfil, la confirmación del alcance y la detección del puerto. Edita y elimina el perfil, y comprueba que el informe, el JSON, el XML y el ZIP siguen disponibles con la configuración que se confirmó. El acta registra la versión y la huella del ejecutable de Nmap cotejada con la revisión. Activa esta opción de forma explícita cuando quieras verificar el ejecutable de Nmap.

`--local-scope` aplica la misma comprobación con una IP directa, una lista y un bloque CIDR. Las tres ejecuciones eligen el mismo servicio en bucle local. El verificador comprueba que los informes y sus ZIP siguen disponibles por separado tras reiniciar.

`--local-protection` comprueba el rechazo de solicitudes sin sesión, con otro origen, con un Host distinto o sin el campo CSRF válido. Importa un XML ficticio, comprueba cómo se muestra el texto en el informe y coteja los enlaces relativos del HTML con los archivos del ZIP. El manifiesto debe identificar el XML cuando se modifica su contenido en una segunda copia.

`--process-fixture` usa el ejecutable simulado de `scripts/test-fixtures/sleeping_nmap.go`. Compílalo para el sistema de prueba con `go build -o nmap-fixture ./scripts/test-fixtures/sleeping_nmap.go` y añade `.exe` al destino en Windows. El proceso simulado produce un XML parcial y espera. El verificador comprueba que el proceso termina al cancelar, al agotar el plazo y al forzar el cierre de CyberScanner. Después de reiniciar debe quedar constancia de la interrupción y se debe poder abrir una ejecución nueva.

`--diagnostic-fixture` usa ese mismo ejecutable con una ruta de búsqueda temporal. Comprueba qué explica el diagnóstico cuando Nmap falta, devuelve una versión no reconocida o informa de un permiso denegado. En los tres casos, el formulario debe rechazar la revisión sin registrar una ejecución. El editor de perfiles debe indicar el motivo y rechazar la vista previa y el guardado si se ha solicitado leer certificados TLS.

`--tls-fixture` usa un servicio TLS con un certificado de prueba en `127.0.0.1:8443`. Compílalo con `go build -o tls-fixture ./scripts/test-fixtures/local_tls.go` y añade `.exe` al destino en Windows. La prueba requiere que ese puerto esté libre y que **Diagnóstico de Nmap** indique que la lectura TLS está disponible. Coteja la huella del script mostrada en la revisión y comprueba la huella del certificado, el XML y el ZIP tras reiniciar.

`--local-greetings` crea dos servicios en `127.0.0.1` que envían un saludo ficticio de SSH o SMTP. Comprueba en cada servicio un perfil con la opción activa y otro con la opción desactivada. El inventario debe conservar la identificación y su origen cuando corresponda. Coteja el JSON y el ZIP tras reiniciar, y comprueba que la evidencia omite el texto completo del saludo.

Con `--retention-removal`, verifica la retirada manual en un historial ficticio. Comprueba la confirmación, el rechazo de una revisión obsoleta, la copia anterior a la retirada y la conservación de un informe protegido.

`--retention-protection` añade el recorrido por los enlaces de la tabla. `--retention-suggestion` comprueba el plazo guardado después de reiniciar y recuperar una copia. `--backup-zip` comprueba la copia completa y la selectiva. `--backup-zip-direct` verifica y recupera el ZIP por terminal, y `--backup-zip-browser` prueba el recorrido en ambos medios. `--source` coteja la documentación y los ejemplos de ambos ZIP con la fuente indicada.

El recorrido de `--retention-suggestion` también coteja el plazo entre Configuración y la terminal y comprueba el rechazo de valores fuera del intervalo.

`--retention-revisions` comprueba que un cambio de huella sin cambio de tamaño invalide tanto la retirada como la descarga de la selección anterior.

`--retention-saved-copy` comprueba que una selección con discrepancias se rechace y que la copia comprobada quede disponible sin abrir una sesión. También coteja su origen y los informes protegidos antes de confirmar la retirada.

`--retention-save-local` guarda y verifica un informe grande en Copias recuperadas. Observa los temporales de la instancia durante la operación y comprueba los dos archivos finales.

`--retention-holds` prueba guardar una protección y conservar sus registros vinculados, rechazar una revisión anterior a la protección y restaurar el ajuste en otra carpeta desde el ZIP completo.

`--retention-protect-cli` guarda protecciones de informes y ejecuciones con motivo, coteja la lista web y valida su persistencia al recuperar un ZIP.

`--retention-hold-details` comprueba también el control de caducidad desde Evidencias y desde el detalle de una ejecución con registros vinculados.

`--retention-hold-export` coteja el listado JSON del navegador con el de la terminal, con y sin protecciones guardadas.

`--retention-hold-reason` verifica la edición y recuperación del motivo. Comprueba que se pueda quitar el texto conservando la protección y que un formulario anterior preserve el valor guardado.

`--retention-hold-search` coteja filtros por identificador, nombre y motivo, además de consultas sin coincidencias.

`--retention-hold-csv` coteja el CSV filtrado, la fecha guardada y el tratamiento del motivo como texto.

`--audit-csv` coteja la auditoría descargada con la terminal y comprueba que un límite de detalles conserve todos los recuentos y el estado de error cuando hay discrepancias.

`--atomic-exports` lanza dos exportaciones simultáneas al mismo destino y comprueba que el resultado confirmado quede completo.

`--validation-receipt-files` coteja archivos de auditoría y actas de recuperación guardados desde terminal. Comprueba el código de salida cuando hay discrepancias y que los archivos existentes se conservan.

`--backup-zip-cli` compara la copia ZIP completa de terminal con la descarga web, verifica los cambios de SQLite confirmados y comprueba la restauración del archivo.

`--history-storage` comprueba el resumen de almacenamiento con un WAL activo y coteja los tamaños con los archivos del historial de prueba.

`--history-compact` comprueba el espacio liberado tras retirar registros ficticios, conserva las evidencias y protege el historial si otra escritura tiene el bloqueo. También prueba la consolidación pendiente cuando un lector mantiene abierto el WAL.

`--history-compact-web` revisa el espacio sin escribir, confirma la operación desde la interfaz y comprueba el rechazo por una solicitud inválida o un bloqueo de SQLite.

`--retention-preview-csv` comprueba las filas completas de una selección de varias páginas, incluidos el segundo plazo, la clave y una exclusión. Coteja el JSON y el CSV guardados desde terminal y comprueba que una consulta rechazada retire el archivo temporal.

`--retention-zip-cli` coteja el ZIP de la selección con la copia descargada, lo restaura y verifica que el comando rechace una clave anterior.

`--verify-temp-dir` comprueba la verificación en otro volumen temporal, la limpieza tras una discrepancia y la lectura directa de una copia SQLite.

`--save-recovery-cli` prepara ZIP, SQLite y carpeta de respaldo en el historial de prueba. Coteja la procedencia y la lista web, y revisa que una copia rechazada conserve el historial.

`--retention-hold-detail-reason` comprueba los motivos y los enlaces a las protecciones de origen desde un informe y las ejecuciones asociadas.

`--inventory-csv` coteja los puertos del CSV con el inventario verificado y los bytes entre descarga, terminal y archivo guardado.

`--report-original-files` coteja el XML, el HTML y la comparación JSON guardados desde terminal. Comprueba un carácter multibyte en el límite de un fragmento, un HTML antiguo sin huella y la retirada del archivo temporal si la huella difiere.

`--comparison-csv` coteja las diferencias del CSV con el JSON en una comparación completa y otra limitada a una IPv6 secundaria.

`--host-csv` coteja el seguimiento CSV del navegador con el de la terminal para una dirección IPv6 y para un nombre exacto de equipo.

`--host-dates` coteja el seguimiento por fechas UTC en CSV y JSON y comprueba que los enlaces conserven el intervalo.

`--host-csv-all` coteja el CSV completo del navegador con el de terminal y comprueba que mantenga los filtros por fecha.

`--report-host-terms` comprueba la búsqueda exacta, la recuperación desde la versión anterior y los términos que conserva una copia selectiva.

`--host-index-audit` verifica los recuentos y el archivo JSON de la auditoría del seguimiento, con y sin diferencias en los términos de prueba.

`--host-index-xml-audit` distingue cambios del índice y los metadatos de las evidencias XML que no se pueden usar como referencia. Comprueba el límite de detalle y coteja el acta después de reconstruir.

`--host-index-xml-web` coteja el acta de esa auditoría con la terminal y comprueba la referencia del formulario y sus enlaces a los informes.

`--host-index-rebuild-web` comprueba la reconstrucción con XML verificados y el rechazo de la operación si una huella difiere o la acción carece del formulario válido.

`--host-index-rebuild` reconstruye los términos de seguimiento, repite el comando y comprueba la reversión de todos los cambios al encontrar metadatos ilegibles.

`--host-index-rebuild-from-xml` comprueba la reconstrucción de los metadatos de seguimiento desde evidencias válidas. Comprueba también la reversión al encontrar una huella distinta.

`--host-index-web` comprueba los resultados, los enlaces y el acta JSON de la auditoría del índice de equipos en la interfaz local.

`--backup-host-index` prueba la verificación del índice de una copia con la evidencia original intacta. Coteja el resultado y el acta.

`--backup-host-xml` coteja los metadatos y el índice de una copia con los XML verificados, comprueba el rechazo antes de recuperar y distingue las copias anteriores al índice.

`--backup-host-xml-web` compara las actas de las copias externas y recuperadas entre navegador y terminal. Comprueba el rechazo antes de instalar y que una selección sin comprobación adicional conserve el recorrido habitual.

`--recovery-host-index` detecta una diferencia del índice confirmada en WAL, guarda el acta y rechaza la recuperación con la comprobación activada. También valida la compatibilidad con una copia anterior al índice.

`--recovery-host-index-web` coteja el acta de la interfaz con la terminal, comprueba los controles de la solicitud y el rechazo antes de guardar una copia con diferencias.

`--backup-issue-limit` comprueba el acta de una copia con 112 discrepancias ficticias, con límite y con el detalle completo.

`--report-list-csv` comprueba que la lista de informes exportada conserva los filtros y coincide con la terminal y con el archivo guardado.

`--report-list-json-file` coteja el listado JSON completo, paginado y filtrado con la salida de terminal. También comprueba la limpieza cuando la lectura de un informe falla.

`--run-list-csv` coteja las ejecuciones filtradas, su duración y sus evidencias entre el navegador, la terminal y los archivos guardados. Introduce un fallo de lectura ficticio y comprueba la retirada del archivo temporal.

`--save-recovery` guarda y reabre una copia tras reiniciar. `--export-recovery` añade la descarga ZIP de esa copia, con una prueba de cambios pendientes de incorporar al archivo principal pero ya confirmados en el WAL de SQLite.

`--verify-recovery` añade la auditoría de la copia guardada sin iniciar una sesión. El recorrido comprueba que la vista y el acta JSON registren una evidencia modificada en el WAL y, tras reparar la evidencia, coteja el acta con la verificación del ZIP en terminal.

`--verify-recovery-cli` coteja el acta del navegador con la de la terminal antes y después de resolver una discrepancia en el WAL.

`--export-recovery-cli` coteja los ZIP generados desde terminal y navegador y comprueba que un reintento conserve el archivo original.

`--recovery-pages` prueba una lista de más de dos páginas, el acceso a una copia anterior y el regreso a la página donde figura después de verificarla.

`--recovery-search` añade búsquedas por nombre, huella e identificador, junto con los casos sin coincidencias y el filtro conservado al volver de la verificación.

`--recovery-active` comprueba que guardar, verificar y descargar copias mantenga disponible la sesión recuperada que ya está abierta. También comprueba que abrir una segunda sesión siga requiriendo cerrar la anterior.

`--backup-save-local` comprueba el guardado directo de una copia local, su procedencia y sus evidencias. Prueba también el rechazo de una discrepancia mientras sigue abierta otra recuperación.

`--backup-save-local-cli` comprueba la constancia de la copia de terminal frente al listado y el rechazo de evidencias modificadas o de un historial ausente.

`--restore-only` prueba la preparación por terminal de un ZIP, un SQLite y una carpeta de respaldo. Comprueba los bytes antes de abrir la copia y que un rechazo o reintento conserve el destino y el respaldo.

`--recovery-name` comprueba que el nombre de una copia se pueda editar, buscar y quitar, y que un formulario anterior conserve el nombre guardado en el servidor.

`--recovery-name-concurrent` intenta nombrar la misma copia desde dos instancias y comprueba que se conserve el único cambio confirmado y la huella de la base.

`--recovery-index` coteja el mismo JSON entre navegador y terminal para listados completos, filtrados y vacíos, incluidos resultados que ocupan varias páginas.

`--recovery-index-csv` también coteja el CSV y comprueba que conserva los datos de origen y los nombres para hojas de cálculo.

Los modos directo y navegador incluyen dos controles negativos: una copia cuyo manifiesto no coincide con la base y otra cuya descarga quedó incompleta. La validación exige que se rechacen sin instalar un historial recuperado. También comprueba que la copia de control sigue siendo válida y no desaparece el informe del historial temporal.

Con --backup-receipt se coteja el acta de verificación que descarga la interfaz con la verificación de la misma copia en la terminal, incluyendo la huella y los recuentos. También se comprueba que la descarga no abre un historial recuperado.

`--backup-receipt-file` compara el documento guardado desde terminal y comprueba la conservación de un acta que informa de una discrepancia.

## Cotejar los criterios del PRD

Para la primera versión estable, anota el candidato, la combinación de sistema y Nmap, y el resultado de cada criterio. Registra una referencia al acta o a la tanda correspondiente.

| Criterio | Comprobación |
|---|---|
| CA-01 | Ejecutar `--local-inventory` desde el ZIP extraído con una cuenta ordinaria en Windows, Linux Mint y Kali. |
| CA-02 | Usar `--diagnostic-fixture` y comprobar el rechazo de una opción de inventario cuyos requisitos no se cumplan. |
| CA-03 | Usar `--local-scope` y las pruebas de destinos para comprobar límites, direcciones excluidas y cambios de DNS después de revisar. |
| CA-04 | Usar `--local-inventory` para reutilizar un perfil tras reiniciar y comprobar que la edición y la eliminación conservan la configuración registrada. |
| CA-05 | Usar `--tls-fixture` para cotejar la huella del certificado. Repetir las pruebas de perfil que rechazan un cambio de la instalación revisada. |
| CA-06 | Usar `--process-fixture` para cancelar y agotar una ejecución. Comprobar que termina su proceso y se puede iniciar otra. |
| CA-07 | Usar `--process-fixture` para forzar el cierre y repetir las pruebas de fallo de escritura. Revisar la recuperación y el estado de las salidas parciales. |
| CA-08 | Usar `--local-scope` para comprobar los informes, el XML y el JSON. Cotejar los enlaces del HTML con `--local-protection` y el origen de las observaciones con `--local-greetings` y `--tls-fixture`. |
| CA-09 | Usar `--local-protection` para verificar un manifiesto con un archivo modificado. Repetir las pruebas de eliminación y retirada de evidencias. |
| CA-10 | Verificar la escucha en bucle local. Usar `--local-protection` para comprobar la sesión, el origen, el Host, CSRF y el escape del texto HTML. |
| CA-11 | Recuperar el historial tras reiniciar y repetir el recorrido descrito en la guía de instalación de cada plataforma declarada. |

## Validar antes de publicar

1. Extraer cada ZIP y verificar su SHA-256 frente al manifiesto. Comprobar `-version` y el recorrido de instalación desde la carpeta extraída.
2. Validar en Windows y Kali durante el ciclo de desarrollo. Para la primera versión estable, incluir Linux Mint. Registrar la versión y edición del sistema, la rama de Kali y la versión de Nmap. Verificar en cada plataforma la importación, el diagnóstico, la vista previa de un perfil, un escaneo autorizado de prueba, el historial tras reiniciar, el ZIP de evidencias y su verificación en el navegador, las descargas en PDF y la recuperación de una copia anterior desde el navegador y la terminal.
3. Verificar que los paquetes incluyan `LICENSE` con la atribución del proyecto y los avisos de terceros. [Revisión de licencias](LICENCIAS.md)
4. Antes de publicar la primera estable, comprobar que GitHub tiene habilitados los reportes privados y que está disponible el formulario de reporte. [Política de seguridad](../SECURITY.md)
5. Al publicar en GitHub, adjuntar los ZIP y `SHA256SUMS` a la versión correspondiente, incluir el resumen de cambios y declarar las plataformas que completaron las pruebas.
