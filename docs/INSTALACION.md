# Instalar CyberScanner

CyberScanner se ejecuta en tu equipo y ofrece una interfaz web local. Esta compilación se distribuye como candidato de validación. El archivo `COMPONENTES.txt` indica su versión, plataforma y compilador.

## Windows x86-64

Extrae el ZIP de Windows, abre PowerShell en la carpeta extraída y ejecuta:

```powershell
.\cyberscanner.exe -port 0
```

## Linux x86-64

Extrae el ZIP de Linux, abre una terminal en la carpeta extraída y ejecuta:

```sh
chmod +x cyberscanner-linux-amd64
./cyberscanner-linux-amd64 -port 0
```

En Linux Mint 22.1 Xfce puedes instalar Nmap desde los repositorios del sistema con `sudo apt install nmap`. Abre **Diagnóstico de Nmap** para comprobar la versión instalada y la disponibilidad de la lectura de certificados TLS. A partir de `rc.175`, CyberScanner reconoce la copia revisada de `ssl-cert` del paquete Nmap 7.94SVN de Mint.

`-port 0` elige un puerto local libre. Abre el enlace completo que imprime la terminal en un navegador del mismo sistema donde ejecutas CyberScanner. Cierra la aplicación con `Ctrl+C`. Puedes consultar la versión con `-version`.

## Probar el paquete

1. Pulsa **Cargar ejemplo** para comprobar el informe ficticio de dos equipos y tres puertos abiertos.
2. Abre **Historial → Evidencias** y descarga un ZIP. Extrae el paquete completo y abre `informe.html`. La sección **Archivos de evidencias** enlaza al XML, al inventario JSON y al manifiesto SHA-256.
3. Cierra y vuelve a abrir CyberScanner. El informe de ejemplo debe seguir en el historial.
4. Para ejecutar escaneos, instala Nmap por separado y comprueba su ruta y versión en **Diagnóstico de Nmap**. Usa **Nuevo escaneo** con una IP propia o autorizada. Para una prueba local puedes usar `127.0.0.1` y el perfil **Web**. Los puertos abiertos dependen de los servicios que tengas en ejecución. [Descargas oficiales de Nmap](https://nmap.org/download.html)

El historial se guarda en los datos locales del usuario. Puedes seleccionar otra carpeta con `-data-dir`. La importación de XML y la comparación de informes también funcionan con una instalación de CyberScanner sola. En **Historial → Copia del historial** puedes consultar el tamaño del SQLite activo, el espacio disponible y el tamaño de los informes, XML parciales y diagnósticos guardados. Si falta espacio al escribir, CyberScanner indica el volumen implicado y ofrece descargar las evidencias temporales que queden en una ejecución.

En **Perfiles**, usa **Exportar** para descargar un perfil en JSON e **Importar perfil** para editarlo y guardarlo en otra instalación. En **Historial → Comparar informes**, puedes limitar los resultados a una IP y descargar la comparación en PDF o JSON.

`-history-storage` muestra el uso del historial en JSON. Distingue el tamaño de `historial.db`, los archivos auxiliares de SQLite y el espacio disponible en el volumen, en bytes.

Puedes importar XML desde la terminal con `-import-xml "ruta-del-informe.xml"`. Repite la opción para un lote de hasta ocho archivos. `-import-json` muestra sus identificadores cuando se guarda el lote.

`-list-reports` lista los informes guardados. Usa `-compare-base ID -compare-with ID` para comparar dos informes en JSON. Añade `-compare-pdf -report-out "comparacion.pdf"` si quieres guardar el PDF. Para guardar un solo informe, usa `-report-pdf ID -report-out "inventario.pdf"` o `-report-json ID -report-out "inventario.json"`. Añade `-report-page N` al listado para consultar una página.

`-list-runs` muestra una página de ejecuciones en JSON. Puedes combinar filtros como `-run-state cancelado` y `-run-target 127.0.0.1`. `-retention-days 90` consulta una selección de caducidad. En el navegador, el plazo sugerido inicial es de 90 días. Puedes cambiarlo en **Configuración → Caducidad de evidencias**. Usa **Conservar** en la tabla o indica los identificadores de los registros que quieres proteger. Abre **Revisar retirada** para confirmar manualmente la selección. Cada operación se ejecuta en un comando separado. `-help` muestra las opciones disponibles.

## Actualizar desde una versión anterior

Cierra CyberScanner y guarda una copia de `historial.db` antes de arrancar la versión nueva con la misma carpeta de datos. La aplicación actualiza la base al iniciar y conserva los informes. Para volver a ejecutar la versión anterior con ese historial, usa la copia de la base guardada antes de actualizar.

En **Historial → Copia del historial** puedes descargar un respaldo, comprobarlo con **Verificar copia** o elegir **Recuperar copia** para abrirlo desde el navegador en una sesión separada. Para elegir la carpeta nueva desde la terminal, añade `-port 0 -restore "ruta-del-archivo.db" -data-dir "ruta-de-la-carpeta-nueva"` al comando de arranque. Activa **Comprobar las huellas de las evidencias antes de abrir** o añade `-backup-evidence` al comando de recuperación para exigir la verificación de las evidencias guardadas. Pulsa Ctrl+C si quieres cancelar la recuperación mientras se copia o valida el archivo. En arranques posteriores, indica la carpeta recuperada únicamente con `-data-dir`.

Para crear una copia SQLite desde la terminal, ejecuta CyberScanner con `-backup-dir "ruta-de-la-carpeta-nueva"`. Añade `-data-dir` si el historial de origen está en otra carpeta. La copia se guarda con su manifiesto SHA-256. Pasa esa carpeta a `-verify-backup` o `-restore` para que CyberScanner compruebe automáticamente el archivo con su manifiesto. La comprobación valida también que el historial pueda leer las fechas guardadas. Usa también `-backup-dir` si el SQLite de origen tiene un registro WAL con datos o un journal de reversión activo.

Para guardar un solo archivo, usa `-backup-zip "ruta-de-la-copia.zip"`. Esta opción guarda una instantánea completa del historial con su manifiesto en el nuevo ZIP.

Para recuperar la copia y abrirla otro día, usa `-restore "ruta-de-la-copia.zip" -restore-only -data-dir "ruta-de-la-carpeta-nueva"`. Después, usa `-data-dir "ruta-de-la-carpeta-nueva"` para abrirla.

Para verificar una copia SQLite desde la terminal, ejecuta CyberScanner con `-verify-backup "ruta-del-archivo.db"`. La comprobación muestra el SHA-256, el esquema y los recuentos de la copia. Añade `-backup-json` para obtener el resultado en JSON y `-backup-evidence` para comprobar las huellas de las evidencias dentro de la copia. Si tienes la huella original, añádela con `-backup-sha256 HUELLA` al verificar o recuperar, o escríbela en **SHA-256 esperado** en el navegador.

En **Copia del historial**, descarga el ZIP del historial completo o de la selección de caducidad. Puedes verificarlo o recuperarlo sin extraerlo primero, desde el navegador o con `-verify-backup` y `-restore`. La huella que comprueba CyberScanner es la de `historial.db`. Si el ZIP supera 256 MiB, usa la terminal.

Al verificar un ZIP desde la terminal, `-verify-temp-dir RUTA` coloca el SQLite temporal en la carpeta existente que indiques. La comprobación de una copia SQLite sin comprimir lee su archivo directamente.

Usa `-export-evidence ID -evidence-out "archivo-nuevo.zip"` para exportar las evidencias de un informe y `-export-run-evidence ID -evidence-out "ejecucion.zip"` para exportar una ejecución guardada sin informe. Usa `-verify-evidence "archivo.zip"` para comprobar el manifiesto desde terminal.

Después de seleccionar la copia del historial, **Descargar acta de verificación (JSON)** guarda la fecha UTC, el SHA-256 de la base y el resultado de la comprobación. No restaura nada. Revisa las discrepancias y las evidencias sin huella antes de considerar verificada una copia.

## Verificar el ZIP descargado

Compara el SHA-256 del ZIP con la entrada de su nombre en `SHA256SUMS`, que se entrega junto a los paquetes.

- **Windows:** `Get-FileHash -Algorithm SHA256 -LiteralPath 'nombre-del-paquete.zip'`.
- **Linux:** `sha256sum nombre-del-paquete.zip`.

Los avisos de terceros están en `LICENCIAS.md` y `licenses/`.
