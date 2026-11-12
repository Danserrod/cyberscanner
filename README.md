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

## Arrancar en Linux Mint o Kali

En x86-64 puedes probar el binario compilado desde Windows. Desde la carpeta del proyecto, dale permiso de ejecución y arráncalo:

```sh
chmod +x dist/cyberscanner-linux-amd64
./dist/cyberscanner-linux-amd64
```

Con Go 1.26 o posterior también puedes ejecutar `go run .`. Para generar un ejecutable local, usa `go build -o cyberscanner .` y luego `./cyberscanner`.

## Guardar y reutilizar perfiles

En **Perfiles**, puedes crear, editar, duplicar y eliminar listas de puertos TCP. La primera vez aparecen **Web** (80, 443) y **Acceso remoto** (22, 3389), que también se pueden editar. Cada perfil guarda su nombre y sus puertos.

Selecciona el perfil en **Nuevo escaneo** e indica la IP para esa ejecución. La revisión muestra el nombre y los puertos que se aplicarán. El informe conserva esos datos aunque el perfil se edite o se elimine después.

Al abrir la versión actualizada se añade la tabla de perfiles a la base SQLite existente. Usa los ejecutables actualizados para abrir el historial una vez migrado.

## Iniciar un escaneo TCP

1. Abre **Diagnóstico de Nmap** para comprobar el ejecutable, la versión y la plataforma detectados. CyberScanner busca primero en `PATH`. En Windows, también comprueba la carpeta de instalación habitual en Archivos de programa.
2. Abre el enlace de sesión que imprime CyberScanner y selecciona **Nuevo escaneo**.
3. Introduce una IP propia o autorizada. Elige un perfil guardado o selecciona **Personalizado** para introducir los números de puerto separados por comas. Para una primera prueba en tu propio equipo puedes usar `127.0.0.1`. Los puertos abiertos dependen de los servicios que tengas en ejecución.
4. Pulsa **Revisar escaneo**, confirma el permiso para la IP mostrada y pulsa **Iniciar escaneo**.
5. Desde la pantalla de estado puedes cancelar la ejecución o abrir el informe cuando termine. Los informes completados quedan en el mismo historial que las importaciones.

El formulario admite una IP IPv4 o IPv6 individual y hasta 32 puertos TCP. Se permite un escaneo activo por carpeta de datos y CyberScanner aplica un límite de 60 segundos. Se usa TCP Connect y los nombres de servicio pueden estar estimados por puerto. [Documentación de TCP Connect](https://nmap.org/book/scan-methods-connect-scan.html)

## Consultar ejecuciones y recuperar estados

Desde **Historial → Ejecuciones** puedes volver al estado de un escaneo tras reiniciar CyberScanner. Se guardan la IP, los puertos revisados, el perfil, la fecha y el resultado. Los completados enlazan con su informe. En cancelaciones, errores y tiempos agotados puedes descargar el XML parcial si Nmap llegó a producir salida y CyberScanner pudo guardarla.

Al iniciar, CyberScanner marca como **interrumpidas** las ejecuciones que quedaron activas de una instancia que ya no está en ejecución. Los escaneos siempre empiezan con una revisión y confirmación manual. La migración añade el registro de ejecuciones al historial existente. Los informes anteriores siguen disponibles desde **Historial**.

En Windows, CyberScanner usa un objeto de trabajo para que Windows termine sus procesos de Nmap al cerrar la aplicación. En Linux, CyberScanner configura una señal para terminar el proceso directo si muere su lanzador. Los ejecutables Linux instalados con capacidades especiales pueden perder esa señal al arrancar. Nmap conserva un límite adicional por objetivo de 75 segundos. [Objetos de trabajo de Windows](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) · [Señal de terminación en Linux](https://www.man7.org/linux/man-pages/man2/PR_SET_PDEATHSIG.2const.html) · [Límite por objetivo de Nmap](https://nmap.org/book/man-performance.html)

Para comprobar la instalación en Mint o Kali, abre **Diagnóstico de Nmap** y verifica que aparezcan la ruta y la versión. Después ejecuta un escaneo de prueba contra `127.0.0.1` y abre su resultado en **Historial → Ejecuciones**.

## Probar la importación y el historial

1. Abre en el navegador el enlace de sesión que imprime la terminal. El servidor escucha únicamente en `127.0.0.1`.
2. Pulsa **Cargar ejemplo** o selecciona `examples/nmap-ejemplo.xml` en **Importar resultado**. El límite por archivo es de 4 MiB.
3. Comprueba que el informe muestra `web.example.test`, `archivos.example.test` y tres puertos abiertos. Se distingue un servicio identificado por sondeo de uno estimado por el número de puerto.
4. Regresa al historial para descargar el informe HTML y el XML original. El HTML descargado se puede abrir sin conexión.
5. Cierra con `Ctrl+C`, vuelve a arrancar con la misma carpeta de datos y abre el nuevo enlace de sesión. El informe debe aparecer en el historial.

Si el puerto está ocupado, usa `go run . -port 0` para elegir uno libre. El historial se guarda por defecto en `%LOCALAPPDATA%\CyberScanner\historial.db` en Windows y en `$XDG_DATA_HOME/cyberscanner/historial.db` o `~/.local/share/cyberscanner/historial.db` en Linux. Puedes usar `-data-dir` para probar con una carpeta separada. El XML original y el HTML se guardan en una sola operación de SQLite, junto con el resumen y el SHA-256 del XML. El enlace de sesión da acceso a ese historial mientras se ejecuta la aplicación.

## Buscar y gestionar el historial

En **Historial**, busca por nombre o ID, elige un intervalo de fechas de registro (UTC) o filtra por presencia de puertos abiertos. Puedes combinar los filtros. Las fechas inicial y final se incluyen en el intervalo.

El resumen muestra el número de informes guardados, cuánto ocupan sus HTML y XML y el tamaño del archivo SQLite. Cada fila indica el tamaño de sus archivos. Para borrar un informe, pulsa **Eliminar**, comprueba el nombre y la fecha y confirma **Eliminar informe**. Se borran el registro y sus archivos almacenados en CyberScanner. Gestiona las copias que hayas descargado desde la carpeta donde las guardaste. SQLite puede reutilizar espacio interno de la base, por lo que el tamaño del archivo SQLite puede conservarse tras borrar un informe.

## Comparar dos informes

En **Historial**, abre **Comparar informes**, elige un informe base y otro para comparar y pulsa **Comparar**. La vista muestra diferencias en puertos abiertos, cambios en los datos de servicio y direcciones presentes en un solo informe. Se puede usar con informes de escaneos e importaciones anteriores.

Para probarlo con datos ficticios, pulsa **Cargar ejemplo** e importa `examples/nmap-ejemplo-comparacion.xml`. Compara `nmap-ejemplo.xml` como base con el segundo archivo. En el segundo informe figura abierto el puerto 8080/TCP, el 445/TCP figura cerrado y OpenSSH cambia de 9.6 a 9.7. El 443/TCP coincide.

La comparación usa la primera dirección IPv4 o IPv6 de cada equipo y los puertos TCP, UDP o SCTP que el XML enumera individualmente. Un puerto ausente puede haberse omitido del alcance o estar agrupado por Nmap. Si el XML indica un estado individual, la comparación lo muestra.

## Descargar y verificar evidencias

En **Historial**, pulsa **Evidencias** en la fila del informe. CyberScanner compara el SHA-256 del XML con la huella registrada al guardar el informe. Si coincide, **Descargar ZIP** entrega `informe.html`, `nmap/resultado.xml`, `evidencias.json` y `hashes.sha256`. El JSON incluye la versión del formato, las fechas disponibles y las observaciones de equipos, puertos y servicios. Las huellas del paquete se calculan sobre los archivos exportados.

Para comprobar la copia extraída en Mint o Kali, abre una terminal en la carpeta extraída y ejecuta:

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

| Plataforma | Estado de validación |
|---|---|
| Windows 11 26H2 x64 | Pasaron las pruebas automatizadas y `go vet`. El diagnóstico mostró la ruta y versión de Nmap, y se comprobó un escaneo real de bucle local. Al forzar el cierre con un proceso simulado, Windows terminó el proceso de prueba y la ejecución se recuperó como interrumpida. |
| Windows 11 25H2 x64 | Pendiente de ejecutar el mismo recorrido en la versión de referencia del PRD. |
| Linux Mint y Kali | El ejecutable y las pruebas compilaron para Linux x86-64. Queda ejecutar en ambas distribuciones el diagnóstico, un escaneo local y la prueba de cierre forzado. |

Registra la versión y edición de Mint y la rama de Kali, junto con la arquitectura y la versión de Nmap. La importación de XML y el ejemplo integrado funcionan aunque Nmap no esté instalado.

## Paquetes de publicación

El candidato `v0.1.0-rc.2` se empaqueta con instrucciones, ejemplos, licencia y avisos de terceros. El procedimiento de compilación y verificación está en la [guía de publicación](docs/PUBLICACION.md).

## Licencia

El código de CyberScanner está bajo licencia MIT. La revisión de dependencias detalla los avisos de terceros y la instalación independiente de Nmap. [Licencia MIT](LICENSE) · [Revisión de licencias](docs/LICENCIAS.md)
