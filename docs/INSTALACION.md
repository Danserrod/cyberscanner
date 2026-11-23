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

`-port 0` elige un puerto local libre. Abre el enlace completo que imprime la terminal en un navegador del mismo sistema donde ejecutas CyberScanner. Cierra la aplicación con `Ctrl+C`. Puedes consultar la versión con `-version`.

## Probar el paquete

1. Pulsa **Cargar ejemplo** para comprobar el informe ficticio de dos equipos y tres puertos abiertos.
2. Abre **Historial → Evidencias** y descarga un ZIP. Extrae el paquete completo y abre `informe.html`. La sección **Archivos de evidencias** enlaza al XML, al inventario JSON y al manifiesto SHA-256.
3. Cierra y vuelve a abrir CyberScanner. El informe de ejemplo debe seguir en el historial.
4. Para ejecutar escaneos, instala Nmap por separado y comprueba su ruta y versión en **Diagnóstico de Nmap**. Usa **Nuevo escaneo** con una IP propia o autorizada. Para una prueba local puedes usar `127.0.0.1` y el perfil **Web**. Los puertos abiertos dependen de los servicios que tengas en ejecución. [Descargas oficiales de Nmap](https://nmap.org/download.html)

El historial se guarda en los datos locales del usuario. Puedes seleccionar otra carpeta con `-data-dir`. La importación de XML y la comparación de informes también funcionan con una instalación de CyberScanner sola. En **Historial → Copia del historial** puedes consultar el tamaño del SQLite activo, el espacio disponible y el tamaño de los informes, XML parciales y diagnósticos guardados. Si falta espacio al escribir, CyberScanner indica el volumen implicado y ofrece descargar las evidencias temporales que queden en una ejecución.

En **Perfiles**, usa **Exportar** para descargar un perfil en JSON e **Importar perfil** para editarlo y guardarlo en otra instalación. En **Historial → Comparar informes**, puedes limitar los resultados a una IP y descargar la comparación en PDF o JSON.

## Actualizar desde una versión anterior

Cierra CyberScanner y guarda una copia de `historial.db` antes de arrancar la versión nueva con la misma carpeta de datos. La aplicación actualiza la base al iniciar y conserva los informes. Para volver a ejecutar la versión anterior con ese historial, usa la copia de la base guardada antes de actualizar.

En **Historial → Copia del historial** puedes descargar un respaldo o elegir **Recuperar copia** para abrirlo desde el navegador en una sesión separada. Para elegir la carpeta nueva desde la terminal, añade `-port 0 -restore "ruta-del-archivo.db" -data-dir "ruta-de-la-carpeta-nueva"` al comando de arranque. Pulsa Ctrl+C si quieres cancelar la recuperación mientras se copia o valida el archivo. En arranques posteriores, indica la carpeta recuperada únicamente con `-data-dir`.

## Verificar el ZIP descargado

Compara el SHA-256 del ZIP con la entrada de su nombre en `SHA256SUMS`, que se entrega junto a los paquetes.

- **Windows:** `Get-FileHash -Algorithm SHA256 -LiteralPath 'nombre-del-paquete.zip'`.
- **Linux:** `sha256sum nombre-del-paquete.zip`.

Los avisos de terceros están en `LICENCIAS.md` y `licenses/`.
