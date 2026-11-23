# Preparar una publicación de CyberScanner

## Construir el candidato

Desde la carpeta del proyecto, con PowerShell 7 y Go instalados, ejecuta:

```powershell
go mod verify
go test ./...
go vet ./...
pwsh -File ./scripts/package.ps1 -Version v0.1.0-rc.30
```

El script genera dos ZIP x86-64 y `SHA256SUMS` en `dist/paquetes`. Puedes pasar `-GoCommand` con la ruta de un compilador concreto y `-OutputDirectory` con otra carpeta. Se registra la versión de Go y la lista de módulos por plataforma dentro de cada paquete.

## Repetir la batería en Windows

```powershell
pwsh -File ./scripts/test-windows.ps1 -Runs 6 -OutputDirectory ./qa/windows
```

Cada tanda usa una semilla independiente. La carpeta de resultados contiene la salida completa de Go por tanda y un `resultado.json` con las semillas, los recuentos y el nombre de las pruebas que fallaron. Usa `-GoCommand` si el compilador está en una ruta distinta.

## Validar antes de publicar

1. Extraer cada ZIP y verificar su SHA-256 frente al manifiesto. Comprobar `-version` y el recorrido de instalación desde la carpeta extraída.
2. Validar en Windows y Kali. Registrar la versión del sistema, la rama de Kali y la versión de Nmap. Verificar en ambas plataformas la importación, el diagnóstico, la vista previa de un perfil, un escaneo autorizado de prueba, el historial tras reiniciar, el ZIP de evidencias y su verificación en el navegador, las descargas en PDF y la recuperación de una copia anterior desde el navegador y la terminal.
3. Verificar que los paquetes incluyan `LICENSE` con la atribución del proyecto y los avisos de terceros. [Revisión de licencias](LICENCIAS.md)
4. Antes de publicar la primera estable, comprobar que GitHub tiene habilitados los reportes privados y que está disponible el formulario de reporte. [Política de seguridad](../SECURITY.md)
5. Al publicar en GitHub, adjuntar los ZIP y `SHA256SUMS` a la versión correspondiente, incluir el resumen de cambios y declarar las plataformas que completaron las pruebas.
