# Preparar una publicación de CyberScanner

## Construir el candidato

Desde la carpeta del proyecto, con PowerShell 7 y Go instalados, ejecuta:

```powershell
go mod verify
go test ./...
go vet ./...
pwsh -File ./scripts/package.ps1 -Version v0.1.0-rc.2
```

El script genera dos ZIP x86-64 y `SHA256SUMS` en `dist/paquetes`. Puedes pasar `-GoCommand` con la ruta de un compilador concreto y `-OutputDirectory` con otra carpeta. Se registra la versión de Go y la lista de módulos por plataforma dentro de cada paquete.

## Validar antes de publicar

1. Extraer cada ZIP y verificar su SHA-256 frente al manifiesto. Comprobar `-version` y el recorrido de instalación desde la carpeta extraída.
2. Registrar la versión de Windows, la edición y versión de Mint y la rama y versión de Kali. Verificar en cada plataforma la importación, el diagnóstico, un escaneo autorizado de prueba, el historial tras reiniciar y el ZIP de evidencias.
3. Verificar que los paquetes incluyan `LICENSE` con la atribución del proyecto y los avisos de terceros. [Revisión de licencias](LICENCIAS.md)
4. Al publicar en GitHub, adjuntar los ZIP y `SHA256SUMS` a la versión correspondiente, incluir el resumen de cambios y declarar las plataformas que completaron las pruebas.
