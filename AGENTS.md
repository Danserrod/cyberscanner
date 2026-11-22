# CyberScanner

## Estado del proyecto

Actualizado el 23 de noviembre de 2026.

- **Candidato local validado** `v0.1.0-rc.16`. Se generaron los ZIP x86-64 de Windows y Linux con su manifiesto `SHA256SUMS`.
- **Versión pública** [`v0.1.0-rc.2`](https://github.com/Danserrod/cyberscanner/releases/tag/v0.1.0-rc.2), marcada como versión previa en GitHub. `main`, `origin/main` y la etiqueta pública apuntan a `4b84ebf`. El candidato local `rc.16` está consolidado en el commit `46965a0` de `codex/consolidar-rc16`. Los ZIP generados desde ese commit coinciden con los paquetes validados anteriormente.
- La aplicación importa XML de Nmap e incluye dos inventarios ficticios. Admite escaneo TCP manual de una IP revisada, perfiles reutilizables, cancelación, diagnóstico y recuperación de ejecuciones interrumpidas.
- El historial permite buscar y filtrar informes y ejecuciones, eliminar registros y sus evidencias locales, comparar inventarios y seguir un equipo por IP o nombre exacto. El seguimiento muestra las direcciones observadas para un nombre y pagina por fecha de observación. La comparación detecta certificados TLS distintos cuando hay dos huellas SHA-256 para el mismo puerto abierto.
- Los informes admiten descarga en HTML, XML original, PDF y ZIP de evidencias con JSON y SHA-256. La comparación también se exporta a PDF. Los escaneos incompletos admiten un ZIP con el estado, el XML parcial y el diagnóstico disponible. En los completados, el diagnóstico se incluye en el ZIP cuando el usuario lo elige.
- La copia del historial descarga una instantánea SQLite. La recuperación desde el navegador abre una sesión de bucle local con un historial separado en `recuperaciones`. `-restore` abre la copia en un directorio nuevo indicado mediante `-data-dir`.

## Decisiones técnicas

- **Aplicación local.** Go 1.26 o posterior, servidor HTTP en `127.0.0.1`, plantillas HTML, CSS y JavaScript integrados en el binario. El arranque imprime el enlace de sesión. Conserva las comprobaciones de sesión, origen y CSRF, especialmente al añadir rutas que modifican el historial.
- **Persistencia.** SQLite mediante `modernc.org/sqlite` con esquema 10. Los informes y sus evidencias se guardan en `historial.db`. Las migraciones se aplican dentro de una transacción. Al iniciar un escaneo, se guardan los argumentos revisados de Nmap, la plataforma y el momento de la declaración de permiso. La finalización de un escaneo y su informe se registran juntos. La copia se genera con `VACUUM INTO`. La recuperación comprueba el esquema y la integridad SQLite antes de instalar la copia en el directorio nuevo.
- **Alcance de escaneo.** Una IPv4 o IPv6 y hasta 32 puertos TCP, con revisión y confirmación manual. Nmap se invoca mediante argumentos estructurados, con una ejecución activa por carpeta de datos, un límite de 60 segundos en CyberScanner y diagnóstico limitado a 2 KiB. La lectura opcional de saludos TCP reconoce SSH y SMTP a partir del primer renglón que envía el servicio. Solo consulta puertos TCP abiertos dentro del alcance confirmado y forma parte del mismo límite de duración. La lectura opcional de certificados TLS invoca únicamente el script de inventario `ssl-cert` de Nmap, con la copia revisada identificada por SHA-256 y un límite de 6 segundos por intento dentro del límite global. El ciclo de vida del proceso y el bloqueo de ejecuciones tienen implementaciones para Windows y Linux.
- **Exportación.** El XML original se conserva byte a byte. El ZIP comprueba las huellas guardadas, genera un manifiesto para sus archivos y añade enlaces relativos a la copia HTML. Los PDF se generan en Go mediante `fpdf` con fuentes Go incrustadas.
- **Distribución.** El código propio está bajo MIT. `scripts/package.ps1` compila para Windows y Linux x86-64 con `CGO_ENABLED=0` y empaqueta los avisos de terceros. Nmap y Npcap se instalan por separado. Consulta [las licencias](docs/LICENCIAS.md) al cambiar dependencias o el contenido de los paquetes.

## Desarrollo y validación

- Ejecuta las pruebas de plataforma únicamente en **Windows y Kali GNU/Linux Rolling**. Usa el Windows principal del equipo para la validación habitual. Cuando ambas pasen, continúa con el siguiente trabajo acordado y reúne los avances hasta el siguiente hito relevante.
- Desde la raíz, usa `go test ./...`, `go vet ./...` y `go mod verify` según el cambio. En la VM de Kali se puede ejecutar la batería compilada para Linux desde Windows. Una compilación cruzada confirma que el código compila, y el resultado en Kali se registra al ejecutar la batería dentro de la VM.
- Para las pruebas del ejecutable, usa `-port 0`, una carpeta temporal con `-data-dir` y los archivos de `examples/`. Para verificar Nmap de extremo a extremo, usa un servicio temporal en `127.0.0.1` dentro de la plataforma de prueba.
- En `rc.16` pasaron las 30 pruebas automatizadas en Windows y Kali. En ambos se restauró con el ejecutable empaquetado una copia creada con `rc.12`. En Kali Rolling x86-64, Nmap 7.991 detectó un servicio local y el diagnóstico persistió tras reiniciar. El 15 de noviembre pasaron tres pruebas de cierre forzado en Kali Rolling x86-64 con el kernel `7.2.15+kali-amd64`. El proceso hijo simulado terminó, el reinicio recuperó la ejecución como interrumpida y se pudo iniciar y cancelar otra ejecución.
- El 19 de noviembre se validó el ZIP de `rc.16` en el equipo principal con Windows 11 Pro 26H2 x64 (compilación `26300.9974`) y Nmap 7.991. Pasaron la importación, el escaneo de bucle local, los dos PDF, la comprobación de huellas del ZIP de evidencias, la persistencia y la restauración desde `rc.12`. Consulta [la matriz](README.md#pruebas-y-compatibilidad) y [la guía para contribuir](CONTRIBUTING.md).
- En desarrollo, el 19 de noviembre pasaron 35 pruebas en Windows 11 26H2 y Kali Rolling. Con Nmap 7.991 y un servicio TLS en bucle local se verificaron la selección manual y por perfil, la ausencia de scripts por defecto, la huella del certificado y la conservación del XML en el ZIP. La comprobación de disponibilidad de NSE amplió la batería a 36 pruebas por plataforma. Se validaron el diagnóstico con Nmap 7.991, la invalidación de una revisión y el escaneo TLS local desde un perfil.
- El 20 de noviembre pasaron 36 pruebas por plataforma con la instantánea de ejecución. En Windows 11 26H2 y Kali Rolling, Nmap 7.991 detectó un servicio TLS local y se verificó que el registro de argumentos se conserva tras reiniciar y restaurar una copia SQLite.
- El 22 de noviembre pasaron 37 pruebas en Windows 11 26H2 y Kali Rolling. Se verificaron la comparación TLS, el seguimiento por IP y el PDF con dos XML sintéticos. El PDF se revisó visualmente en Windows.
- El 23 de noviembre pasaron 38 pruebas en Windows 11 26H2 y Kali Rolling. Se verificaron la carga de copias válidas e inválidas, las sesiones separadas, la reapertura tras reiniciar y la recuperación por terminal.
- El 23 de noviembre, 39 pruebas por plataforma cubrieron la vista previa de perfiles. En Windows 11 26H2 y Kali Rolling, los argumentos calculados con Nmap y `ssl-cert` disponibles coincidieron con la revisión del perfil guardado.
- Para generar los paquetes, sigue [la guía de publicación](docs/PUBLICACION.md). Registra la versión probada, el sistema, la versión de Nmap y el resultado. Usa [el README](README.md) para el uso de la aplicación y [el changelog](CHANGELOG.md) para los cambios por candidato.

## Tareas pendientes

1. Publicar la versión previa consolidada con sus dos ZIP y `SHA256SUMS` en GitHub cuando se solicite esa publicación.
2. Cerrar la matriz de compatibilidad para la primera estable. La prueba de Windows 11 25H2 x64, referencia del PRD, cubre las pruebas automatizadas y el uso del ZIP sin Nmap. Completar la validación en esa versión antes de anunciar su compatibilidad.
3. Habilitar los reportes privados en GitHub antes de la primera estable y verificar que el formulario esté disponible. El canal es independiente de la [política de seguridad](SECURITY.md).
