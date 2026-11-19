# Política de seguridad

## Enviar un informe privado

En la página de avisos de seguridad de CyberScanner, selecciona **Report a vulnerability** cuando el botón esté disponible. GitHub abrirá un formulario privado para comunicarte con el mantenedor. [Avisos de seguridad de CyberScanner](https://github.com/Danserrod/cyberscanner/security/advisories)

Si el formulario no está disponible, abre una incidencia que solo pida un contacto privado. Reserva para ese contacto la descripción del fallo y cualquier archivo adjunto.

## Datos que ayudan a revisar el informe

- La versión de CyberScanner que muestra `-version` o el commit si compilaste el proyecto.
- El sistema operativo y su versión. Incluye la versión de Nmap si el problema afecta al escaneo.
- Qué ocurrió, qué esperabas y qué datos o funciones podrían verse afectados.
- Los pasos mínimos para observar el fallo. Cuando puedas, usa un XML ficticio o un servicio de prueba propio en `127.0.0.1`.

Retira las credenciales, los enlaces de sesión y los datos de inventarios reales antes de adjuntar ejemplos. Coordina con el mantenedor cualquier divulgación pública.
