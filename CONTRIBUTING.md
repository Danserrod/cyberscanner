# Contribuir a CyberScanner

## Preparar el entorno

Instala Go 1.26 o posterior y ejecuta este comando desde la raíz del repositorio. La importación de XML funciona con SQLite integrado. Para probar escaneos, instala Nmap por separado. [Guía de instalación](docs/INSTALACION.md)

```sh
go run . -port 0 -data-dir "ruta/a/datos-de-prueba"
```

Abre el enlace de sesión que imprime la terminal. Usa una carpeta de datos temporal para que la prueba empiece con un historial vacío.

## Verificar un cambio

```sh
go test ./...
go vet ./...
go mod verify
```

Aplica `gofmt` a los archivos Go que modifiques. Usa los XML ficticios de `examples/` para probar la importación y la comparación. Para comprobar Nmap de extremo a extremo, levanta un servicio temporal en `127.0.0.1` y revisa el objetivo y el puerto antes de iniciar el escaneo.

Las pruebas de plataforma del proyecto se hacen en Windows y Kali GNU/Linux Rolling. Registra la versión del sistema, la arquitectura y la versión de Nmap cuando sean relevantes. Si el cambio afecta al empaquetado, sigue la guía de publicación. [Guía de publicación](docs/PUBLICACION.md)

## Enviar un cambio

Abre una pull request centrada en un problema. Describe qué comportamiento cambia, cómo lo verificaste y qué comprobaciones quedaron pendientes. Añade una captura si ayuda a revisar un cambio visual y actualiza la documentación si cambia el uso.

## Informar de un problema

Para errores de uso y propuestas, abre una incidencia con la versión de CyberScanner, el sistema, los pasos y lo que esperabas que ocurriera. Usa datos ficticios en los ejemplos y retira los datos personales, las direcciones privadas y los enlaces de sesión de los adjuntos. [Incidencias de CyberScanner](https://github.com/Danserrod/cyberscanner/issues)

Para comunicar un posible fallo de seguridad, sigue el procedimiento de reporte privado. [Política de seguridad](SECURITY.md)
