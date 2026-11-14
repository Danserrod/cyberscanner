# Revisión de licencias de CyberScanner

Revisión de los paquetes para Windows y Linux x86-64. Cada paquete contiene el ejecutable de CyberScanner, documentación, la licencia del proyecto, avisos de terceros y dos inventarios XML ficticios. Nmap y Npcap se instalan por separado.

## Nmap y Npcap

- **Nmap.** CyberScanner ejecuta la copia instalada por el usuario como proceso externo y puede leer XML aportado por el usuario. La NPSL anotada incluye entre sus ejemplos las interfaces gráficas y los importadores que, según las circunstancias, pueden operar sin ejercer los derechos de redistribución de la NPSL. Este paquete sigue ese modelo de instalación independiente. Revisa el alcance si la distribución futura incorpora un instalador de Nmap, su código o sus archivos de datos. [NPSL anotada, sección 3](https://nmap.org/npsl/npsl-annotated.html#section3)
- **Npcap.** La edición gratuita tiene condiciones propias de redistribución. La NPSL también trata expresamente los paquetes oficiales de Nmap para Windows que incluyen Npcap. Para este candidato, cada usuario obtiene las dependencias a través de su instalación de Nmap. [Condiciones de Npcap](https://npcap.com/oem/redist) · [NPSL anotada, sección 10](https://nmap.org/npsl/npsl-annotated.html#section10)

## Componentes incluidos en el ejecutable

| Componentes comprobados | Licencia o condición |
|---|---|
| Go, `golang.org/x/sys`, `modernc.org/sqlite`, `modernc.org/libc`, `modernc.org/mathutil`, `modernc.org/memory`, `github.com/remyoudompheng/bigfft` y `github.com/google/uuid` | BSD de tres cláusulas, con los avisos adicionales de cada componente. |
| `github.com/dustin/go-humanize`, `github.com/mattn/go-isatty`, `github.com/ncruces/go-strftime` y musl a través de `modernc.org/libc` | MIT, con atribuciones en sus textos originales. |
| Núcleo SQLite incorporado por `modernc.org/sqlite` | Dedicación al dominio público. La traducción y el controlador de `modernc.org/sqlite` conservan sus avisos. |
| `codeberg.org/go-pdf/fpdf` | MIT. |
| Fuentes Go Regular y Go Bold de `golang.org/x/image` | BSD de tres cláusulas. El paquete incluye el aviso de Bigelow & Holmes. |

`COMPONENTES.txt` enumera los módulos que la compilación de ese sistema utiliza. La carpeta `licenses/` conserva los textos de Go y de los módulos, incluidos los avisos heredados de `modernc.org/sqlite` y `modernc.org/libc`. Los avisos originales pueden mencionar dependencias de prueba y componentes que no se enlazan en CyberScanner. [Avisos de modernc.org/sqlite](https://gitlab.com/cznic/sqlite/-/blob/v1.60.1/LICENSE-3RD-PARTY.md) · [Declaración de SQLite](https://sqlite.org/copyright.html)

## Decisión del proyecto

El código propio de CyberScanner se distribuye bajo **licencia MIT**. Daniel Serrano Rodríguez figura como titular en `LICENSE`. Cada dependencia conserva sus avisos y sus condiciones de licencia.
