"""Comprueba los archivos de un candidato y recorre su binario nativo con inventarios ficticios."""

import argparse
import csv
import ctypes
from ctypes import wintypes
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import datetime
import hashlib
from html import unescape
from html.parser import HTMLParser
from http.cookiejar import CookieJar
import io
import json
import os
from pathlib import Path
import platform
import queue
import re
import shutil
import socket
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from uuid import uuid4
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import build_opener, HTTPCookieProcessor, ProxyHandler, Request
import zipfile


BINARIES = {"windows": "cyberscanner.exe", "linux": "cyberscanner-linux-amd64"}
EXAMPLES = ("nmap-ejemplo.xml", "nmap-ejemplo-comparacion.xml")
NOTICE_BASENAME = re.compile(r"(LICENSE|COPYING|COPYRIGHT|NOTICE|PATENTS)([.-].*)?", re.IGNORECASE)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def package_name(version, target):
    return f"CyberScanner-{version}-{target}-amd64.zip"


def check_binary_target(archive, target, binary, package):
    with archive.open(binary) as executable:
        header = executable.read(64)
        require(len(header) == 64, f"Cabecera incompleta en {package}")
        if target == "windows":
            offset = int.from_bytes(header[60:64], "little")
            require(header[:2] == b"MZ" and 64 <= offset <= (1 << 20),
                    f"El ejecutable de {package} no tiene una cabecera PE válida.")
            executable.seek(offset)
            require(executable.read(6) == b"PE\x00\x00\x64\x86",
                    f"El ejecutable de {package} no es Windows x86-64.")
        else:
            require(header[:6] == b"\x7fELF\x02\x01" and header[18:20] == b"\x3e\x00",
                    f"El ejecutable de {package} no es Linux x86-64.")


def check_module_notices(archive, version, target, package):
    metadata = archive.read("COMPONENTES.txt").decode("utf-8").splitlines()
    require(len(metadata) >= 8 and metadata[:2] == [f"CyberScanner {version}", f"Objetivo {target}/amd64"]
            and metadata[2].startswith("Compilador go") and metadata[3] == "CGO_ENABLED=0"
            and metadata[4:6] == ["", "Módulos usados por la compilación"], f"Metadatos incorrectos en {package}")
    try:
        end = metadata.index("", 6)
    except ValueError:
        raise ValueError(f"Falta el cierre de la lista de módulos en {package}.") from None
    modules = metadata[6:end]
    require(bool(modules) and len(set(modules)) == len(modules) and
            all(re.fullmatch(r"[^@\\\s]+@v[0-9][^@\\\s]*", module) for module in modules),
            f"La lista de módulos de {package} está vacía o contiene entradas no válidas.")
    names = archive.namelist()
    for module in modules:
        prefix = f"licenses/{module}/"
        require(any(name.startswith(prefix) and NOTICE_BASENAME.fullmatch(name.rsplit("/", 1)[-1])
                    and archive.getinfo(name).file_size > 0 for name in names),
                f"Falta un aviso para {module} en {package}")
        if module.startswith("golang.org/x/image@"):
            require(prefix + "font/gofont/ttfs/README" in names,
                    f"Falta el aviso de las fuentes Go en {package}")


def check_and_extract(packages, version, platform, work, source=None):
    executable, _ = inspect_packages(packages, version, platform, work, source)
    return executable


def inspect_packages(packages, version, native_target, work, source=None):
    require(re.fullmatch(r"v\d+\.\d+\.\d+(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?", version),
            f"Versión no válida {version}")
    manifest = {}
    for line in (packages / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, separator, name = line.partition("  ")
        require(separator and re.fullmatch(r"[0-9a-f]{64}", digest) and name not in manifest,
                "SHA256SUMS contiene una entrada no válida o repetida.")
        manifest[name] = digest
    expected = {package_name(version, target) for target in BINARIES}
    require(set(manifest) == expected, "SHA256SUMS debe mencionar los dos ZIP del candidato indicado.")

    work.mkdir()
    for target, binary in BINARIES.items():
        name = package_name(version, target)
        archive_path = packages / name
        with archive_path.open("rb") as stream:
            require(hashlib.file_digest(stream, "sha256").hexdigest() == manifest[name], f"SHA-256 distinto en {name}")
            stream.seek(0)
            with zipfile.ZipFile(stream) as archive:
                members = archive.namelist()
                required = {binary, "README.md", "LICENSE", "CHANGELOG.md", "LICENCIAS.md",
                            "licenses/Go/LICENSE", "licenses/Go/PATENTS", "COMPONENTES.txt", *(f"examples/{f}" for f in EXAMPLES)}
                require(required <= set(members) and len(members) == len(set(members)),
                        f"Contenido incompleto o repetido en {name}")
                require(archive.testzip() is None, f"Error de CRC en {name}")
                check_binary_target(archive, target, binary, name)
                check_module_notices(archive, version, target, name)
                if source is not None:
                    check_source_assets(archive, source, name)
                if target == native_target:
                    output = work / binary
                    output.write_bytes(archive.read(binary))
                    output.chmod(0o700)
                    for fixture in EXAMPLES:
                        (work / fixture).write_bytes(archive.read(f"examples/{fixture}"))
            stream.seek(0)
            require(hashlib.file_digest(stream, "sha256").hexdigest() == manifest[name], f"{name} cambió durante la comprobación.")
    return work / BINARIES[native_target], manifest


def check_source_assets(archive, source, package):
    files = {"CHANGELOG.md": "CHANGELOG.md", "LICENSE": "LICENSE",
             "LICENCIAS.md": "docs/LICENCIAS.md", "README.md": "docs/INSTALACION.md"}
    examples = {f"examples/{path.name}" for path in (source / "examples").glob("*.xml") if path.is_file()}
    require(examples == {name for name in archive.namelist() if name.startswith("examples/")},
            f"Los ejemplos de {package} difieren de la fuente.")
    files.update({name: name for name in examples})
    for member, path in files.items():
        require(archive.read(member) == (source / path).read_bytes(),
                f"{member} en {package} difiere de {path} en la fuente.")


def command(binary, *args, status=0, cwd=None):
    result = subprocess.run([binary, *args], capture_output=True, timeout=20, cwd=cwd)
    require(result.returncode == status,
            f"{args[0]} terminó con código {result.returncode}. {result.stderr.decode('utf-8', 'replace').strip()}")
    return result.stdout


@contextmanager
def web_session(binary, directory, *args, environment=None, startup_timeout=12, on_process=None, cwd=None):
    options = {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}
    with subprocess.Popen(
        [binary, "-port", "0", "-data-dir", str(directory), *args],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", env=environment, cwd=cwd, **options,
    ) as process:
        lines = queue.Queue()

        def read_launch_url():
            for line in process.stdout:
                if line.startswith("http://127.0.0.1:"):
                    lines.put(line.strip())
                    return
            lines.put("")

        threading.Thread(target=read_launch_url, daemon=True).start()
        try:
            if on_process is not None:
                on_process(process)
            address = urlsplit(lines.get(timeout=startup_timeout))
            require(address.scheme == "http" and address.hostname == "127.0.0.1" and
                    address.path.startswith("/inicio/"), "El programa no imprimió un enlace de sesión local.")
            origin = f"http://{address.netloc}"
            opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
            anonymous = build_opener(ProxyHandler({}))
            try:
                with opener.open(address.geturl(), timeout=12) as response:
                    require(response.status == 200, "No se pudo iniciar la sesión.")
            except HTTPError as error:
                error.close()
                raise ValueError(f"No se pudo iniciar la sesión. HTTP {error.code}") from None
            except TimeoutError:
                raise ValueError("El inicio de sesión local agotó el plazo HTTP.") from None

            def fetch(path, form=None, status=200, *, backup_zip=None, xml_files=(), headers=None, authenticated=True):
                body = urlencode(form).encode() if form is not None else None
                headers = dict(headers or {})
                if backup_zip is not None or xml_files:
                    boundary = uuid4().hex
                    parts = [
                        f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
                        for name, value in form.items()
                    ]
                    files = (("xml", filename, "application/xml", contents) for filename, contents in xml_files)
                    if backup_zip is not None:
                        files = (("copia", "copia.zip", "application/zip", backup_zip),)
                    for field, filename, content_type, contents in files:
                        disposition = f'Content-Disposition: form-data; name="{field}"; filename="{filename}"'
                        parts.extend((f"--{boundary}\r\n{disposition}\r\nContent-Type: {content_type}\r\n\r\n".encode(),
                                      contents, b"\r\n"))
                    parts.append(f"--{boundary}--\r\n".encode())
                    body = b"".join(parts)
                    headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
                try:
                    try:
                        client = opener if authenticated else anonymous
                        response = client.open(Request(origin + path, data=body, headers=headers), timeout=15)
                    except HTTPError as error:
                        response = error
                    with response:
                        expected = status if isinstance(status, tuple) else (status,)
                        require(response.code in expected, f"{path} devolvió HTTP {response.code}, se esperaba {status}.")
                        return response.read()
                except TimeoutError:
                    raise ValueError(f"{path} agotó el plazo HTTP.") from None

            yield fetch
        finally:
            process.terminate()
            try:
                process.communicate(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()


def read_csrf(page):
    token = re.search(rb'name="csrf" value="([^"]+)"', page)
    require(token, "Falta el campo CSRF en el formulario.")
    return token.group(1).decode("ascii")


def exercise_clean_restart(candidate, root):
    """Prueba el arranque desde el paquete y la persistencia del ejemplo sin escanear."""
    data = root / "historial de arranque limpio"
    args = ("-data-dir", str(data))
    example = (candidate.parent / EXAMPLES[0]).read_bytes()
    with web_session(candidate, data) as request:
        home = request("/")
        require(b'/importar-ejemplo' in home, "No se puede cargar el ejemplo desde el inicio.")
        require(not json.loads(command(candidate, *args, "-list-reports"))["reports"],
                "El historial de arranque limpio no está vacío.")
        request("/importar-ejemplo", form={"csrf": read_csrf(home)})
        rows = json.loads(command(candidate, *args, "-list-reports"))["reports"]
        require(len(rows) == 1, "La importación web no dejó exactamente un informe.")
        report_id = rows[0]["id"]
        require(request(f"/informes/{report_id}/xml") == example,
                "El XML del informe no coincide con el ejemplo antes de reiniciar.")
    with web_session(candidate, data) as request:
        request("/")
        rows = json.loads(command(candidate, *args, "-list-reports"))["reports"]
        require([row["id"] for row in rows] == [report_id], "El informe no persistió tras reiniciar.")
        require(request(f"/informes/{report_id}/xml") == example,
                "El XML del informe cambió tras reiniciar.")


class EvidenceReportHTML(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.has_script = False

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.links.append(dict(attrs).get("href"))
        elif tag == "script":
            self.has_script = True


def exercise_local_protection(candidate, root):
    data = root / "historial para comprobar acceso local"
    args = ("-data-dir", data)
    label = b"<b>Marca de inventario ficticio</b>"
    escaped = b"&lt;b&gt;Marca de inventario ficticio&lt;/b&gt;"
    example = (candidate.parent / EXAMPLES[0]).read_bytes()
    fixture = example.replace(b"web.example.test", escaped, 1)
    require(fixture != example, "El ejemplo perdió el nombre de equipo que usa esta prueba.")
    with web_session(candidate, data) as request:
        csrf = read_csrf(request("/"))
        report = request("/importar", form={"csrf": csrf}, xml_files=(("inventario-ficticio.xml", fixture),))
        require(escaped in report and label not in report, "El informe web no mostró como texto el nombre ficticio.")
        entries = json.loads(command(candidate, *args, "-list-reports"))["reports"]
        require(len(entries) == 1, "La importación de prueba debe producir un solo informe.")
        report_id = entries[0]["id"]
        report_url = f"/informes/{report_id}"
        zip_url = report_url + "/evidencias.zip"
        foreign = {"Origin": "https://origen.example.invalid"}
        request(report_url, status=401, authenticated=False)
        request(zip_url, status=401, authenticated=False)
        request(report_url, status=403, headers=foreign)
        request(zip_url, status=403, headers={"Sec-Fetch-Site": "cross-site"})
        request(report_url, status=400, headers={"Host": "host.example.invalid"})
        request("/importar-ejemplo", form={"csrf": csrf}, status=403, headers=foreign)
        request("/importar-ejemplo", form={"csrf": ""}, status=403)
        archive_bytes = request(zip_url)
    remaining = json.loads(command(candidate, *args, "-list-reports"))["reports"]
    require([entry["id"] for entry in remaining] == [report_id], "Una solicitud rechazada modificó el historial.")

    archive_path = root / "evidencias para abrir sin conexión.zip"
    archive_path.write_bytes(archive_bytes)
    verified = json.loads(command(candidate, "-verify-evidence", archive_path))
    require(verified["valid"], "El ZIP del informe sin conexión tiene huellas inválidas.")
    with zipfile.ZipFile(archive_path) as archive:
        html = archive.read("informe.html")
        parser = EvidenceReportHTML()
        parser.feed(html.decode("utf-8"))
        require(escaped in html and label not in html and not parser.has_script,
                "El HTML sin conexión perdió el texto escapado del inventario.")
        required = {"nmap/resultado.xml", "evidencias.json", "hashes.sha256"}
        require(len(parser.links) == len(required) and set(parser.links) == required and
                all(archive.getinfo(link).file_size > 0 for link in parser.links),
                "El informe sin conexión perdió los enlaces relativos a archivos del ZIP.")
        require(archive.read("nmap/resultado.xml") == fixture, "El archivo original cambió al exportar.")
        altered_path = root / "evidencias con XML modificado.zip"
        with zipfile.ZipFile(altered_path, "w") as altered:
            for name in archive.namelist():
                original = archive.read(name)
                altered.writestr(name, original + b"\n" if name == "nmap/resultado.xml" else original)
    rejected = json.loads(command(candidate, "-verify-evidence", altered_path, status=1))
    mismatches = [item["name"] for item in rejected["files"] if item["status"] == "Huella distinta"]
    require(not rejected["valid"] and mismatches == ["nmap/resultado.xml"], "El manifiesto no identificó el XML modificado.")
    return {"sesion": True, "origen": True, "host": True, "csrf": True, "html_escapado": True,
            "enlaces_relativos": True, "xml_modificado_detectado": True}


def exercise_imported_operating_system(candidate, root):
    data = root / "historial con estimaciones importadas"
    xml = b'''<nmaprun scanner="nmap"><host><address addr="192.0.2.10" addrtype="ipv4"/>
    <ports><port protocol="udp" portid="49152"><state state="open|filtered"/></port></ports>
    <os><osmatch name="Sistema &lt;b&gt; QA" accuracy="93"/><osmatch name="Alternativa" accuracy="85"/>
    <osmatch name="Estimacion fuera del intervalo" accuracy="101"/></os></host></nmaprun>'''
    marker = b"Sistema &lt;b&gt; QA"
    with web_session(candidate, data) as request:
        form = {"csrf": read_csrf(request("/"))}
        markup = request("/importar", form=form, xml_files=(("estimaciones.xml", xml),))
        require(marker in markup and b"Sistema <b> QA" not in markup and b"Estimaciones de sistema operativo" in markup,
                "El informe no identificó o no escapó la estimación importada.")
        reports = json.loads(command(candidate, "-data-dir", data, "-list-reports"))["reports"]
        require(len(reports) == 1, "La importación de estimaciones debe producir un informe.")
        route = f"/informes/{reports[0]['id']}"
        exported = request(route + "/inventario.json")
        host, = json.loads(exported)["hosts"]
        require(host.get("os_estimates") == [{"name": "Sistema <b> QA", "accuracy_percent": 93},
                                             {"name": "Alternativa", "accuracy_percent": 85}],
                "El JSON perdió la estimación o incluyó una coincidencia inválida.")
        port, = host["ports"]
        require(port["protocol"] == "udp" and port["status"]["state"] == "open|filtered",
                "El informe cambió el protocolo o el estado declarado en el XML.")
        bundle = request(route + "/evidencias.zip")
        require(request(route + "/informe.pdf").startswith(b"%PDF-"), "No se pudo exportar a PDF la estimación importada.")
        updated = xml.replace(b'accuracy="93"', b'accuracy="94"', 1)
        request("/importar", form=form, xml_files=(("estimaciones-actuales.xml", updated),))
        report_ids = {row["id"] for row in json.loads(command(candidate, "-data-dir", data, "-list-reports"))["reports"]}
        base_id = reports[0]["id"]
        current_id, = report_ids - {base_id}
        comparison = "/comparar?" + urlencode({"base": base_id, "comparado": current_id, "ip": "192.0.2.10"})
        comparison_json = request(comparison + "&formato=json")
        differences = json.loads(comparison_json).get("os_estimate_differences", [])
        require(len(differences) == 1 and differences[0]["address"] == "192.0.2.10" and
                differences[0]["base"][0]["accuracy_percent"] == 93 and
                differences[0]["compared"][0]["accuracy_percent"] == 94,
                "La comparación perdió las estimaciones de una de las importaciones.")
        report = request(comparison)
        require(b"Diferencias en las estimaciones" in report and marker in report and b"Sistema <b> QA" not in report and
                request(comparison + "&formato=pdf").startswith(b"%PDF-"),
                "La comparación no presentó como texto las estimaciones en ambos informes.")
    path = root / "estimaciones importadas.zip"
    path.write_bytes(bundle)
    require(json.loads(command(candidate, "-verify-evidence", path))["valid"], "El ZIP perdió sus huellas.")
    with zipfile.ZipFile(path) as archive:
        require(archive.read("nmap/resultado.xml") == xml and archive.read("evidencias.json") == exported and
                marker in archive.read("informe.html"), "El ZIP no conservó la estimación y el archivo original.")
    with web_session(candidate, data) as request:
        require(request(route + "/evidencias.zip") == bundle, "La evidencia de la importación cambió tras reiniciar.")
        require(request(comparison + "&formato=json") == comparison_json, "La comparación cambió tras reiniciar.")


def run_local_inventory(candidate, root, request, profile, port, target, selection_label, expected, known_runs):
    address = "127.0.0.1"
    page = request("/escaneos/nuevo")
    csrf = read_csrf(page)
    form = {"csrf": csrf, "target": target, "profile": profile["id"]}
    if selection_label:
        selection = request("/escaneos/revisar", form=form)
        require(selection_label.encode() in selection and b'name="review"' not in selection and
                b'name="target_ip" value="127.0.0.1"' in selection, "No se pidió elegir una IP del alcance indicado.")
        form["target_ip"] = address
    review = request("/escaneos/revisar", form=form)
    ticket = re.search(rb'name="review" value="([A-Z2-7]+)"', review)
    require(ticket and profile["name"].encode() in review and f"<code>{port}</code>".encode() in review,
            "La revisión no conservó la configuración del perfil tras reiniciar.")
    request("/escaneos/iniciar", form={"csrf": csrf, "review": ticket.group(1).decode("ascii"), "authorized": "yes"})
    jobs = json.loads(request("/escaneos?formato=json"))["runs"]
    new_jobs = [job for job in jobs if job["id"] not in known_runs]
    require(len(new_jobs) == 1, "La revisión no produjo exactamente una ejecución de bucle local.")
    run = new_jobs[0]
    deadline = time.monotonic() + 20
    while run["state"] == "en curso" and time.monotonic() < deadline:
        time.sleep(0.1)
        jobs = json.loads(request("/escaneos?formato=json"))["runs"]
        current = next((job for job in jobs if job["id"] == run["id"]), None)
        require(current, "La ejecución de bucle local desapareció del historial.")
        run = current
    require(run["state"] == "completado" and run.get("report_id"),
            f"La ejecución de bucle local quedó en el estado {run['state']}.")
    report_route = f"/informes/{run['report_id']}"
    original = request(report_route + "/xml")
    exported = request(report_route + "/inventario.json")
    evidence = json.loads(exported)
    execution = evidence["execution"]
    invocation = execution["invocation"]
    require(run["target"] == execution["target"] == address and run["profile"] == execution["profile"] == profile["name"] and
            execution["requested_tcp_ports"] == [port] and invocation["profile_id"] == profile["id"] and
            invocation["profile_revision"] == profile["revision"], "La evidencia perdió el alcance o la revisión confirmados.")
    args = invocation["nmap_args"]
    displayed = " ".join(json.dumps(arg, ensure_ascii=False) if any(ch in arg for ch in ' \t\r\n"') else arg for arg in args)
    require(args[-1] == address and displayed in unescape(review.decode()), "Los argumentos guardados difieren de los revisados.")
    nmap_binary = invocation.get("nmap_executable_sha256", "")
    require(re.fullmatch(r"[0-9a-f]{64}", nmap_binary) and nmap_binary.encode() in review,
            "La huella de Nmap en la revisión difiere de la evidencia.")
    script = invocation.get("certificate_script_sha256")
    if script:
        require(script.encode() in review, "La huella del script en la revisión difiere de la evidencia.")
    for key, value in expected.items():
        require(invocation.get(key) == value, f"La evidencia perdió el dato de alcance {key}.")
    opened = [(item["protocol"], item["number"]) for host in evidence["hosts"] for item in host.get("ports", [])
              if item.get("status", {}).get("state") == "open"]
    require(opened == [("tcp", port)], "Nmap no informó como abierto el servicio TCP local.")
    archive = root / f"inventario local {run['id']}.zip"
    archive.write_bytes(request(report_route + "/evidencias.zip"))
    require(json.loads(command(candidate, "-verify-evidence", archive))["valid"], "El ZIP del escaneo no conserva sus huellas.")
    with zipfile.ZipFile(archive) as bundle:
        require(bundle.read("nmap/resultado.xml") == original and bundle.read("evidencias.json") == exported,
                "El ZIP difiere de los originales de la ejecución.")
    return run, original, exported, archive, invocation["nmap_version"]


def exercise_local_inventory(candidate, root, check_scope=False):
    address = "127.0.0.1"
    data = root / "historial de inventario local"
    profile_name = "Inventario de bucle local"
    plans = [(address, "", {})]
    if check_scope:
        plans.extend([
            ("::1, 127.0.0.1, ::ffff:127.0.0.1", "Direcciones de la lista",
             {"requested_addresses": [address, "::1"], "target_cidr": None}),
            ("127.0.0.3/30", "Direcciones del bloque CIDR",
             {"requested_addresses": [f"127.0.0.{part}" for part in range(4)], "target_cidr": "127.0.0.0/30"}),
        ])
    completed = {}
    with socket.create_server((address, 0)) as service:
        port = service.getsockname()[1]
        with web_session(candidate, data) as request:
            page = request("/perfiles")
            request("/perfiles/crear", form={
                "csrf": read_csrf(page), "name": profile_name, "ports": str(port), "timeout_seconds": "15",
            })
            profiles = json.loads(command(candidate, "-data-dir", data, "-list-profiles"))["profiles"]
            matches = [profile for profile in profiles if profile["name"] == profile_name]
            require(len(matches) == 1, "No se guardó el perfil de bucle local.")
            profile = matches[0]

        with web_session(candidate, data) as request:
            diagnostic = request("/diagnostico")
            require(b'Nmap responde correctamente' in diagnostic, "La instalación de Nmap no pasó el diagnóstico.")
            for target, label, expected in plans:
                run, original, exported, archive, nmap_version = run_local_inventory(
                    candidate, root, request, profile, port, target, label, expected, completed)
                completed[run["id"]] = (run, original, exported, archive)

            profile_route = f"/perfiles/{profile['id']}"
            edit = profile_route + "/editar"
            new_name = profile_name + " revisado"
            request(edit, form={
                "csrf": read_csrf(request(edit)), "revision": profile["revision"], "name": new_name,
                "ports": str(1 if port != 1 else 2), "timeout_seconds": "25",
            })
            delete = profile_route + "/eliminar"
            page = request(delete)
            new_revision = re.search(rb'name="revision" value="([0-9]+)"', page)
            require(new_name.encode() in page and new_revision and int(new_revision[1]) > profile["revision"],
                    "Cambiar el perfil no guardó una revisión nueva.")
            for run, _, exported, _ in completed.values():
                require(request(f"/informes/{run['report_id']}/inventario.json") == exported,
                        "La edición del perfil cambió la configuración de una ejecución anterior.")
            request(delete, form={"csrf": read_csrf(page), "revision": int(new_revision[1])})
            profiles = json.loads(command(candidate, "-data-dir", data, "-list-profiles"))["profiles"]
            require(all(saved["id"] != profile["id"] for saved in profiles), "El perfil siguió disponible tras eliminarlo.")

    with web_session(candidate, data) as request:
        stored = {run["id"]: run for run in json.loads(request("/escaneos?formato=json"))["runs"]}
        require(stored == {key: value[0] for key, value in completed.items()},
                "El historial del inventario local cambió tras reiniciar.")
        require(len({run["report_id"] for run in stored.values()}) == len(plans), "Las ejecuciones compartieron un informe.")
        for run, original, exported, archive in completed.values():
            report_route = f"/informes/{run['report_id']}"
            require(request(report_route + "/inventario.json") == exported and request(report_route + "/xml") == original,
                    "Las evidencias del inventario local cambiaron tras reiniciar.")
            require(request(report_route + "/evidencias.zip") == archive.read_bytes(), "El ZIP del inventario local cambió tras reiniciar.")
    binary_hash = json.loads(exported)["execution"]["invocation"]["nmap_executable_sha256"]
    result = {"version_nmap": nmap_version, "huella_ejecutable_nmap": binary_hash,
              "perfil_guardado": True, "instantanea_del_perfil_conservada": True,
              "evidencias_recuperadas": True}
    if check_scope:
        result["ejecuciones_independientes"] = len(plans)
    return result


class LocalGreetingHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.sendall(self.server.greeting)
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            pass


def exercise_local_greetings(candidate, root):
    marker = b"CyberScannerQA-local"
    greetings = {"ssh": b"SSH-2.0-" + marker + b"\r\n", "smtp": b"220 " + marker + b" ESMTP\r\n"}
    versions = {}
    for service_name, greeting in greetings.items():
        data = root / f"historial de saludo {service_name}"
        profiles = {False: f"Saludo {service_name} desactivado", True: f"Saludo {service_name} activo"}
        completed = {}
        with socketserver.TCPServer(("127.0.0.1", 0), LocalGreetingHandler) as server, ThreadPoolExecutor(1) as workers:
            server.greeting = greeting
            worker = workers.submit(server.serve_forever, poll_interval=0.05)
            port = server.server_address[1]
            try:
                with web_session(candidate, data) as request:
                    csrf = read_csrf(request("/perfiles"))
                    for enabled, profile in profiles.items():
                        request("/perfiles/crear", form={
                            "csrf": csrf, "name": profile, "ports": str(port), "timeout_seconds": "15",
                            "read_greeting": "yes" if enabled else "no",
                        })
                saved = json.loads(command(candidate, "-data-dir", data, "-list-profiles"))["profiles"]
                saved_by_name = {item["name"]: item for item in saved}
                with web_session(candidate, data) as request:
                    for enabled, name in profiles.items():
                        require(name in saved_by_name, "Falta un perfil de la prueba de saludos.")
                        run, original, exported, archive, version = run_local_inventory(
                            candidate, root, request, saved_by_name[name], port, "127.0.0.1", "", {}, completed)
                        info = json.loads(exported)
                        observed = [item.get("service", {}) for host in info["hosts"] for item in host.get("ports", [])
                                    if item["protocol"] == "tcp" and item["number"] == port]
                        require(len(observed) == 1 and (observed[0].get("method") == "greeting") == enabled and
                                (not enabled or observed[0].get("name") == service_name) and
                                info["execution"].get("read_service_greeting", False) == enabled,
                                f"La evidencia no respetó la selección de saludo {service_name} del perfil.")
                        require(marker not in original and marker not in exported,
                                "La evidencia conservó el texto completo del saludo de prueba.")
                        completed[run["id"]] = (run["report_id"], exported, archive)
            finally:
                server.shutdown()
                worker.result(timeout=3)
        with web_session(candidate, data) as request:
            for report, exported, archive in completed.values():
                route = f"/informes/{report}"
                require(request(route + "/inventario.json") == exported and
                        request(route + "/evidencias.zip") == archive.read_bytes(),
                        "La evidencia del saludo cambió tras reiniciar.")
        versions[service_name] = version
    return {"version_nmap": versions, "seleccion_del_perfil_comprobada": True, "evidencias_recuperadas": True}


def exercise_tls_inventory(candidate, root, fixture):
    data = root / "historial de certificado local"
    name = "Certificado de bucle local"
    options = {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}
    with subprocess.Popen([fixture.resolve()], stdout=subprocess.PIPE, stderr=subprocess.PIPE, **options) as service:
        ready = queue.Queue()
        threading.Thread(target=lambda: ready.put(service.stdout.readline()), daemon=True).start()
        try:
            line = ready.get(timeout=8)
            if not line:
                error = service.communicate(timeout=2)[1].decode("utf-8", "replace").strip()
                raise ValueError(f"No arrancó el servicio TLS de prueba. {error}")
            sample = json.loads(line)
            port = sample["port"]
            with web_session(candidate, data) as request:
                request("/perfiles/crear", form={
                    "csrf": read_csrf(request("/perfiles")), "name": name, "ports": str(port),
                    "timeout_seconds": "15", "read_certificate": "yes",
                })
            profiles = json.loads(command(candidate, "-data-dir", data, "-list-profiles"))["profiles"]
            matches = [profile for profile in profiles if profile["name"] == name]
            require(len(matches) == 1, "No se guardó el perfil del certificado de bucle local.")
            with web_session(candidate, data) as request:
                run, original, exported, archive, version = run_local_inventory(
                    candidate, root, request, matches[0], port, "127.0.0.1", "", {}, {})
        finally:
            service.kill()
            service.wait(timeout=8)

    evidence = json.loads(exported)
    observed = [item["tls_certificate"] for host in evidence["hosts"] for item in host.get("ports", [])
                if item.get("tls_certificate")]
    require(len(observed) == 1 and observed[0].get("subject") == sample["subject"] and
            observed[0].get("sha256") == sample["sha256"], "El inventario no recogió el certificado presentado por el servicio local.")
    invocation = evidence["execution"]["invocation"]
    script = invocation.get("certificate_script_sha256", "")
    require(re.fullmatch(r"[0-9a-f]{64}", script), "La evidencia perdió la huella de ssl-cert.")
    report_route = f"/informes/{run['report_id']}"
    with web_session(candidate, data) as request:
        require(request(report_route + "/inventario.json") == exported and request(report_route + "/xml") == original and
                request(report_route + "/evidencias.zip") == archive.read_bytes(), "La evidencia TLS cambió tras reiniciar.")
        require(sample["sha256"].encode() in request(report_route), "El informe HTML perdió la huella del certificado.")
    backup = root / "copia del historial TLS"
    command(candidate, "-data-dir", data, "-backup-dir", backup)
    with web_session(candidate, root / "historial TLS recuperado", "-restore", str(backup), "-backup-evidence") as request:
        require(request(report_route + "/inventario.json") == exported,
                "La recuperación de la copia cambió el inventario del certificado.")
    return {"version_nmap": version, "huella_script": script, "huella_certificado_verificada": True,
            "evidencias_recuperadas": True, "copia_restaurada": True}


def fixture_process_running(pid):
    if sys.platform == "win32":
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
        kernel.WaitForSingleObject.restype = wintypes.DWORD
        kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
        synchronize, invalid_pid = 0x00100000, 87
        handle = kernel.OpenProcess(synchronize, False, pid)
        if not handle:
            code = ctypes.get_last_error()
            if code == invalid_pid:
                return False
            raise ctypes.WinError(code)
        try:
            state = kernel.WaitForSingleObject(handle, 0)
            if state == 0xFFFFFFFF:
                raise ctypes.WinError(ctypes.get_last_error())
            return state == 258
        finally:
            kernel.CloseHandle(handle)
    try:
        state = (Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[-1].split()[0]
    except (FileNotFoundError, ProcessLookupError):
        return False
    return state != "Z"


def wait_for_fixture(check, message, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(0.1)
    raise ValueError(message)


def fixture_jobs(request):
    return {entry["id"]: entry for entry in json.loads(request("/escaneos?formato=json"))["runs"]}


def exercise_unavailable_nmap(candidate, root, fixture):
    path = root / "ejecutable de diagnóstico"
    path.mkdir()
    nmap = path / ("nmap.exe" if sys.platform == "win32" else "nmap")
    marker = path / "proceso.txt"
    excluded = {"path", "programfiles", "programfiles(x86)"}
    environment = {key: value for key, value in os.environ.items() if key.lower() not in excluded}
    environment.update(PATH=str(path), CYBERSCANNER_QA_CHILD=str(marker))
    cases = (
        ("ausente", "Nmap no disponible", "No se encontró Nmap"),
        ("version", "Respuesta de Nmap no reconocida", "Comprueba que la ruta corresponda al ejecutable de Nmap"),
        ("permiso", "No se pudo iniciar Nmap", "Permiso denegado en la prueba local"),
    )
    result = {}
    for mode, status, detail in cases:
        if mode == "version":
            shutil.copyfile(fixture, nmap)
            nmap.chmod(0o700)
        environment["CYBERSCANNER_QA_NMAP_PROBE"] = mode
        data = root / f"historial de diagnóstico {mode}"
        with web_session(candidate, data, environment=environment, cwd=root) as request:
            diagnostic = request("/diagnostico").decode()
            require(status in diagnostic and detail in diagnostic and ">Nuevo escaneo</a>" not in diagnostic,
                    f"El diagnóstico no explicó el caso {mode}.")
            scan_form = request("/escaneos/nuevo")
            profile_form = request("/perfiles")
            for page in (scan_form, profile_form):
                require(b'aria-describedby="certificate-hint" disabled' in page and status.encode() in page,
                        f"La lectura TLS se mostró disponible en el caso {mode}.")
            profile = {"csrf": read_csrf(profile_form), "name": "Prueba TLS", "ports": "443", "read_certificate": "yes"}
            for route in ("/perfiles/vista-previa", "/perfiles/crear"):
                require(status.encode() in request(route, form=profile, status=422),
                        f"El formulario de perfil TLS omitió el diagnóstico {mode}.")
            saved_profiles = json.loads(command(candidate, "-data-dir", data, "-list-profiles"))["profiles"]
            require(all(saved["name"] != profile["name"] for saved in saved_profiles),
                    f"Se guardó un perfil TLS con el diagnóstico {mode}.")
            csrf = read_csrf(scan_form)
            response = request("/escaneos/revisar", form={
                "csrf": csrf, "target": "127.0.0.1", "ports": "443",
            }, status=503)
            require(status.encode() in response and b'name="review"' not in response and not fixture_jobs(request),
                    f"La revisión con el diagnóstico {mode} registró o permitió una ejecución.")
            require(not marker.exists(), f"Se inició el proceso simulado en el caso {mode}.")
        result[mode] = True
    return result


def start_fixture_run(request, marker, timeout):
    before = fixture_jobs(request)
    marker.unlink(missing_ok=True)
    csrf = read_csrf(request("/escaneos/nuevo"))
    review = request("/escaneos/revisar", form={
        "csrf": csrf, "target": "127.0.0.1", "ports": "443", "timeout_seconds": str(timeout),
    })
    ticket = re.search(rb'name="review" value="([A-Z2-7]+)"', review)
    require(ticket, "La revisión de la ejecución simulada no está disponible.")
    request("/escaneos/iniciar", form={"csrf": csrf, "review": ticket.group(1).decode("ascii"), "authorized": "yes"})
    ids = fixture_jobs(request).keys() - before.keys()
    require(len(ids) == 1, "No se registró la ejecución simulada.")

    def marker_pid():
        try:
            value = marker.read_text(encoding="ascii")
        except FileNotFoundError:
            return None
        return int(value) if value.isdecimal() else None

    pid = wait_for_fixture(marker_pid, "El proceso de prueba no llegó a iniciar.")
    require(fixture_process_running(pid), "El proceso de prueba terminó antes de comprobar el cierre.")
    return ids.pop(), pid


def finish_fixture_run(request, run_id, pid, state):
    route = f"/escaneos/{run_id}"
    if state == "cancelado":
        request(route + "/cancelar", form={"csrf": read_csrf(request(route))})
    wait_for_fixture(lambda: fixture_jobs(request)[run_id]["state"] == state,
                     f"La ejecución simulada no terminó con el estado {state}.")
    wait_for_fixture(lambda: not fixture_process_running(pid), f"El proceso de prueba siguió activo tras {state}.")
    require(fixture_jobs(request)[run_id]["has_partial_xml"] and
            request(route + "/xml-parcial") == b'<nmaprun scanner="nmap"><host>', "Se perdió el XML parcial de la ejecución simulada.")


def exercise_process_lifecycle(candidate, root, fixture):
    data = root / "historial de ciclo del proceso"
    path = root / "ejecutable de prueba"
    path.mkdir()
    nmap = path / ("nmap.exe" if sys.platform == "win32" else "nmap")
    shutil.copyfile(fixture, nmap)
    nmap.chmod(0o700)
    marker = path / "proceso.txt"
    environment = dict(os.environ, PATH=str(path) + os.pathsep + os.environ.get("PATH", ""), CYBERSCANNER_QA_CHILD=str(marker))
    processes = []
    with web_session(candidate, data, environment=environment, on_process=processes.append) as request:
        run_id, pid = start_fixture_run(request, marker, 15)
        finish_fixture_run(request, run_id, pid, "cancelado")
        run_id, pid = start_fixture_run(request, marker, 5)
        finish_fixture_run(request, run_id, pid, "tiempo agotado")
        interrupted, pid = start_fixture_run(request, marker, 15)
        processes[0].kill()
        processes[0].wait(timeout=8)
        wait_for_fixture(lambda: not fixture_process_running(pid), "El proceso de prueba sobrevivió al cierre forzado.")
    with web_session(candidate, data, environment=environment) as request:
        require(fixture_jobs(request)[interrupted]["state"] == "interrumpido", "El historial no recuperó la ejecución interrumpida.")
        run_id, pid = start_fixture_run(request, marker, 15)
        finish_fixture_run(request, run_id, pid, "cancelado")
    return {"cancelacion": True, "tiempo_agotado": True, "cierre_forzado": True, "capacidad_recuperada": True}


def exercise_backup_rejection(candidate, root, browser):
    """Una copia dañada no puede instalarse ni modificar el historial de prueba."""
    data = root / "historial para comprobar copias"
    root.mkdir()
    with web_session(candidate, data) as request:
        request("/importar-ejemplo", form={"csrf": read_csrf(request("/"))})
        versioned = request("/historial/copia", form={"csrf": read_csrf(request("/historial/copia")), "formato": "zip"})
    args = ("-data-dir", str(data))
    saved_before = command(candidate, *args, "-list-reports")
    good = root / "copia original.zip"
    good.write_bytes(versioned)
    result = json.loads(command(candidate, "-verify-backup", good, "-backup-evidence", "-backup-json"))
    require(result["reports"] == 1, "La copia de control no es válida.")
    with zipfile.ZipFile(io.BytesIO(versioned)) as archive:
        database = archive.read("historial.db")
    wrong = ("0" if result["sha256"][0] != "0" else "1") + result["sha256"][1:]
    altered = io.BytesIO()
    with zipfile.ZipFile(altered, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("historial.db", database)
        archive.writestr("SHA256SUMS", f"{wrong}  historial.db\n")
    variants = {"huella-distinta": altered.getvalue(), "zip-incompleto": versioned[:-32]}
    for label, blob in variants.items():
        path = root / f"{label}.zip"
        path.write_bytes(blob)
        command(candidate, "-verify-backup", path, "-backup-evidence", status=1)
        destination = root / f"destino-{label}"
        command(candidate, "-restore", path, "-data-dir", destination, "-backup-evidence", status=1)
        require(not destination.exists(), f"Se instaló un destino para la copia rechazada: {label}.")
    if browser:
        with web_session(candidate, data) as request:
            form = {"csrf": read_csrf(request("/historial/copia")), "comprobar_evidencias": "1"}
            for blob in variants.values():
                for action in ("verificar", "recuperar"):
                    request(f"/historial/copia/{action}", form=form, status=422, backup_zip=blob)
        recoveries = data / "recuperaciones"
        require(not recoveries.exists() or not list(recoveries.iterdir()),
                "El navegador dejó una recuperación al rechazar una copia.")
    require(command(candidate, *args, "-list-reports") == saved_before,
            "Rechazar la copia modificó los informes del historial de prueba.")
    final = json.loads(command(candidate, "-verify-backup", good, "-backup-evidence", "-backup-json"))
    require(final == result, "La copia original ya no coincide con la verificación inicial.")


def exercise_backup_receipt(candidate, root, check_file=False):
    """Coteja el acta de la interfaz con la verificación de la misma copia en terminal."""
    data = root / "historial para el acta"
    root.mkdir()
    with web_session(candidate, data) as request:
        request("/importar-ejemplo", form={"csrf": read_csrf(request("/"))})
        page = request("/historial/copia")
        require(b"formato=json" in page and "Descargar acta de verificaci\u00f3n (JSON)".encode() in page,
                "No aparece el botón para descargar el acta.")
        token = read_csrf(page)
        backup = request("/historial/copia", form={"csrf": token, "formato": "zip"})
        source = root / "copia para el acta.zip"
        source.write_bytes(backup)
        terminal = json.loads(command(candidate, "-verify-backup", source, "-backup-evidence", "-backup-json"))
        raw = request("/historial/copia/verificar?evidencias=1&formato=json",
                      form={"csrf": token}, backup_zip=backup)
        receipt = json.loads(raw)
        require(receipt["schema_version"] == 1 and receipt["result"] == "verified",
                "El acta no identifica la verificación correcta.")
        require(terminal.pop("schema_version") == 1, "La terminal usa un esquema de verificación distinto.")
        require(receipt["verification"] == terminal, "El acta no coincide con la verificación de terminal.")
        timestamp = datetime.datetime.fromisoformat(receipt["verified_at_utc"])
        require(timestamp.utcoffset() == datetime.timedelta(0), "El acta no registra la hora en UTC.")
        if check_file:
            path = root / "acta de terminal ñ.json"
            options = ("-verify-backup", source, "-backup-evidence", "-backup-receipt", path)
            require(command(candidate, *options) == b"", "Guardar el acta emitió texto en la salida estándar.")
            saved = path.read_bytes()
            require(compare_recovery_receipts(receipt, json.loads(saved)), "El acta guardada en terminal difiere de la web.")
            command(candidate, *options, status=1)
            require(path.read_bytes() == saved, "Un reintento reemplazó el acta existente.")
            structural = root / "acta solo de estructura.json"
            details = json.loads(command(candidate, "-verify-backup", source, "-backup-receipt", structural, "-backup-json"))
            document = json.loads(structural.read_bytes())
            require(document["result"] == "structural_only" and details.pop("schema_version") == 1 and
                    details == document["verification"], "El acta sin auditoría no coincide con la verificación estructural.")

            damaged = root / "base ficticia con evidencia cambiada.db"
            with zipfile.ZipFile(io.BytesIO(backup)) as archive:
                damaged.write_bytes(archive.read("historial.db"))
            with closing(sqlite3.connect(damaged)) as conn, conn:
                conn.execute("UPDATE imports SET original_xml = ?", (b"Evidencia modificada para el acta",))
            bad = root / "acta con discrepancia.json"
            command(candidate, "-verify-backup", damaged, "-backup-evidence", "-backup-receipt", bad, status=1)
            report = json.loads(bad.read_bytes())
            require(report["result"] == "discrepancies" and report["verification"]["evidence"]["changed"] == 1,
                    "El acta no conserva la discrepancia que produjo el código de error.")
            absent = root / "sin acta tras rechazar.json"
            command(candidate, "-backup-receipt", absent, status=1)
            command(candidate, "-verify-backup", source, "-backup-sha256", "0" * 64, "-backup-receipt", absent, status=1)
            require(not absent.exists() and not list(root.glob("cyberscanner-export-*.pendiente")),
                    "Una verificación rechazada dejó un acta pendiente.")
    recoveries = data / "recuperaciones"
    require(not recoveries.exists() or not list(recoveries.iterdir()),
            "Descargar el acta abrió un historial recuperado.")


def exercise_import_without_temp(candidate, root):
    unavailable = root / "ruta temporal no disponible"
    environment = dict(os.environ, TMP=str(unavailable), TEMP=str(unavailable), TMPDIR=str(unavailable))
    data = root / "historial para lote XML"
    sample = (candidate.parent / EXAMPLES[0]).read_bytes()
    large = sample + b"<!--" + b"x" * (3 * 1024 * 1024 - len(sample) - 7) + b"-->"
    files = (("primero.xml", large), ("segundo.xml", large))
    with web_session(candidate, data, environment=environment) as request:
        form = {"csrf": read_csrf(request("/"))}
        request("/importar", form=dict(form, csrf="incorrecto"), status=403, xml_files=files)
        oversized = large + b"x" * (1024 * 1024 + 1)
        request("/importar", form=form, status=413, xml_files=(files[0], ("demasiado-grande.xml", oversized)))
        request("/importar", form=form, status=422, xml_files=(files[0], ("truncado.xml", b"<nmaprun>")))
        before = json.loads(command(candidate, "-data-dir", data, "-list-reports"))
        require(before["reports"] == [], "Un lote rechazado dejó informes en el historial.")
        page = request("/importar", form=form, xml_files=files)
        require(b"2 informes importados." in page, "Falta la confirmación del lote superior a 4 MiB.")
        reports = json.loads(command(candidate, "-data-dir", data, "-list-reports"))["reports"]
        require({report["source"] for report in reports} == {name for name, _ in files},
                "La importación perdió un archivo del lote.")
        for report in reports:
            require(request(f'/informes/{report["id"]}/xml') == large, "Cambió el XML durante la importación.")
    require(not unavailable.exists(), "La importación creó la ruta temporal que no estaba disponible.")


def exercise_host_history_dates(candidate, root, full_csv=False):
    data = root / "historial para seguimiento por fecha"
    args = ("-data-dir", data)
    sample_dir = root / "inventarios fechados"
    sample_dir.mkdir()
    day = datetime.date(2026, 12, 1)
    start = datetime.datetime.combine(day, datetime.time(), datetime.timezone.utc)
    times = (start, start + datetime.timedelta(hours=23, minutes=59), start + datetime.timedelta(days=1))
    addresses = ("192.0.2.20", "192.0.2.20", "192.0.2.21")
    paths = []
    for index, (observed, address) in enumerate(zip(times, addresses, strict=True)):
        file = sample_dir / f"observacion-{index}.xml"
        file.write_text(f'<nmaprun scanner="nmap" start="{int(observed.timestamp())}"><host>'
                        f'<address addr="{address}" addrtype="ipv4"/>'
                        '<hostnames><hostname name="inventario.example.test"/></hostnames>'
                        '<ports><port protocol="tcp" portid="443"><state state="open"/></port></ports>'
                        '</host></nmaprun>', encoding="utf-8")
        paths.extend(("-import-xml", file))
    results = json.loads(command(candidate, *args, *paths, "-import-json"))["reports"]
    expected = [results[1]["id"], results[0]["id"]]
    with web_session(candidate, data) as request:
        for target in ("192.0.2.20", "inventario.example.test"):
            query = {"q": target, "desde": day.isoformat(), "hasta": day.isoformat()}
            prefix = "/historial/equipo?" + urlencode(query)
            opts = (*args, "-host-history", target, "-host-from", day.isoformat(), "-host-to", day.isoformat())
            output = request(prefix + "&formato=json")
            require(output == command(candidate, *opts), "El seguimiento filtrado difiere de terminal.")
            actual = json.loads(output)
            require(actual["from_date_utc"] == actual["to_date_utc"] == day.isoformat(), "El JSON perdió el intervalo.")
            if target == "192.0.2.20":
                require([row["report_id"] for row in actual["observations"]] == expected, "La IP perdió el orden o los límites de fecha.")
                if full_csv:
                    complete = request(prefix + "&formato=csv&todo=1")
                    require(complete == command(candidate, *opts, "-host-csv", "-host-all"),
                            "El CSV completo difiere de terminal.")
                    rows = list(csv.DictReader(io.StringIO(complete.decode("utf-8-sig"))))
                    require([row["informe_id"] for row in rows] == expected and
                            all(row["pagina"] == "0" and row["puertos_individuales"] == "1" for row in rows),
                            "El CSV completo perdió el filtro o el recuento de puertos.")
                    command(candidate, *opts, "-host-all", status=1)
                    command(candidate, *opts, "-host-csv", "-host-all", "-host-page", "1", status=1)
            else:
                require(actual["addresses"] == ["192.0.2.20"], "El nombre recuperó una dirección ajena al intervalo.")
                page = request(prefix).decode()
                address_query = urlencode({"desde": day.isoformat(), "hasta": day.isoformat(), "ip": "192.0.2.20"})
                require(f'href="/historial/equipo?{address_query}"' in unescape(page),
                        "El enlace de la dirección perdió las fechas.")
            require(request(prefix + "&formato=csv") == command(candidate, *opts, "-host-csv"),
                    "El CSV del seguimiento perdió el filtro de fecha.")
        request("/historial/equipo?q=192.0.2.20&desde=2026-12-03&hasta=2026-12-01", status=422)
        command(candidate, *args, "-host-history", "192.0.2.20", "-host-from", "2026-02-31", status=1)


def exercise_competing_exports(candidate, root):
    data = root / "historial para exportaciones"
    args = ("-data-dir", data)
    sample = candidate.parent / EXAMPLES[0]
    original, = json.loads(command(candidate, *args, "-import-xml", sample, "-import-json"))["reports"]
    options = (("-report-json", original["id"]), ("-report-csv", original["id"]))
    expected = [command(candidate, *args, *mode) for mode in options]
    with ThreadPoolExecutor(2) as pool:
        for index in range(8):
            output = root / f"exportacion-{index}.dat"
            barrier = threading.Barrier(2)

            def export(mode):
                barrier.wait(timeout=5)
                return subprocess.run([candidate, *args, *mode, "-report-out", output], capture_output=True, timeout=20).returncode

            pending = [pool.submit(export, mode) for mode in options]
            outcomes = [job.result(timeout=25) for job in pending]
            require(sorted(outcomes) == [0, 1] and output.read_bytes() == expected[outcomes.index(0)],
                    "Las dos exportaciones no conservaron un único resultado completo.")
    require(not list(root.glob("cyberscanner-export-*.pendiente")), "La exportación dejó un archivo pendiente.")


def exercise_saved_validation_receipts(candidate, root):
    data = root / "historial para guardar actas"
    args = ("-data-dir", data)
    sample = candidate.parent / EXAMPLES[0]
    command(candidate, *args, "-import-xml", sample)
    entry = json.loads(command(candidate, *args, "-save-local-backup"))
    verify = (*args, "-verify-recovery", entry["id"])
    audit = (*args, "-audit-history")
    occupied = root / "acta existente.json"
    occupied.write_bytes(b"Acta existente de prueba\n")
    absent = root / "sin acta.json"
    command(candidate, *args, "-audit-out", absent, status=1)
    command(candidate, *args, "-recovery-out", absent, status=1)
    command(candidate, *args, "-verify-recovery", "../inexistente", "-recovery-out", absent, status=1)
    require(not absent.exists(), "Un comando rechazado creó el archivo de acta.")

    for status in (0, 1):
        for extension, flags in (("json", ()), ("csv", ("-audit-csv",))):
            path = root / f"auditoria-{status}.{extension}"
            expected = command(candidate, *audit, *flags, status=status)
            require(command(candidate, *audit, *flags, "-audit-out", path, status=status) == b"",
                    "La auditoría guardada escribió también en la salida estándar.")
            require(path.read_bytes() == expected, "El archivo de auditoría cambió el documento de terminal.")
            command(candidate, *audit, *flags, "-audit-out", occupied, status=1)

        path = root / f"recuperacion-{status}.json"
        expected = json.loads(command(candidate, *verify, status=status))
        require(command(candidate, *verify, "-recovery-out", path, status=status) == b"",
                "La verificación guardada escribió también en la salida estándar.")
        require(compare_recovery_receipts(expected, json.loads(path.read_bytes())),
                "El acta de recuperación guardada difiere de la salida de terminal.")
        command(candidate, *verify, "-recovery-out", occupied, status=1)
        if status == 0:
            for database in (data / "historial.db", data / "recuperaciones" / entry["id"] / "historial.db"):
                with closing(sqlite3.connect(database)) as conn, conn:
                    conn.execute("UPDATE imports SET original_xml = ?", (b"Evidencia ficticia alterada",))

    require(occupied.read_bytes() == b"Acta existente de prueba\n", "Se reemplazó un acta existente.")
    require(not list(root.glob("cyberscanner-export-*.pendiente")), "Se dejaron actas pendientes.")


def exercise_cli_backup_zip(candidate, root):
    data = root / "historial para copia ZIP"
    args = ("-data-dir", data)
    base = "/historial/copia"
    missing = root / "copia rechazada.zip"
    path = root / "historial completo ñ.ZIP"
    command(candidate, "-data-dir", root / "historial ausente", "-backup-zip", missing, status=1)
    command(candidate, *args, "-backup-dir", root / "carpeta rechazada", "-backup-zip", missing, status=1)
    require(not missing.exists() and not (root / "carpeta rechazada").exists(), "Un respaldo rechazado dejó un destino.")

    with web_session(candidate, data) as request:
        request("/importar-ejemplo", form={"csrf": read_csrf(request("/"))})
        database = data / "historial.db"
        with closing(sqlite3.connect(database)) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA wal_autocheckpoint=0")
            conn.execute("UPDATE imports SET source = 'Informe ficticio desde WAL'")
            conn.commit()
            wal = database.with_name("historial.db-wal")
            before = (sha256(database), sha256(wal))
            temp = str(root / "carpeta temporal ausente")
            env = dict(os.environ, TMPDIR=temp, TEMP=temp, TMP=temp)
            saved = subprocess.run([candidate, *args, "-backup-zip", path], env=env, capture_output=True, timeout=30)
            require(saved.returncode == 0, "Crear el ZIP junto al destino falló: " + saved.stderr.decode("utf-8", "replace"))
            web_zip = request(base, form={"csrf": read_csrf(request(base)), "formato": "zip"})
            require(path.read_bytes() == web_zip, "El ZIP de terminal difiere de la copia web de los mismos datos.")
            subfolder = root / "carpeta relativa ñ"
            subfolder.mkdir()
            for relative in (Path("copia actual.zip"), Path(subfolder.name) / "copia anidada.zip"):
                command(candidate, *args, "-backup-zip", relative, cwd=root)
                require((root / relative).read_bytes() == web_zip, "La ruta relativa cambió el contenido del ZIP completo.")
                command(candidate, *args, "-backup-zip", relative, cwd=root, status=1)
                require((root / relative).read_bytes() == web_zip, "El nuevo respaldo reemplazó el ZIP existente.")
            require(len(list(subfolder.iterdir())) == 1, "El ZIP relativo dejó archivos temporales en el destino.")
            command(candidate, *args, "-backup-zip", path, status=1)
            invalid = root / "copia sin extensión ZIP.db"
            command(candidate, *args, "-backup-zip", invalid, status=1)
            require(not invalid.exists() and path.read_bytes() == web_zip, "Un destino inválido modificó la copia.")
            require((sha256(database), sha256(wal)) == before, "La exportación cambió la base de origen o su WAL.")

    verified = json.loads(command(candidate, "-verify-backup", path, "-backup-json", "-backup-evidence"))
    require(verified["reports"] == 1 and verified["evidence"]["verified"] == 2, "El ZIP perdió informes o huellas.")
    restored = root / "copia ZIP restaurada"
    command(candidate, "-restore", path, "-data-dir", restored, "-restore-only", "-backup-evidence")
    report, = json.loads(command(candidate, "-data-dir", restored, "-list-reports"))["reports"]
    require(report["source"] == "Informe ficticio desde WAL", "El ZIP perdió una escritura confirmada en SQLite.")
    require(not list(root.glob("cyberscanner-historial-*.db")) and not list(root.glob("cyberscanner-export-*.pendiente")),
            "La copia ZIP dejó archivos pendientes.")


def exercise_history_storage(candidate, root):
    data = root / "historial para consultar espacio"
    args = ("-data-dir", data)
    command(candidate, *args, "-history-storage", status=1)
    require(not data.exists(), "Consultar el espacio creó un historial que faltaba.")
    command(candidate, *args, "-import-xml", candidate.parent / EXAMPLES[0])
    command(candidate, *args, "-history-storage", "-list-reports", status=1)
    database = data / "historial.db"
    baseline = json.loads(command(candidate, *args, "-history-storage"))
    require(baseline["schema_version"] == 1 and Path(baseline["path"]) == database and
            baseline["database_bytes"] == baseline["total_sqlite_bytes"] == database.stat().st_size and
            baseline["wal_bytes"] == baseline["shared_memory_bytes"] == baseline["journal_bytes"] == 0,
            "El resumen sin diario no coincide con el archivo principal.")
    with web_session(candidate, data) as request:
        with closing(sqlite3.connect(database)) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA wal_autocheckpoint=0")
            conn.execute("UPDATE imports SET source = 'Informe ficticio con diario activo'")
            conn.commit()
            evidence, = conn.execute("SELECT length(CAST(original_xml AS BLOB)) + length(CAST(report_html AS BLOB)) FROM imports").fetchone()
            wal = database.with_name("historial.db-wal")
            shared = database.with_name("historial.db-shm")
            before = (sha256(database), sha256(wal))
            active = json.loads(command(candidate, *args, "-history-storage"))
            require(active["report_bytes"] == evidence and active["partial_xml_bytes"] == active["diagnostic_bytes"] == 0,
                    "El resumen perdió los tamaños de las evidencias.")
            require(active["wal_bytes"] == wal.stat().st_size > 0 and active["shared_memory_bytes"] == shared.stat().st_size > 0 and
                    active["total_sqlite_bytes"] == sum(p.stat().st_size for p in (database, wal, shared)),
                    "El total omite el diario WAL o la memoria compartida.")
            require(isinstance(active["volume_free_bytes"], int) and active["volume_free_bytes"] >= 0,
                    "El resumen perdió el espacio del volumen.")
            page = request("/historial/copia")
            require(b"WAL y archivos auxiliares de SQLite" in page and b"Total de archivos SQLite" in page,
                    "El uso del historial no muestra los archivos auxiliares.")
            require((sha256(database), sha256(wal)) == before, "Consultar el almacenamiento cambió los datos del historial.")


def exercise_retention_preview_csv(candidate, root):
    data = root / "historial para CSV de caducidad"
    args = ("-data-dir", data)
    ids = []
    items = tuple(arg for name in EXAMPLES for arg in ("-import-xml", candidate.parent / name))
    for _ in range(4):
        imported = json.loads(command(candidate, *args, *(items * 4), "-import-json"))["reports"]
        ids.extend(entry["id"] for entry in imported)
    cutoff = datetime.datetime.now(datetime.timezone.utc).date() - datetime.timedelta(days=30)
    before = datetime.datetime.combine(cutoff - datetime.timedelta(days=2), datetime.time(), datetime.timezone.utc)
    old_ms = int(before.timestamp() * 1000)
    database = data / "historial.db"
    with closing(sqlite3.connect(database)) as conn, conn:
        conn.execute("UPDATE imports SET imported_at = ?", (old_ms,))
        conn.execute("UPDATE imports SET source = ? WHERE id = ?", ("=Sala ficticia", ids[0]))
        conn.execute("""INSERT INTO scan_runs(id, target, ports, profile_name, state, started_at, finished_at)
                        VALUES ('ejecucion-ficticia', '192.0.2.21', '80', '', 'cancelado', ?, ?)""", (old_ms, old_ms + 1))
    pristine = sha256(database)
    selected = ("-retention-days", "30", "-retention-cutoff", cutoff.isoformat(), "-retention-compare", "40",
                "-retention-exclude", ids[1], "-retention-sort-size")
    raw_json = command(candidate, *args, *selected)
    document = json.loads(raw_json)
    preview, entries = document["preview"], document["entries"]
    require(len(entries) == 32 and preview["totals"]["scan_runs"] == 1, "La prueba no contiene dos páginas y una ejecución.")
    route = "/historial/copia/caducidad.csv"
    query = urlencode(sorted({"antiguedad": "30", "corte": cutoff.isoformat(), "comparar": "40", "conservar": ids[1], "orden": "tamano"}.items()))
    with web_session(candidate, data) as request:
        page = request("/historial/copia?" + query)
        require((route + "?" + query).replace("&", "&amp;").encode() in page, "El enlace CSV perdió las opciones elegidas.")
        raw = request(route + "?" + query)
        require(raw == command(candidate, *args, *selected, "-retention-csv"), "El CSV web difiere de terminal.")
        request(route + "?antiguedad=30&conservar=no-figura", status=422)
    for extension, expected, flags in (("json", raw_json, ()), ("csv", raw, ("-retention-csv",))):
        path = root / f"caducidad revisión.{extension}"
        require(command(candidate, *args, *selected, *flags, "-retention-out", path.name, cwd=root) == b"" and
                path.read_bytes() == expected, "Guardar la vista previa cambió sus bytes.")
        command(candidate, *args, *selected, *flags, "-retention-out", path, status=1)
        require(path.read_bytes() == expected, "Una vista previa reemplazó el archivo existente.")
    incomplete = root / "vista previa rechazada.json"
    command(candidate, *args, "-retention-out", incomplete, status=1)
    command(candidate, *args, "-retention-days", "30", "-retention-exclude", "sin-registro-ficticio",
            "-retention-out", incomplete, status=1)
    command(candidate, *args, *selected, "-retention-key", preview["archive_key"], "-retention-zip", root / "incompatible.zip",
            "-retention-out", incomplete, status=1)
    require(not incomplete.exists() and not (root / "incompatible.zip").exists() and not list(root.glob("*.pendiente")),
            "Una vista previa rechazada dejó archivos de salida o temporales.")
    rows = list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))
    main, comparison, excluded, *records = rows
    require(main["tipo_fila"] == "resumen" and main["plazo_dias"] == "30" and main["orden"] == "size" and
            main["clave_seleccion"] == preview["archive_key"] and main["corte_utc"] == preview["cutoff_utc"],
            "El CSV perdió el corte o la clave de la selección.")
    require(comparison["tipo_fila"] == "comparacion" and comparison["plazo_dias"] == "40" and
            comparison["corte_utc"] == preview["comparison"]["cutoff_utc"] and
            excluded["tipo_fila"] == "exclusion" and excluded["registro_id"] == ids[1],
            "El CSV perdió los datos del segundo plazo o la protección temporal.")
    for csv_row, summary in ((main, preview), (comparison, preview["comparison"])):
        totals = summary["totals"]
        for column, key in (("informes", "reports"), ("ejecuciones", "scan_runs"), ("bytes_informes", "report_bytes"),
                            ("bytes_xml_parcial", "partial_xml_bytes"), ("bytes_diagnosticos", "diagnostic_bytes")):
            require(int(csv_row[column]) == totals[key], "El CSV difiere de los totales JSON.")
    require(len(entries) == len(records), "El CSV omitió una página.")
    for row, entry in zip(records, entries, strict=True):
        name = "'=Sala ficticia" if entry["id"] == ids[0] else entry["name"]
        require(row["tipo_fila"] == "registro" and row["tipo_registro"] == ("informe" if entry["is_report"] else "ejecucion") and
                row["registro_id"] == entry["id"] and row["nombre"] == name and row["fecha_referencia_utc"] == entry["reference_at"] and
                int(row["bytes_evidencias"]) == entry["evidence_bytes"], "El CSV perdió una fila u ordenó distinto del JSON.")
    require(sha256(database) == pristine, "Exportar la selección cambió el historial.")


def exercise_backup_verification_directory(candidate, root):
    data = root / "historial para temporales de verificación"
    archive_path = root / "copia para verificar.zip"
    command(candidate, "-data-dir", data, "-import-xml", candidate.parent / EXAMPLES[0])
    command(candidate, "-data-dir", data, "-backup-zip", archive_path)
    options = ("-verify-backup", archive_path, "-backup-evidence", "-backup-json")
    expected = command(candidate, *options)
    expected_hash = sha256(archive_path)
    require(json.loads(expected)["evidence"]["verified"] == 2, "Faltan huellas válidas en el ZIP de prueba.")
    missing = root / "carpeta temporal ausente"
    scratch = root / "volumen temporal ñ"
    scratch.mkdir()
    sentinel = scratch / "archivo de prueba ajeno"
    sentinel.write_bytes(b"Se conserva.\n")
    env = dict(os.environ, TMPDIR=str(missing), TEMP=str(missing), TMP=str(missing))
    unavailable = subprocess.run([candidate, *options], env=env, capture_output=True, timeout=30)
    require(unavailable.returncode == 1, "La prueba no reprodujo la carpeta temporal ausente.")
    preferred = subprocess.run([candidate, *options, "-verify-temp-dir", scratch], env=env, capture_output=True, timeout=30)
    require(preferred.returncode == 0 and preferred.stdout == expected,
            "La verificación en el destino alternativo no coincide: " + preferred.stderr.decode("utf-8", "replace"))
    relative = subprocess.run([candidate, "-verify-backup", archive_path.name, "-backup-evidence", "-backup-json",
                               "-verify-temp-dir", scratch.name], env=env, cwd=root, capture_output=True, timeout=30)
    require(relative.returncode == 0 and relative.stdout == expected,
            "La verificación con rutas relativas falló: " + relative.stderr.decode("utf-8", "replace"))
    command(candidate, *options, "-verify-temp-dir", missing, status=1)
    command(candidate, "-verify-temp-dir", scratch, status=1)
    database = data / "historial.db"
    plain = json.loads(command(candidate, "-verify-backup", database, "-backup-json", "-verify-temp-dir", missing))
    require(plain["reports"] == 1, "La verificación directa pasó a necesitar una carpeta temporal.")
    mismatch = root / "copia con huella distinta.zip"
    with zipfile.ZipFile(archive_path) as source, zipfile.ZipFile(mismatch, "w") as rejected:
        rejected.writestr("historial.db", source.read("historial.db"))
        rejected.writestr("SHA256SUMS", "0" * 64 + "  historial.db\n")
    command(candidate, "-verify-backup", mismatch, "-verify-temp-dir", scratch, status=1)
    require(list(scratch.iterdir()) == [sentinel] and sentinel.read_bytes() == b"Se conserva.\n" and
            not missing.exists() and sha256(archive_path) == expected_hash,
            "Verificar dejó un temporal o cambió los archivos de origen.")


def exercise_save_external_recovery(candidate, root):
    source = root / "historial para exportar"
    data = root / "historial para registrar copias"
    paths = (candidate.parent / name for name in EXAMPLES)
    source_report, local_report = paths
    origin_flags, target_flags = ("-data-dir", source), ("-data-dir", data)
    command(candidate, *origin_flags, "-import-xml", source_report)
    command(candidate, *target_flags, "-import-xml", local_report)
    backup = root / "copia SQLite de origen"
    zipped = root / "copia ZIP de origen.zip"
    command(candidate, *origin_flags, "-backup-dir", backup)
    command(candidate, *origin_flags, "-backup-zip", zipped)
    raw = backup / "historial.db"
    source_paths = (source / "historial.db", raw, zipped)
    original_hashes = [sha256(path) for path in source_paths]
    target_hash = sha256(data / "historial.db")
    recoveries = data / "recuperaciones"

    command(candidate, *target_flags, "-save-recovery", zipped, "-restore", zipped, status=1)
    command(candidate, *target_flags, "-save-recovery", zipped, "-backup-sha256", "0" * 64, status=1)
    require(not recoveries.exists() or not list(recoveries.iterdir()), "Una copia rechazada dejó archivos recuperados.")

    with web_session(candidate, data) as request:
        receipts = []
        for item in (zipped, raw, backup):
            details = json.loads(command(candidate, "-verify-backup", item, "-backup-evidence", "-backup-json"))
            receipt = json.loads(command(candidate, *target_flags, "-save-recovery", item, "-backup-evidence",
                                         "-backup-sha256", details["sha256"]))
            folder = recoveries / receipt["id"]
            require(set(file.name for file in folder.iterdir()) == {"historial.db", "origen.json"} and
                    receipt["origin"]["filename"] == item.name and receipt["origin"]["sha256"] == details["sha256"] == sha256(folder / "historial.db"),
                    "La recuperación desde terminal perdió bytes o procedencia.")
            receipts.append(receipt)
        require(len({receipt["id"] for receipt in receipts}) == 3, "Las copias sobrescribieron un identificador anterior.")
        page = request("/historial/copia")
        require(b"Abrir historial recuperado" not in page and all(receipt["id"].encode() in page for receipt in receipts),
                "El registro no aparece en Copias recuperadas o inició una sesión.")
        listed = json.loads(command(candidate, *target_flags, "-list-recoveries"))
        require(sorted(listed["recoveries"], key=lambda row: row["id"]) == sorted(receipts, key=lambda row: row["id"]),
                "El acta de recuperación difiere de su entrada en la lista.")
        damaged = root / "copia SQLite con evidencia ficticia cambiada.db"
        damaged.write_bytes(raw.read_bytes())
        with closing(sqlite3.connect(damaged)) as conn, conn:
            conn.execute("UPDATE imports SET original_xml = ?", (b"Evidencia modificada para la prueba",))
        command(candidate, *target_flags, "-save-recovery", damaged, "-backup-evidence", status=1)
        require({folder.name for folder in recoveries.iterdir()} == {receipt["id"] for receipt in receipts},
                "Registrar una copia con diferencias dejó archivos recuperados.")
    require([sha256(path) for path in source_paths] == original_hashes and sha256(data / "historial.db") == target_hash,
            "Registrar copias cambió el historial principal o un respaldo original.")


def exercise_report_file_exports(candidate, root):
    data = root / "historial para exportar informes originales"
    args = ("-data-dir", data)
    inputs = tuple(value for name in EXAMPLES for value in ("-import-xml", candidate.parent / name))
    base, current = [item["id"] for item in json.loads(command(candidate, *args, *inputs, "-import-json"))["reports"]]
    database = data / "historial.db"
    pristine = sha256(database)
    available = (("xml", "xml"), ("html", "descargar"))
    with web_session(candidate, data) as request:
        for extension, action in available:
            path = root / f"informe original ñ.{extension}"
            options = (*args, f"-report-{extension}", base)
            expected = request(f"/informes/{base}/{action}")
            require(expected == command(candidate, *options), "El archivo original de terminal difiere de la descarga.")
            require(command(candidate, *options, "-report-out", path) == b"" and path.read_bytes() == expected,
                    "Guardar el archivo original cambió sus bytes.")
            command(candidate, *options, "-report-out", path, status=1)
            require(path.read_bytes() == expected, "Repetir la exportación reemplazó el original guardado.")
        for index, address in enumerate(("", "2001:db8::20")):
            options = (*args, "-compare-base", base, "-compare-with", current)
            query = {"base": base, "comparado": current, "formato": "json"}
            if address:
                options += ("-compare-ip", address)
                query["ip"] = address
            expected = request("/comparar?" + urlencode(query))
            path = root / f"comparacion-{index}.json"
            require(expected == command(candidate, *options) and
                    command(candidate, *options, "-report-out", path) == b"" and path.read_bytes() == expected,
                    "La comparación JSON guardada difiere de la descarga.")
    require(sha256(database) == pristine, "Exportar los informes cambió el historial.")
    absent = root / "exportación rechazada"
    command(candidate, *args, "-report-xml", base, "-report-html", base, "-report-out", absent, status=1)
    command(candidate, *args, "-report-xml", "informe-ausente", "-report-out", absent, status=1)
    with closing(sqlite3.connect(database)) as conn, conn:
        conn.execute("UPDATE imports SET original_xml = ?, report_html = ? WHERE id = ?", (b"XML de prueba cambiado", b"HTML de prueba cambiado", base))
    for extension, _ in available:
        command(candidate, *args, f"-report-{extension}", base, "-report-out", absent, status=1)
    require(not absent.exists() and not list(root.glob("cyberscanner-export-*.pendiente")),
            "Un informe rechazado dejó un destino incompleto.")
    wide = "x" * (4 * 1024 * 1024 - 1) + "ñ, límite de fragmento…"
    expected = wide.encode()
    expected_hash = hashlib.sha256(expected).hexdigest()
    original_html = (*args, "-report-html", base)
    for index, (html, stored_hash) in enumerate(((wide, expected_hash), (expected, ""), (expected, "0" * 64))):
        with closing(sqlite3.connect(database)) as conn, conn:
            conn.execute("UPDATE imports SET report_html = ?, html_sha256 = ? WHERE id = ?", (html, stored_hash, base))
        before = sha256(database)
        path = root / f"informe amplio {index}.html"
        if index < 2:
            command(candidate, *original_html, "-report-out", path)
            require(path.read_bytes() == expected, "La exportación perdió bytes del HTML amplio.")
        else:
            command(candidate, *original_html, "-report-out", path, status=1)
            require(not path.exists() and not list(root.glob("cyberscanner-export-*.pendiente")),
                    "Una huella distinta dejó un archivo de exportación parcial.")
        require(sha256(database) == before, "Exportar un HTML amplio cambió el historial.")


def exercise_report_list_file(candidate, root):
    data = root / "historial para listado de informes JSON"
    args = ("-data-dir", data)
    names = tuple(value for name in EXAMPLES for value in ("-import-xml", candidate.parent / name))
    for _ in range(4):
        command(candidate, *args, *(names * 4))
    options = (*args, "-list-reports")
    cases = (
        ((), 32),
        (("-report-page", "2", "-report-sort-size"), 7),
        (("-report-query", EXAMPLES[1]), 16),
        (("-report-query", "filtro sin coincidencias", "-report-page", "1"), 0),
    )
    for index, (filters, count) in enumerate(cases):
        target = root / f"listado {index}.json"
        expected = command(candidate, *options, *filters)
        require(len(json.loads(expected)["reports"]) == count, "El historial de prueba no contiene las filas esperadas.")
        require(command(candidate, *options, *filters, "-report-out", target) == b"" and target.read_bytes() == expected,
                "El listado JSON guardado cambió el documento de terminal.")
        command(candidate, *options, *filters, "-report-out", target, status=1)
        require(target.read_bytes() == expected, "Guardar de nuevo reemplazó el listado anterior.")
    absent = root / "listado incompleto.json"
    with closing(sqlite3.connect(data / "historial.db")) as conn, conn:
        conn.execute("UPDATE imports SET imported_at = 'fecha de prueba ilegible' WHERE rowid = (SELECT min(rowid) FROM imports)")
    command(candidate, *options, "-report-sort-size", "-report-out", absent, status=1)
    require(not absent.exists() and not list(root.glob("cyberscanner-export-*.pendiente")),
            "Una fecha no legible dejó un listado a medio escribir.")


def exercise_host_index_audit(candidate, root, check_rebuild=False, check_from_xml=False, check_web=False):
    data = root / "historial para auditar el índice"
    args = ("-data-dir", data)
    inputs = tuple(value for name in EXAMPLES for value in ("-import-xml", candidate.parent / name))
    reports = json.loads(command(candidate, *args, *inputs, "-import-json"))["reports"]
    missing, extra = sorted(item["id"] for item in reports)
    flags = (*args, "-audit-host-index")
    pristine = json.loads(command(candidate, *flags))
    require(pristine["reports_checked"] == 2 and pristine["reports_with_issues"] == 0 and not pristine["issues"],
            "El índice de los informes importados presenta diferencias.")
    route = "/historial/copia/revisar-indice"
    if check_web:
        with web_session(candidate, data) as request:
            page = request("/historial/copia")
            require(f'formaction="{route}"'.encode() in page, "La sección de almacenamiento no enlaza la auditoría del índice.")
            request(route, form={"csrf": "incorrecto"}, status=403)
            valid = request(route, form={"csrf": read_csrf(page)})
            require(b"Los t\xc3\xa9rminos del \xc3\xadndice coinciden" in valid, "La auditoría web no confirmó un índice coherente.")
    database = data / "historial.db"
    evidence_before = command(candidate, *args, "-audit-history")
    with closing(sqlite3.connect(database)) as conn, conn:
        expected_terms = conn.execute("SELECT report_id, term FROM report_host_terms ORDER BY report_id, term").fetchall()
        term, = conn.execute("SELECT term FROM report_host_terms WHERE report_id = ? ORDER BY term LIMIT 1", (missing,)).fetchone()
        conn.execute("DELETE FROM report_host_terms WHERE term = ? AND report_id = ?", (term, missing))
        conn.execute("INSERT INTO report_host_terms(term, report_id) VALUES (?, ?)", ("nombre-ficticio.example.test", extra))
        conn.execute("INSERT INTO report_host_terms(term, report_id) VALUES (?, ?)", ("termino-ficticio.example.test", "informe-ausente"))
    altered = sha256(database)
    complete = json.loads(command(candidate, *flags, status=1))
    require(complete["reports_checked"] == complete["reports_with_issues"] == 2 and
            complete["missing_terms"] == complete["extra_terms"] == complete["orphan_terms"] == 1 and
            complete["issues"] == [{"report_id": missing, "missing_terms": 1, "extra_terms": 0},
                                   {"report_id": extra, "missing_terms": 0, "extra_terms": 1}],
            "La auditoría cambió la clasificación de las diferencias.")
    if check_web:
        with web_session(candidate, data) as request:
            form = {"csrf": read_csrf(request("/historial/copia"))}
            page = request(route, form=form, status=422)
            require(all(f'/informes/{id}/evidencias'.encode() in page for id in (missing, extra)),
                    "La auditoría web no enlaza a los informes con diferencias.")
            require(b"T\xc3\xa9rminos sin informe</dt><dd>1</dd>" in page and
                    request(route + "?formato=json", form=form) == command(candidate, *flags, "-audit-limit", "100", status=1),
                    "El acta web perdió los términos sin informe o difiere de terminal.")
    flags = (*flags, "-audit-limit", "1")
    limited = command(candidate, *flags, status=1)
    require(json.loads(limited) == dict(complete, issues=complete["issues"][:1], omitted_issues=1),
            "El límite de la auditoría cambió los totales.")
    destination = root / "auditoría del índice.json"
    require(command(candidate, *flags, "-audit-out", destination, status=1) == b"" and destination.read_bytes() == limited,
            "El acta de auditoría del índice cambió al guardarla.")
    command(candidate, *flags, "-audit-history", status=1)
    require(sha256(database) == altered and command(candidate, *args, "-audit-history") == evidence_before,
            "Auditar el índice cambió el historial o sus evidencias.")
    if check_rebuild:
        rebuild = (*args, "-rebuild-host-index")
        absent = root / "historial ausente para reconstruir"
        command(candidate, "-data-dir", absent, "-rebuild-host-index", status=1)
        require(not absent.exists(), "Reconstruir el índice creó un historial que faltaba.")
        with closing(sqlite3.connect(database)) as conn, conn:
            cached, = conn.execute("SELECT host_search FROM imports WHERE id = ?", (extra,)).fetchone()
            conn.execute("UPDATE imports SET host_search = ? WHERE id = ?", (b"\xff", extra))
        blocked = sha256(database)
        command(candidate, *rebuild, status=1)
        require(sha256(database) == blocked, "Un fallo en la reconstrucción aplicó cambios parciales.")
        with closing(sqlite3.connect(database)) as conn, conn:
            conn.execute("UPDATE imports SET host_search = ? WHERE id = ?", (cached, extra))
        require(json.loads(command(candidate, *args, "-audit-host-index", status=1)) == complete,
                "El intento anterior modificó los términos del índice.")
        expected = {"schema_version": 1, "reports_indexed": 2, "terms_indexed": len(expected_terms)}
        for _ in range(2):
            require(json.loads(command(candidate, *rebuild)) == expected, "La reconstrucción perdió los recuentos del índice.")
            with closing(sqlite3.connect(database)) as conn:
                terms = conn.execute("SELECT report_id, term FROM report_host_terms ORDER BY report_id, term").fetchall()
            require(terms == expected_terms, "La reconstrucción cambió los términos válidos.")
        require(json.loads(command(candidate, *args, "-audit-host-index")) == pristine and
                command(candidate, *args, "-audit-history") == evidence_before,
                "Reconstruir no dejó un índice coherente o cambió las evidencias.")
    if check_from_xml:
        rebuild = (*args, "-rebuild-host-index-from-xml")
        with closing(sqlite3.connect(database)) as conn, conn:
            conn.execute("UPDATE imports SET host_search = ? WHERE id = ?", ("\nreemplazo-ficticio.example.test\n", extra))
            conn.execute("DELETE FROM report_host_terms WHERE report_id = ?", (extra,))
            conn.execute("INSERT INTO report_host_terms (term, report_id) VALUES (?, ?)", ("reemplazo-ficticio.example.test", extra))
        expected = {"schema_version": 1, "reports_indexed": 2, "terms_indexed": len(expected_terms), "refreshed_metadata": 1}
        require(json.loads(command(candidate, *rebuild)) == expected, "Reconstruir desde XML no restableció los metadatos.")
        with closing(sqlite3.connect(database)) as conn:
            require(conn.execute("SELECT report_id, term FROM report_host_terms ORDER BY report_id, term").fetchall() == expected_terms,
                    "La reconstrucción desde XML cambió los términos válidos.")
        require(command(candidate, *args, "-audit-history") == evidence_before and
                json.loads(command(candidate, *args, "-audit-host-index")) == pristine,
                "La reconstrucción no dejó un índice coherente y las evidencias intactas.")
        with closing(sqlite3.connect(database)) as conn, conn:
            conn.execute("UPDATE imports SET original_xml = ? WHERE id = ?", (b"XML ficticio cambiado para comprobar la huella", extra))
        blocked = sha256(database)
        command(candidate, *rebuild, status=1)
        require(sha256(database) == blocked, "Una huella distinta dejó cambios parciales en el índice o en sus metadatos.")


def exercise_host_index_xml_audit(candidate, root, check_web=False, check_rebuild_web=False):
    data = root / "historial para cotejar el índice con XML"
    args = ("-data-dir", data)
    sample = candidate.parent / EXAMPLES[0]
    records = json.loads(command(candidate, *args, *(("-import-xml", sample) * 8), "-import-json"))["reports"]
    coupled, cached, changed, unrecorded, missing, invalid, over_limit, intact = (entry["id"] for entry in records)
    database = data / "historial.db"
    forged = "equipo-ficticio.example.test"
    malformed = b"<inventario-ficticio>"
    with closing(sqlite3.connect(database)) as conn, conn:
        terms, = conn.execute("SELECT count(*) FROM report_host_terms WHERE report_id = ?", (intact,)).fetchone()
        require(terms > 1, "Faltan términos originales en la prueba de auditoría.")
        conn.executemany("UPDATE imports SET host_search = ? WHERE id = ?", [("\n" + forged + "\n", key) for key in (coupled, cached)])
        conn.execute("DELETE FROM report_host_terms WHERE report_id = ?", (coupled,))
        conn.execute("INSERT INTO report_host_terms(term, report_id) VALUES (?, ?)", (forged, coupled))
        conn.execute("UPDATE imports SET original_xml = ? WHERE id = ?", (b"otro XML ficticio", changed))
        conn.execute("UPDATE imports SET xml_sha256 = '' WHERE id = ?", (unrecorded,))
        conn.execute("UPDATE imports SET original_xml = X'' WHERE id = ?", (missing,))
        conn.execute("UPDATE imports SET original_xml = ?, xml_sha256 = ? WHERE id = ?",
                     (malformed, hashlib.sha256(malformed).hexdigest(), invalid))
        conn.execute("UPDATE imports SET original_xml = zeroblob(?) WHERE id = ?", (4 * 1024 * 1024 + 1, over_limit))
    original = sha256(database)
    shallow = json.loads(command(candidate, *args, "-audit-host-index", status=1))
    require([row["report_id"] for row in shallow["issues"]] == [cached] and "xml_evidence" not in shallow,
            "La auditoría habitual cambió su alcance o detectó el caso acoplado incorrectamente.")
    flags = (*args, "-audit-host-index-from-xml")
    full = command(candidate, *flags, status=1)
    audit = json.loads(full)
    expected = {"verified": 3, "metadata_changed": 2, "missing": 1, "unrecorded": 1, "changed": 1, "invalid": 1, "over_limit": 1}
    require(audit["xml_evidence"] == expected and audit["reports_checked"] == 8 and audit["reports_with_issues"] == 7 and
            audit["missing_terms"] == terms and audit["extra_terms"] == 1, "La auditoría XML confundió evidencias, metadatos o términos.")
    details = {row["report_id"]: row for row in audit["issues"]}
    require(details[coupled] == {"report_id": coupled, "missing_terms": terms, "extra_terms": 1, "metadata_changed": True} and
            details[cached] == {"report_id": cached, "missing_terms": 0, "extra_terms": 0, "metadata_changed": True},
            "La auditoría no distinguió metadatos cambiados de un índice incompleto.")
    for identifier, problem in ((changed, "changed"), (unrecorded, "unrecorded"), (missing, "missing"),
                                (invalid, "invalid"), (over_limit, "over_limit")):
        require(details[identifier] == {"report_id": identifier, "missing_terms": 0, "extra_terms": 0, "xml_problem": problem},
                "Un XML sin verificar se usó para dar diferencias del índice.")
    path = root / "acta de auditoría de XML.json"
    command(candidate, *flags, "-audit-out", path, status=1)
    require(path.read_bytes() == full, "El acta guardada perdió los resultados de la auditoría XML.")
    limited = json.loads(command(candidate, *flags, "-audit-limit", "2", status=1))
    require(limited == dict(audit, issues=audit["issues"][:2], omitted_issues=5) and sha256(database) == original,
            "El límite cambió los totales o la auditoría modificó el historial.")
    command(candidate, *flags, "-audit-host-index", status=1)
    audit_route = "/historial/copia/revisar-indice"
    rebuild_route = "/historial/copia/reconstruir-indice"
    if check_web or check_rebuild_web:
        with web_session(candidate, data) as request:
            form = {"csrf": read_csrf(request("/historial/copia"))}
            view = request(audit_route, form=form, status=422)
            require(b'name="referencia" value="xml"' in view and b"XML originales</h3>" not in view,
                    "La auditoría inicial no permite cambiar de referencia.")
            proof = dict(form, referencia="xml")
            request(audit_route, form=dict(proof, csrf="incorrecto"), status=403)
            request(audit_route, form=dict(proof, referencia="otra"), status=400)
            deep = request(audit_route, form=proof, status=422)
            require(b"XML verificados y le" in deep and b"Informes con metadatos distintos</dt><dd>2</dd>" in deep and
                    b"XML con huella distinta" in deep and f'href="/informes/{coupled}/evidencias"'.encode() in deep and
                    b'type="hidden" name="referencia" value="xml"' in deep,
                    "El resultado web perdió el estado de los XML, los enlaces o la referencia del acta.")
            require(request(audit_route + "?formato=json", form=proof) == full, "El acta de cotejo web difiere de terminal.")
            if check_rebuild_web:
                require(rebuild_route.encode() not in deep, "Se ofreció reconstruir sin XML verificados.")
                denied = request(rebuild_route, form=form, status=422)
                require("La reconstrucción se detuvo".encode() in denied and sha256(database) == original,
                        "La reconstrucción web rechazada cambió el historial o no explicó la causa.")
        require(sha256(database) == original, "La auditoría web cambió el historial.")

    clean = sample.read_bytes()
    with closing(sqlite3.connect(database)) as conn, conn:
        conn.execute("UPDATE imports SET original_xml = ?, xml_sha256 = ?", (clean, hashlib.sha256(clean).hexdigest()))
    if check_rebuild_web:
        with web_session(candidate, data) as request:
            form = {"csrf": read_csrf(request("/historial/copia"))}
            view = request(audit_route, form=dict(form, referencia="xml"), status=422)
            require(rebuild_route.encode() in view, "Falta la reconstrucción para el índice con discrepancias y XML verificables.")
            before = sha256(database)
            request(rebuild_route, form=dict(form, csrf="incorrecto"), status=403)
            require(sha256(database) == before, "Una reconstrucción sin el formulario válido cambió el historial.")
            revised = request(rebuild_route, form=form)
            require(b"Informes indexados</dt><dd>8</dd>" in revised and b"Informes con metadatos corregidos</dt><dd>2</dd>" in revised,
                    "La reconstrucción web perdió los informes reparados.")
    else:
        revised = json.loads(command(candidate, *args, "-rebuild-host-index-from-xml"))
        require(revised["reports_indexed"] == 8 and revised["refreshed_metadata"] == 2, "La reconstrucción no reparó los metadatos detectados.")
    final = json.loads(command(candidate, *flags))
    require(final["xml_evidence"] == dict.fromkeys(expected, 0) | {"verified": 8} and final["reports_with_issues"] == 0,
            "El cotejo desde XML no quedó limpio tras reconstruir el índice.")


def exercise_backup_host_index(candidate, root):
    data = root / "historial para verificar el índice de una copia"
    args = ("-data-dir", data)
    command(candidate, *args, "-import-xml", candidate.parent / EXAMPLES[0])
    zipped = root / "copia íntegra con índice.zip"
    command(candidate, *args, "-backup-zip", zipped)
    options = ("-verify-backup", zipped, "-backup-json")
    original = json.loads(command(candidate, *options))
    require("host_index" not in original, "La verificación habitual cambió el documento de terminal.")
    aligned = json.loads(command(candidate, *options, "-backup-check-index", "-backup-evidence"))
    expected = json.loads(command(candidate, *args, "-audit-host-index"))
    require(aligned["host_index"] == expected and aligned["evidence"]["verified"] == 2,
            "La auditoría del ZIP difiere de la del historial original.")
    command(candidate, "-backup-check-index", status=1)

    changed = root / "copia con un término ausente.db"
    with zipfile.ZipFile(zipped) as archive:
        changed.write_bytes(archive.read("historial.db"))
    with closing(sqlite3.connect(changed)) as conn, conn:
        term, report = conn.execute("SELECT term, report_id FROM report_host_terms ORDER BY term LIMIT 1").fetchone()
        conn.execute("DELETE FROM report_host_terms WHERE term = ? AND report_id = ?", (term, report))
    before = sha256(changed)
    options = ("-verify-backup", changed, "-backup-check-index", "-backup-evidence", "-backup-json")
    artifact = root / "acta de copia con índice incompleto.json"
    verification = json.loads(command(candidate, *options, "-backup-receipt", artifact, status=1))
    receipt = json.loads(artifact.read_bytes())
    require(verification["host_index"]["issues"] == [{"report_id": report, "missing_terms": 1, "extra_terms": 0}] and
            verification["evidence"]["verified"] == 2 and verification["evidence"]["changed"] == 0,
            "La verificación confunde las diferencias del índice con una evidencia original modificada.")
    require(receipt["result"] == "discrepancies" and verification.pop("schema_version") == 1 and
            receipt["verification"] == verification and sha256(changed) == before,
            "El acta perdió la diferencia del índice o cambió la copia.")


def exercise_backup_host_xml(candidate, root, check_web=False):
    data = root / "historial para el índice de una copia desde XML"
    args = ("-data-dir", data)
    sample = candidate.parent / EXAMPLES[0]
    batch = ("-import-xml", sample) * 2
    rows = json.loads(command(candidate, *args, *batch, "-import-json"))["reports"]
    matched, damaged = (row["id"] for row in rows)
    database = data / "historial.db"
    legacy = root / "copia anterior al índice.db"
    legacy.write_bytes(database.read_bytes())
    with closing(sqlite3.connect(legacy)) as conn, conn:
        conn.executescript("DROP TABLE report_host_terms; ALTER TABLE retention_holds DROP COLUMN reason; PRAGMA user_version=17;")
    deep = ("-backup-check-index-from-xml",)
    old = json.loads(command(candidate, "-verify-backup", legacy, "-backup-json", *deep))
    require(old["history_schema_version"] == 17 and old["index_unavailable"] and "host_index" not in old,
            "El acta no indicó que la copia antigua carece de índice.")
    good = root / "copia con XML e índice íntegros.zip"
    command(candidate, *args, "-backup-zip", good)
    receipt = json.loads(command(candidate, "-verify-backup", good, "-backup-json", *deep, "-backup-evidence"))
    expected = json.loads(command(candidate, *args, "-audit-host-index-from-xml"))
    require(receipt["host_index"] == expected and receipt["evidence"]["verified"] == 4,
            "Cotejar el índice de la copia no reprodujo la auditoría del historial.")
    good_restore = root / "copia recuperada con XML verificados"
    command(candidate, "-restore", good, "-restore-only", "-data-dir", good_restore, *deep)

    with closing(sqlite3.connect(database)) as conn, conn:
        known = "dato-guardado-ficticio.example.test"
        conn.execute("UPDATE imports SET host_search = ? WHERE id = ?", ("\n" + known + "\n", matched))
        conn.execute("DELETE FROM report_host_terms WHERE report_id = ?", (matched,))
        conn.execute("INSERT INTO report_host_terms(term, report_id) VALUES (?, ?)", (known, matched))
        conn.execute("UPDATE imports SET original_xml = ? WHERE id = ?", (b"XML ficticio cambiado", damaged))
    intact = sha256(database)
    altered = root / "copia con índice y XML alterados.zip"
    command(candidate, *args, "-backup-zip", altered)
    sha = sha256(altered)
    verify = ("-verify-backup", altered)
    shallow = json.loads(command(candidate, *verify, "-backup-check-index", "-backup-json"))
    require(shallow["host_index"]["reports_with_issues"] == 0, "El índice y los metadatos de prueba deben coincidir entre sí.")
    file = root / "acta de copia cotejada con XML.json"
    audited = json.loads(command(candidate, *verify, *deep, "-backup-json", "-backup-receipt", file, status=1))
    expected = json.loads(command(candidate, *args, "-audit-host-index-from-xml", status=1))
    require(audited["host_index"] == expected and expected["xml_evidence"]["changed"] == 1 and
            expected["xml_evidence"]["metadata_changed"] == 1 and json.loads(file.read_bytes())["result"] == "discrepancies",
            "La copia cotejada desde XML no detectó las dos clases de discrepancias.")
    command(candidate, *verify, *deep, "-backup-check-index", status=1)
    rejected = root / "copia rechazada por el cotejo XML"
    command(candidate, "-restore", altered, "-restore-only", "-data-dir", rejected, *deep, status=1)
    command(candidate, *args, "-save-recovery", altered, *deep, status=1)
    copies = data / "recuperaciones"
    require(not rejected.exists() and not list(copies.iterdir()), "Una discrepancia de los XML dejó una recuperación parcial.")
    saved = json.loads(command(candidate, *args, "-save-recovery", altered, "-backup-check-index"))
    checked = json.loads(command(candidate, *args, "-verify-recovery", saved["id"], *deep, status=1))
    require(checked["verification"]["host_index"] == expected and checked["result"] == "discrepancies" and
            sha256(altered) == sha and sha256(database) == intact, "El acta perdió la comparación o cambió una base de origen.")
    if check_web:
        base = "/historial/copia"
        recovery = copies / saved["id"]
        payload = altered.read_bytes()
        with web_session(candidate, data) as request:
            markup = request(base)
            require(markup.count(b'<option value="xml">Cotejar con los XML originales</option>') == 2,
                    "Falta la opción de cotejo en el archivo o la copia guardada.")
            form = {"csrf": read_csrf(markup), "comprobar_indice": "xml"}
            plain = json.loads(request(base + "/verificar?formato=json", form=dict(form, comprobar_indice=""), backup_zip=payload))
            require(plain["result"] == "structural_only" and "host_index" not in plain["verification"],
                    "La selección vacía comprobó el índice.")
            report = request(base + "/verificar", form=form, backup_zip=payload, status=422)
            require(b"Informes con metadatos distintos</dt><dd>1</dd>" in report and
                    b"XML con huella distinta</dt><dd>1</dd>" in report and damaged.encode() in report,
                    "El resultado web no distinguió los metadatos y los XML.")
            downloaded = json.loads(request(base + "/verificar?formato=json", form=form, backup_zip=payload))
            require(downloaded["result"] == "discrepancies" and audited.pop("schema_version") == 1 and
                    downloaded["verification"] == audited, "El acta de cotejo de una copia difiere de terminal.")
            for action in ("/recuperar", "/guardar-recuperacion"):
                request(base + action, form=form, backup_zip=payload, status=422)
                require(list(copies.iterdir()) == [recovery], "El cotejo web rechazado dejó una copia guardada.")
            listing = base + "/verificar-recuperacion"
            saved_form = dict(form, copia=saved["id"])
            request(listing, form=saved_form, status=422)
            browser = json.loads(request(listing + "?formato=json", form=saved_form))
            require(compare_recovery_receipts(browser, checked), "El cotejo de la copia guardada difiere de terminal.")
            prior = request(base + "/verificar", form=form, backup_zip=legacy.read_bytes())
            require(b"El esquema de la copia es anterior al" in prior, "La interfaz ocultó la ausencia del índice antiguo.")
            request(base + "/guardar-recuperacion", form=form, backup_zip=good.read_bytes())
            require(len(list(copies.iterdir())) == 2, "El cotejo web rechazó la copia íntegra.")
        require(sha256(database) == intact and sha256(altered) == sha, "El cotejo web modificó un historial de origen.")


def exercise_recovery_host_index(candidate, root):
    data = root / "historial para comprobar recuperaciones"
    args = ("-data-dir", data)
    index = ("-backup-check-index",)
    command(candidate, *args, "-import-xml", candidate.parent / EXAMPLES[0])
    original = sha256(data / "historial.db")
    zipped = root / "copia con índice íntegro.zip"
    command(candidate, *args, "-backup-zip", zipped)
    entry = json.loads(command(candidate, *args, "-save-recovery", zipped, *index, "-backup-evidence"))
    related = data / "recuperaciones"
    database = related / entry["id"] / "historial.db"
    folders = list(related.iterdir())
    verify = (*args, "-verify-recovery", entry["id"])
    clean = json.loads(command(candidate, *verify, *index))
    require(clean["result"] == "verified" and clean["verification"]["host_index"]["reports_checked"] == 1,
            "Una copia coherente no registró la auditoría solicitada.")
    with closing(sqlite3.connect(database)) as conn:
        require(conn.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal", "La prueba necesita un WAL activo.")
        conn.execute("PRAGMA wal_autocheckpoint=0")
        term, report = conn.execute("SELECT term, report_id FROM report_host_terms ORDER BY term LIMIT 1").fetchone()
        database_hash = sha256(database)
        conn.execute("DELETE FROM report_host_terms WHERE term = ? AND report_id = ?", (term, report))
        conn.commit()
        wal = database.with_name("historial.db-wal")
        wal_hash = sha256(wal)
        receipt_file = root / "acta de la recuperación.json"
        command(candidate, *verify, *index, "-recovery-out", receipt_file, status=1)
        receipt = json.loads(receipt_file.read_bytes())
        before = json.loads(command(candidate, *verify))
        issue = {"report_id": report, "missing_terms": 1, "extra_terms": 0}
        require(receipt["result"] == "discrepancies" and receipt["verification"]["host_index"]["issues"] == [issue] and
                before["result"] == "verified" and "host_index" not in before["verification"] and
                receipt["verification"]["evidence"]["verified"] == 2,
                "El acta no distinguió una modificación del índice confirmada en WAL.")
        changed_zip = root / "copia con un término ausente.zip"
        command(candidate, *args, "-export-recovery", entry["id"], "-recovery-out", changed_zip)
        require(sha256(database) == database_hash and sha256(wal) == wal_hash, "La auditoría cambió la copia o su WAL.")
    changed_folder = root / "copia extraída"
    with zipfile.ZipFile(changed_zip) as archive:
        archive.extractall(changed_folder)
    changed_db = changed_folder / "historial.db"
    for source in (changed_zip, changed_db, changed_folder):
        destination = root / "destino que debe seguir libre"
        blocked = subprocess.run([candidate, "-restore", source, "-data-dir", destination, "-restore-only",
                                  *index, "-backup-evidence"], capture_output=True, timeout=30)
        require(blocked.returncode == 1 and "índice de equipos" in blocked.stderr.decode("utf-8", "replace") and
                not destination.exists(), "Se aceptó una recuperación con diferencias en el índice o quedó un destino parcial.")
    command(candidate, *args, "-save-recovery", changed_zip, *index, status=1)
    require(list(related.iterdir()) == folders and sha256(data / "historial.db") == original,
            "La recuperación rechazada cambió el historial o la lista de copias.")

    old = root / "copia de esquema anterior.db"
    with zipfile.ZipFile(zipped) as archive:
        old.write_bytes(archive.read("historial.db"))
    with closing(sqlite3.connect(old)) as conn, conn:
        conn.executescript("DROP TABLE report_host_terms; ALTER TABLE retention_holds DROP COLUMN reason; PRAGMA user_version=17;")
    legacy = root / "historial anterior recuperado"
    command(candidate, "-restore", old, "-data-dir", legacy, "-restore-only", *index, "-backup-evidence")
    require(sha256(old) == sha256(legacy / "historial.db"), "La recuperación cambió la copia anterior antes de abrirla.")
    with web_session(candidate, legacy) as request:
        require(report.encode() in request("/"), "La copia anterior perdió el informe al migrar.")
    restored = json.loads(command(candidate, "-data-dir", legacy, "-audit-host-index"))
    require(restored["reports_checked"] == 1 and restored["reports_with_issues"] == 0,
            "La migración de la copia anterior no reconstruyó el índice.")


def exercise_history_compact(candidate, root):
    data = root / "historial para compactar"
    args = ("-data-dir", data)
    compact = (*args, "-compact-history")
    command(candidate, *compact, status=1)
    require(not data.exists(), "Compactar una ruta ausente creó un historial.")
    example = candidate.parent / EXAMPLES[0]
    sample, = json.loads(command(candidate, *args, "-import-xml", example, "-import-json"))["reports"]
    report = sample["id"]
    command(candidate, *compact, "-history-storage", status=1)
    database = data / "historial.db"
    content = b"<html><title>Evidencia ficticia</title>" + b"H" * (8 * 1024 * 1024) + b"</html>"
    fingerprint = hashlib.sha256(content).hexdigest()

    def add_large_report(conn):
        conn.execute("""
            INSERT INTO imports(id, source, version, imported_at, hosts, open_ports, xml_sha256, original_xml,
                                report_html, html_sha256, host_search, observed_at, greeting_services)
            SELECT 'informe-temporal', 'Evidencia ficticia', version, imported_at, hosts, open_ports, xml_sha256, original_xml,
                   ?, ?, host_search, observed_at, greeting_services FROM imports WHERE id = ?
        """, (content, fingerprint, report))

    with closing(sqlite3.connect(database)) as conn, conn:
        conn.execute("UPDATE scan_settings SET retention_days = 180")
        conn.execute("INSERT INTO retention_holds(report_id, protected_at, reason) VALUES (?, ?, ?)",
                     (report, 1_750_000_000_000, "Conservar evidencia ficticia"))
        add_large_report(conn)
        conn.commit()
        conn.execute("DELETE FROM imports WHERE id = 'informe-temporal'")
    intact = command(candidate, *args, "-audit-history")
    table_before = command(candidate, *args, "-list-reports")
    pristine = sha256(database)
    with closing(sqlite3.connect(database)) as writer:
        writer.execute("BEGIN IMMEDIATE")
        blocked = subprocess.run([candidate, *compact], capture_output=True, timeout=15)
        require(blocked.returncode == 1 and "ocupado" in blocked.stderr.decode("utf-8", "replace"),
                "La compactación no explicó el bloqueo de otra escritura.")
        writer.rollback()
    require(sha256(database) == pristine, "La compactación bloqueada modificó el historial.")

    first = json.loads(command(candidate, *compact, cwd=root))
    require(first["schema_version"] == 1 and first["compacted"] and not first["wal_checkpoint_pending"] and
            first["before"]["reusable_bytes"] >= len(content) and first["after"]["reusable_bytes"] == 0 and
            first["before"]["database_bytes"] - first["after"]["database_bytes"] >= 8 * 1024 * 1024,
            "La compactación no reflejó el espacio recuperado.")
    compacted = sha256(database)
    repeated = json.loads(command(candidate, *compact))
    require(not repeated["compacted"] and repeated["before"] == repeated["after"] and sha256(database) == compacted,
            "Compactar sin espacio reutilizable volvió a escribir la base.")

    with closing(sqlite3.connect(database)) as writer, closing(sqlite3.connect(database)) as reader:
        require(writer.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal", "La prueba necesita un WAL activo.")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        add_large_report(writer)
        writer.commit()
        writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        writer.execute("DELETE FROM imports WHERE id = 'informe-temporal'")
        writer.commit()
        reader.execute("BEGIN")
        require(reader.execute("SELECT id FROM imports").fetchall() == [(report,)], "La lectura no fijó la instantánea del WAL.")
        pending = json.loads(command(candidate, *compact))
        require(pending["compacted"] and pending["wal_checkpoint_pending"] and pending["after"]["wal_bytes"] > 0,
                "La compactación no indicó el WAL pendiente durante la lectura.")
        require(reader.execute("SELECT id FROM imports").fetchall() == [(report,)], "La compactación alteró una lectura abierta.")
        reader.rollback()
        completed = json.loads(command(candidate, *compact))
        require(not completed["compacted"] and not completed["wal_checkpoint_pending"] and completed["after"]["wal_bytes"] == 0 and
                completed["after"]["database_bytes"] == first["after"]["database_bytes"],
                "El reintento no consolidó el WAL o no recuperó el espacio.")
        require(writer.execute("PRAGMA journal_mode").fetchone()[0] == "wal", "La compactación cambió el modo del historial.")
        require(writer.execute("SELECT retention_days FROM scan_settings").fetchone()[0] == 180 and
                writer.execute("SELECT report_id, reason FROM retention_holds").fetchall() == [(report, "Conservar evidencia ficticia")],
                "La compactación cambió los ajustes o las protecciones.")
    require(command(candidate, *args, "-audit-history") == intact and command(candidate, *args, "-list-reports") == table_before,
            "La compactación cambió los informes o las huellas conservadas.")


def exercise_history_compact_web(candidate, root):
    data = root / "historial para compactar desde la interfaz"
    args = ("-data-dir", data)
    route = "/historial/copia/compactar"
    names = tuple(arg for example in EXAMPLES for arg in ("-import-xml", candidate.parent / example))
    reports = json.loads(command(candidate, *args, *names, "-import-json"))["reports"]
    kept, expired = (row["id"] for row in reports)
    database = data / "historial.db"
    with closing(sqlite3.connect(database)) as conn, conn:
        conn.execute("UPDATE imports SET report_html = zeroblob(?) WHERE id = ?", (8 * 1024 * 1024, expired))
        conn.commit()
        conn.execute("DELETE FROM imports WHERE id = ?", (expired,))
    evidence = command(candidate, *args, "-audit-history")
    original = sha256(database)
    with web_session(candidate, data) as request:
        require(f'href="{route}"'.encode() in request("/historial/copia"), "Falta el enlace de compactación.")
        review = request(route)
        require(b"Espacio reutilizable en SQLite" in review and b"Compactar historial" in review and sha256(database) == original,
                "La revisión no mostró el espacio o cambió el historial.")
        form = {"csrf": read_csrf(review)}
        request(route, form={"csrf": "incorrecto"}, status=403)
        with closing(sqlite3.connect(database)) as writer:
            writer.execute("BEGIN IMMEDIATE")
            blocked = request(route, form=form, status=409)
            require(b"historial est" in blocked and b"ocupado" in blocked, "La interfaz no explicó el bloqueo.")
            writer.rollback()
        require(sha256(database) == original, "Una solicitud de compactación rechazada cambió el historial.")
        complete = request(route, form=form)
        require(b"Historial compactado." in complete and b"Archivos SQLite antes" in complete and
                b"Archivos SQLite despu" in complete and b"Espacio reutilizable despu" in complete,
                "La interfaz no mostró el resultado completo de compactación.")
        sizes = json.loads(command(candidate, *args, "-history-storage"))
        require(sizes["reusable_bytes"] == 0 and sizes["total_sqlite_bytes"] < 1024 * 1024,
                "La compactación web no recuperó el espacio del informe retirado.")
        after = sha256(database)
        repeated = request(route, form=form)
        require(b"El historial ya estaba compacto." in repeated and sha256(database) == after,
                "Repetir la compactación reescribió el historial sin espacio reutilizable.")
        require(kept.encode() in request("/") and expired.encode() not in request("/"),
                "La compactación web cambió los informes visibles.")
    require(command(candidate, *args, "-audit-history") == evidence, "La compactación web cambió las huellas guardadas.")


def exercise_recovery_host_index_web(candidate, root):
    base = "/historial/copia"
    data = root / "historial para el índice de las copias web"
    args = ("-data-dir", data)
    command(candidate, *args, "-import-xml", candidate.parent / EXAMPLES[0])
    clean = root / "índice íntegro para el navegador.zip"
    command(candidate, *args, "-backup-zip", clean)
    database = data / "historial.db"
    with closing(sqlite3.connect(database)) as conn, conn:
        term, report = conn.execute("SELECT term, report_id FROM report_host_terms ORDER BY term LIMIT 1").fetchone()
        conn.execute("DELETE FROM report_host_terms WHERE term = ? AND report_id = ?", (term, report))
    original = sha256(database)
    altered = root / "índice incompleto para el navegador.zip"
    command(candidate, *args, "-backup-zip", altered)
    entry = json.loads(command(candidate, *args, "-save-recovery", altered))
    recovered = data / "recuperaciones"
    saved = recovered / entry["id"] / "historial.db"
    before = sha256(saved)
    with web_session(candidate, data) as request:
        page = request(base)
        require(page.count(b'name="comprobar_indice"') == 2, "Falta la opción de índice para el archivo o la copia guardada.")
        form = {"csrf": read_csrf(page), "comprobar_evidencias": "1", "comprobar_indice": "1"}
        payload = altered.read_bytes()
        request(base + "/verificar", form=dict(form, csrf="incorrecto"), backup_zip=b"", status=403)
        request(base + "/verificar", form=dict(form, comprobar_indice="no válido"), backup_zip=payload, status=400)
        denied = request(base + "/verificar", form=form, backup_zip=payload, status=422)
        require(b"Informes con diferencias</dt><dd>1</dd>" in denied and b"Huellas verificadas</dt><dd>2</dd>" in denied and
                report.encode() in denied, "La vista no mostró la diferencia del índice y las huellas válidas.")
        from_web = json.loads(request(base + "/verificar?formato=json", form=form, backup_zip=payload))
        from_cli = json.loads(command(candidate, "-verify-backup", altered, "-backup-json", "-backup-evidence", "-backup-check-index", status=1))
        require(from_web["result"] == "discrepancies" and from_cli.pop("schema_version") == 1 and
                from_web["verification"] == from_cli, "El acta web del índice difiere de terminal.")
        for route in ("/recuperar", "/guardar-recuperacion"):
            rejected = request(base + route, form=form, backup_zip=payload, status=422)
            require("La recuperación se detuvo".encode() in rejected and list(recovered.iterdir()) == [saved.parent],
                    "La recuperación web dejó una copia con diferencias en el índice.")
        saved_form = dict(form, copia=entry["id"])
        route = base + "/verificar-recuperacion"
        request(route, form=dict(saved_form, comprobar_indice="0"), status=400)
        request(route, form=saved_form, status=422)
        opened = json.loads(request(route + "?formato=json", form=saved_form))
        verified = json.loads(command(candidate, *args, "-verify-recovery", entry["id"], "-backup-check-index", status=1))
        require(compare_recovery_receipts(opened, verified), "El índice de la copia guardada difiere entre navegador y terminal.")
        request(base + "/guardar-recuperacion", form=form, backup_zip=clean.read_bytes())
        require(len(list(recovered.iterdir())) == 2, "El navegador no guardó la copia con el índice íntegro.")
    require(sha256(database) == original and sha256(saved) == before, "Auditar cambió el historial o la copia guardada.")


def exercise_backup_issue_limit(candidate, root):
    data = root / "historial para limitar actas"
    args = ("-data-dir", data)
    sample = candidate.parent / EXAMPLES[0]
    for _ in range(7):
        command(candidate, *args, *(("-import-xml", sample) * 8))
    entry = json.loads(command(candidate, *args, "-save-local-backup"))
    saved = data / "recuperaciones" / entry["id"] / "historial.db"
    with closing(sqlite3.connect(saved)) as conn, conn:
        conn.execute("UPDATE imports SET original_xml = ?, report_html = ?", (b"XML de prueba cambiado", b"HTML de prueba cambiado"))
    before = sha256(saved)
    recovery = (*args, "-verify-recovery", entry["id"])
    verify = ("-verify-backup", saved, "-backup-evidence", "-backup-json")
    complete = json.loads(command(candidate, *verify, status=1))["evidence"]
    require(complete["changed"] == len(complete["issues"]) == 112, "La copia de prueba no contiene las 112 diferencias previstas.")
    for flags, base, n in ((verify, "archivo", 1), (recovery, "recuperada", 1), (recovery, "recuperada", 100),
                           (recovery, "recuperada", 0)):
        limit = () if n == 100 else ("-backup-limit", str(n))
        document = json.loads(command(candidate, *flags, *limit, status=1))
        evidence = document["evidence"] if base == "archivo" else document["verification"]["evidence"]
        expected = complete if n == 0 else dict(complete, issues=complete["issues"][:n], omitted_issues=112-n)
        require(evidence == expected, "Limitar el acta cambió los totales o la selección de diferencias.")
    command(candidate, *verify, "-backup-limit", "-1", status=1)
    command(candidate, *args, "-backup-limit", "0", status=1)
    require(sha256(saved) == before, "Consultar el acta modificó la copia recuperada.")


def exercise_candidate(candidate, root, backup_zip=None, check_inventory_csv=False, check_comparison_csv=False,
                       check_host_csv=False, check_report_list_csv=False, check_audit_csv=False, check_retention_zip=False):
    data = root / "historial de prueba"
    args = ("-data-dir", str(data))
    report_xml, comparison_xml = [candidate.parent / name for name in EXAMPLES]
    imported = json.loads(command(candidate, *args, "-import-xml", report_xml, "-import-xml", comparison_xml, "-import-json"))
    original, comparison = [row["id"] for row in imported["reports"]]
    listing = json.loads(command(candidate, *args, "-list-reports"))
    require({r["id"] for r in listing["reports"]} == {original, comparison}, "Los informes importados no aparecen en el historial.")
    pristine_digest = sha256(data / "historial.db")

    with web_session(candidate, data) as request:
        saved_xml = request(f"/informes/{original}/xml")
        require(saved_xml == report_xml.read_bytes(), "La descarga no conserva el XML original.")
        prefix = "/comparar?" + urlencode({"base": original, "comparado": comparison})
        for target, mode in (("2001:db8::20", "address"), ("archivos.example.test", "hostname")):
            host_cli = command(candidate, *args, "-host-history", target)
            require(host_cli == request("/historial/equipo?" + urlencode({"q": target, "formato": "json"})),
                    "El seguimiento web y el de terminal difieren.")
            doc = json.loads(host_cli)
            require(doc["lookup"] == mode and doc["unreadable_reports"] == 0, "El seguimiento desvió la consulta.")
            require(bool(doc["observations"] if mode == "address" else doc["addresses"]),
                    "El seguimiento carece de datos observados en el ejemplo.")
            if check_host_csv:
                scope = "/historial/equipo?" + urlencode({"q": target})
                require(b"Descargar seguimiento en CSV" in request(scope), "Falta el enlace al CSV de seguimiento.")
                host_csv = request(scope + "&formato=csv")
                require(host_csv == command(candidate, *args, "-host-history", target, "-host-csv"),
                        "El seguimiento CSV web y de terminal difieren.")
                rows = list(csv.DictReader(io.StringIO(host_csv.decode("utf-8-sig"))))
                require(all(row["consulta"] == doc["target"] and row["pagina"] == "1" and
                            row["informes_ilegibles"] == "0" for row in rows), "El CSV cambió la consulta de seguimiento.")
                if mode == "address":
                    fields = ("informe_id", "informe_anterior_id", "tipo_fecha")
                    expected = [(row["report_id"], row.get("previous_report_id", ""), row["reference_kind"])
                                for row in doc["observations"]]
                    require([tuple(row[field] for field in fields) for row in rows if row["tipo_fila"] == "observacion"]
                            == expected, "El CSV perdió observaciones del seguimiento por dirección.")
                else:
                    require([row["direccion"] for row in rows if row["tipo_fila"] == "direccion"] == doc["addresses"],
                            "El CSV perdió direcciones del seguimiento por nombre.")
        if check_host_csv:
            command(candidate, *args, "-host-csv", status=1)
        cli_json = command(candidate, *args, "-compare-base", original, "-compare-with", comparison)
        require(cli_json == request(prefix + "&formato=json"), "La comparación web y la de terminal difieren.")
        if check_comparison_csv:
            for scope in ("", "2001:db8::20"):
                scoped = prefix + ("&" + urlencode({"ip": scope}) if scope else "")
                options = ("-compare-base", original, "-compare-with", comparison)
                if scope:
                    options += ("-compare-ip", scope)
                comparison_csv = request(scoped + "&formato=csv")
                require(comparison_csv == command(candidate, *args, *options, "-compare-csv"),
                        "La comparación CSV web y de terminal difieren.")
                rows = list(csv.DictReader(io.StringIO(comparison_csv.decode("utf-8-sig"))))
                expected = json.loads(request(scoped + "&formato=json"))
                ports = [(row["direccion"], row["protocolo"], int(row["puerto"])) for row in rows if row["tipo_fila"] == "puerto"]
                require(ports == [(row["address"], row["protocol"], row["port"]) for row in expected["changes"]] and
                        all(row["ip_limite"] == scope for row in rows), "El CSV perdió diferencias o cambió el alcance.")
            saved_comparison = root / "comparacion exportada.csv"
            command(candidate, *args, *options, "-compare-csv", "-report-out", saved_comparison)
            require(saved_comparison.read_bytes() == comparison_csv, "La comparación guardada no coincide con la descarga.")
            command(candidate, *args, *options, "-compare-csv", "-compare-pdf", status=1)
        pdf = request(prefix + "&formato=pdf")
        require(pdf.startswith(b"%PDF-") and pdf.rstrip().endswith(b"%%EOF"), "La descarga no es un PDF.")
        archive = root / "evidencias.zip"
        command(candidate, *args, "-export-evidence", original, "-evidence-out", archive)
        require(archive.read_bytes() == request(f"/informes/{original}/evidencias.zip"), "Los ZIP de evidencias difieren.")
        require(json.loads(command(candidate, "-verify-evidence", archive))["valid"], "No se verificaron las huellas del ZIP.")
        exported = command(candidate, *args, "-report-json", original)
        require(exported == request(f"/informes/{original}/inventario.json"), "El inventario web y el de terminal difieren.")
        if check_inventory_csv:
            path = root / "inventario exportado.csv"
            raw = request(f"/informes/{original}/inventario.csv")
            require(raw == command(candidate, *args, "-report-csv", original), "El CSV web y de terminal difieren.")
            command(candidate, *args, "-report-csv", original, "-report-out", path)
            require(path.read_bytes() == raw, "El CSV guardado no coincide con la descarga.")
            command(candidate, *args, "-report-csv", original, "-report-out", path, status=1)
            require(path.read_bytes() == raw, "Reintentar sustituyó el CSV guardado.")
            observations = list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))
            ports = [(row["protocolo"], int(row["puerto"])) for row in observations if row["tipo_fila"] == "puerto"]
            expected = [(port["protocol"], port["number"]) for host in json.loads(exported)["hosts"] for port in host.get("ports", [])]
            require(ports and ports == expected, "El CSV perdió puertos de la evidencia original.")
        with zipfile.ZipFile(archive) as bundle:
            require(exported == bundle.read("evidencias.json"), "El inventario difiere del que conserva el ZIP.")
        page = json.loads(command(candidate, *args, "-list-reports", "-report-page", "2"))
        require(page["reports"] == listing["reports"] and page["pagination"] == {
            "total": 2, "matched": 2, "page": 1, "pages": 1,
        }, "La paginación del listado de informes difiere del historial.")
        if check_report_list_csv:
            filters = {"q": original, "puertos": "abiertos", "orden": "tamano"}
            encoded = urlencode(sorted(filters.items()))
            route = "/historial/informes.csv?" + encoded
            require(route.replace("&", "&amp;").encode() in request("/?" + encoded), "El enlace CSV perdió filtros.")
            flags = ("-list-reports", "-report-query", original, "-report-ports", "abiertos", "-report-sort-size")
            raw = request(route)
            require(raw == command(candidate, *args, *flags, "-report-list-csv"), "El CSV de informes difiere de terminal.")
            rows = list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))
            summary, = json.loads(command(candidate, *args, *flags))["reports"]
            require(len(rows) == 1 and rows[0]["informe_id"] == original and
                    int(rows[0]["bytes_evidencias"]) == summary["evidence_bytes"],
                    "El CSV de informes perdió sus filtros o tamaños.")
            path = root / "lista de informes.csv"
            command(candidate, *args, *flags, "-report-list-csv", "-report-out", path)
            require(path.read_bytes() == raw, "La lista guardada difiere de la descargada.")
            command(candidate, *args, "-report-list-csv", status=1)
            request(route + "&pagina=-1", status=422)

        audit_bytes = command(candidate, *args, "-audit-history")
        result = json.loads(audit_bytes)
        require(result["evidence"] == {"verified": 4, "unrecorded": 0, "changed": 0, "missing": 0},
                "La auditoría no verificó los cuatro archivos de los informes.")
        page = request("/historial/copia")
        if backup_zip:
            exported_backup = request("/historial/copia", form={"csrf": read_csrf(page), "formato": "zip"})
            verify_backup_zip(candidate, exported_backup, root / "copia completa ZIP", 2, backup_zip)
        route = "/historial/copia/revisar-evidencias"
        request(route, form={"csrf": "incorrecto"}, status=403)
        body = request(route, form={"csrf": read_csrf(page)})
        require("Las huellas registradas coinciden.".encode("utf-8") in body, "La auditoría web no confirmó las huellas.")
        downloaded = request(route + "?formato=json", form={"csrf": read_csrf(page)})
        require(downloaded == audit_bytes, "La auditoría JSON del navegador difiere de la terminal.")
        if check_audit_csv:
            path = route + "?formato=csv"
            require(path.encode() in page, "Falta el botón para exportar la auditoría en CSV.")
            request(path, form={"csrf": "incorrecto"}, status=403)
            csv_data = request(path, form={"csrf": read_csrf(page)})
            require(csv_data == command(candidate, *args, "-audit-history", "-audit-csv", "-audit-limit", "100"),
                    "La auditoría CSV del navegador difiere de la terminal.")
            rows = list(csv.DictReader(io.StringIO(csv_data.decode("utf-8-sig"))))
            require(len(rows) == 5 and all(row["tipo_fila"] == "resumen" for row in rows) and
                    {row["resultado"]: int(row["cantidad"]) for row in rows} ==
                    dict(result["evidence"], omitted_issues=0), "El CSV de auditoría cambió los recuentos.")
            command(candidate, *args, "-audit-csv", status=1)

    saved = root / "copia del historial"
    command(candidate, *args, "-backup-dir", saved)
    backup = saved / "historial.db"
    checksum = sha256(backup)
    require((saved / "SHA256SUMS").read_text(encoding="utf-8").strip() == checksum + "  historial.db",
            "La copia del historial carece de manifiesto válido.")
    preserve = json.loads(command(candidate, "-verify-backup", saved, "-backup-json", "-backup-evidence", "-backup-sha256", checksum))
    require(preserve["reports"] == 2 and preserve["evidence"]["verified"] == 4, "La copia no conserva las cuatro evidencias.")

    exercise_selection(candidate, saved, original, root, backup_zip, check_retention_zip)

    with closing(sqlite3.connect(backup)) as db, db:
        db.execute("UPDATE imports SET original_xml = ? WHERE id = ?", (b"XML ficticio modificado", original))
    issues = json.loads(command(candidate, "-data-dir", saved, "-audit-history", status=1))["evidence"]
    require(issues["issues"] == [{"id": original, "kind": "report_xml", "problem": "changed"}],
            "La auditoría no señaló el XML ficticio modificado.")
    rejected = root / "recuperación rechazada"
    command(candidate, "-restore", backup, "-data-dir", rejected, "-backup-evidence", status=1)
    command(candidate, "-verify-backup", saved, status=1)
    require(not rejected.exists(), "La recuperación dejó un destino para la copia rechazada.")
    with closing(sqlite3.connect(backup)) as db, db:
        db.execute("UPDATE imports SET report_html = X'' WHERE id = ?", (comparison,))
    limited = json.loads(command(candidate, "-data-dir", saved, "-audit-history", "-audit-limit", "1", status=1))["evidence"]
    require(limited["missing"] == limited["changed"] == limited["omitted_issues"] == len(limited["issues"]) == 1,
            "La auditoría limitada no conserva el recuento completo.")
    if check_audit_csv:
        encoded = command(candidate, "-data-dir", saved, "-audit-history", "-audit-csv", "-audit-limit", "1", status=1)
        rows = list(csv.DictReader(io.StringIO(encoded.decode("utf-8-sig"))))
        included = [row for row in rows if row["tipo_fila"] == "discrepancia"]
        counts = {row["resultado"]: int(row["cantidad"]) for row in rows if row["tipo_fila"] == "resumen"}
        require(counts == {name: value for name, value in limited.items() if name != "issues"} and
                len(included) == 1 and included[0]["registro_id"] == original and included[0]["evidencia"] == "report_xml",
                "La auditoría CSV limitada perdió recuentos o la discrepancia incluida.")
    require(sha256(data / "historial.db") == pristine_digest, "El recorrido modificó el historial de origen.")


def verify_backup_zip(candidate, content, directory, reports, mode):
    directory.mkdir()
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        require(sorted(archive.namelist()) == ["SHA256SUMS", "historial.db"],
                "La copia ZIP no contiene exactamente el historial y su manifiesto.")
        for name in ("historial.db", "SHA256SUMS"):
            (directory / name).write_bytes(archive.read(name))
    result = json.loads(command(candidate, "-verify-backup", directory, "-backup-evidence", "-backup-json"))
    require(result["reports"] == reports and result["evidence"]["verified"] == reports * 2,
            "La copia ZIP no conserva los registros y las evidencias esperados.")
    if mode in ("direct", "browser"):
        source = directory / "copia descargada.zip"
        source.write_bytes(content)
        verified = command(candidate, "-verify-backup", source, "-backup-evidence", "-backup-json")
        require(json.loads(verified) == result, "La verificación directa y la de la copia extraída difieren.")
        restored = directory / "recuperada"
        with web_session(candidate, restored, "-restore", source, "-backup-sha256", result["sha256"], "-backup-evidence") as request:
            request("/historial/copia")
        listing = json.loads(command(candidate, "-data-dir", restored, "-list-reports"))
        require(len(listing["reports"]) == reports, "La recuperación directa del ZIP perdió informes.")
    if mode == "browser":
        browsed = directory / "historial del navegador"
        with web_session(candidate, browsed) as request:
            page = request("/historial/copia")
            form = {"csrf": read_csrf(page), "sha256": result["sha256"], "comprobar_evidencias": "1"}
            verified = request("/historial/copia/verificar", form=form, backup_zip=content)
            require(result["sha256"].encode() in verified and b"Huellas de las evidencias" in verified,
                    "El navegador no verificó la huella y las evidencias del ZIP.")
            request("/historial/copia/recuperar", form=form, backup_zip=content)
            restored, = (browsed / "recuperaciones").iterdir()
            origin = json.loads((restored / "origen.json").read_text(encoding="utf-8"))
            require(origin["filename"] == "copia.zip" and origin["sha256"] == result["sha256"],
                    "La recuperación del navegador perdió el origen del ZIP.")
            listing = json.loads(command(candidate, "-data-dir", restored, "-list-reports"))
            require(len(listing["reports"]) == reports, "La recuperación desde el navegador perdió informes.")


def exercise_save_recovery(candidate, root, *, export=False, verify=False, paginate=False, search=False, verify_cli=False,
                           export_cli=False):
    """Guarda un ZIP verificado y comprueba su reapertura tras reiniciar."""
    data = root / "historial principal"
    recovered = data / "recuperaciones"
    args = ("-data-dir", str(data))
    with web_session(candidate, data) as request:
        request("/importar-ejemplo", form={"csrf": read_csrf(request("/"))})
        listing = json.loads(command(candidate, *args, "-list-reports"))["reports"]
        original_id, = [row["id"] for row in listing]
        page = request("/historial/copia")
        require(b'formaction="/historial/copia/guardar-recuperacion"' in page,
                "Falta la opción de recuperar sin abrir.")
        csrf = read_csrf(page)
        backup = request("/historial/copia", form={"csrf": csrf, "formato": "zip"})
        with zipfile.ZipFile(io.BytesIO(backup)) as archive:
            digest = hashlib.sha256(archive.read("historial.db")).hexdigest()
        comparison = candidate.parent / EXAMPLES[1]
        command(candidate, *args, "-import-xml", comparison, "-import-json")
        form = {"csrf": csrf, "sha256": digest, "comprobar_evidencias": "1"}
        rejected = dict(form, sha256="0" * 64)
        request("/historial/copia/guardar-recuperacion", form=rejected, backup_zip=backup, status=422)
        require(not recovered.exists() or not list(recovered.iterdir()), "Una copia rechazada dejó un destino.")
        result = request("/historial/copia/guardar-recuperacion", form=form, backup_zip=backup)
        require(b"guardada sin abrir." in result and b"Abrir historial recuperado" not in result,
                "La interfaz no confirmó el guardado sin abrir.")
        entries = list(recovered.iterdir())
        require(len(entries) == 1, "La recuperación no guardó exactamente una copia.")
        restored = entries[0]
        require(f'id="copia-{restored.name}"'.encode() in result, "Falta el enlace a la copia recién guardada.")
        origin = json.loads((restored / "origen.json").read_text(encoding="utf-8"))
        require(origin["filename"] == "copia.zip" and origin["sha256"] == digest,
                "El guardado perdió el origen del ZIP.")
    with web_session(candidate, data) as request:
        page = request("/historial/copia")
        require(restored.name.encode() in page and b"Abrir historial recuperado" not in page,
                "La copia no figura como disponible tras reiniciar.")
        form = {"csrf": read_csrf(page), "copia": restored.name}
        if paginate or search:
            exercise_recovery_pages(request, form, restored, search)
        if export or verify or verify_cli or export_cli:
            exercise_recovery_export(candidate, request, form, restored, original_id, root,
                                     verify=verify, verify_cli=verify_cli, export_cli=export_cli)
        opened = request("/historial/copia/abrir", form=form)
        require(b"Abrir historial recuperado" in opened, "No se pudo abrir la copia guardada.")
        request("/historial/copia/cerrar", form={"csrf": read_csrf(opened)})
    current = json.loads(command(candidate, *args, "-list-reports"))["reports"]
    saved = json.loads(command(candidate, "-data-dir", restored, "-list-reports"))["reports"]
    require(len(current) == 2 and original_id in [row["id"] for row in current],
            "La recuperación modificó el historial principal.")
    require([row["id"] for row in saved] == [original_id], "La copia guardada no conserva el informe correcto.")


def exercise_recovery_pages(request, form, restored, search=False):
    database = (restored / "historial.db").read_bytes()
    origin = (restored / "origen.json").read_text(encoding="utf-8")
    names = [f"20990101T0000{index:02}Z_{'A' * 26}" for index in range(52)]
    for index, name in enumerate(names):
        directory = restored.with_name(name)
        directory.mkdir()
        (directory / "historial.db").write_bytes(database)
        (directory / "origen.json").write_text(origin.replace("copia.zip", f"ejemplo-{index}.zip"), encoding="utf-8")
    recovered = restored.parent
    (recovered / f"20990101T000059Z_{'A' * 26}").mkdir()
    (recovered / "ajena").mkdir()
    (recovered / "ajena/historial.db").write_bytes(database)
    expected = list(reversed(names)) + [restored.name]
    base = "/historial/copia"

    def row_ids(body):
        return [name.decode() for name in re.findall(rb'<li id="copia-([A-Z0-9_]+)"', body)]

    first = request(base + "?antiguedad=30")
    require(row_ids(first) == expected[:25] and "Página 1 de 3".encode() in first and b"ejemplo-51.zip" in first,
            "La primera página no conserva el orden ni los metadatos de origen.")
    require(b'antiguedad=30&amp;pagina-copias=2#copias-recuperadas' in first,
            "La paginación perdió la revisión de caducidad.")
    second = request(base + "?pagina-copias=2")
    require(row_ids(second) == expected[25:50], "La segunda página repite u omite recuperaciones.")
    last = request(base + "?pagina-copias=999")
    require(row_ids(last) == expected[50:] and "Página 3 de 3".encode() in last,
            "Una página alta no llevó al último resultado.")
    request(base + "?pagina-copias=0", status=400)
    saved = request(base + "?guardada=" + restored.name)
    require(row_ids(saved) == expected[50:] and b"guardada sin abrir." in saved,
            "El enlace a la recuperación guardada no abrió su página.")
    verified = request(base + "/verificar-recuperacion", form=form)
    require(row_ids(verified) == expected[50:] and f'href="#copia-{restored.name}"'.encode() in verified,
            "La verificación perdió la página de la copia revisada.")
    if search:
        exercise_recovery_search(request, form, base, expected, row_ids, origin)


def exercise_recovery_search(request, form, base, expected, row_ids, origin):
    lookup = lambda value: base + "?" + urlencode({"q-copia": value})
    matched = request(lookup("  EJEMPLO-51.ZIP "))
    require(row_ids(matched) == expected[:1] and b"1 de 53 copias." in matched,
            "La búsqueda por nombre perdió la coincidencia o el recuento.")
    digest = json.loads(origin)["sha256"].upper()
    by_digest = request(lookup(digest))
    require(row_ids(by_digest) == expected[:25] and b"53 de 53 copias." in by_digest and
            f"pagina-copias=2&amp;q-copia={digest}".encode() in by_digest,
            "El filtro por SHA-256 no conservó la paginación.")
    by_id = request(lookup(expected[-1].lower()))
    require(row_ids(by_id) == expected[-1:], "No se encontró la recuperación por identificador.")
    missing = request(lookup("sin coincidencias"))
    require(not row_ids(missing) and b"0 de 53 copias." in missing and b"Limpiar b" in missing,
            "Una búsqueda vacía no dejó volver a la lista completa.")
    request(lookup("a" * 256), status=400)
    verified = request(base + "/verificar-recuperacion", form=dict(form, **{"q-copia": "copia.zip"}))
    require(row_ids(verified) == expected[-1:] and b'name="q-copia"' in verified,
            "Verificar una copia perdió el filtro que se estaba usando.")


def exercise_recovery_export(candidate, request, form, restored, report_id, root, *, verify=False, verify_cli=False,
                             export_cli=False):
    route = "/historial/copia/descargar-recuperacion"
    page = request("/historial/copia")
    require(f'formaction="{route}"'.encode() in page, "Falta la descarga de la copia guardada.")
    request(route, form=dict(form, csrf="incorrecto"), status=403)
    request(route, form=dict(form, copia="../historial.db"), status=404)
    database = restored / "historial.db"
    with closing(sqlite3.connect(database)) as writer:
        require(writer.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal", "No se pudo activar WAL.")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        before = sha256(database)
        writer.execute("UPDATE imports SET imported_at = 'fecha ilegible'")
        writer.commit()
        request(route, form=form, status=422)
        if export_cli:
            destination = root / "copia exportada desde terminal.zip"
            args = ("-data-dir", restored.parent.parent)
            export_args = (*args, "-export-recovery", restored.name, "-recovery-out", destination)
            command(candidate, *args, "-export-recovery", restored.name, status=1)
            command(candidate, *export_args, status=1)
            require(not destination.exists(), "Una copia que no supera la comprobación dejó el ZIP.")
        date = 1704067201000
        writer.execute("UPDATE imports SET imported_at = ?", (date,))
        writer.commit()
        cli_check = None
        if verify_cli:
            args = ("-data-dir", restored.parent.parent)
            command(candidate, *args, "-verify-recovery", "../historial.db", status=1)
            command(candidate, *args, "-verify-recovery", restored.name, "-list-recoveries", status=1)
            cli_check = lambda status: json.loads(command(candidate, *args, "-verify-recovery", restored.name, status=status))
        if verify or verify_cli:
            exercise_recovery_verification(request, form, writer, cli_check)
        if cli_check:
            web_receipt = json.loads(request("/historial/copia/verificar-recuperacion?formato=json", form=form))
            require(compare_recovery_receipts(cli_check(0), web_receipt), "El acta de terminal difiere de la comprobación web.")
            relative = restored.parent.parent.relative_to(root)
            receipt = json.loads(command(candidate, "-data-dir", relative, "-verify-recovery", restored.name, cwd=root))
            require(compare_recovery_receipts(receipt, cli_check(0)), "Indicar un historial relativo cambió el acta.")
        wal = database.with_name("historial.db-wal")
        wal_hash = sha256(wal)
        zip_data = request(route, form=form)
        if export_cli:
            command(candidate, *export_args)
            require(destination.read_bytes() == zip_data, "El ZIP de terminal difiere de la descarga.")
            command(candidate, *export_args, status=1)
            require(destination.read_bytes() == zip_data and not list(root.glob("cyberscanner-export-*.pendiente")),
                    "Un reintento cambió el ZIP o dejó archivos pendientes.")
            relative = restored.parent.parent.relative_to(root)
            scratch = root / "carpeta temporal relativa ñ"
            scratch.mkdir()
            env = dict(os.environ, TMPDIR=scratch.name, TEMP=scratch.name, TMP=scratch.name)
            name = "copia relativa ñ.zip"
            relative_export = subprocess.run([candidate, "-data-dir", relative, "-export-recovery", restored.name,
                                              "-recovery-out", name], env=env, cwd=root, capture_output=True, timeout=30)
            require(relative_export.returncode == 0, "Exportar con rutas relativas falló: " + relative_export.stderr.decode("utf-8", "replace"))
            require((root / name).read_bytes() == zip_data and not list(scratch.iterdir()),
                    "Exportar con rutas relativas cambió el ZIP o dejó archivos temporales.")
        require(sha256(database) == before and sha256(wal) == wal_hash,
                "Descargar cambió la base recuperada o su WAL.")
    require(b"Abrir historial recuperado" not in request("/historial/copia"), "Descargar abrió una sesión.")
    archive_path = root / "recuperacion exportada.zip"
    archive_path.write_bytes(zip_data)
    details = json.loads(command(candidate, "-verify-backup", archive_path, "-backup-evidence", "-backup-json"))
    require(details["reports"] == 1 and details["evidence"]["verified"] == 2,
            "La descarga perdió el informe o sus evidencias.")
    with zipfile.ZipFile(archive_path) as archive:
        raw = archive.read("historial.db")
        checksum = hashlib.sha256(raw).hexdigest()
        require(archive.read("SHA256SUMS") == f"{checksum}  historial.db\n".encode(), "El manifiesto no coincide.")
        extracted = root / "recuperacion exportada.db"
        extracted.write_bytes(raw)
    with closing(sqlite3.connect(extracted)) as check:
        require(check.execute("SELECT id, imported_at FROM imports").fetchall() == [(report_id, date)],
                "La descarga ignoró cambios confirmados en WAL.")
    if verify:
        saved_receipt = json.loads(request("/historial/copia/verificar-recuperacion?formato=json", form=form))
        require(saved_receipt["result"] == "verified" and saved_receipt["recovery_id"] == restored.name,
                "El acta no identifica la recuperación verificada.")
        require(details.pop("schema_version") == 1 and saved_receipt["verification"] == details,
                "El acta de la recuperación difiere de la verificación del ZIP de esa instantánea.")


def exercise_recovery_verification(request, form, writer, cli_check=None):
    route = "/historial/copia/verificar-recuperacion"
    page = request("/historial/copia")
    require(f'formaction="{route}"'.encode() in page, "Falta la comprobación de la copia recuperada.")
    request(route, form=dict(form, csrf="incorrecto"), status=403)
    request(route, form=dict(form, copia="../historial.db"), status=404)
    xml, = writer.execute("SELECT original_xml FROM imports").fetchone()
    writer.execute("UPDATE imports SET original_xml = ?", (b"evidencia ficticia alterada",))
    writer.commit()
    result = request(route, form=form, status=422)
    require(b"Evidencias modificadas</dt><dd>1</dd>" in result and
            "SHA-256 de la instantánea".encode() in result and b"Abrir historial recuperado" not in result,
            "La vista no mostró la discrepancia confirmada en WAL sin abrir la copia.")
    receipt = json.loads(request(route + "?formato=json", form=form))
    require(receipt["result"] == "discrepancies" and receipt["recovery_id"] == form["copia"] and
            receipt["verification"]["evidence"]["changed"] == 1,
            "El acta no registró la evidencia modificada.")
    if cli_check:
        require(compare_recovery_receipts(cli_check(1), receipt), "El acta de terminal perdió la discrepancia en el WAL.")
    writer.execute("UPDATE imports SET original_xml = ?", (xml,))
    writer.commit()


def compare_recovery_receipts(first, second):
    for receipt in (first, second):
        timestamp = datetime.datetime.fromisoformat(receipt.pop("verified_at_utc"))
        if timestamp.utcoffset() != datetime.timedelta(0):
            return False
    return first == second


def exercise_active_recovery(candidate, root):
    data = root / "historial principal"
    copies = data / "recuperaciones"
    base = "/historial/copia"
    active_link = rb'href="(http://127\.0\.0\.1:[0-9]+/inicio/[A-Z2-7]+)"'
    with web_session(candidate, data) as request:
        request("/importar-ejemplo", form={"csrf": read_csrf(request("/"))})
        csrf = read_csrf(request(base))
        compact = {"csrf": csrf, "formato": "zip"}
        upload = {"csrf": csrf, "comprobar_evidencias": "1"}
        one = request(base, form=compact)
        command(candidate, "-data-dir", data, "-import-xml", candidate.parent / EXAMPLES[1])
        two = request(base, form=compact)
        active = request(base + "/recuperar", form=upload, backup_zip=one)
        link = re.search(active_link, active)
        require(link is not None, "No se abrió la primera sesión recuperada.")
        entry, = copies.iterdir()
        request(base + "/recuperar", form=upload, backup_zip=two, status=409)
        before = sha256(data / "historial.db")
        saved = request(base + "/guardar-recuperacion", form=upload, backup_zip=two)
        require(b"guardada sin abrir." in saved and link.group(1) in saved,
                "Guardar otra copia cambió la sesión abierta o perdió la confirmación.")
        pending, = set(copies.iterdir()) - {entry}
        require(re.search(active_link, request(base)).group(1) == link.group(1), "Cambió el enlace de sesión.")
        request(base + "/abrir", form={"csrf": csrf, "copia": pending.name}, status=409)
        for folder, reports in ((entry, 1), (pending, 2)):
            form = {"csrf": csrf, "copia": folder.name}
            checked = json.loads(request(base + "/verificar-recuperacion?formato=json", form=form))
            require(checked["verification"]["reports"] == reports and checked["recovery_id"] == folder.name,
                    "Se verificó la sesión equivocada.")
            exported = request(base + "/descargar-recuperacion", form=form)
            with zipfile.ZipFile(io.BytesIO(exported)) as archive:
                digest = hashlib.sha256(archive.read("historial.db")).hexdigest()
            require(digest == checked["verification"]["sha256"], "El ZIP descargó un historial distinto del verificado.")
        opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
        with opener.open(link.group(1).decode(), timeout=12) as response:
            require(response.status == 200 and b"CyberScanner" in response.read(), "La primera sesión dejó de responder.")
        require(sha256(data / "historial.db") == before, "Trabajar con las copias cambió el historial principal.")
        request(base + "/cerrar", form={"csrf": csrf})
        opened = request(base + "/abrir", form={"csrf": csrf, "copia": pending.name})
        require(re.search(active_link, opened) is not None and pending.name.encode() in opened,
                "La segunda copia no quedó disponible para abrir.")


def exercise_save_full_history(candidate, root, check_cli=False):
    data = root / "historial principal"
    copies = data / "recuperaciones"
    database = data / "historial.db"
    base = "/historial/copia"
    save = base + "/guardar-local"
    with web_session(candidate, data) as request:
        page = request(base)
        csrf = read_csrf(page)
        form = {"csrf": csrf}
        require(b'formaction="/historial/copia/guardar-local"' in page, "Falta la opción de guardar una copia local.")
        request("/importar-ejemplo", form=form)
        request(save, form={"csrf": "incorrecto"}, status=403)
        require(not copies.exists(), "Una solicitud rechazada creó una carpeta de copias.")
        backup = request(base, form=dict(form, formato="zip"))
        active = request(base + "/recuperar", form=dict(form, comprobar_evidencias="1"), backup_zip=backup)
        pattern = rb'href="(http://127\.0\.0\.1:[0-9]+/inicio/[A-Z2-7]+)"'
        link = re.search(pattern, active).group(1)
        earlier, = copies.iterdir()

        report, = json.loads(command(candidate, "-data-dir", data, "-list-reports"))["reports"]
        request(base + "/protecciones", form=dict(form, id=report["id"], tipo="informe", accion="guardar"))
        original_digest = sha256(database)
        saved = request(save, form=form)
        require(b"Copia guardada sin abrir." in saved and link in saved,
                "Guardar la copia local cambió la sesión abierta o perdió la confirmación.")
        local, = set(copies.iterdir()) - {earlier}
        require({file.name for file in local.iterdir()} == {"historial.db", "origen.json"},
                "El guardado local dejó archivos pendientes.")
        origin = json.loads((local / "origen.json").read_text(encoding="utf-8"))
        require(origin["filename"].startswith("CyberScanner-historial-") and origin["sha256"] == sha256(local / "historial.db"),
                "El origen de la copia local perdió su huella o nombre.")
        checked = json.loads(command(candidate, "-verify-backup", local / "historial.db", "-backup-sha256", origin["sha256"],
                                     "-backup-json", "-backup-evidence"))
        require(checked["reports"] == 1 and checked["evidence"]["verified"] == 2,
                "La copia local perdió la evidencia verificada.")
        protections = json.loads(command(candidate, "-data-dir", local, "-list-retention-holds"))
        require(protections["protections"][0]["id"] == report["id"], "La copia local perdió la protección guardada.")
        installed = {earlier, local}
        if check_cli:
            absent = root / "historial inexistente"
            command(candidate, "-data-dir", absent, "-save-local-backup", status=1)
            require(not absent.exists(), "Intentar el guardado creó un historial que faltaba.")
            command(candidate, "-data-dir", data, "-save-local-backup", "-list-recoveries", status=1)
            receipt = json.loads(command(candidate, "-data-dir", data, "-save-local-backup"))
            installed.add(copies / receipt["id"])
            copy = copies / receipt["id"] / "historial.db"
            require(receipt["origin"]["sha256"] == sha256(copy) and receipt["bytes"] == copy.stat().st_size,
                    "La constancia de terminal perdió la huella o el tamaño.")
            index = json.loads(command(candidate, "-data-dir", data, "-list-recoveries", "-recovery-query", receipt["id"]))
            require(index["recoveries"] == [receipt], "La copia de terminal no figura con los mismos datos en la lista.")
            require(link in request(base), "Guardar desde terminal cerró la sesión anterior.")
        require(sha256(database) == original_digest, "Guardar la copia local modificó el historial de origen.")

        with closing(sqlite3.connect(database)) as db, db:
            db.execute("UPDATE imports SET original_xml = ? WHERE id = ?", (b"XML ficticio cambiado", report["id"]))
        refused = request(save, form=form, status=422)
        if check_cli:
            command(candidate, "-data-dir", data, "-save-local-backup", status=1)
        require(b"guardada sin abrir." not in refused and set(copies.iterdir()) == installed,
                "La comprobación de evidencias dejó instalada una copia incompleta.")
        require(link in request(base), "Rechazar la copia local cerró la sesión anterior.")


def exercise_restore_only(candidate, root):
    root.mkdir()
    data = root / "historial para preparar"
    with web_session(candidate, data) as request:
        request("/importar-ejemplo", form={"csrf": read_csrf(request("/"))})
        zip_data = request("/historial/copia", form={"csrf": read_csrf(request("/historial/copia")), "formato": "zip"})
    package = root / "respaldo.zip"
    package.write_bytes(zip_data)
    with zipfile.ZipFile(io.BytesIO(zip_data)) as archive:
        raw = archive.read("historial.db")
        manifest = archive.read("SHA256SUMS")
    digest = hashlib.sha256(raw).hexdigest()
    legacy = root / "respaldo en carpeta"
    legacy.mkdir()
    (legacy / "historial.db").write_bytes(raw)
    (legacy / "SHA256SUMS").write_bytes(manifest)
    renamed_raw = root / "respaldo SQLite.ZIP"
    renamed_raw.write_bytes(raw)
    for index, source in enumerate((package, legacy, renamed_raw)):
        destination = root / f"copia preparada {index}"
        arguments = ("-restore-only", "-restore", source, "-data-dir", destination, "-backup-evidence")
        result = command(candidate, *arguments, "-backup-sha256", digest)
        require(result.decode().strip() == "Copia recuperada y guardada sin abrir.", "La terminal no confirmó el guardado.")
        database = destination / "historial.db"
        require(list(destination.iterdir()) == [database] and database.read_bytes() == raw,
                "Preparar la copia alteró el SQLite o dejó archivos adicionales.")
        command(candidate, *arguments, status=1)
        require(database.read_bytes() == raw, "Un reintento sustituyó una copia existente.")
        with web_session(candidate, destination) as request:
            require(b"CyberScanner" in request("/"), "No se pudo abrir la copia que quedó preparada.")
    rejected = root / "destino rechazado"
    command(candidate, "-restore-only", "-data-dir", rejected, status=1)
    command(candidate, "-restore-only", "-restore", package, status=1)
    command(candidate, "-restore-only", "-restore", package, "-data-dir", rejected, "-backup-sha256", "0" * 64, status=1)
    require(not rejected.exists() and package.read_bytes() == zip_data and renamed_raw.read_bytes() == raw,
            "Una preparación rechazada dejó un destino o cambió el respaldo original.")


def exercise_recovery_name(candidate, root):
    base = "/historial/copia"
    rename = base + "/nombrar-recuperacion"
    data = root / "historial para nombrar una copia"
    label = "Revisión <Diciembre>"
    updated = "Cierre de diciembre"
    with web_session(candidate, data) as request:
        request("/importar-ejemplo", form={"csrf": read_csrf(request("/"))})
        csrf = read_csrf(request(base))
        backup = request(base, form={"csrf": csrf, "formato": "zip"})
        request(base + "/guardar-recuperacion", form={"csrf": csrf}, backup_zip=backup)
        folder, = (data / "recuperaciones").iterdir()
        form = {"csrf": csrf, "copia": folder.name, "anterior": "", "nombre": label}
        request(rename, form=dict(form, csrf="incorrecto"), status=403)
        request(rename, form=dict(form, copia="../historial.db"), status=404)
        request(rename, form=dict(form, nombre="á" * 81), status=400)
        require(not (folder / "nombre.txt").exists(), "Una solicitud rechazada guardó un nombre.")
        origin = (folder / "origen.json").read_bytes()
        database = sha256(folder / "historial.db")
        result = request(rename, form=form)
        require(b"Nombre de la copia actualizado." in result and
                "Revisión &lt;Diciembre&gt;".encode() in result and label.encode() not in result,
                "La interfaz no confirmó el nombre o lo mostró como marcado HTML.")
        request(rename, form=dict(form, nombre="Formulario anterior"), status=409)
        by_name = request(base + "?" + urlencode({"q-copia": "REVISIÓN"}))
        require(b"1 de 1 copias." in by_name and folder.name.encode() in by_name,
                "El buscador no encontró el nombre personalizado.")
    with web_session(candidate, data) as request:
        page = request(base)
        require("Revisión &lt;Diciembre&gt;".encode() in page, "El nombre asignado se perdió al reiniciar.")
        csrf = read_csrf(page)
        request(base + "/abrir", form={"csrf": csrf, "copia": folder.name})
        form = {"csrf": csrf, "copia": folder.name, "anterior": label, "nombre": updated}
        changed = request(rename, form=form)
        require(changed.count(updated.encode()) >= 2, "La sesión abierta conservó el nombre anterior.")
        request(rename, form=dict(form, anterior=updated, nombre=""))
        require(not (folder / "nombre.txt").read_bytes(), "Quitar el nombre conservó el texto.")
        request(base + "/cerrar", form={"csrf": csrf})
    require((folder / "origen.json").read_bytes() == origin and sha256(folder / "historial.db") == database,
            "Nombrar una copia cambió su origen o el SQLite.")


def exercise_recovery_name_concurrently(candidate, root):
    base = "/historial/copia"
    route = base + "/nombrar-recuperacion"
    data = root / "historial compartido"
    with web_session(candidate, data) as first, web_session(candidate, data) as second, ThreadPoolExecutor(2) as pool:
        tokens = [read_csrf(request(base)) for request in (first, second)]
        first(base + "/guardar-local", form={"csrf": tokens[0]})
        copy, = (data / "recuperaciones").iterdir()
        label = copy / "nombre.txt"
        origin = (copy / "origen.json").read_bytes()
        digest = sha256(copy / "historial.db")
        previous = ""
        for index in range(12):
            start = threading.Barrier(2)
            choices = [f"Nombre {index} A", f"Nombre {index} B"]

            def submit(request, csrf, name):
                start.wait(timeout=5)
                return request(route, form={"csrf": csrf, "copia": copy.name, "anterior": previous, "nombre": name},
                               status=(200, 409))

            results = [pool.submit(submit, request, token, name)
                       for request, token, name in zip((first, second), tokens, choices, strict=True)]
            accepted = [name for name, result in zip(choices, results, strict=True)
                        if b"Nombre de la copia actualizado." in result.result(timeout=20)]
            require(len(accepted) == 1, "Dos instancias aceptaron cambios sobre el mismo nombre anterior.")
            previous, = accepted
            require(label.read_text(encoding="utf-8") == previous, "Se perdió el nombre confirmado.")
        require((copy / "origen.json").read_bytes() == origin and sha256(copy / "historial.db") == digest,
                "Editar el nombre desde dos instancias modificó el origen o el SQLite.")


def exercise_recovery_index(candidate, root, check_csv=False):
    base = "/historial/copia"
    route = base + "/recuperaciones.json"
    csv_route = base + "/recuperaciones.csv"
    data = root / "historial para listar recuperaciones"
    cli = ("-data-dir", data, "-list-recoveries")
    empty = json.loads(command(candidate, *cli))
    require(empty == {"schema_version": 1, "total": 0, "matched": 0, "recoveries": []} and not data.exists(),
            "Listar sin copias creó el historial o no devolvió una lista vacía.")
    command(candidate, "-data-dir", data, "-recovery-query", "archivo", status=1)
    if check_csv:
        command(candidate, "-data-dir", data, "-recovery-list-csv", status=1)
        empty_csv = command(candidate, *cli, "-recovery-list-csv")
        require(empty_csv.decode("utf-8-sig").splitlines() ==
                ["copia_id,recuperada_utc,bytes_sqlite,nombre,archivo_origen,sha256_origen"] and not data.exists(),
                "El CSV vacío cambió sus columnas o creó un historial.")
    with web_session(candidate, data) as request:
        request("/importar-ejemplo", form={"csrf": read_csrf(request("/"))})
        csrf = read_csrf(request(base))
        backup = request(base, form={"csrf": csrf, "formato": "zip"})
        request(base + "/guardar-recuperacion", form={"csrf": csrf}, backup_zip=backup)
        example, = (data / "recuperaciones").iterdir()
        raw = (example / "historial.db").read_bytes()
        names = [f"20990101T0000{index:02}Z_{'A' * 26}" for index in range(30)]
        for name in names:
            folder = example.with_name(name)
            folder.mkdir()
            (folder / "historial.db").write_bytes(raw)
            name_label = "=Revisión ficticia" if check_csv and name == names[0] else "Revisión ficticia"
            (folder / "nombre.txt").write_text(name_label, encoding="utf-8")
        order = list(reversed(names)) + [example.name]
        form = {"csrf": csrf}
        request(route, form={"csrf": "incorrecto"}, status=403)
        request(route, form=dict(form, **{"q-copia": "á" * 256}), status=400)
        require(b'action="/historial/copia/recuperaciones.json"' in request(base), "Falta la descarga de la lista.")
        if check_csv:
            require(b'formaction="/historial/copia/recuperaciones.csv"' in request(base), "Falta el botón CSV de copias.")
            request(csv_route, form={"csrf": "incorrecto"}, status=403)
            request(csv_route, form=dict(form, **{"q-copia": "á" * 256}), status=400)
        for term, expected in (("", order), ("REVISIÓN", order[:-1]), ("copia.zip", order[-1:]), ("sin resultados", [])):
            filtered_form = dict(form, **{"q-copia": term})
            browser = request(route, form=filtered_form)
            terminal = command(candidate, *cli, "-recovery-query", term)
            require(browser == terminal, "La lista de recuperaciones difiere entre navegador y terminal.")
            index = json.loads(browser)
            require(index["schema_version"] == 1 and index["total"] == 31 and index["matched"] == len(expected) and
                    [row["id"] for row in index["recoveries"]] == expected, "La lista perdió copias o recuentos.")
            for entry in index["recoveries"]:
                require(entry["bytes"] == len(raw) and entry["recovered_at_utc"].endswith("Z") and
                        set(entry) <= {"id", "bytes", "label", "origin", "recovered_at_utc"}, "La lista cambió el formato.")
            if check_csv:
                csv_data = request(csv_route, form=filtered_form)
                require(csv_data == command(candidate, *cli, "-recovery-query", term, "-recovery-list-csv"),
                        "El CSV de copias difiere entre navegador y terminal.")
                rows = list(csv.DictReader(io.StringIO(csv_data.decode("utf-8-sig"))))
                require([row["copia_id"] for row in rows] == expected, "El CSV perdió el filtro o el orden de las copias.")
                for row, entry in zip(rows, index["recoveries"], strict=True):
                    origin = entry.get("origin", {})
                    label = entry.get("label", "")
                    require(row["bytes_sqlite"] == str(entry["bytes"]) and row["recuperada_utc"] == entry["recovered_at_utc"] and
                            row["nombre"] == ("'" + label if label.startswith("=") else label) and
                            row["archivo_origen"] == origin.get("filename", "") and row["sha256_origen"] == origin.get("sha256", ""),
                            "El CSV perdió la procedencia o el nombre apto para hoja de cálculo.")
        require((example / "historial.db").read_bytes() == raw, "Listar copias cambió el SQLite recuperado.")


def exercise_protect_cli(candidate, root):
    data = root / "historial para proteger desde terminal"
    args = ("-data-dir", data)
    command(candidate, *args, "-protect-report", "informe-ausente", status=1)
    require(not data.exists(), "Proteger un registro ausente creó un historial.")
    samples = tuple(arg for name in EXAMPLES for arg in ("-import-xml", candidate.parent / name))
    direct, linked = [row["id"] for row in json.loads(command(candidate, *args, *samples, "-import-json"))["reports"]]
    database = data / "historial.db"
    run_id = "ejecucion-ficticia-protegida"
    with closing(sqlite3.connect(database)) as conn, conn:
        conn.execute("UPDATE imports SET imported_at = 1704067200000")
        conn.execute("""INSERT INTO scan_runs(id, target, ports, profile_name, state, started_at, finished_at, report_id)
                        VALUES (?, '192.0.2.21', '80', '', 'completado', 1704067200000, 1704067201000, ?)""", (run_id, linked))
    before = sha256(database)
    for rejected, status in ((("-protect-report=",), 2), (("-protect-report", "informe-ausente"), 1),
                             (("-protect-report", direct, "-protect-run", run_id), 1),
                             (("-retention-reason", "Falta el identificador"), 1),
                             (("-protect-report", direct, "-retention-reason", "á" * 241), 2),
                             (("-protect-report", direct, "-retention-reason", "renglón\notro"), 2)):
        command(candidate, *args, *rejected, status=status)
    require(sha256(database) == before, "Una protección rechazada cambió el historial.")
    cutoff = ("-retention-days", "30", "-retention-cutoff", "2025-01-01")
    prior = json.loads(command(candidate, *args, *cutoff))
    require(prior["preview"]["totals"]["reports"] == 2, "Faltan los informes de edad conocida en la vista previa.")

    with web_session(candidate, data) as request:
        protect = ("-protect-report", direct)
        reason = "Revisión ficticia con acentos"
        first = json.loads(command(candidate, "-data-dir", data.name, *protect, "-retention-reason", " " + reason + " ", cwd=root))
        require(first["schema_version"] == 1 and first["id"] == direct and first["kind"] == "informe" and
                first["reason"] == reason and first["protected_at_utc"].endswith("Z"), "El resultado no identifica la protección directa.")
        require(json.loads(command(candidate, *args, *protect)) == first, "Repetir la protección cambió su fecha o motivo.")
        cleared = json.loads(command(candidate, *args, *protect, "-retention-reason="))
        require(cleared["protected_at_utc"] == first["protected_at_utc"] and "reason" not in cleared,
                "Vaciar el motivo cambió la fecha de protección.")
        second = json.loads(command(candidate, *args, "-protect-run", run_id, "-retention-reason", reason))
        require(second["kind"] == "ejecucion" and second["reason"] == reason, "La protección de la ejecución perdió su motivo.")
        result = request(f"/informes/{linked}/evidencias")
        require(reason.encode() in result and run_id.encode() in result, "La protección de la ejecución no se refleja en su informe.")
        selected = json.loads(command(candidate, *args, *cutoff))
        require(not selected["entries"], "Las protecciones no excluyeron los informes asociados del corte.")
        protected = command(candidate, *args, "-list-retention-holds")
        route = "/historial/copia/protecciones"
        require(request(route + ".json") == protected and json.loads(protected)["total"] == 2,
                "La lista web difiere de las protecciones guardadas desde terminal.")
    backup = root / "copia con protecciones CLI.zip"
    restored = root / "protecciones recuperadas"
    command(candidate, *args, "-backup-zip", backup)
    command(candidate, "-data-dir", restored, "-restore", backup, "-restore-only")
    require(command(candidate, "-data-dir", restored, "-list-retention-holds") == protected,
            "La copia recuperada perdió una protección creada desde terminal.")


def exercise_retention_suggestion(candidate, root):
    data = root / "plazo sugerido"
    args = ("-data-dir", data)
    command(candidate, *args, "-retention-settings", status=1)
    command(candidate, *args, "-set-retention-days", "180", status=1)
    require(not data.exists(), "Cambiar el plazo en una ruta ausente creó un historial.")
    with web_session(candidate, data) as request:
        database = data / "historial.db"
        before = sha256(database)
        settings = {"schema_version": 1, "suggested_days": 90, "minimum_days": 1, "maximum_days": 36500}
        require(json.loads(command(candidate, *args, "-retention-settings")) == settings and sha256(database) == before,
                "La consulta perdió el plazo inicial, los límites o cambió el historial.")
        for value in ("", "0", "-1", "36501", "20.5"):
            command(candidate, *args, "-set-retention-days=" + value, status=1)
        command(candidate, *args, "-set-retention-days", "30", "-retention-settings", status=1)
        require(sha256(database) == before, "Un plazo inválido modificó el historial.")
        page = request("/configuracion")
        form = {"csrf": read_csrf(page), "retention_days": "180"}
        request("/configuracion/caducidad", form=form)
        markup = request("/historial/copia")
        require(b'name="antiguedad" type="number" value="180"' in markup, "La vista no usa el plazo configurado.")
        require(json.loads(command(candidate, *args, "-retention-settings")) == dict(settings, suggested_days=180),
                "La terminal no leyó el plazo guardado en Configuración.")
        saved = json.loads(command(candidate, "-data-dir", data.name, "-set-retention-days", "365", cwd=root))
        require(saved == dict(settings, suggested_days=365), "Cambiar el plazo en terminal perdió la configuración guardada.")
        markup = request("/historial/copia")
        require(b'name="antiguedad" type="number" value="365"' in markup, "La interfaz no leyó el cambio desde terminal.")
        backup = root / "copia con plazo sugerido.zip"
        backup.write_bytes(request("/historial/copia", form={"csrf": read_csrf(markup), "formato": "zip"}))
    with web_session(candidate, data) as request:
        require(b'name="antiguedad" type="number" value="365"' in request("/historial/copia"),
                "El plazo sugerido se perdió al reiniciar.")
    restored = root / "plazo recuperado"
    with web_session(candidate, restored, "-restore", str(backup)) as request:
        require(b'name="antiguedad" type="number" value="365"' in request("/historial/copia") and
                json.loads(command(candidate, "-data-dir", restored, "-retention-settings")) == saved,
                "La recuperación del ZIP perdió el plazo guardado.")


def exercise_selection(candidate, data, report_id, root, backup_zip, check_retention_zip=False):
    cutoff = datetime.datetime.now(datetime.timezone.utc).date() - datetime.timedelta(days=30)
    cutoff_ms = int(datetime.datetime.combine(cutoff, datetime.time(), datetime.timezone.utc).timestamp() * 1000)
    database = data / "historial.db"
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("UPDATE imports SET imported_at = ? WHERE id = ?", (cutoff_ms - 1, report_id))
    before = sha256(database)
    options = ("-data-dir", data, "-retention-days", "30", "-retention-cutoff", cutoff.isoformat())
    selection = json.loads(command(candidate, *options))
    require([row["id"] for row in selection["entries"]] == [report_id], "La vista previa seleccionó registros incorrectos.")
    key = selection["preview"]["archive_key"]
    if backup_zip:
        with web_session(candidate, data) as request:
            query = urlencode({"antiguedad": "30", "corte": cutoff.isoformat(), "seleccion": key})
            page = request("/historial/copia?" + query)
            content = request("/historial/copia/caducidad.db?" + query, form={"csrf": read_csrf(page), "formato": "zip"})
            verify_backup_zip(candidate, content, root / "copia selectiva ZIP", 1, backup_zip)
    destination = root / "copia selectiva"
    command(candidate, *options, "-retention-key", key, "-retention-archive", destination)
    history = destination / "historial.db"
    audit = json.loads(command(candidate, "-verify-backup", destination, "-backup-evidence", "-backup-json"))
    require(audit["reports"] == 1 and audit["evidence"]["verified"] == 2, "La copia selectiva no conserva el informe completo.")
    require((destination/"SHA256SUMS").read_text(encoding="utf-8").strip() == sha256(history) + "  historial.db",
            "El manifiesto de la copia selectiva no coincide.")
    if check_retention_zip:
        path = root / "selección de terminal.zip"
        command(candidate, *options, "-retention-zip", path, status=1)
        command(candidate, *options, "-retention-key", key, "-retention-zip", path, "-retention-archive", destination, status=1)
        require(not path.exists(), "Archivar con opciones incompletas dejó un ZIP.")
        command(candidate, *options, "-retention-key", key, "-retention-zip", path)
        raw = path.read_bytes()
        nested = root / "destino relativo ñ"
        nested.mkdir()
        relative = Path(nested.name) / "selección relativa.zip"
        command(candidate, *options, "-retention-key", key, "-retention-zip", relative, cwd=root)
        require((root / relative).read_bytes() == raw, "El ZIP selectivo con ruta relativa difiere del absoluto.")
        require(len(list(nested.iterdir())) == 1, "La selección dejó archivos temporales en el destino relativo.")
        with zipfile.ZipFile(path) as archive:
            require(archive.read("historial.db") == history.read_bytes(), "La base del ZIP difiere de la copia de carpeta.")
        if backup_zip:
            require(raw == content, "El ZIP de la terminal difiere del ZIP descargado.")
        verify_backup_zip(candidate, raw, root / "restauración ZIP desde terminal", 1, "direct")
        command(candidate, *options, "-retention-key", key, "-retention-zip", path, status=1)
        require(path.read_bytes() == raw, "Un segundo guardado reemplazó el ZIP existente.")
        alternative = root / "selección rechazada.zip"
        stale = root / "historial para revisión anterior"
        stale.mkdir()
        changed_db = stale / "historial.db"
        changed_db.write_bytes(database.read_bytes())
        with closing(sqlite3.connect(changed_db)) as conn, conn:
            conn.execute("UPDATE imports SET imported_at = ? WHERE id = ?", (cutoff_ms - 2, report_id))
        changed = sha256(changed_db)
        out = subprocess.run([candidate, "-data-dir", stale, *options[2:], "-retention-key", key, "-retention-zip", alternative],
                             capture_output=True, timeout=20)
        require(out.returncode == 1 and "La selección cambió".encode() in out.stderr and not alternative.exists(),
                "El ZIP aceptó la clave de una revisión anterior.")
        require(sha256(changed_db) == changed and not list(root.glob("seleccion-*")) and
                not list(root.glob("cyberscanner-export-*.pendiente")), "Una selección rechazada dejó archivos o cambios.")
    require(sha256(database) == before, "La copia selectiva cambió su historial de origen.")


def retention_table_link(page, label):
    _, match, tail = page.partition(f'aria-label="{label}" href="'.encode())
    require(match, f"Falta la acción de la tabla: {label}.")
    link = unescape(tail.split(b'"', 1)[0].decode("utf-8"))
    address = urlsplit(link)
    require(not address.scheme and not address.netloc and address.path == "/historial/copia"
            and address.fragment == "resultado-caducidad",
            f"La acción de la tabla tiene un destino inesperado: {label}.")
    return link.partition("#")[0]


def exercise_retention_table(request, query, kept):
    base = {name: value for name, value in query.items() if name != "conservar"}
    unprotected = request("/historial/copia?" + urlencode(base))
    add = retention_table_link(unprotected, f"Conservar {kept}")
    expected_page = {"pagina": ["1"], **{name: [value] for name, value in query.items()}}
    require(parse_qs(urlsplit(add).query) == expected_page, "Conservar debe preservar los filtros de la vista.")
    protected = request(add)
    row = f'href="/informes/{kept}"'.encode()
    require(row not in protected, "El informe protegido sigue en la tabla de registros afectados.")
    undo = retention_table_link(protected, f"Quitar protección de {kept}")
    del expected_page["conservar"]
    require(parse_qs(urlsplit(undo).query) == expected_page, "Quitar protección cambió otros filtros de la vista.")
    require(row in request(undo), "El informe dejó de aparecer tras quitar la protección.")


def exercise_retention_removal(candidate, root, use_protection_links=False, evidence_revision=False, saved_copy=False):
    data = root / "caducidad de prueba"
    args = ("-data-dir", data)
    paths = [candidate.parent / name for name in EXAMPLES]
    imported = json.loads(command(candidate, *args, "-import-xml", paths[0], "-import-xml", paths[1], "-import-json"))
    removed, kept = [row["id"] for row in imported["reports"]]
    cutoff = datetime.datetime.now(datetime.timezone.utc).date() - datetime.timedelta(days=90)
    cutoff_ms = int(datetime.datetime.combine(cutoff, datetime.time(), datetime.timezone.utc).timestamp() * 1000)
    database = data / "historial.db"
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("UPDATE imports SET imported_at = ?", (cutoff_ms - 1,))

    query = {"antiguedad": "90", "corte": cutoff.isoformat(), "conservar": kept}
    route = "/historial/copia/caducidad"
    with web_session(candidate, data) as request:
        if use_protection_links:
            query.update({"comparar": "60", "orden": "tamano"})
            exercise_retention_table(request, query, kept)

        def review():
            selection = json.loads(request(route + ".json?" + urlencode(query)))
            require([row["id"] for row in selection["entries"]] == [removed],
                    "La retirada no respetó el informe protegido.")
            search = urlencode({**query, "seleccion": selection["preview"]["archive_key"]})
            path = route + "/retirar?" + search
            page = request(path)
            revision = re.search(rb'name="revision" value="([^"]+)"', page)
            require(revision and kept.encode() in page, "Falta la revisión firmada o el informe protegido.")
            form = {"csrf": read_csrf(page), "revision": revision.group(1).decode("ascii"), "confirmar": "si"}
            return path, search, form

        path, search, form = review()
        request(path, form={"confirmar": "si", "revision": form["revision"]}, status=403)
        request(path, form={"csrf": form["csrf"], "revision": form["revision"]}, status=422)
        with closing(sqlite3.connect(database)) as db, db:
            if evidence_revision:
                html, = db.execute("SELECT report_html FROM imports WHERE id = ?", (removed,)).fetchone()
                altered = html[:-1] + (b" " if html[-1:] != b" " else b"\n")
                db.execute("UPDATE imports SET report_html = ?, html_sha256 = ? WHERE id = ?",
                           (altered, hashlib.sha256(altered).hexdigest(), removed))
            else:
                db.execute("UPDATE imports SET imported_at = ? WHERE id = ?", (cutoff_ms - 2, removed))
        request(path, form=form, status=409)
        request(route + ".db?" + search, form={"csrf": form["csrf"]}, status=409)
        request(f"/informes/{removed}/xml")

        path, search, form = review()
        backup = root / "selección antes de retirar.db"
        backup.write_bytes(request(route + ".db?" + search, form={"csrf": form["csrf"]}))
        audit = json.loads(command(candidate, "-verify-backup", backup, "-backup-json", "-backup-evidence"))
        require(audit["reports"] == 1 and audit["evidence"]["verified"] == 2,
                "La copia anterior a la retirada no conserva las evidencias del informe.")
        if saved_copy:
            exercise_save_retention_copy(candidate, request, database, path, route + ".db?" + search, form, removed, kept)
        page = request(path, form=form)
        require(b"Se retiraron los registros de la" in page, "La interfaz no confirmó la retirada.")
        request(path, form=form, status=409)
        request(f"/informes/{removed}/xml", status=404)
        require(request(f"/informes/{kept}/xml") == paths[1].read_bytes(),
                "La retirada modificó las evidencias del informe protegido.")


def exercise_save_retention_copy(candidate, request, database, review, archive, form, removed, kept):
    base = "/historial/copia"
    copies = database.parent / "recuperaciones"
    save = {"csrf": form["csrf"], "formato": "guardar"}
    require(b"Guardar copia comprobada" in request(review), "Falta la opción de guardar la copia comprobada.")
    request(archive, form=dict(save, csrf="incorrecto"), status=403)
    with closing(sqlite3.connect(database)) as db, db:
        html, = db.execute("SELECT report_html FROM imports WHERE id = ?", (removed,)).fetchone()
        altered = html[:-1] + (b" " if html[-1:] != b" " else b"\n")
        db.execute("UPDATE imports SET report_html = ? WHERE id = ?", (altered, removed))
    rejected = request(archive, form=save, status=422)
    require(b"Evidencias modificadas</dt><dd>1</dd>" in rejected,
            "Guardar la selección no detectó una evidencia modificada.")
    require(not copies.exists() or not list(copies.iterdir()), "Una selección dañada dejó una recuperación.")
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("UPDATE imports SET report_html = ? WHERE id = ?", (html, removed))
    before = sha256(database)
    response = request(archive, form=save)
    require(b"Copia comprobada y guardada." in response and b"Confirmo la retirada" in response,
            "No se volvió a la revisión después de guardar.")
    folder, = copies.iterdir()
    require(f"guardada={folder.name}#copia-{folder.name}".encode() in response,
            "La revisión no enlaza a la copia recién guardada.")
    forged = request(review + "&" + urlencode({"copia": folder.name, "copia_revisionada": "0" * 64}))
    require(b"Copia comprobada y guardada." not in forged, "La revisión aceptó una confirmación sin firma.")
    saved = folder / "historial.db"
    verification = json.loads(command(candidate, "-verify-backup", saved, "-backup-json", "-backup-evidence"))
    details = json.loads((folder / "origen.json").read_text(encoding="utf-8"))
    require(verification["reports"] == 1 and verification["evidence"]["verified"] == 2 and
            details["sha256"] == verification["sha256"], "La copia guardada perdió los informes, huellas u origen.")
    with closing(sqlite3.connect(saved)) as db:
        require(db.execute("SELECT id FROM imports").fetchall() == [(removed,)],
                "El archivo de caducidad incluyó el informe protegido.")
    require(sha256(database) == before and request(f"/informes/{removed}/xml") and request(f"/informes/{kept}/xml"),
            "Guardar la copia modificó el historial antes de confirmar la retirada.")
    require(b"Abrir historial recuperado" not in request(base), "Guardar abrió una sesión recuperada.")


def exercise_save_retention_in_history_volume(candidate, root):
    root.mkdir()
    data = root / "historial para guardar sin temporales externos"
    args = ("-data-dir", data)
    command(candidate, *args, "-import-xml", candidate.parent / EXAMPLES[0])
    cutoff = datetime.datetime.now(datetime.timezone.utc).date() - datetime.timedelta(days=90)
    cutoff_ms = int(datetime.datetime.combine(cutoff, datetime.time(), datetime.timezone.utc).timestamp() * 1000)
    database = data / "historial.db"
    html = b"<!doctype html><title>Informe ficticio grande</title><!--" + b" " * (16 << 20) + b"-->"
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("UPDATE imports SET imported_at = ?, report_html = ?, html_sha256 = ?",
                   (cutoff_ms - 1, html, hashlib.sha256(html).hexdigest()))
    before = sha256(database)
    temporary = root / "temporales de la instancia"
    temporary.mkdir()
    environment = {name: os.environ.get(name) for name in ("TEMP", "TMP", "TMPDIR")}
    os.environ.update(dict.fromkeys(environment, str(temporary)))
    stop = threading.Event()
    external_archives = set()

    def observe_temp():
        while not stop.is_set():
            external_archives.update(path.name for path in temporary.glob("cyberscanner-archivo-caducidad-*"))
            stop.wait(0.001)

    observer = threading.Thread(target=observe_temp)
    observer.start()
    try:
        with web_session(candidate, data) as request:
            base = "/historial/copia/caducidad"
            query = {"antiguedad": "90", "corte": cutoff.isoformat()}
            document = json.loads(request(base + ".json?" + urlencode(query)))
            query["seleccion"] = document["preview"]["archive_key"]
            key = urlencode(query)
            review = request(base + "/retirar?" + key)
            saved = request(base + ".db?" + key, form={"csrf": read_csrf(review), "formato": "guardar"})
            require(b"Copia comprobada y guardada." in saved, "La copia local no quedó guardada.")
    finally:
        stop.set()
        observer.join()
        for name, old in environment.items():
            if old is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = old
    require(not external_archives, "Se creó otra base de caducidad en la carpeta temporal del sistema.")
    copies = data / "recuperaciones"
    folder, = copies.iterdir()
    require(sorted(path.name for path in folder.iterdir()) == ["historial.db", "origen.json"],
            "La copia guardada dejó un SQLite temporal adicional.")
    details = json.loads(command(candidate, "-verify-backup", folder / "historial.db", "-backup-json", "-backup-evidence"))
    require(details["reports"] == 1 and details["evidence"]["verified"] == 2 and sha256(database) == before,
            "Guardar la copia perdió una evidencia o modificó el historial de origen.")


def exercise_retention_holds(candidate, root, *, details_view=False, export=False, reasons=False, search=False,
                             detail_reasons=False, csv_export=False):
    root.mkdir()
    data = root / "historial para protección guardada"
    report, other = (candidate.parent / name for name in EXAMPLES)
    imported = json.loads(command(candidate, "-data-dir", data, "-import-xml", report, "-import-xml", other, "-import-json"))
    held, available = (entry["id"] for entry in imported["reports"])
    cutoff = datetime.datetime.now(datetime.timezone.utc).date() - datetime.timedelta(days=90)
    old = int(datetime.datetime.combine(cutoff, datetime.time(), datetime.timezone.utc).timestamp() * 1000) - 1
    database = data / "historial.db"
    runs = ["ejecucion-protegida", "ejecucion-vinculada"]
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("UPDATE imports SET imported_at = ?", (old,))
        db.executemany("""INSERT INTO scan_runs(id,target,ports,profile_name,state,started_at,finished_at,report_id)
            VALUES (?,'192.0.2.20','443','','completado',?,?,?)""", [(run, old, old, held) for run in runs])
    base = "/historial/copia"
    holds = base + "/protecciones"
    query = urlencode({"antiguedad": "90", "corte": cutoff.isoformat(), "orden": "tamano"})
    preview = base + "?" + query
    listing = base + "/caducidad.json?" + query
    backup = root / "historial con protecciones.zip"
    with web_session(candidate, data) as request:
        page = request(preview)
        entries = json.loads(request(listing))
        require(len(entries["entries"]) == 4 and b"Guardar protecci" in page, "La selección inicial perdió registros.")
        old_review = base + "/caducidad/retirar?" + query + "&seleccion=" + entries["preview"]["archive_key"]
        old_page = request(old_review)
        revision = re.search(rb'name="revision" value="([^\"]+)"', old_page).group(1).decode()
        form = {"csrf": read_csrf(page), "id": runs[0], "tipo": "ejecucion", "accion": "guardar"}
        request(holds, form=dict(form, csrf="incorrecto"), status=403)
        request(holds, form=dict(form, id="referencia-inexistente"), status=404)
        saved = request(holds + "?" + query + "&pagina=1", form=form)
        require(b"Protecci" in saved and b"guardada en el historial." in saved,
                "La protección guardada no devolvió a la vista previa.")
        request(holds, form=form)
        request(old_review, form={"csrf": form["csrf"], "revision": revision, "confirmar": "si"}, status=409)
        require([entry["id"] for entry in json.loads(request(listing))["entries"]] == [available],
                "La caducidad incluyó el informe o las ejecuciones vinculadas a la protección.")
        require(runs[0].encode() in request(holds), "La protección no figura en su lista.")
        if reasons:
            page = request(holds)
            route = holds + "/motivo"
            require(route.encode() in page, "Falta el formulario del motivo de la protección.")
            stamp = re.search(rb'name="desde" value="([0-9]+)"', page).group(1).decode()
            note = "Revisión <Diciembre> & auditoría"
            if csv_export:
                note = "=" + note
            reason_form = {"csrf": read_csrf(page), "id": runs[0], "tipo": "ejecucion", "desde": stamp,
                           "anterior": "", "motivo": note, "pagina": "1"}
            request(route, form=dict(reason_form, csrf="incorrecto"), status=403)
            request(route, form=dict(reason_form, motivo="á" * 241), status=422)
            request(route, form=dict(reason_form, desde=str(int(stamp) - 1)), status=409)
            result = request(route, form=reason_form)
            require(b"Motivo guardado." in result and b"&lt;Diciembre&gt; &amp;" in result and note.encode() not in result,
                    "La interfaz no confirmó el motivo o lo mostró como marcado HTML.")
            request(route, form=dict(reason_form, motivo="Formulario obsoleto"), status=409)
            if search:
                listing_json = holds + ".json"
                for term, total in (("AUDITORÍA", 1), (runs[0], 1), ("192.0.2.20", 1), ("sin coincidencias", 0)):
                    url = listing_json + "?" + urlencode({"q": term})
                    encoded = request(url)
                    terminal = command(candidate, "-data-dir", data, "-list-retention-holds", "-retention-hold-query", term)
                    require(encoded == terminal and json.loads(encoded)["total"] == total,
                            "La búsqueda de protecciones cambió los resultados entre navegador y terminal.")
                lookup_query = urlencode({"q": "AUDITORÍA"})
                scoped = request(holds + "?" + lookup_query)
                require(f'href="{listing_json}?{lookup_query}"'.encode() in scoped,
                        "El enlace de descarga no conservó la búsqueda.")
                request(listing_json + "?" + urlencode({"q": "á" * 161}), status=422)
                command(candidate, "-data-dir", data, "-retention-hold-query", "AUDITORÍA", status=1)
            if csv_export:
                listing_csv = holds + ".csv"
                for term, total in (("AUDITORÍA", 1), ("sin coincidencias", 0)):
                    url = listing_csv + "?" + urlencode({"q": term})
                    encoded = request(url)
                    terminal = command(candidate, "-data-dir", data, "-list-retention-holds",
                                       "-retention-hold-query", term, "-retention-hold-csv")
                    require(encoded == terminal, "El CSV de protecciones no coincide con la terminal.")
                    rows = list(csv.DictReader(io.StringIO(encoded.decode("utf-8-sig"))))
                    require(len(rows) == total, "El CSV no conservó la búsqueda.")
                    if total:
                        require(rows[0]["registro_id"] == runs[0] and rows[0]["protegido_utc"].endswith("Z") and
                                rows[0]["motivo"] == "'" + note, "El CSV perdió el motivo, fecha o tratamiento de texto.")
                command(candidate, "-data-dir", data, "-retention-hold-csv", status=1)
        if details_view:
            evidence_route = f"/informes/{held}/evidencias"
            inherited = b"Protecci\xc3\xb3n aplicada por un registro vinculado."
            direct = b"Protecci\xc3\xb3n guardada para este registro."
            evidence = request(evidence_route)
            require(inherited in evidence and inherited in request(f"/escaneos/{runs[1]}") and
                    direct in request(f"/escaneos/{runs[0]}"), "El detalle no distingue las protecciones propias y vinculadas.")
            if detail_reasons:
                marker = b"&lt;Diciembre&gt; &amp;"
                link = (holds + "?" + urlencode({"q": runs[0]})).encode()
                require(marker in evidence and link in evidence and note.encode() not in evidence,
                        "Evidencias no muestra el motivo vinculado y su protección de origen.")
                tied = request(f"/escaneos/{runs[1]}")
                require(marker in tied and link in tied and marker in request(f"/escaneos/{runs[0]}"),
                        "El detalle de ejecución perdió el motivo vinculado o el propio.")
            action = {"csrf": read_csrf(evidence), "id": held, "tipo": "informe", "accion": "guardar", "volver": "detalle"}
            require(direct in request(holds, form=action), "No se pudo proteger el informe desde sus evidencias.")
            require(inherited in request(holds, form=dict(action, accion="quitar")),
                    "Quitar la protección directa ocultó la protección vinculada.")
        if export:
            listing_json = holds + ".json"
            cli = ("-data-dir", data, "-list-retention-holds")
            before = sha256(database)
            browser = request(listing_json)
            require(browser == command(candidate, *cli), "El JSON de protecciones difiere entre navegador y terminal.")
            document = json.loads(browser)
            stored, = document["protections"]
            require(document["schema_version"] == 1 and document["total"] == 1 and
                    stored["id"] == runs[0] and stored["kind"] == "ejecucion" and stored["protected_at_utc"].endswith("Z"),
                    "Al listado le faltan datos de la protección.")
            if reasons:
                require(stored.get("reason") == note, "El JSON de protecciones perdió el motivo guardado.")
            require(before == sha256(database), "Listar las protecciones alteró el historial.")
        backup.write_bytes(request(base, form={"csrf": form["csrf"], "formato": "zip"}))
    with web_session(candidate, data) as request:
        require(runs[0].encode() in request(holds), "La protección se perdió al reiniciar.")
    prepared = root / "historial recuperado"
    command(candidate, "-restore", backup, "-restore-only", "-data-dir", prepared, "-backup-evidence")
    details = json.loads(command(candidate, "-verify-backup", prepared / "historial.db", "-backup-json"))
    require(details["history_schema_version"] >= 17, "La copia completa perdió el esquema de protecciones.")
    if reasons:
        require(details["history_schema_version"] >= 19, "La copia completa perdió el esquema de motivos.")
    with web_session(candidate, prepared) as request:
        page = request(holds)
        require(runs[0].encode() in page, "La copia recuperada perdió la protección.")
        if reasons:
            document = json.loads(request(holds + ".json"))
            require(document["protections"][0].get("reason") == note, "La recuperación perdió el motivo guardado.")
            request(route, form=dict(reason_form, csrf=read_csrf(page), anterior=note, motivo=""))
            document = json.loads(request(holds + ".json"))
            require(document["total"] == 1 and "reason" not in document["protections"][0],
                    "Borrar el motivo alteró la protección o conservó el texto.")
        released = request(holds, form={"csrf": read_csrf(page), "id": runs[0], "tipo": "ejecucion", "accion": "quitar"})
        require(b"Protecci" in released and b"quitada" in released, "La interfaz no confirmó la retirada de la protección.")
        require({entry["id"] for entry in json.loads(request(listing))["entries"]} == {held, available, *runs},
                "Quitar la protección perdió registros o no los devolvió a la selección.")
        if export:
            empty = request(holds + ".json")
            require(empty == command(candidate, "-data-dir", prepared, "-list-retention-holds") and
                    json.loads(empty) == {"schema_version": 1, "total": 0, "protections": []},
                    "El listado vacío difiere entre navegador y terminal.")
    with closing(sqlite3.connect(database)) as db:
        require(db.execute("SELECT run_id FROM retention_holds").fetchall() == [(runs[0],)],
                "Quitar la protección en la copia modificó el historial de origen.")


def exercise_saved_runs_and_profiles(candidate, root, check_run_list_csv=False):
    data = root / "perfiles y ejecuciones"
    args = ("-data-dir", data)
    profile_name = "Perfil ficticio de auditoría"
    with web_session(candidate, data) as request:
        profiles_url = "/perfiles"
        page = request(profiles_url)
        request(profiles_url + "/crear", form={
            "csrf": read_csrf(page), "name": profile_name, "ports": "80,443", "timeout_seconds": "25",
        })
        profiles = json.loads(command(candidate, *args, "-list-profiles"))
        saved, = [row for row in profiles["profiles"] if row["name"] == profile_name]
        require(saved["revision"] == 1, "El perfil nuevo no conserva su revisión inicial.")
        exported = command(candidate, *args, "-export-profile", saved["id"])
        require(exported == request(f'/perfiles/{saved["id"]}/exportar'), "El perfil de terminal difiere del navegador.")
        require(json.loads(exported) == {
            "format": "cyberscanner-profile", "version": 1, "name": profile_name, "ports": "80,443",
            "timeout_seconds": 25, "read_greeting": False, "read_certificate": False,
        }, "El perfil exportado perdió una opción guardada.")
        path = root / "perfil portable con espacios.json"
        command(candidate, *args, "-export-profile", saved["id"], "-profile-out", path)
        command(candidate, *args, "-export-profile", saved["id"], "-profile-out", path, status=1)
        require(path.read_bytes() == exported, "La segunda exportación del perfil sustituyó el destino.")

    # El historial ficticio se prepara directamente. Este recorrido no inicia Nmap.
    database = data / "historial.db"
    run_id, address = "QA-RECORRIDO-EJECUCION", "192.0.2.52"
    partial_xml = b'<nmaprun scanner="nmap"><host>'
    partial_hash = hashlib.sha256(partial_xml).hexdigest()
    diagnostic = "Diagnóstico de ejecución ficticia"
    with closing(sqlite3.connect(database)) as db, db:
        db.executemany(
            "INSERT INTO scan_runs (id, target, ports, profile_name, state, started_at, finished_at, "
            "partial_xml, partial_xml_sha256, diagnostic, exit_code) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (run_id, address, "80,443", profile_name, "cancelado", 1704067201000, 1704067203250,
                 partial_xml, partial_hash, diagnostic, 7),
                ("QA-RECORRIDO-OTRO", address, "80", profile_name, "fallido", 1704067225000, 1704067228000,
                 None, "", "", None),
            ],
        )

    before = sha256(database)
    with web_session(candidate, data) as request:
        list_page = ("-list-runs", "-run-target", address, "-run-profile", profile_name,
                     "-run-state", "cancelado", "-run-from", "2024-01-01", "-run-page", "2")
        filtered = command(candidate, *args, *list_page)
        query = urlencode({"objetivo": address, "perfil": profile_name, "estado": "cancelado",
                           "desde": "2024-01-01", "pagina": "2", "formato": "json"})
        require(filtered == request("/escaneos?" + query), "El listado de ejecuciones difiere del navegador.")
        document = json.loads(filtered)
        require({name: document[name] for name in ("total", "matched", "page", "pages")} ==
                {"total": 2, "matched": 1, "page": 1, "pages": 1}, "La página de ejecuciones perdió un recuento.")
        job, = document["runs"]
        require(job["id"] == run_id and job["duration_ms"] == 2250 and job["has_partial_xml"],
                "El listado de ejecuciones perdió datos de la prueba.")
        if check_run_list_csv:
            filters = {"objetivo": address, "perfil": profile_name, "estado": "cancelado", "desde": "2024-01-01"}
            formats = urlencode(sorted(dict(filters, formato="csv").items()))
            page = unescape(request("/escaneos?" + urlencode(filters)).decode("utf-8"))
            require(f'href="/escaneos?{formats}"' in page,
                    "El enlace de descarga CSV perdió un filtro.")
            raw = request("/escaneos?" + formats)
            flags = ("-list-runs", "-run-target", address, "-run-profile", profile_name,
                     "-run-state", "cancelado", "-run-from", "2024-01-01", "-run-list-csv")
            require(raw == command(candidate, *args, *flags) and
                    raw == command(candidate, *args, *flags, "-run-page", "2"),
                    "El CSV de ejecuciones difiere entre la terminal y el navegador.")
            row, = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
            require(row["ejecucion_id"] == run_id and row["duracion_ms"] == "2250" and
                    row["tiene_xml_parcial"] == "true" and int(row["bytes_evidencias"]) == job["evidence_bytes"],
                    "El CSV de ejecuciones perdió la duración o las evidencias.")
            command(candidate, *args, "-run-list-csv", status=1)
            for name, output_flags, content in (("ejecuciones filtradas.json", list_page, filtered),
                                                ("ejecuciones filtradas.csv", flags, raw),
                                                ("página de ejecuciones.csv", (*flags, "-run-page", "2"), raw)):
                path = root / name
                require(command(candidate, *args, *output_flags, "-run-out", path.name, cwd=root) == b"",
                        "Guardar las ejecuciones emitió contenido inesperado en terminal.")
                command(candidate, *args, *output_flags, "-run-out", path, status=1)
                require(path.read_bytes() == content, "El listado en archivo difiere de terminal o el reintento lo sustituyó.")

        archive = root / "evidencias de una ejecución.zip"
        command(candidate, *args, "-export-run-evidence", run_id, "-evidence-out", archive)
        require(archive.read_bytes() == request(f"/escaneos/{run_id}/evidencias.zip"), "El ZIP de ejecución difiere del navegador.")
        require(json.loads(command(candidate, "-verify-evidence", archive))["valid"], "El ZIP de ejecución contiene discrepancias.")
        with zipfile.ZipFile(archive) as bundle:
            summary = json.loads(bundle.read("ejecucion.json"))
            require(summary["id"] == run_id and summary["state"] == "cancelado" and summary["exit_code"] == 7 and
                    summary["partial_xml_sha256"] == partial_hash, "El ZIP de ejecución perdió la trazabilidad.")
            require(bundle.read("nmap/resultado-parcial.xml") == partial_xml and
                    bundle.read("nmap/diagnostico.txt") == (diagnostic + "\n").encode("utf-8"),
                    "El ZIP de ejecución perdió las evidencias disponibles.")
    require(sha256(database) == before, "Consultar las ejecuciones cambió el historial ficticio.")
    if check_run_list_csv:
        rejected = root / "ejecuciones que no se guardan.csv"
        command(candidate, *args, "-run-out", rejected, status=1)
        with closing(sqlite3.connect(database)) as conn, conn:
            conn.execute("UPDATE scan_runs SET invocation = 'datos ficticios sin formato JSON' WHERE id = ?", (run_id,))
        broken = sha256(database)
        command(candidate, *args, "-list-runs", "-run-list-csv", "-run-out", rejected, status=1)
        require(not rejected.exists() and not list(root.glob("*.pendiente")) and sha256(database) == broken,
                "El fallo a mitad de la lectura dejó un CSV parcial o cambió el historial.")


def exercise_report_host_terms(candidate, root):
    data = root / "historial para búsqueda exacta"
    args = ("-data-dir", data)
    sample = candidate.parent / EXAMPLES[0]
    original, = json.loads(command(candidate, *args, "-import-xml", sample, "-import-json"))["reports"]
    report_id = original["id"]
    database = data / "historial.db"
    with closing(sqlite3.connect(database)) as db, db:
        plan = db.execute("EXPLAIN QUERY PLAN SELECT report_id FROM report_host_terms WHERE term = ?",
                          ("2001:db8::20",)).fetchall()
        require(any("SEARCH report_host_terms USING PRIMARY KEY" in line[-1] for line in plan),
                "La búsqueda exacta no selecciona el índice de términos.")
        expected = db.execute("SELECT term FROM report_host_terms WHERE report_id = ? ORDER BY term",
                              (report_id,)).fetchall()
        require(("2001:db8::20",) in expected and ("archivos.example.test",) in expected,
                "El índice no recoge la IP secundaria y el nombre del inventario.")
        db.execute("UPDATE imports SET imported_at = 0")
    preview = json.loads(command(candidate, *args, "-retention-days", "90"))["preview"]
    cutoff = preview["cutoff_utc"].partition("T")[0]
    backup = root / "copia selectiva con índice"
    command(candidate, *args, "-retention-days", "90", "-retention-cutoff", cutoff,
            "-retention-key", preview["archive_key"], "-retention-archive", backup)
    check = json.loads(command(candidate, "-verify-backup", backup, "-backup-json", "-backup-evidence"))
    require(check["history_schema_version"] >= 18 and check["reports"] == 1, "La copia perdió el esquema o el informe.")
    with closing(sqlite3.connect(backup / "historial.db")) as db, db:
        require(db.execute("SELECT term FROM report_host_terms WHERE report_id = ? ORDER BY term",
                           (report_id,)).fetchall() == expected, "La copia selectiva perdió términos.")
    with web_session(candidate, data) as request:
        route = f"/informes/{report_id}/eliminar"
        request(route, form={"csrf": read_csrf(request(route))})
    with closing(sqlite3.connect(database)) as db:
        require(db.execute("SELECT count(*) FROM report_host_terms").fetchone()[0] == 0,
                "La retirada del informe dejó términos sin referencia.")


def exercise_recovery(previous, candidate, root, check_host_terms=False):
    source = root / "historial anterior"
    copy_dir = root / "copia anterior"
    copy_dir.mkdir()
    backup = copy_dir / "historial.db"
    with web_session(previous, source) as request:
        request("/importar-ejemplo", form={"csrf": read_csrf(request("/"))})
        backup.write_bytes(request("/historial/copia", form={"csrf": read_csrf(request("/historial/copia"))}))
    with closing(sqlite3.connect(backup)) as db:
        report_id, = db.execute("SELECT id FROM imports").fetchone()
    before = sha256(backup)
    restored = root / "historial recuperado"
    (copy_dir / "SHA256SUMS").write_text(before + "  historial.db\n", encoding="utf-8")
    with web_session(candidate, restored, "-restore", str(copy_dir), "-backup-sha256", before, "-backup-evidence") as request:
        require(request(f"/informes/{report_id}/xml") == (previous.parent / EXAMPLES[0]).read_bytes(),
                "La recuperación de la copia anterior no conservó el informe.")
        if check_host_terms:
            doc = json.loads(request("/historial/equipo?q=2001%3Adb8%3A%3A20&formato=json"))
            require([row["report_id"] for row in doc["observations"]] == [report_id],
                    "La migración de la copia anterior perdió el seguimiento por IPv6.")
    require(sha256(backup) == before, "Cambió la copia de origen durante la recuperación.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("packages", type=Path, help="carpeta con los dos ZIP y SHA256SUMS")
    parser.add_argument("--version", required=True, help="versión del candidato")
    parser.add_argument("--previous", type=Path, help="carpeta del candidato anterior para probar la recuperación")
    parser.add_argument("--previous-version", help="versión del candidato anterior")
    parser.add_argument("--source", type=Path, help="raíz de la fuente para cotejar la documentación y los ejemplos")
    parser.add_argument("--full", action="store_true", help="activar todas las comprobaciones funcionales adicionales")
    checks = parser.add_argument_group("comprobaciones funcionales adicionales")
    checks.add_argument("--local-inventory", action="store_true", help="comprobar Nmap contra un servicio TCP creado en bucle local")
    checks.add_argument("--local-scope", action="store_true", help="probar una IP directa, una lista y un bloque CIDR con el mismo servicio local")
    checks.add_argument("--local-protection", action="store_true", help="comprobar la sesión, el origen y el informe sin conexión con datos ficticios")
    checks.add_argument("--process-fixture", type=Path, help="ejecutable simulado para probar cancelación, tiempo agotado y cierre forzado")
    checks.add_argument("--tls-fixture", type=Path, help="servicio TLS de bucle local para cotejar el certificado con el informe")
    checks.add_argument("--local-greetings", action="store_true", help="comprobar la identificación opcional de SSH y SMTP en bucle local")
    checks.add_argument("--diagnostic-fixture", type=Path, help="ejecutable simulado para comprobar el diagnóstico y el bloqueo del escaneo")
    features = {
        "retention-removal": "verificar la retirada manual en el candidato",
        "import-without-temp": "importar un lote XML mayor de 4 MiB con la carpeta temporal ausente",
        "imported-os": "comprobar las estimaciones de sistema operativo de un XML de prueba y su exportación",
        "retention-protection": "verificar los enlaces de protección y la retirada manual",
        "retention-revisions": "invalidar la retirada y el archivo al cambiar una huella con el mismo tamaño",
        "retention-saved-copy": "guardar y revisar una copia de caducidad verificada",
        "retention-save-local": "guardar una copia de caducidad en el volumen del historial",
        "retention-holds": "verificar protecciones de caducidad guardadas y su recuperación",
        "retention-hold-details": "guardar y quitar protecciones desde los detalles del registro",
        "retention-hold-export": "cotejar la lista JSON de protecciones entre navegador y terminal",
        "retention-hold-reason": "editar motivos y comprobar su conservación al recuperar una copia",
        "retention-hold-search": "cotejar las búsquedas de protecciones entre navegador y terminal",
        "retention-hold-csv": "cotejar el CSV filtrado de protecciones entre navegador y terminal",
        "retention-hold-detail-reason": "ver los motivos propios y vinculados desde el detalle correspondiente",
        "retention-suggestion": "verificar el plazo sugerido al reiniciar y recuperar una copia",
        "retention-protect-cli": "guardar protecciones directas y vinculadas desde terminal y cotejarlas con la interfaz",
        "inventory-csv": "cotejar inventario CSV entre navegador, terminal y archivo",
        "comparison-csv": "cotejar comparación CSV completa y limitada a IPv6",
        "host-csv": "cotejar el seguimiento CSV por IP y nombre",
        "host-dates": "cotejar el seguimiento por fechas UTC entre navegador y terminal",
        "host-csv-all": "cotejar el CSV de todas las observaciones del intervalo",
        "audit-csv": "cotejar el CSV de auditoría y sus recuentos con y sin discrepancias",
        "atomic-exports": "comprobar dos exportaciones que compiten por el mismo destino",
        "validation-receipt-files": "guardar auditorías y actas de recuperación con y sin discrepancias",
        "backup-zip-cli": "guardar una copia ZIP del historial desde terminal y comprobar los cambios confirmados en WAL",
        "history-storage": "cotejar el tamaño del SQLite y los archivos WAL con el volumen y la vista de almacenamiento",
        "history-compact": "recuperar espacio sin cambiar las evidencias y consolidar un WAL pendiente",
        "history-compact-web": "revisar y compactar el SQLite desde la interfaz sin cambiar las evidencias",
        "retention-preview-csv": "cotejar el CSV de caducidad con JSON y la selección de varias páginas",
        "retention-zip-cli": "guardar el ZIP de la selección revisada y comprobar el rechazo de claves anteriores",
        "verify-temp-dir": "verificar un ZIP cuando la carpeta temporal del sistema falta y retirar los temporales",
        "save-recovery-cli": "registrar tres formatos de copia externa en Copias recuperadas sin abrir sesión",
        "report-original-files": "cotejar el XML, el HTML y la comparación JSON guardados desde terminal",
        "report-list-json-file": "cotejar la lista JSON completa, paginada o filtrada guardada en disco",
        "host-index-audit": "contar los términos de seguimiento ausentes, adicionales y sin informe",
        "host-index-xml-audit": "cotejar el índice y los metadatos con el XML original verificado",
        "host-index-xml-web": "cotejar la auditoría desde XML entre la interfaz y la terminal",
        "host-index-rebuild-web": "reconstruir el índice desde la auditoría web y comprobar la reversión si cambia un XML",
        "host-index-rebuild": "reconstruir el índice completo y comprobar una reversión de la transacción",
        "host-index-rebuild-from-xml": "restaurar también los metadatos del seguimiento desde los XML verificados",
        "host-index-web": "comprobar la auditoría web del índice y cotejar su descarga JSON",
        "backup-host-index": "verificar también la coherencia del índice de equipos en una copia externa",
        "backup-host-xml": "cotejar una copia y su índice con los XML originales antes de recuperar",
        "backup-host-xml-web": "cotejar las copias con XML desde la interfaz y comparar sus actas con la terminal",
        "recovery-host-index": "comprobar el índice de equipos al recuperar o verificar una copia guardada",
        "recovery-host-index-web": "cotejar la comprobación opcional del índice en la interfaz y la terminal",
        "backup-issue-limit": "cotejar los totales y el límite de actas de copias con más de cien discrepancias",
        "report-host-terms": "comprobar la búsqueda indexada y su conservación en copias selectivas",
        "report-list-csv": "cotejar el CSV de informes filtrados entre navegador, terminal y archivo",
        "run-list-csv": "cotejar el CSV de ejecuciones filtradas entre navegador y terminal",
        "backup-zip": "verificar las copias ZIP completas y selectivas",
        "backup-zip-direct": "verificar también la recuperación directa de los ZIP",
        "backup-zip-browser": "verificar la recuperación de los ZIP desde navegador y terminal",
        "backup-receipt": "cotejar el acta web de la copia con la terminal",
        "backup-receipt-file": "cotejar el acta guardada en terminal y conservar la salida de una discrepancia",
        "save-recovery": "guardar sin abrir y recuperar tras reiniciar",
        "export-recovery": "descargar una recuperación guardada, incluidos cambios del WAL",
        "export-recovery-cli": "cotejar el ZIP de recuperación entre navegador y terminal",
        "verify-recovery": "verificar las evidencias de una recuperación guardada y descargar su acta",
        "verify-recovery-cli": "cotejar el acta de recuperación entre navegador y terminal con cambios confirmados en WAL",
        "recovery-pages": "verificar la paginación y el acceso a una copia anterior",
        "recovery-search": "buscar copias por nombre, SHA-256 e identificador",
        "recovery-active": "guardar y revisar copias mientras otra sesión está abierta",
        "backup-save-local": "guardar y verificar una copia completa directamente en el historial",
        "backup-save-local-cli": "guardar una copia completa desde terminal y comprobar su constancia",
        "restore-only": "preparar copias por terminal sin abrir el historial",
        "recovery-name": "nombrar y buscar copias sin modificar el SQLite",
        "recovery-name-concurrent": "comprobar cambios simultáneos de nombre desde dos instancias",
        "recovery-index": "cotejar la lista de copias recuperadas entre navegador y terminal",
        "recovery-index-csv": "cotejar el CSV filtrado de copias recuperadas y su procedencia",
    }
    for option, description in features.items():
        checks.add_argument("--" + option, action="store_true", help=description)
    args = parser.parse_args()
    if args.full:
        for option in features:
            setattr(args, option.replace("-", "_"), True)
    if bool(args.previous) != bool(args.previous_version):
        parser.error("Usa --previous y --previous-version juntos.")
    native_target = "windows" if sys.platform == "win32" else "linux"
    if sys.platform not in ("win32", "linux"):
        parser.error("El recorrido ejecutable está disponible en Windows y Linux x86-64.")
    backup_zip = None
    if args.backup_zip_browser:
        backup_zip = "browser"
    elif args.backup_zip_direct:
        backup_zip = "direct"
    elif args.backup_zip:
        backup_zip = "export"
    local_inventory = None
    process_lifecycle = None
    local_protection = None
    tls_inventory = None
    unavailable_nmap = None
    local_greetings = None
    previous_artifacts = None
    try:
        with tempfile.TemporaryDirectory(prefix="cyberscanner-qa-") as folder:
            root = Path(folder)
            candidate, candidate_hashes = inspect_packages(args.packages, args.version, native_target, root / "candidato", args.source)
            candidate_artifacts = {"zip_sha256": candidate_hashes, "binario_sha256": sha256(candidate)}
            require(command(candidate, "-version").decode().strip() == f"CyberScanner {args.version}",
                    "La versión del binario difiere de la anunciada.")
            exercise_clean_restart(candidate, root)
            if args.local_protection:
                local_protection = exercise_local_protection(candidate, root)
            if args.local_inventory or args.local_scope:
                local_inventory = exercise_local_inventory(candidate, root, args.local_scope)
            if args.process_fixture:
                process_lifecycle = exercise_process_lifecycle(candidate, root, args.process_fixture)
            if args.tls_fixture:
                tls_inventory = exercise_tls_inventory(candidate, root, args.tls_fixture)
            if args.local_greetings:
                local_greetings = exercise_local_greetings(candidate, root)
            if args.diagnostic_fixture:
                unavailable_nmap = exercise_unavailable_nmap(candidate, root, args.diagnostic_fixture)
            if args.import_without_temp:
                exercise_import_without_temp(candidate, root)
            if args.imported_os:
                exercise_imported_operating_system(candidate, root)
            if args.report_host_terms:
                exercise_report_host_terms(candidate, root)
            if args.host_dates or args.host_csv_all:
                exercise_host_history_dates(candidate, root, args.host_csv_all)
            if args.atomic_exports:
                exercise_competing_exports(candidate, root)
            if args.validation_receipt_files:
                exercise_saved_validation_receipts(candidate, root)
            if args.backup_zip_cli:
                exercise_cli_backup_zip(candidate, root)
            if args.history_storage:
                exercise_history_storage(candidate, root)
            if args.history_compact:
                exercise_history_compact(candidate, root)
            if args.history_compact_web:
                exercise_history_compact_web(candidate, root)
            if args.retention_preview_csv:
                exercise_retention_preview_csv(candidate, root)
            if args.verify_temp_dir:
                exercise_backup_verification_directory(candidate, root)
            if args.save_recovery_cli:
                exercise_save_external_recovery(candidate, root)
            if args.report_original_files:
                exercise_report_file_exports(candidate, root)
            if args.report_list_json_file:
                exercise_report_list_file(candidate, root)
            if args.host_index_audit or args.host_index_rebuild or args.host_index_rebuild_from_xml or args.host_index_web:
                exercise_host_index_audit(candidate, root, args.host_index_rebuild or args.host_index_rebuild_from_xml,
                                          args.host_index_rebuild_from_xml, args.host_index_web)
            if args.host_index_xml_audit or args.host_index_xml_web or args.host_index_rebuild_web:
                exercise_host_index_xml_audit(candidate, root, check_web=args.host_index_xml_web, check_rebuild_web=args.host_index_rebuild_web)
            if args.backup_host_index:
                exercise_backup_host_index(candidate, root)
            if args.backup_host_xml or args.backup_host_xml_web:
                exercise_backup_host_xml(candidate, root, check_web=args.backup_host_xml_web)
            if args.recovery_host_index:
                exercise_recovery_host_index(candidate, root)
            if args.recovery_host_index_web:
                exercise_recovery_host_index_web(candidate, root)
            if args.backup_issue_limit:
                exercise_backup_issue_limit(candidate, root)
            exercise_candidate(candidate, root, backup_zip, args.inventory_csv, args.comparison_csv, args.host_csv,
                               args.report_list_csv, args.audit_csv, args.retention_zip_cli)
            if backup_zip in ("direct", "browser"):
                exercise_backup_rejection(candidate, root / "rechazo seguro de copias", backup_zip == "browser")
            if args.backup_receipt or args.backup_receipt_file:
                exercise_backup_receipt(candidate, root / "acta de copia", args.backup_receipt_file)
            if (args.save_recovery or args.export_recovery or args.export_recovery_cli or args.verify_recovery or args.verify_recovery_cli or
                    args.recovery_pages or args.recovery_search):
                exercise_save_recovery(candidate, root / "guardado sin abrir", export=args.export_recovery,
                                       verify=args.verify_recovery, paginate=args.recovery_pages, search=args.recovery_search,
                                       verify_cli=args.verify_recovery_cli, export_cli=args.export_recovery_cli)
            if args.recovery_active:
                exercise_active_recovery(candidate, root / "recuperación mientras otra está abierta")
            if args.backup_save_local or args.backup_save_local_cli:
                exercise_save_full_history(candidate, root / "guardar copia completa local", args.backup_save_local_cli)
            if args.restore_only:
                exercise_restore_only(candidate, root / "preparación por terminal")
            if args.recovery_name:
                exercise_recovery_name(candidate, root / "nombre de recuperación")
            if args.recovery_name_concurrent:
                exercise_recovery_name_concurrently(candidate, root / "nombres de recuperación concurrentes")
            if args.recovery_index or args.recovery_index_csv:
                exercise_recovery_index(candidate, root / "lista de recuperaciones", args.recovery_index_csv)
            exercise_saved_runs_and_profiles(candidate, root, args.run_list_csv)
            if args.retention_removal or args.retention_protection or args.retention_revisions or args.retention_saved_copy:
                exercise_retention_removal(candidate, root, args.retention_protection,
                                           args.retention_revisions, args.retention_saved_copy)
            if args.retention_suggestion:
                exercise_retention_suggestion(candidate, root)
            if args.retention_protect_cli:
                exercise_protect_cli(candidate, root)
            if args.retention_save_local:
                exercise_save_retention_in_history_volume(candidate, root / "copia de caducidad local")
            has_hold_search = args.retention_hold_search or args.retention_hold_csv
            has_hold_reasons = args.retention_hold_reason or has_hold_search or args.retention_hold_detail_reason
            has_hold_details = args.retention_hold_details or args.retention_hold_detail_reason
            if args.retention_holds or has_hold_details or args.retention_hold_export or has_hold_reasons:
                exercise_retention_holds(candidate, root / "protecciones de caducidad",
                                         details_view=has_hold_details, export=args.retention_hold_export or has_hold_reasons,
                                         reasons=has_hold_reasons, search=has_hold_search,
                                         detail_reasons=args.retention_hold_detail_reason, csv_export=args.retention_hold_csv)
            if args.previous:
                previous, previous_hashes = inspect_packages(args.previous, args.previous_version, native_target, root / "anterior")
                previous_artifacts = {"zip_sha256": previous_hashes, "binario_sha256": sha256(previous)}
                require(command(previous, "-version").decode().strip() == f"CyberScanner {args.previous_version}",
                        "La versión del binario anterior difiere de la anunciada.")
                exercise_recovery(previous, candidate, root, args.report_host_terms)
    except (OSError, ValueError, KeyError, sqlite3.Error, zipfile.BadZipFile, subprocess.TimeoutExpired, queue.Empty) as error:
        print(f"Validación fallida. {error}", file=sys.stderr)
        return 1
    print(json.dumps({"resultado": "PASS", "version": args.version, "copia": args.previous_version,
                      "fecha_utc": datetime.datetime.now(datetime.UTC).isoformat(),
                      "entorno": {"sistema": platform.system(), "version": platform.release(),
                                  "arquitectura": platform.machine(), "target": native_target},
                      "archivos_verificados": {"candidato": candidate_artifacts, "anterior": previous_artifacts},
                      "zip_verificados": True, "arquitecturas_verificadas": True, "avisos_de_modulos_verificados": True,
                      "arranque_limpio_y_persistencia": True, "inventario_bucle_local": local_inventory,
                      "ciclo_proceso_local": process_lifecycle,
                      "proteccion_http_y_evidencia": local_protection,
                      "inventario_certificado_tls": tls_inventory,
                      "inventario_saludos_locales": local_greetings,
                      "diagnostico_de_dependencia": unavailable_nmap,
                      "importacion_multiple": True, "comparacion_pdf_y_json": True,
                      "importacion_multiple_sin_temporales": args.import_without_temp,
                      "estimaciones_de_sistema_importadas": args.imported_os,
                      "evidencias_verificadas": True, "auditoria_detecta_cambio": True,
                      "recuperacion_rechaza_evidencia_modificada": True,
                      "copia_selectiva_verificada": True, "manifiesto_de_respaldo_verificado": True,
                      "inventario_json_coincide": True, "informes_paginados": True, "seguimiento_json_coincide": True,
                      "busqueda_exacta_indexada": args.report_host_terms,
                      "inventario_csv_coincide": args.inventory_csv,
                      "comparacion_csv_coincide": args.comparison_csv,
                      "seguimiento_csv_coincide": args.host_csv,
                      "seguimiento_por_fechas_coincide": args.host_dates or args.host_csv_all,
                      "seguimiento_csv_completo_coincide": args.host_csv_all,
                      "lista_informes_csv_coincide": args.report_list_csv,
                      "lista_ejecuciones_csv_coincide": args.run_list_csv,
                      "limite_auditoria_conserva_totales": True, "auditoria_json_coincide": True,
                      "auditoria_csv_coincide": args.audit_csv,
                      "exportaciones_atomicas": args.atomic_exports,
                      "actas_guardadas_con_resultado_de_verificacion": args.validation_receipt_files,
                      "copia_zip_completa_desde_terminal": args.backup_zip_cli,
                      "uso_de_sqlite_con_wal": args.history_storage,
                      "compactacion_y_consolidacion_del_wal": args.history_compact,
                      "compactacion_confirmada_en_la_interfaz": args.history_compact_web,
                      "vista_previa_csv_de_caducidad": args.retention_preview_csv,
                      "copia_zip_selectiva_desde_terminal": args.retention_zip_cli,
                      "verificacion_zip_en_otra_carpeta_temporal": args.verify_temp_dir,
                      "registro_de_copias_externas_desde_terminal": args.save_recovery_cli,
                      "archivos_originales_y_comparacion_guardados": args.report_original_files,
                      "lista_json_de_informes_guardada": args.report_list_json_file,
                      "auditoria_de_terminos_de_equipos": args.host_index_audit or args.host_index_rebuild or args.host_index_rebuild_from_xml or args.host_index_web,
                      "auditoria_del_indice_desde_xml_verificado": args.host_index_xml_audit or args.host_index_xml_web or args.host_index_rebuild_web,
                      "auditoria_web_del_indice_desde_xml": args.host_index_xml_web or args.host_index_rebuild_web,
                      "reconstruccion_web_del_indice_desde_xml": args.host_index_rebuild_web,
                      "auditoria_web_del_indice_de_equipos": args.host_index_web,
                      "auditoria_del_indice_de_una_copia": args.backup_host_index,
                      "auditoria_del_indice_de_copias_desde_xml": args.backup_host_xml or args.backup_host_xml_web,
                      "auditoria_web_del_indice_de_copias_desde_xml": args.backup_host_xml_web,
                      "auditoria_del_indice_al_recuperar": args.recovery_host_index,
                      "auditoria_del_indice_de_copias_en_la_interfaz": args.recovery_host_index_web,
                      "limite_de_detalles_de_copias_conserva_totales": args.backup_issue_limit,
                      "reconstruccion_transaccional_de_terminos": args.host_index_rebuild or args.host_index_rebuild_from_xml,
                      "reconstruccion_desde_xml_verificado": args.host_index_rebuild_from_xml,
                      "perfil_web_y_terminal_coinciden": True, "lista_y_zip_de_ejecuciones_coinciden": True,
                      "retirada_manual": args.retention_removal or args.retention_protection or args.retention_revisions or args.retention_saved_copy,
                      "retirada_rechaza_huella_cambiada": args.retention_revisions,
                      "retirada_copia_comprobada": args.retention_saved_copy,
                      "retirada_copia_en_volumen_local": args.retention_save_local,
                      "protecciones_guardadas_y_recuperadas": args.retention_holds or has_hold_details or args.retention_hold_export or has_hold_reasons,
                      "protecciones_en_detalle": has_hold_details,
                      "protecciones_json_coinciden": args.retention_hold_export or has_hold_reasons,
                      "motivos_de_proteccion_conservados": has_hold_reasons,
                      "motivos_propios_y_vinculados_en_detalle": args.retention_hold_detail_reason,
                      "busqueda_de_protecciones_coincide": has_hold_search,
                      "protecciones_csv_coinciden": args.retention_hold_csv,
                      "plazo_sugerido_persistente": args.retention_suggestion,
                      "protecciones_guardadas_desde_terminal": args.retention_protect_cli,
                      "proteccion_desde_tabla": args.retention_protection, "archivos_cotejados_con_fuente": args.source is not None,
                      "copias_zip": bool(backup_zip), "recuperacion_zip_directa": backup_zip in ("direct", "browser"),
                      "recuperacion_zip_navegador": args.backup_zip_browser,
                      "copias_danadas_rechazadas_terminal": backup_zip in ("direct", "browser"),
                      "copias_danadas_rechazadas_web": args.backup_zip_browser,
                      "acta_de_copia_coincide_con_terminal": args.backup_receipt or args.backup_receipt_file,
                      "acta_de_copia_guardada_desde_terminal": args.backup_receipt_file,
                      "recuperacion_guardada_sin_abrir": args.save_recovery or args.export_recovery or args.export_recovery_cli or args.verify_recovery or args.verify_recovery_cli or args.recovery_pages or args.recovery_search,
                      "recuperacion_guardada_exportada": args.export_recovery or args.export_recovery_cli or args.verify_recovery or args.verify_recovery_cli,
                      "zip_recuperado_coincide_con_terminal": args.export_recovery_cli,
                      "recuperacion_guardada_verificada": args.verify_recovery or args.verify_recovery_cli,
                      "acta_recuperada_coincide_con_terminal": args.verify_recovery_cli,
                      "recuperaciones_paginadas": args.recovery_pages or args.recovery_search,
                      "recuperaciones_buscadas": args.recovery_search,
                      "recuperaciones_con_sesion_abierta": args.recovery_active,
                      "copia_completa_guardada_localmente": args.backup_save_local or args.backup_save_local_cli,
                      "copia_local_desde_terminal": args.backup_save_local_cli,
                      "recuperacion_terminal_sin_abrir": args.restore_only,
                      "recuperacion_con_nombre": args.recovery_name,
                      "nombre_concurrente_protegido": args.recovery_name_concurrent,
                      "lista_de_recuperaciones_coincide": args.recovery_index or args.recovery_index_csv,
                      "lista_csv_de_recuperaciones_coincide": args.recovery_index_csv,
                      "recuperacion_anterior": bool(args.previous)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
