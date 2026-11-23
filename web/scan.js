const job = document.querySelector('[data-scan-state]');

async function checkStatus() {
  try {
    const response = await fetch(`${location.pathname}/estado`);
    if (response.status === 404 || (response.ok && (await response.text()) !== job.dataset.scanState)) {
      location.reload();
      return;
    }
  } catch {
    // El enlace Actualizar estado sigue disponible si falla la consulta.
  }
  setTimeout(checkStatus, 1500);
}

if (job) setTimeout(checkStatus, 1500);

const profile = document.querySelector('#profile');
if (profile) {
  const summary = document.querySelector('#profile-ports');
  const manual = document.querySelector('#manual-ports');
  const ports = document.querySelector('#ports');
  const manualTimeout = document.querySelector('#manual-timeout');
  const timeout = document.querySelector('#timeout-seconds');
  const manualGreeting = document.querySelector('#manual-greeting');
  const readGreeting = document.querySelector('#read-greeting');

  const manualCertificate = document.querySelector('#manual-certificate');
  const readCertificate = document.querySelector('#read-certificate');
  const certificateAvailable = !readCertificate.disabled;

  function showSelectedProfile() {
    const selected = profile.selectedOptions[0]?.dataset;
    const savedPorts = selected?.ports;
    const greetingStatus = selected?.readGreeting === 'true' ? 'activada' : 'desactivada';
    let certificateStatus = 'desactivado';
    if (selected?.readCertificate === 'true') {
      certificateStatus = certificateAvailable ? 'activado' : 'requiere revisión';
    }
    summary.hidden = !savedPorts;
    summary.textContent = savedPorts ? `Puertos TCP: ${savedPorts} · Límite: ${selected.timeout} s · Lectura de saludos: ${greetingStatus} · Certificado TLS: ${certificateStatus}` : '';
    manual.hidden = Boolean(savedPorts);
    ports.disabled = Boolean(savedPorts);
    ports.required = !savedPorts;
    manualTimeout.hidden = Boolean(savedPorts);
    timeout.disabled = Boolean(savedPorts);
    manualGreeting.hidden = Boolean(savedPorts);
    readGreeting.disabled = Boolean(savedPorts);
    manualCertificate.hidden = Boolean(savedPorts);
    readCertificate.disabled = Boolean(savedPorts) || !certificateAvailable;
  }

  profile.addEventListener('change', showSelectedProfile);
  window.addEventListener('pageshow', showSelectedProfile);
  showSelectedProfile();
}
