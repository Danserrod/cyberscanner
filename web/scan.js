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
  const manualGreeting = document.querySelector('#manual-greeting');
  const readGreeting = document.querySelector('#read-greeting');

  function showSelectedProfile() {
    const selected = profile.selectedOptions[0]?.dataset;
    const savedPorts = selected?.ports;
    const greetingStatus = selected?.readGreeting === 'true' ? 'activada' : 'desactivada';
    summary.hidden = !savedPorts;
    summary.textContent = savedPorts ? `Puertos TCP: ${savedPorts} · Lectura de saludos: ${greetingStatus}` : '';
    manual.hidden = Boolean(savedPorts);
    ports.disabled = Boolean(savedPorts);
    ports.required = !savedPorts;
    manualGreeting.hidden = Boolean(savedPorts);
    readGreeting.disabled = Boolean(savedPorts);
  }

  profile.addEventListener('change', showSelectedProfile);
  window.addEventListener('pageshow', showSelectedProfile);
  showSelectedProfile();
}
