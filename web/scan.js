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

  function showSelectedPorts() {
    const savedPorts = profile.selectedOptions[0]?.dataset.ports;
    summary.hidden = !savedPorts;
    summary.textContent = savedPorts ? `Puertos TCP: ${savedPorts}` : '';
    manual.hidden = Boolean(savedPorts);
    ports.disabled = Boolean(savedPorts);
    ports.required = !savedPorts;
  }

  profile.addEventListener('change', showSelectedPorts);
  window.addEventListener('pageshow', showSelectedPorts);
  showSelectedPorts();
}
