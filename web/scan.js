const job = document.querySelector('[data-scan-state]');
if (job) {
  const title = job.querySelector('#estado');
  const announcement = job.querySelector('#scan-update');
  const updateLink = job.querySelector('#refresh-scan');
  const elapsed = job.querySelector('#scan-elapsed');
  const elapsedValue = elapsed.querySelector('dd');
  const elapsedStart = performance.now() - Number(elapsed.dataset.elapsedMs);
  const cancelForm = job.querySelector('#cancel-scan');
  const cancelButton = cancelForm?.querySelector('button');
  const activeStates = ['en curso', 'cancelando', 'guardando resultado'];

  cancelForm?.addEventListener('submit', event => {
    if (cancelButton.getAttribute('aria-disabled') === 'true') event.preventDefault();
  });

  function showElapsed() {
    const seconds = Math.max(0, Math.floor((performance.now() - elapsedStart) / 1000));
    elapsedValue.textContent = `${seconds} s`;
    elapsed.hidden = false;
  }

  async function checkStatus() {
    showElapsed();
    try {
      const response = await fetch(`${location.pathname}/estado`, { cache: 'no-store' });
      if (response.status === 404) {
        elapsed.hidden = true;
        title.textContent = 'Ejecución no disponible';
        announcement.textContent = 'La ejecución ya no aparece en el historial.';
        cancelButton?.setAttribute('aria-disabled', 'true');
        updateLink.href = '/escaneos';
        updateLink.textContent = 'Volver a ejecuciones';
        return;
      }
      if (response.ok) {
        const state = await response.text();
        const active = activeStates.includes(state);
        if (state !== job.dataset.scanState) {
          job.dataset.scanState = state;
          title.textContent = `Escaneo ${state}`;
          if (state !== 'en curso') cancelButton?.setAttribute('aria-disabled', 'true');
          if (!active) updateLink.textContent = 'Ver resultado';
          announcement.textContent = active ? `Escaneo ${state}.` : `Escaneo ${state}. Selecciona Ver resultado para consultar el detalle.`;
        }
        if (!active) {
          elapsed.hidden = true;
          return;
        }
      }
    } catch {
      // La actualización manual sigue disponible.
    }
    setTimeout(checkStatus, 1500);
  }

  showElapsed();
  setTimeout(checkStatus, 1500);
}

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
