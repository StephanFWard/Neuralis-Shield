'use strict';

const navItems = [...document.querySelectorAll('.nav-item')];
const views = [...document.querySelectorAll('.view')];
const labels = { overview: 'Overview', endpoint: 'Endpoint', artex: 'ARTEX lab' };
const defenderFields = [
  ['AM service', 'amServiceEnabled'],
  ['Antivirus', 'antivirusEnabled'],
  ['Real-time protection', 'realTimeProtectionEnabled'],
  ['Behavior monitoring', 'behaviorMonitorEnabled'],
  ['IOAV protection', 'ioavProtectionEnabled'],
  ['Antispyware', 'antispywareEnabled'],
];

function formatTime(value) {
  if (!value) return 'Unavailable';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? 'Unavailable' : date.toLocaleString();
}

function setPill(element, label, good) {
  element.textContent = label;
  element.classList.toggle('is-good', good);
  element.classList.toggle('is-warning', !good);
}

function renderDefender(defender) {
  const rows = [...document.querySelectorAll('#defender-status .status-row')];
  const values = defenderFields.map(([, key]) => defender[key] === true);
  defenderFields.forEach(([label], index) => {
    rows[index].querySelector('span').textContent = label;
    const value = rows[index].querySelector('strong');
    value.textContent = values[index] ? 'On' : 'Off or unavailable';
    value.classList.toggle('value-good', values[index]);
    value.classList.toggle('value-warning', !values[index]);
  });
  const signature = new Date(defender.antivirusSignatureLastUpdated);
  const fresh = !Number.isNaN(signature.getTime()) && Date.now() - signature.getTime() < 48 * 60 * 60 * 1000;
  const signatureRow = document.querySelector('#defender-status .status-row:last-child strong');
  signatureRow.textContent = fresh ? 'Recent' : 'Check update';
  signatureRow.classList.toggle('value-good', fresh);
  signatureRow.classList.toggle('value-warning', !fresh);
  document.getElementById('signature-time').textContent = `Last signature update: ${formatTime(defender.antivirusSignatureLastUpdated)}`;
  setPill(document.getElementById('defender-pill'), values.every(Boolean) && fresh ? 'Protected' : 'Review', values.every(Boolean) && fresh);
  return values.every(Boolean) && fresh;
}

function renderFirewall(profiles) {
  const expected = ['Domain', 'Private', 'Public'];
  const byName = new Map(profiles.map((profile) => [String(profile.name).toLowerCase(), profile.enabled === true]));
  const rows = [...document.querySelectorAll('#firewall-status .firewall-profile')];
  const enabled = expected.map((name, index) => {
    const isEnabled = byName.get(name.toLowerCase()) === true;
    rows[index].querySelector('.profile-name').textContent = name;
    const state = rows[index].querySelector('.profile-state');
    state.textContent = isEnabled ? 'Enabled' : 'Off or unavailable';
    state.classList.toggle('value-good', isEnabled);
    state.classList.toggle('value-warning', !isEnabled);
    return isEnabled;
  });
  setPill(document.getElementById('firewall-pill'), enabled.every(Boolean) ? 'All on' : 'Review', enabled.every(Boolean));
  return enabled.every(Boolean);
}

function renderDocker(docker) {
  const state = document.getElementById('docker-engine-state');
  const detail = document.getElementById('docker-engine-detail');
  state.textContent = docker.available ? 'Docker Engine reachable' : 'Docker Engine unavailable';
  detail.textContent = docker.available
    ? `Engine ${docker.version}. Sandbox isolation still requires separate verification.`
    : 'Start Docker Desktop to check engine readiness. Sandbox isolation is not verified.';
}

function showError(message) {
  const banner = document.getElementById('posture-banner');
  banner.classList.add('is-error');
  document.getElementById('posture-symbol').textContent = '!';
  document.getElementById('posture-title').textContent = 'Status unavailable';
  document.getElementById('posture-detail').textContent = message;
  document.getElementById('posture-badge').textContent = 'CHECK FAILED';
  document.getElementById('checked-at').textContent = 'Latest check failed';
  setPill(document.getElementById('defender-pill'), 'Unavailable', false);
  setPill(document.getElementById('firewall-pill'), 'Unavailable', false);
  document.querySelectorAll('#defender-status strong, #firewall-status .profile-state').forEach((value) => {
    value.textContent = 'Unavailable';
    value.classList.remove('value-good');
    value.classList.add('value-warning');
  });
  document.getElementById('signature-time').textContent = 'Signature timestamp unavailable';
  renderDocker({ available: false, version: null });
}

async function refreshStatus() {
  const refresh = document.getElementById('refresh-button');
  refresh.disabled = true;
  refresh.textContent = 'Checking...';
  try {
    const status = await window.securityDashboard.getStatus();
    const defenderGood = renderDefender(status.defender);
    const firewallGood = renderFirewall(status.firewall);
    renderDocker(status.docker);
    const healthy = defenderGood && firewallGood;
    const banner = document.getElementById('posture-banner');
    banner.classList.toggle('is-error', false);
    banner.classList.toggle('is-review', !healthy);
    document.getElementById('posture-symbol').textContent = healthy ? 'OK' : '!!';
    document.getElementById('posture-title').textContent = healthy ? 'Core protections are on' : 'Review protection settings';
    document.getElementById('posture-detail').textContent = healthy
      ? 'Defender protection and all firewall profiles report enabled.'
      : 'One or more checks are off, stale, or unavailable. Review in Windows Security.';
    document.getElementById('posture-badge').textContent = healthy ? 'HEALTHY' : 'REVIEW';
    document.getElementById('checked-at').textContent = `Checked ${formatTime(status.checkedAt)}`;
  } catch (error) {
    showError(error.message || 'Could not read Windows security status.');
  } finally {
    refresh.disabled = false;
    refresh.textContent = 'Refresh status';
  }
}

function setView(name) {
  navItems.forEach((item) => {
    const active = item.dataset.view === name;
    item.classList.toggle('is-active', active);
    if (active) item.setAttribute('aria-current', 'page');
    else item.removeAttribute('aria-current');
  });
  views.forEach((view) => {
    const active = view.id === `view-${name}`;
    view.classList.toggle('is-visible', active);
    view.hidden = !active;
  });
  document.getElementById('view-title').textContent = labels[name];
}

navItems.forEach((item) => item.addEventListener('click', () => setView(item.dataset.view)));
document.getElementById('refresh-button').addEventListener('click', refreshStatus);

const scanDialog = document.getElementById('scan-dialog');
document.getElementById('quick-scan-button').addEventListener('click', () => scanDialog.showModal());
document.getElementById('cancel-scan').addEventListener('click', () => scanDialog.close('cancel'));
document.getElementById('approve-scan').addEventListener('click', async () => {
  scanDialog.close('approved');
  const button = document.getElementById('quick-scan-button');
  const result = document.getElementById('scan-result');
  button.disabled = true;
  result.textContent = 'Starting Defender Quick Scan...';
  try {
    const scan = await window.securityDashboard.runQuickScan();
    result.textContent = `Quick Scan started at ${formatTime(scan.startedAt)}.`;
  } catch (error) {
    result.textContent = `Quick Scan could not start: ${error.message || 'check Windows Security permissions'}`;
  } finally {
    button.disabled = false;
  }
});

document.getElementById('artex-link').addEventListener('click', () => window.securityDashboard.openArtexDocs());

refreshStatus();
setInterval(refreshStatus, 60_000);