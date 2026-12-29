(() => {
  'use strict';
  const el = id => document.getElementById(id);
  let token = '', status = null, validated = false, busy = false;
  const message = text => { el('message').textContent = text; };
  const invalidate = () => { validated = false; el('restore').disabled = true; };
  const resetConfirmations = () => ['maintenance', 'confirm-init', 'confirm-release'].forEach(id => { el(id).checked = false; });
  function controls(disabled) {
    document.querySelectorAll('button, input, select').forEach(item => { item.disabled = disabled; });
    if (!disabled) el('restore').disabled = !validated || !status?.restore_available;
  }
  async function request(path, options = {}, mutation = false) {
    const headers = {Authorization: `Bearer ${token}`, ...options.headers};
    let response;
    try { response = await fetch(path, {...options, headers, cache: 'no-store', credentials: 'omit', redirect: 'error'}); }
    catch (_) { if (mutation) { token = ''; el('operations').hidden = true; } throw new Error(mutation ? 'Connection lost. The operation result is unknown. Keep maintenance in effect and inspect server state before retrying.' : 'Connection failed. Check the recovery listener and try again.'); }
    let data;
    try { data = await response.json(); } catch (_) { if (mutation) { token = ''; el('operations').hidden = true; } throw new Error(mutation ? 'Response unreadable. The operation result is unknown. Inspect server state before retrying.' : 'The server returned an unreadable response.'); }
    if (!response.ok && mutation && response.status === 409 &&
        (data.detail === 'unsafe quarantine state; inspect offline' ||
         data.detail === 'unsafe initialization state; inspect offline' ||
         data.detail === 'maintenance conflict or unsafe restore state')) {
      token = ''; el('operations').hidden = true; invalidate();
      throw new Error('Unsafe recovery state. Keep maintenance in effect and inspect server state offline before retrying.');
    }
    if (!response.ok && mutation && response.status >= 500) { token = ''; el('operations').hidden = true; throw new Error('The operation failed or its durability is uncertain. Keep maintenance in effect and inspect server state before retrying.'); }
    if (!response.ok) throw new Error(`Request failed (${response.status}): ${typeof data.detail === 'string' ? data.detail : 'See server status.'}`);
    return data;
  }
  async function run(action, destructive = false) {
    if (busy) return;
    busy = true; controls(true);
    try { await action(); } catch (error) { message(error.message); }
    finally { if (destructive) resetConfirmations(); busy = false; controls(false); }
  }
  el('access-form').addEventListener('submit', event => {
    event.preventDefault();
    token = el('token').value; el('token').value = ''; invalidate(); resetConfirmations();
    status = null; el('operations').hidden = true;
    run(async () => {
      status = await request('/status');
      el('operations').hidden = false;
      el('key-status').textContent = status.master_key_available ? 'Server master key is available.' : 'Server master key is unavailable. Configure it on the server and restart recovery.';
      el('server-status').textContent = status.quarantined ? 'The database is quarantined.' : (status.restore_available ? 'Restore is available.' : 'Restore is unavailable.');
      el('backup-locations').textContent = 'Recovery directory: ' + status.recovery_backup_directory + '. Scheduled backup directory: ' + (status.scheduled_backup_directory || 'unknown') + '. Paths may contain sensitive information.';
      el('maintenance-warning').textContent = status.maintenance_warning;
      el('release-warning').textContent = status.quarantine_release_warning;
      el('quarantine-section').hidden = !status.quarantined;
      el('init-section').hidden = !status.fresh_init_available;
      el('restore-section').hidden = status.quarantined;
      message('Connected. Review server status and maintenance requirements.');
      if (!status.quarantined) {
        try {
          const data = await request('/backups');
          el('backup').replaceChildren(...data.backups.map(name => { const option = document.createElement('option'); option.value = name; option.textContent = name; return option; }));
          el('backup-note').textContent = data.truncated ? 'Backup list truncated.' : (!data.backups.length ? 'No server backups found.' : '');
        } catch (error) { el('backup-note').textContent = error.message; }
      }
    });
  });
  el('source').addEventListener('change', () => { invalidate(); el('local-wrap').hidden = el('source').value !== 'local'; el('upload-wrap').hidden = el('source').value !== 'upload'; });
  ['backup', 'file'].forEach(id => el(id).addEventListener('change', invalidate));
  function snapshotRequest(action) {
    if (el('source').value === 'local') {
      if (!el('backup').value) throw new Error('Select a server backup.');
      return [`/${action}/local/${encodeURIComponent(el('backup').value)}`, {method: 'POST'}];
    }
    const file = el('file').files[0];
    if (!file) throw new Error('Select a snapshot file.');
    if (file.size > 64 * 1024 * 1024) throw new Error('Snapshot exceeds 64 MiB.');
    return [`/${action}/upload`, {method: 'POST', body: file}];
  }
  el('validate').addEventListener('click', () => run(async () => {
    invalidate(); const [path, options] = snapshotRequest('validate');
    await request(path, options); validated = true; message('Snapshot validated. Confirm maintenance before restoring.');
  }));
  el('restore').addEventListener('click', () => run(async () => {
    if (!validated || !el('maintenance').checked) throw new Error('Validate the snapshot and confirm maintenance first.');
    const [path, options] = snapshotRequest('restore'); options.headers = {'X-Restore-Maintenance': 'external-clients-stopped'};
    invalidate(); await request(path, options, true); token = ''; message('Snapshot installed. Restarting into quarantine. Reconnect with the new token to review and release quarantine.');
    el('operations').hidden = true;
  }, true));
  el('initialize').addEventListener('click', () => run(async () => {
    if (!el('maintenance').checked || !el('confirm-init').checked) throw new Error('Confirm maintenance and empty database creation first.');
    await request('/fresh-init', {method: 'POST', headers: {'X-Restore-Maintenance': 'external-clients-stopped', 'X-Confirm-Fresh-Init': 'create-empty-database'}}, true);
    token = ''; el('operations').hidden = true; message('Empty database initialized. Server is restarting.');
  }, true));
  el('release').addEventListener('click', () => run(async () => {
    if (!el('confirm-release').checked) throw new Error('Confirm the stale snapshot risk first.');
    await request('/quarantine/release', {method: 'POST', headers: {'X-Confirm-Quarantine-Release': 'accept-stale-snapshot-risk'}}, true);
    token = ''; el('operations').hidden = true; message('Quarantine released. Server is restarting.');
  }, true));
})();
