// A review is kept only in memory and consumed before the execution request.
(() => {
  const reviews = new WeakMap();
  document.addEventListener('click', async (event) => {
    const request = event.target.closest('[data-review-request]');
    const confirm = event.target.closest('[data-review-confirm]');
    const button = request || confirm;
    if (!button || button.disabled) return;
    const panel = button.closest('[data-reviewed-plan]');
    const status = panel.querySelector('[data-review-status]');
    const result = panel.querySelector('[data-review-result]');
    const approve = panel.querySelector('[data-review-confirm]');
    const collect = panel.querySelector('[data-review-request]');
    const acknowledgement = panel.querySelector('[data-review-ack]');
    const csrf = document.querySelector('meta[name="csrf-token"]')?.content || document.querySelector('input[name="_csrf"]')?.value || '';
    let body;
    if (confirm) {
      const record = reviews.get(panel);
      reviews.delete(panel);
      approve.hidden = true;
      if (!record || !acknowledgement.checked || Date.now() >= record.deadline) {
        status.textContent = panel.dataset.expired;
        return;
      }
      body = {review_token: record.token, plan_digest: record.digest, confirm: true};
    } else {
      reviews.delete(panel);
      approve.hidden = true;
      acknowledgement.checked = false;
      result.replaceChildren();
    }
    collect.disabled = true;
    approve.disabled = true;
    panel.setAttribute('aria-busy', 'true');
    status.textContent = panel.dataset.loading;
    try {
      const response = await fetch(confirm ? panel.dataset.approvalUrl : panel.dataset.previewUrl, {
        method: 'POST', credentials: 'same-origin', cache: 'no-store',
        headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf, 'Accept': 'application/json'},
        body: body ? JSON.stringify(body) : undefined
      });
      if (!response.ok) {
        reviews.delete(panel);
        const error = await response.json().catch(() => null);
        status.textContent = confirm && response.status === 409 && error?.detail?.code === 'review_stale'
          ? panel.dataset.refused : confirm ? panel.dataset.uncertain : panel.dataset.unavailable;
        return;
      }
      const data = await response.json();
      if (confirm) {
        status.textContent = data.status === 'applied' ? panel.dataset.applied : panel.dataset.uncertain;
        return;
      }
      if (data.plan?.scope !== 'frozen_node_operations_v1' || !Array.isArray(data.plan.interfaces) ||
          !Array.isArray(data.plan.operations) ||
          typeof data.review_token !== 'string' || typeof data.plan_digest !== 'string' ||
          !Number.isFinite(data.expires_in) || data.expires_in <= 0) throw new Error('Unsupported review');
      const display = document.createElement('pre');
      display.className = 'text-wrap text-break';
      display.textContent = JSON.stringify({plan_digest: data.plan_digest, connection: data.connection, plan: data.plan}, null, 2);
      result.appendChild(display);
      const record = {token: data.review_token, digest: data.plan_digest, deadline: Date.now() + data.expires_in * 1000};
      reviews.set(panel, record);
      approve.hidden = false;
      status.textContent = panel.dataset.ready;
      setTimeout(() => {
        if (reviews.get(panel) !== record) return;
        reviews.delete(panel);
        approve.hidden = true;
        status.textContent = panel.dataset.expired;
      }, data.expires_in * 1000);
    } catch (_) {
      reviews.delete(panel);
      approve.hidden = true;
      status.textContent = confirm ? panel.dataset.uncertain : panel.dataset.unavailable;
    } finally {
      collect.disabled = false;
      approve.disabled = !acknowledgement.checked;
      panel.removeAttribute('aria-busy');
    }
  });
  document.addEventListener('change', (event) => {
    if (!event.target.matches('[data-review-ack]')) return;
    const panel = event.target.closest('[data-reviewed-plan]');
    panel.querySelector('[data-review-confirm]').disabled = !event.target.checked || !reviews.has(panel);
  });
})();
