// Existing UI helpers
document.addEventListener('DOMContentLoaded', function() {
  setTimeout(function() {
    document.querySelectorAll('.alert-dismissible').forEach(el=>{
      try { new bootstrap.Alert(el).close(); } catch(e) {}
    });
  }, 5000);

  const totp = document.getElementById('totp_code');
  if (totp) {
    totp.addEventListener('input', e => {
      let v = e.target.value.replace(/\D/g,'').slice(0,6);
      e.target.value = v;
    });
  }
  const enr = document.getElementById('enrollment_number');
  if (enr) {
    enr.addEventListener('input', e => e.target.value = e.target.value.toUpperCase());
  }

  // Admin dashboard init
  const adminRoot = document.getElementById('admin-dashboard');
  if (adminRoot) initAdminDashboard();
});

// ---------------- Admin Dashboard Live View ----------------

function initAdminDashboard() {
  const tbody = document.getElementById('connected-tbody');
  const statActive = document.getElementById('stat-active-leases');
  const statAuth = document.getElementById('stat-authenticated');
  const statRecent = document.getElementById('stat-recent');
  const filterInput = document.getElementById('filter-input');
  const filterStatus = document.getElementById('filter-status');
  const btnRefresh = document.getElementById('btn-refresh');
  const btnKickAll = document.getElementById('btn-kick-all');

  let rows = [];
  let sortKey = 'ip';
  let sortAsc = true;
  let timer = null;

  function fetchData() {
    fetch('/admin/api/connected', {credentials: 'same-origin'})
      .then(r => r.json())
      .then(j => {
        if (!j.ok) throw new Error('API error');
        const data = j.data;
        rows = data.devices || [];
        statActive.textContent = data.stats.active_leases || 0;
        statAuth.textContent = data.stats.authenticated || 0;
        statRecent.textContent = data.stats.recently_authenticated || 0;
        render();
      })
      .catch(e => console.error('Fetch connected failed:', e));
  }

  function matchFilter(row) {
    const q = (filterInput.value || '').toLowerCase();
    const status = filterStatus.value;
    const hay = [row.ip, row.mac, row.hostname, row.enrollment].join(' ').toLowerCase();

    if (q && !hay.includes(q)) return false;

    if (status === 'authenticated' && !row.authenticated) return false;
    if (status === 'blocked' && !row.blocked) return false;
    if (status === 'registered' && !(row.registered && !row.authenticated)) return false;
    if (status === 'guest' && !( !row.registered && !row.authenticated )) return false;

    return true;
  }

  function getStatusText(row) {
    if (row.blocked) return 'Blocked';
    if (row.authenticated) return 'Authenticated';
    if (row.registered) return 'Registered';
    return 'Guest';
  }

  function render() {
    const filtered = rows.filter(matchFilter).sort((a,b)=>{
      const A = (a[sortKey] || '').toString().toLowerCase();
      const B = (b[sortKey] || '').toString().toLowerCase();
      if (A < B) return sortAsc ? -1 : 1;
      if (A > B) return sortAsc ? 1 : -1;
      return 0;
    });

    if (!filtered.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="text-center text-muted">No devices</td></tr>';
      return;
    }

    tbody.innerHTML = filtered.map(row=>{
      const status = getStatusText(row);
      const lastLogin = row.last_login ? new Date(row.last_login).toLocaleString() : '-';
      const actions = [
        `<button class="btn btn-sm btn-outline-warning me-1" data-act="disconnect" data-mac="${row.mac}">Disconnect</button>`,
        row.blocked
          ? `<button class="btn btn-sm btn-outline-success me-1" data-act="unblock" data-mac="${row.mac}">Unblock</button>`
          : `<button class="btn btn-sm btn-outline-danger me-1" data-act="block" data-mac="${row.mac}">Block</button>`,
        row.registered
          ? `<button class="btn btn-sm btn-outline-secondary" data-act="remove" data-mac="${row.mac}">Remove</button>`
          : `<button class="btn btn-sm btn-outline-secondary" disabled title="Not registered">Remove</button>`
      ].join(' ');
      return `
        <tr>
          <td>${row.ip}</td>
          <td><code>${row.mac}</code></td>
          <td>${row.hostname || ''}</td>
          <td>${row.enrollment || ''}</td>
          <td><span class="badge ${statusClass(status)}">${status}</span></td>
          <td>${lastLogin}</td>
          <td>${actions}</td>
        </tr>
      `;
    }).join('');

    // Bind actions
    tbody.querySelectorAll('button[data-act]').forEach(btn=>{
      btn.addEventListener('click', onActionClick);
    });
  }

  function statusClass(status) {
    switch (status) {
      case 'Authenticated': return 'bg-success';
      case 'Blocked': return 'bg-danger';
      case 'Registered': return 'bg-warning text-dark';
      default: return 'bg-secondary';
    }
  }

  function postJSON(url, payload) {
    return fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRFToken': (window.CSRF_TOKEN || '')
      },
      body: JSON.stringify(payload || {})
    }).then(r => r.json());
  }

  function onActionClick(e) {
    const btn = e.currentTarget;
    const act = btn.dataset.act;
    const mac = btn.dataset.mac;
    btn.disabled = true;

    let p;
    if (act === 'disconnect') p = postJSON('/admin/api/disconnect', {mac});
    else if (act === 'block') p = postJSON('/admin/api/block', {mac});
    else if (act === 'unblock') p = postJSON('/admin/api/unblock', {mac});
    else if (act === 'remove') {
      if (!confirm('Remove registration for this device?')) { btn.disabled = false; return; }
      p = postJSON('/admin/api/remove_registration', {mac});
    } else { btn.disabled = false; return; }

    p.then(_ => fetchData())
     .catch(err => console.error('Action failed:', err))
     .finally(()=> btn.disabled = false);
  }

  // Sorting
  document.querySelectorAll('#connected-table thead th[data-sort]').forEach(th=>{
    th.style.cursor='pointer';
    th.addEventListener('click', ()=>{
      const key = th.getAttribute('data-sort');
      if (sortKey === key) sortAsc = !sortAsc;
      else { sortKey = key; sortAsc = true; }
      render();
    });
  });

  // Filters/refresh
  filterInput.addEventListener('input', render);
  filterStatus.addEventListener('change', render);
  btnRefresh.addEventListener('click', fetchData);

  // Kick all
  btnKickAll.addEventListener('click', ()=>{
    if (!confirm('Kick all authenticated devices now?')) return;
    postJSON('/admin/api/kick_all', {}).then(_ => fetchData());
  });

  // Polling
  fetchData();
  timer = setInterval(fetchData, 5000);
}