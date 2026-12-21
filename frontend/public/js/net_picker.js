(function () {
  const instances = new WeakMap();

  function parseJsonAttr(el, attr, fallback) {
    if (!el) return fallback;
    try {
      const raw = el.getAttribute(attr);
      if (!raw) return fallback;
      const parsed = JSON.parse(raw);
      return parsed === null || parsed === undefined ? fallback : parsed;
    } catch (err) {
      return fallback;
    }
  }

  function parseIPv4(value) {
    const parts = String(value || '').split('.');
    if (parts.length !== 4) return null;
    let result = 0n;
    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i];
      if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null;
      const octet = Number(part);
      if (octet < 0 || octet > 255) return null;
      result = (result << 8n) | BigInt(octet);
    }
    return result;
  }

  function parseIPv6(value) {
    let ip = String(value || '').trim().toLowerCase();
    if (ip.indexOf(':') === -1) return null;
    if (ip.indexOf('.') !== -1) {
      const lastColon = ip.lastIndexOf(':');
      if (lastColon === -1) return null;
      const v4 = parseIPv4(ip.slice(lastColon + 1));
      if (v4 === null) return null;
      const high = Number((v4 >> 16n) & 0xffffn).toString(16);
      const low = Number(v4 & 0xffffn).toString(16);
      ip = ip.slice(0, lastColon + 1) + high + ':' + low;
    }
    const halves = ip.split('::');
    if (halves.length > 2) return null;
    const head = halves[0] ? halves[0].split(':') : [];
    const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
    if (halves.length === 1 && head.length !== 8) return null;
    if (halves.length === 2 && head.length + tail.length >= 8) return null;
    const missing = halves.length === 2 ? 8 - head.length - tail.length : 0;
    const groups = head.concat(new Array(missing).fill('0'), tail);
    if (groups.length !== 8) return null;
    let result = 0n;
    for (let i = 0; i < groups.length; i += 1) {
      const group = groups[i];
      if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
      result = (result << 16n) | BigInt(parseInt(group, 16));
    }
    return result;
  }

  function parseCidr(value) {
    const raw = String(value || '').trim();
    if (!raw) return null;
    const parts = raw.split('/');
    if (parts.length > 2) return null;
    const address = parts[0];
    let version = 4;
    let numeric = parseIPv4(address);
    let maxPrefix = 32;
    if (numeric === null) {
      version = 6;
      numeric = parseIPv6(address);
      maxPrefix = 128;
    }
    if (numeric === null) return null;
    let prefix = maxPrefix;
    if (parts.length === 2) {
      if (!/^\d+$/.test(parts[1])) return null;
      prefix = Number(parts[1]);
      if (prefix < 0 || prefix > maxPrefix) return null;
    }
    return { version: version, value: numeric, prefix: prefix };
  }

  function cidrOverlaps(left, right) {
    const a = parseCidr(left);
    const b = parseCidr(right);
    if (!a || !b || a.version !== b.version) return false;
    const prefix = Math.min(a.prefix, b.prefix);
    if (prefix === 0) return true;
    const totalBits = BigInt(a.version === 4 ? 32 : 128);
    const shift = totalBits - BigInt(prefix);
    return (a.value >> shift) === (b.value >> shift);
  }

  function createInstance(picker) {
    const mode = picker.getAttribute('data-net-picker-mode') || 'list';
    const remoteLimit = Math.max(1, Math.min(100, parseInt(picker.getAttribute('data-net-remote-limit') || '50', 10) || 50));
    const overlapHost = picker.closest('[data-agent-overlaps]') || document;
    const overlapAssignments = parseJsonAttr(overlapHost, 'data-agent-overlaps', []);
    const overlapList = Array.isArray(overlapAssignments) ? overlapAssignments : [];

    const searchInput = picker.querySelector('[data-net-search]');
    const siteFilter = picker.querySelector('[data-net-site-filter]');
    const counterEl = picker.querySelector('[data-net-count]');
    const listEl = picker.querySelector('[data-net-list]');
    const resultsEl = picker.querySelector('[data-net-results]');
    const chipsEl = picker.querySelector('[data-net-chips]');
    const hiddenInputsEl = picker.querySelector('[data-net-hidden-inputs]');
    const selectFilteredBtn = picker.querySelector('[data-net-select-filtered]');
    const clearBtn = picker.querySelector('[data-net-clear]');
    const loadMoreBtn = picker.querySelector('[data-net-load-more]');
    const statusEl = picker.querySelector('[data-net-remote-status]');
    const emptyEl = picker.querySelector('[data-net-empty]');
    const errorEl = picker.querySelector('[data-net-error]');
    const overlapWarningEl = picker.querySelector('[data-net-overlap-warning]');

    const labelOverlapWarning = picker.getAttribute('data-label-overlap-warning') || 'Warning: the following segments are already covered by other agents:';
    const labelRemoteError = picker.getAttribute('data-label-remote-error') || 'Network search error.';
    const labelRemoteEmpty = picker.getAttribute('data-label-remote-empty') || 'No networks found.';
    const labelRemoteLoading = picker.getAttribute('data-label-remote-loading') || 'Searching...';
    const labelRemove = picker.getAttribute('data-label-remove') || 'Remove network';

    const selectedMap = new Map();
    let remoteLoaded = false;
    let remoteLoading = false;
    let remoteOffset = 0;
    let remoteHasMore = false;
    let remoteRequestSeq = 0;
    let remoteDebounceTimer = null;

    function getCurrentAgentId() {
      const form = picker.closest('form');
      const field = form ? form.querySelector('[name="agent_id"]') : null;
      return field ? (parseInt(String(field.value || '0'), 10) || 0) : 0;
    }

    function getLocalCheckboxes() {
      return Array.from(picker.querySelectorAll('input[type="checkbox"][name="network_ids[]"]'));
    }

    function currentSelected() {
      if (mode === 'remote') {
        return Array.from(selectedMap.values());
      }
      return getLocalCheckboxes()
        .filter(function (checkbox) { return checkbox.checked; })
        .map(function (checkbox) {
          const id = parseInt(checkbox.value, 10) || 0;
          return {
            id: id,
            name: checkbox.getAttribute('data-network-name') || ('#' + id),
            cidr: checkbox.getAttribute('data-network-cidr') || ''
          };
        })
        .filter(function (item) { return item.id > 0; });
    }

    function updateCounter() {
      if (counterEl) counterEl.textContent = String(currentSelected().length);
    }

    function updateGroups() {
      const checkboxes = getLocalCheckboxes();
      const byValue = {};
      checkboxes.forEach(function (checkbox) {
        byValue[String(checkbox.value)] = checkbox;
      });
      picker.querySelectorAll('[data-net-group]').forEach(function (group) {
        const targets = String(group.getAttribute('data-net-group-targets') || '')
          .split(',')
          .map(function (value) { return value.trim(); })
          .filter(Boolean);
        let selected = 0;
        targets.forEach(function (targetId) {
          const checkbox = byValue[targetId];
          if (checkbox && checkbox.checked) selected += 1;
        });
        const total = targets.length;
        group.checked = total > 0 && selected === total;
        group.indeterminate = selected > 0 && selected < total;
        const summary = group.closest('summary');
        const countEl = summary ? summary.querySelector('[data-net-group-count]') : null;
        if (countEl) countEl.textContent = String(selected);
      });
    }

    function updateOverlap() {
      if (!overlapWarningEl) return;
      const currentId = getCurrentAgentId();
      const selected = currentSelected();
      const lines = [];
      selected.forEach(function (item) {
        const ownerMap = {};
        overlapList.forEach(function (assignment) {
          if (parseInt(String(assignment.agent_id || 0), 10) === currentId) return;
          const sameNetwork = parseInt(String(assignment.network_id || 0), 10) === item.id;
          const overlapping = !sameNetwork && item.cidr && assignment.cidr && cidrOverlaps(item.cidr, assignment.cidr);
          if (!sameNetwork && !overlapping) return;
          const key = String(assignment.agent_id || assignment.agent_name || '');
          if (!ownerMap[key]) ownerMap[key] = String(assignment.agent_name || ('#' + assignment.agent_id));
        });
        const owners = Object.keys(ownerMap).map(function (key) { return ownerMap[key]; });
        if (!owners.length) return;
        lines.push({
          label: item.cidr ? item.name + ' (' + item.cidr + ')' : item.name,
          owners: owners.join(', ')
        });
      });
      while (overlapWarningEl.firstChild) overlapWarningEl.removeChild(overlapWarningEl.firstChild);
      if (!lines.length) {
        overlapWarningEl.hidden = true;
        return;
      }
      const intro = document.createElement('div');
      intro.textContent = labelOverlapWarning;
      overlapWarningEl.appendChild(intro);
      lines.forEach(function (line) {
        const row = document.createElement('div');
        row.textContent = line.label + ': ' + line.owners;
        overlapWarningEl.appendChild(row);
      });
      overlapWarningEl.hidden = false;
    }

    function applyLocalFilter() {
      if (mode === 'remote') return;
      const query = searchInput ? searchInput.value.trim().toLowerCase() : '';
      const items = Array.from(picker.querySelectorAll('[data-net-item]'));
      let visibleCount = 0;
      items.forEach(function (item) {
        const haystack = [
          item.textContent || '',
          item.getAttribute('data-network-name') || '',
          item.getAttribute('data-network-cidr') || ''
        ].join(' ').toLowerCase();
        const match = !query || haystack.indexOf(query) !== -1;
        item.hidden = !match;
        if (match) visibleCount += 1;
      });
      if (mode === 'tree') {
        picker.querySelectorAll('[data-net-group-container]').forEach(function (container) {
          const hasVisible = Array.from(container.querySelectorAll('[data-net-item]')).some(function (item) {
            return !item.hidden;
          });
          container.hidden = query !== '' && !hasVisible;
        });
      }
      if (emptyEl) {
        emptyEl.hidden = !(query && items.length > 0 && visibleCount === 0);
      }
    }

    function refresh() {
      applyLocalFilter();
      updateCounter();
      updateGroups();
      updateOverlap();
    }

    function renderRemoteChips() {
      if (mode !== 'remote' || !chipsEl || !hiddenInputsEl) return;
      while (chipsEl.firstChild) chipsEl.removeChild(chipsEl.firstChild);
      while (hiddenInputsEl.firstChild) hiddenInputsEl.removeChild(hiddenInputsEl.firstChild);
      selectedMap.forEach(function (item) {
        const chip = document.createElement('span');
        chip.className = 'net-picker-chip';
        chip.setAttribute('data-net-chip', String(item.id));
        const text = document.createElement('span');
        text.textContent = item.cidr ? item.name + ' (' + item.cidr + ')' : item.name;
        chip.appendChild(text);
        const remove = document.createElement('button');
        remove.type = 'button';
        remove.className = 'net-picker-chip-remove';
        remove.setAttribute('data-net-chip-remove', String(item.id));
        remove.setAttribute('aria-label', labelRemove + ': ' + item.name);
        remove.title = labelRemove;
        remove.textContent = '×';
        chip.appendChild(remove);
        chipsEl.appendChild(chip);

        const hidden = document.createElement('input');
        hidden.type = 'hidden';
        hidden.name = 'network_ids[]';
        hidden.value = String(item.id);
        hiddenInputsEl.appendChild(hidden);
      });
      if (resultsEl) {
        resultsEl.querySelectorAll('[data-net-remote-checkbox]').forEach(function (checkbox) {
          checkbox.checked = selectedMap.has(String(checkbox.value));
        });
      }
    }

    function setRemoteStatus(message) {
      if (statusEl) statusEl.textContent = message || '';
    }

    function setRemoteError(message) {
      if (!errorEl) return;
      errorEl.textContent = message || '';
      errorEl.hidden = !message;
    }

    function createRemoteItem(item) {
      const id = parseInt(String(item.id || 0), 10);
      if (!id) return null;
      const name = String(item.name || ('#' + id));
      const cidr = String(item.cidr || '');
      const label = document.createElement('label');
      label.className = 'checkbox-inline net-picker-item';
      const checkbox = document.createElement('input');
      checkbox.type = 'checkbox';
      checkbox.value = String(id);
      checkbox.setAttribute('data-net-remote-checkbox', '');
      checkbox.setAttribute('data-network-id', String(id));
      checkbox.setAttribute('data-network-name', name);
      checkbox.setAttribute('data-network-cidr', cidr);
      checkbox.checked = selectedMap.has(String(id));
      label.appendChild(checkbox);
      const content = document.createElement('span');
      const strong = document.createElement('strong');
      strong.textContent = name;
      content.appendChild(strong);
      if (cidr) {
        content.appendChild(document.createTextNode(' '));
        const code = document.createElement('code');
        code.textContent = cidr;
        content.appendChild(code);
      }
      if (item.vlan_id !== null && item.vlan_id !== undefined && Number(item.vlan_id) > 0) {
        const vlan = document.createElement('span');
        vlan.className = 'muted';
        vlan.textContent = ' · VLAN ' + Number(item.vlan_id);
        content.appendChild(vlan);
      }
      label.appendChild(content);
      return label;
    }

    function loadRemote(reset) {
      if (mode !== 'remote') return;
      const requestId = ++remoteRequestSeq;
      if (reset) {
        remoteOffset = 0;
        remoteHasMore = false;
        if (resultsEl) while (resultsEl.firstChild) resultsEl.removeChild(resultsEl.firstChild);
        if (loadMoreBtn) loadMoreBtn.hidden = true;
      }
      remoteLoading = true;
      setRemoteError('');
      setRemoteStatus(labelRemoteLoading);
      const params = new URLSearchParams();
      const q = searchInput ? searchInput.value.trim() : '';
      if (q) params.set('q', q);
      if (siteFilter && siteFilter.value) params.set('site_id', siteFilter.value);
      params.set('limit', String(remoteLimit));
      params.set('offset', String(remoteOffset));
      fetch('/networks_search.php?' + params.toString(), {
        method: 'GET',
        headers: { 'Accept': 'application/json' },
        credentials: 'same-origin'
      })
        .then(function (response) {
          return response.text().then(function (text) {
            let body = null;
            try {
              body = text ? JSON.parse(text) : null;
            } catch (err) {
              body = null;
            }
            return { response: response, body: body };
          });
        })
        .then(function (result) {
          if (requestId !== remoteRequestSeq) return;
          remoteLoading = false;
          if (!result.response.ok || !result.body || result.body.ok !== true) {
            const message = (result.body && result.body.error) ? String(result.body.error) : labelRemoteError;
            throw new Error(message);
          }
          const rows = Array.isArray(result.body.data) ? result.body.data : [];
          if (!resultsEl) return;
          rows.forEach(function (row) {
            const node = createRemoteItem(row);
            if (node) resultsEl.appendChild(node);
          });
          remoteOffset += rows.length;
          remoteHasMore = rows.length >= remoteLimit;
          if (loadMoreBtn) loadMoreBtn.hidden = !remoteHasMore;
          setRemoteStatus(rows.length === 0 && remoteOffset === 0 ? labelRemoteEmpty : '');
          remoteLoaded = true;
          refresh();
        })
        .catch(function (err) {
          if (requestId !== remoteRequestSeq) return;
          remoteLoading = false;
          setRemoteStatus('');
          setRemoteError((err && err.message) ? err.message : labelRemoteError);
        });
    }

    function ensureRemoteLoaded() {
      if (mode === 'remote' && !remoteLoaded && !remoteLoading) {
        loadRemote(true);
      }
    }

    function scheduleRemoteSearch() {
      if (mode !== 'remote') return;
      remoteRequestSeq += 1;
      remoteLoaded = false;
      setRemoteError('');
      if (remoteDebounceTimer) window.clearTimeout(remoteDebounceTimer);
      remoteDebounceTimer = window.setTimeout(function () {
        loadRemote(true);
      }, 250);
    }

    function setSelected(items) {
      const normalized = [];
      (Array.isArray(items) ? items : []).forEach(function (item) {
        if (item === null || item === undefined) return;
        if (typeof item === 'object') {
          const id = parseInt(String(item.id || 0), 10);
          if (id > 0) {
            normalized.push({
              id: id,
              name: String(item.name || ('#' + id)),
              cidr: String(item.cidr || '')
            });
          }
        } else {
          const id = parseInt(String(item), 10);
          if (id > 0) normalized.push({ id: id, name: '#' + id, cidr: '' });
        }
      });
      if (mode === 'remote') {
        selectedMap.clear();
        normalized.forEach(function (item) { selectedMap.set(String(item.id), item); });
        renderRemoteChips();
      } else {
        const byId = {};
        normalized.forEach(function (item) { byId[String(item.id)] = true; });
        getLocalCheckboxes().forEach(function (checkbox) {
          checkbox.checked = Boolean(byId[String(checkbox.value)]);
        });
      }
      refresh();
    }

    function addRemoteSelection(checkbox) {
      const id = parseInt(String(checkbox.value || 0), 10);
      if (!id) return;
      if (checkbox.checked) {
        selectedMap.set(String(id), {
          id: id,
          name: checkbox.getAttribute('data-network-name') || ('#' + id),
          cidr: checkbox.getAttribute('data-network-cidr') || ''
        });
      } else {
        selectedMap.delete(String(id));
      }
      renderRemoteChips();
      refresh();
    }

    picker.addEventListener('change', function (event) {
      const target = event.target;
      if (!(target instanceof HTMLElement)) return;
      if (target.matches('[data-net-group]')) {
        const targets = String(target.getAttribute('data-net-group-targets') || '')
          .split(',')
          .map(function (value) { return value.trim(); })
          .filter(Boolean);
        const checkboxes = getLocalCheckboxes();
        const byValue = {};
        checkboxes.forEach(function (checkbox) { byValue[String(checkbox.value)] = checkbox; });
        targets.forEach(function (id) {
          const checkbox = byValue[id];
          if (checkbox) checkbox.checked = target.checked;
        });
        refresh();
        return;
      }
      if (target.matches('[data-net-remote-checkbox]')) {
        addRemoteSelection(target);
        return;
      }
      if (target.matches('input[type="checkbox"][name="network_ids[]"]')) {
        refresh();
      }
    });

    picker.querySelectorAll('.net-branch-label').forEach(function (label) {
      label.addEventListener('click', function (event) {
        event.stopPropagation();
      });
    });

    picker.addEventListener('click', function (event) {
      const target = event.target;
      if (!(target instanceof HTMLElement)) return;
      const removeButton = target.closest('[data-net-chip-remove]');
      if (removeButton) {
        const id = removeButton.getAttribute('data-net-chip-remove') || '';
        selectedMap.delete(String(id));
        renderRemoteChips();
        refresh();
      }
    });

    if (searchInput) {
      searchInput.addEventListener('input', function () {
        if (mode === 'remote') {
          scheduleRemoteSearch();
        } else {
          applyLocalFilter();
        }
      });
      if (mode === 'remote') {
        searchInput.addEventListener('focus', ensureRemoteLoaded);
      }
    }
    if (siteFilter) {
      siteFilter.addEventListener('change', function () {
        if (mode === 'remote') scheduleRemoteSearch();
      });
    }
    if (loadMoreBtn) {
      loadMoreBtn.addEventListener('click', function () {
        if (mode !== 'remote' || remoteLoading || !remoteHasMore) return;
        loadRemote(false);
      });
    }
    if (selectFilteredBtn) {
      selectFilteredBtn.addEventListener('click', function () {
        if (mode === 'remote') {
          if (!resultsEl) return;
          resultsEl.querySelectorAll('[data-net-remote-checkbox]').forEach(function (checkbox) {
            if (checkbox.checked) return;
            const id = parseInt(String(checkbox.value || 0), 10);
            if (!id) return;
            checkbox.checked = true;
            selectedMap.set(String(id), {
              id: id,
              name: checkbox.getAttribute('data-network-name') || ('#' + id),
              cidr: checkbox.getAttribute('data-network-cidr') || ''
            });
          });
          renderRemoteChips();
          refresh();
          return;
        }
        picker.querySelectorAll('[data-net-item]').forEach(function (item) {
          if (item.hidden) return;
          const checkbox = item.querySelector('input[type="checkbox"][name="network_ids[]"]');
          if (checkbox) checkbox.checked = true;
        });
        refresh();
      });
    }
    if (clearBtn) {
      clearBtn.addEventListener('click', function () {
        if (mode === 'remote') {
          selectedMap.clear();
          renderRemoteChips();
          refresh();
          return;
        }
        getLocalCheckboxes().forEach(function (checkbox) { checkbox.checked = false; });
        refresh();
      });
    }

    const pickerDialog = picker.closest('dialog');
    if (pickerDialog) {
      pickerDialog.addEventListener('toggle', function () {
        if (pickerDialog.open) ensureRemoteLoaded();
      });
      if (pickerDialog.open) ensureRemoteLoaded();
    } else {
      ensureRemoteLoaded();
    }

    const initialSelected = parseJsonAttr(picker, 'data-net-selected', []);
    if (Array.isArray(initialSelected) && initialSelected.length) {
      setSelected(initialSelected);
    } else {
      renderRemoteChips();
      refresh();
    }

    return {
      setSelected: setSelected,
      refresh: refresh,
      getSelected: currentSelected,
      loadRemote: loadRemote,
      mode: mode
    };
  }

  function resolvePicker(target) {
    if (!target) return null;
    if (typeof target === 'string') return document.getElementById(target);
    return target;
  }

  function initAll(root) {
    const scope = root && typeof root.querySelectorAll === 'function' ? root : document;
    const nodes = Array.from(scope.querySelectorAll('[data-net-picker]'));
    if (scope instanceof Element && scope.matches('[data-net-picker]')) {
      nodes.push(scope);
    }
    const created = [];
    nodes.forEach(function (picker) {
      if (instances.has(picker)) {
        created.push(picker);
        return;
      }
      instances.set(picker, createInstance(picker));
      created.push(picker);
    });
    return created;
  }

  window.NidanNetPicker = {
    initAll: initAll,
    init: initAll,
    setSelected: function (target, items) {
      const picker = resolvePicker(target);
      if (!picker) return;
      if (!instances.has(picker)) initAll(picker);
      const instance = instances.get(picker);
      if (instance) instance.setSelected(items);
    },
    refresh: function (target) {
      const picker = resolvePicker(target);
      if (!picker) return;
      if (!instances.has(picker)) initAll(picker);
      const instance = instances.get(picker);
      if (instance) instance.refresh();
    },
    getSelected: function (target) {
      const picker = resolvePicker(target);
      if (!picker) return [];
      if (!instances.has(picker)) initAll(picker);
      const instance = instances.get(picker);
      return instance ? instance.getSelected() : [];
    }
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () { initAll(document); });
  } else {
    initAll(document);
  }
})();
