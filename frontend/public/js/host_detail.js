(function () {
  const page = document.getElementById('hostDetailPage');
  if (!page) return;

  const hostId = page.getAttribute('data-host-id') || '';

  document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (event) {
      const message = form.getAttribute('data-confirm') || '';
      if (message && !window.confirm(message)) {
        event.preventDefault();
      }
    });
  });
  const editDialog = document.getElementById('modal-edit-host');
  const tagHostsDialog = document.getElementById('modal-tag-hosts');
  const tagsDisplay = document.getElementById('hostTagsDisplay');
  const techDetails = document.getElementById('hostTechDetails');
  const techSummary = document.getElementById('hostTechSummary');
  const techTagsDisplay = document.getElementById('hostTechTagsDisplay');
  const editTagsList = document.getElementById('editHostTagsList');
  const tagStatus = document.getElementById('editHostTagsStatus');

  const emptyMainLabel = tagsDisplay ? (tagsDisplay.getAttribute('data-empty-label') || '') : '';
  const noTagsLabel = editTagsList ? (editTagsList.getAttribute('data-empty-label') || '') : '';
  const removeLabel = editTagsList ? (editTagsList.getAttribute('data-remove-label') || 'Remove Tag') : 'Remove Tag';
  const techHeadersLabel = page.getAttribute('data-label-tech-headers') || '+{n} headers';

  function isTechTag(tag) {
    return String((tag && tag.name) || '').toLowerCase().indexOf('tech:') === 0;
  }

  function tagDisplayName(name) {
    return String(name || '').replace(/^tech:/i, '');
  }

  function clearNode(el) {
    if (!el) return;
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function setHidden(el, hidden) {
    if (el) el.hidden = hidden;
  }

  function showDialog(dialog) {
    if (!dialog) return;
    if (typeof dialog.showModal === 'function') {
      if (!dialog.open) dialog.showModal();
    } else {
      dialog.setAttribute('open', '');
    }
  }

  function parseJsonResponse(response) {
    return response.text().then(function (text) {
      let body = null;
      try {
        body = text ? JSON.parse(text) : null;
      } catch (err) {
        body = null;
      }
      return { response: response, body: body };
    });
  }

  function createTagLink(tag) {
    const button = document.createElement('button');
    const rawName = tag.name || '';
    button.type = 'button';
    button.className = 'badge tag-link' + (isTechTag(tag) ? ' hdt-tech-tag' : '');
    button.setAttribute('data-tag-hosts', rawName);
    button.title = rawName;
    button.textContent = isTechTag(tag) ? tagDisplayName(rawName) : rawName;
    return button;
  }

  function createTagChip(tag) {
    const chip = document.createElement('span');
    chip.className = 'tag-chip';

    const badge = document.createElement('span');
    badge.className = 'badge';
    badge.textContent = tag.name || '';
    chip.appendChild(badge);

    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'btn btn-sm';
    remove.setAttribute('data-tag-detach', '');
    remove.setAttribute('data-tag-id', String(tag.id || ''));
    remove.title = removeLabel;
    remove.setAttribute('aria-label', removeLabel);
    const icon = document.createElement('i');
    icon.className = 'fa-solid fa-xmark';
    icon.setAttribute('aria-hidden', 'true');
    remove.appendChild(icon);
    chip.appendChild(remove);

    return chip;
  }

  function renderTags(tags) {
    const relevantTags = tags.filter(function (tag) { return !isTechTag(tag); });
    const techTags = tags.filter(function (tag) { return isTechTag(tag); });
    if (tagsDisplay) {
      clearNode(tagsDisplay);
      relevantTags.forEach(function (tag) { tagsDisplay.appendChild(createTagLink(tag)); });
      if (!relevantTags.length) {
        const empty = document.createElement('span');
        empty.className = 'muted';
        empty.textContent = emptyMainLabel;
        tagsDisplay.appendChild(empty);
      }
    }
    if (techTagsDisplay) {
      clearNode(techTagsDisplay);
      techTags.forEach(function (tag) { techTagsDisplay.appendChild(createTagLink(tag)); });
    }
    if (techDetails) {
      techDetails.hidden = !techTags.length;
    }
    if (techSummary) {
      techSummary.textContent = techHeadersLabel.replace('{n}', String(techTags.length));
    }
    if (editTagsList) {
      clearNode(editTagsList);
      tags.forEach(function (tag) { editTagsList.appendChild(createTagChip(tag)); });
      if (!tags.length) {
        const empty = document.createElement('span');
        empty.className = 'muted';
        empty.textContent = noTagsLabel;
        editTagsList.appendChild(empty);
      }
    }
  }

  function setTagStatus(message, isError) {
    if (!tagStatus) return;
    tagStatus.textContent = message || '';
    tagStatus.hidden = !message;
    tagStatus.className = isError ? 'alert alert-err' : 'muted';
  }

  function tagAction(payload) {
    if (!hostId) return Promise.reject(new Error(''));
    payload.host_id = hostId;
    return fetch('/host_tags.php', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify(payload)
    })
      .then(parseJsonResponse)
      .then(function (result) {
        if (!result.response.ok || !result.body || result.body.ok !== true) {
          const message = (result.body && result.body.error) ? String(result.body.error) : '';
          throw new Error(message);
        }
        if (result.body.data && Array.isArray(result.body.data.tags)) {
          renderTags(result.body.data.tags);
        }
        setTagStatus(result.body.message || '', false);
        return result.body;
      });
  }

  const addForm = editDialog ? editDialog.querySelector('[data-tag-add-form]') : null;
  if (addForm) {
    addForm.addEventListener('submit', function (event) {
      event.preventDefault();
      const input = addForm.querySelector('input[name="tag_name"]');
      const tagName = input ? input.value.trim() : '';
      if (!tagName) {
        setTagStatus(addForm.getAttribute('data-empty-label') || '', true);
        return;
      }
      const submitBtn = addForm.querySelector('button[type="submit"]');
      if (submitBtn) submitBtn.disabled = true;
      tagAction({ action: 'add', tag_name: tagName })
        .then(function () {
          if (input) input.value = '';
        })
        .catch(function (err) {
          const message = (err && err.message) ? err.message : (addForm.getAttribute('data-error-label') || '');
          setTagStatus(message, true);
        })
        .finally(function () {
          if (submitBtn) submitBtn.disabled = false;
        });
    });
  }

  document.addEventListener('click', function (event) {
    const target = event.target;
    if (!target || !target.closest) return;

    const detachBtn = target.closest('[data-tag-detach]');
    if (detachBtn && editDialog && editDialog.contains(detachBtn)) {
      event.preventDefault();
      const tagId = detachBtn.getAttribute('data-tag-id') || '';
      if (!tagId) return;
      detachBtn.disabled = true;
      tagAction({ action: 'remove', tag_id: Number(tagId) })
        .catch(function (err) {
          setTagStatus((err && err.message) ? err.message : '', true);
        })
        .finally(function () {
          detachBtn.disabled = false;
        });
      return;
    }

    const tagLink = target.closest('[data-tag-hosts]');
    if (tagLink) {
      event.preventDefault();
      const tagName = tagLink.getAttribute('data-tag-hosts') || '';
      if (tagName) loadTagHosts(tagName);
    }
  });

  function initTabs() {
    const tabButtons = Array.from(document.querySelectorAll('[data-hdt-tab]'));
    const panels = Array.from(document.querySelectorAll('[data-hdt-panel]'));
    if (!tabButtons.length || !panels.length) return;
    const validTabs = tabButtons.map(function (btn) {
      return btn.getAttribute('data-hdt-tab') || '';
    }).filter(Boolean);

    function normalizeTab(value) {
      const clean = String(value || '').toLowerCase().replace(/^#/, '');
      return validTabs.indexOf(clean) >= 0 ? clean : '';
    }

    function activateTab(value, updateUrl) {
      const name = normalizeTab(value) || 'overview';
      tabButtons.forEach(function (btn) {
        const active = btn.getAttribute('data-hdt-tab') === name;
        btn.classList.toggle('is-active', active);
        btn.setAttribute('aria-selected', active ? 'true' : 'false');
        btn.tabIndex = active ? 0 : -1;
      });
      panels.forEach(function (panel) {
        const active = panel.getAttribute('data-hdt-panel') === name;
        panel.hidden = !active;
      });
      page.setAttribute('data-active-tab', name);
      if (updateUrl) {
        try {
          const url = new URL(window.location.href);
          url.searchParams.set('tab', name);
          url.hash = '#' + name;
          window.history.replaceState({ tab: name }, '', url.toString());
        } catch (err) {
          window.location.hash = '#' + name;
        }
      }
    }

    function currentUrlTab() {
      const hashTab = normalizeTab(window.location.hash);
      if (hashTab) return hashTab;
      try {
        const queryTab = new URLSearchParams(window.location.search).get('tab');
        return normalizeTab(queryTab);
      } catch (err) {
        return '';
      }
    }

    tabButtons.forEach(function (btn, index) {
      btn.addEventListener('click', function (event) {
        event.preventDefault();
        activateTab(btn.getAttribute('data-hdt-tab'), true);
      });
      btn.addEventListener('keydown', function (event) {
        let nextIndex = -1;
        if (event.key === 'ArrowRight' || event.key === 'ArrowDown') {
          nextIndex = (index + 1) % tabButtons.length;
        } else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') {
          nextIndex = (index - 1 + tabButtons.length) % tabButtons.length;
        } else if (event.key === 'Home') {
          nextIndex = 0;
        } else if (event.key === 'End') {
          nextIndex = tabButtons.length - 1;
        }
        if (nextIndex < 0) return;
        event.preventDefault();
        const target = tabButtons[nextIndex];
        target.focus();
        activateTab(target.getAttribute('data-hdt-tab'), true);
      });
    });

    const initial = currentUrlTab() || normalizeTab(page.getAttribute('data-active-tab')) || 'overview';
    activateTab(initial, true);

    window.addEventListener('hashchange', function () {
      activateTab(currentUrlTab() || 'overview', false);
    });
    window.addEventListener('popstate', function () {
      activateTab(currentUrlTab() || 'overview', false);
    });
  }

  function initLlmPanel() {
    const card = document.getElementById('llmAnalysis');
    if (!card) return;
    const providerSelect = document.getElementById('llmProviderSelect');
    const externalWrap = document.getElementById('llmExternalConfirmWrap');
    const externalCheck = document.getElementById('llmConfirmExternal');
    const copiedLabel = card.getAttribute('data-label-copied') || 'Copied';
    const copyFailedLabel = card.getAttribute('data-label-copy-failed') || 'Copy failed';
    const exportFilename = card.getAttribute('data-export-filename') || 'ai-assessment.json';

    function syncExternalConfirmation() {
      if (!providerSelect || !externalWrap || !externalCheck) return;
      const option = providerSelect.options[providerSelect.selectedIndex];
      const isExternal = !!(option && option.getAttribute('data-external') === '1');
      externalWrap.hidden = !isExternal;
      externalCheck.disabled = !isExternal;
      externalCheck.required = isExternal;
      if (!isExternal) externalCheck.checked = false;
    }
    if (providerSelect) {
      providerSelect.addEventListener('change', syncExternalConfirmation);
      syncExternalConfirmation();
    }

    function assessmentJson() {
      const dataEl = document.getElementById('llmAssessmentJson');
      if (!dataEl) return '';
      return (dataEl.textContent || '').trim() || '{}';
    }

    function showButtonLabel(button, text, isError) {
      if (!button) return;
      const original = button.getAttribute('data-original-label') || button.textContent || '';
      button.setAttribute('data-original-label', original);
      button.textContent = text || original;
      button.classList.toggle('btn-danger', !!isError);
      window.setTimeout(function () {
        button.textContent = original;
        button.classList.remove('btn-danger');
      }, 1800);
    }

    document.querySelectorAll('[data-copy-llm]').forEach(function (button) {
      button.addEventListener('click', function () {
        const text = assessmentJson();
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
          navigator.clipboard.writeText(text)
            .then(function () { showButtonLabel(button, copiedLabel, false); })
            .catch(function () { showButtonLabel(button, copyFailedLabel, true); });
          return;
        }
        try {
          const area = document.createElement('textarea');
          area.value = text;
          area.setAttribute('readonly', '');
          area.style.position = 'fixed';
          area.style.opacity = '0';
          document.body.appendChild(area);
          area.select();
          const ok = document.execCommand('copy');
          document.body.removeChild(area);
          showButtonLabel(button, ok ? copiedLabel : copyFailedLabel, !ok);
        } catch (err) {
          showButtonLabel(button, copyFailedLabel, true);
        }
      });
    });

    document.querySelectorAll('[data-export-llm]').forEach(function (button) {
      button.addEventListener('click', function () {
        const text = assessmentJson();
        const blob = new Blob([text], { type: 'application/json;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = url;
        link.download = exportFilename;
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        URL.revokeObjectURL(url);
      });
    });
  }

  initLlmPanel();

  initTabs();

  let tagHostsRequest = 0;

  function hostLink(host, text, extraClass) {
    const link = document.createElement('a');
    link.href = '?page=host_detail&id=' + encodeURIComponent(String(host.id || ''));
    link.className = 'tag-host-link' + (extraClass ? ' ' + extraClass : '');
    link.textContent = text;
    return link;
  }

  function loadTagHosts(tagName) {
    if (!tagHostsDialog) return;
    const requestId = ++tagHostsRequest;
    const tagNameEl = document.getElementById('tagHostsTagName');
    const loadingEl = document.getElementById('tagHostsLoading');
    const errorEl = document.getElementById('tagHostsError');
    const emptyEl = document.getElementById('tagHostsEmpty');
    const tableEl = document.getElementById('tagHostsTable');
    const tbody = document.getElementById('tagHostsTableBody');

    if (tagNameEl) tagNameEl.textContent = tagName;
    clearNode(tbody);
    setHidden(loadingEl, false);
    setHidden(errorEl, true);
    setHidden(emptyEl, true);
    setHidden(tableEl, true);
    showDialog(tagHostsDialog);

    fetch('/tag_hosts.php?tag=' + encodeURIComponent(tagName), {
      method: 'GET',
      headers: { 'Accept': 'application/json' },
      credentials: 'same-origin'
    })
      .then(parseJsonResponse)
      .then(function (result) {
        if (requestId !== tagHostsRequest) return;
        setHidden(loadingEl, true);
        if (!result.response.ok || !result.body || result.body.ok !== true) {
          const message = (result.body && result.body.error)
            ? String(result.body.error)
            : (tagHostsDialog.getAttribute('data-label-error') || '');
          if (errorEl) errorEl.textContent = message;
          setHidden(errorEl, false);
          return;
        }
        const hosts = (result.body.data && Array.isArray(result.body.data.hosts)) ? result.body.data.hosts : [];
        if (!hosts.length) {
          setHidden(emptyEl, false);
          return;
        }
        hosts.forEach(function (host) {
          const row = document.createElement('tr');

          const tdIp = document.createElement('td');
          tdIp.appendChild(hostLink(host, host.ip_address || '-', 'tag-host-ip'));
          row.appendChild(tdIp);

          const tdHost = document.createElement('td');
          tdHost.appendChild(hostLink(host, host.hostname || '-'));
          row.appendChild(tdHost);

          const tdStatus = document.createElement('td');
          const badge = document.createElement('span');
          const status = host.status || 'unknown';
          badge.className = 'badge' + (status === 'up' ? ' badge-up' : (status === 'down' ? ' badge-down' : ''));
          badge.textContent = status;
          tdStatus.appendChild(badge);
          row.appendChild(tdStatus);

          tbody.appendChild(row);
        });
        setHidden(tableEl, false);
      })
      .catch(function () {
        if (requestId !== tagHostsRequest) return;
        setHidden(loadingEl, true);
        if (errorEl) errorEl.textContent = tagHostsDialog.getAttribute('data-label-network-error') || '';
        setHidden(errorEl, false);
      });
  }
})();
