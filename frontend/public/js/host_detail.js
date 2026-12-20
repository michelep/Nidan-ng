(function () {
  const page = document.getElementById('hostDetailPage');
  if (!page) return;

  const hostId = page.getAttribute('data-host-id') || '';
  const editDialog = document.getElementById('modal-edit-host');
  const tagHostsDialog = document.getElementById('modal-tag-hosts');
  const tagsDisplay = document.getElementById('hostTagsDisplay');
  const editTagsList = document.getElementById('editHostTagsList');
  const tagStatus = document.getElementById('editHostTagsStatus');

  const emptyMainLabel = tagsDisplay ? (tagsDisplay.getAttribute('data-empty-label') || '') : '';
  const noTagsLabel = editTagsList ? (editTagsList.getAttribute('data-empty-label') || '') : '';
  const removeLabel = editTagsList ? (editTagsList.getAttribute('data-remove-label') || 'Remove Tag') : 'Remove Tag';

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
    button.type = 'button';
    button.className = 'badge tag-link';
    button.setAttribute('data-tag-hosts', tag.name || '');
    button.textContent = tag.name || '';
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
    if (tagsDisplay) {
      clearNode(tagsDisplay);
      tags.forEach(function (tag) { tagsDisplay.appendChild(createTagLink(tag)); });
      if (!tags.length) {
        const empty = document.createElement('span');
        empty.className = 'muted';
        empty.textContent = emptyMainLabel;
        tagsDisplay.appendChild(empty);
      }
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
