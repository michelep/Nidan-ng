(function () {
  const menu = document.getElementById('userMenu');
  const btn = document.getElementById('userMenuBtn');
  if (menu && btn) {
    btn.addEventListener('click', function (e) {
      e.stopPropagation();
      const open = menu.classList.toggle('open');
      btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    });

    document.addEventListener('click', function () {
      menu.classList.remove('open');
      btn.setAttribute('aria-expanded', 'false');
    });
  }

  const sidebar = document.getElementById('appSidebar');
  if (!sidebar) return;

  const railToggle = document.getElementById('sidebarRailToggle');
  const filterInput = document.getElementById('sidebarFilter');
  const filterEmpty = document.getElementById('sidebarFilterEmpty');
  const groups = Array.from(sidebar.querySelectorAll('details.nav-group'));
  const activeGroup = sidebar.getAttribute('data-active-group') || '';
  const STORAGE_GROUPS = 'nidan.sidebar.groups.v1';
  const STORAGE_RAIL = 'nidan.sidebar.rail.v1';
  const labelCollapse = sidebar.getAttribute('data-label-rail-collapse') || 'Collapse sidebar';
  const labelExpand = sidebar.getAttribute('data-label-rail-expand') || 'Expand sidebar';
  const labelFilterEmpty = sidebar.getAttribute('data-label-filter-empty') || 'No menu items match the filter.';

  function storageGet(key) {
    try {
      return window.localStorage.getItem(key);
    } catch (err) {
      return null;
    }
  }

  function storageSet(key, value) {
    try {
      window.localStorage.setItem(key, value);
    } catch (err) {
      // Fallback: in-memory state and server-rendered active group remain usable.
    }
  }

  let groupState = {};
  try {
    const rawGroups = storageGet(STORAGE_GROUPS);
    const parsed = rawGroups ? JSON.parse(rawGroups) : null;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      groupState = parsed;
    }
  } catch (err) {
    groupState = {};
  }

  const defaultOpen = {};
  function groupKey(group) {
    return group.getAttribute('data-nav-group') || '';
  }
  groups.forEach(function (group) {
    defaultOpen[groupKey(group)] = group.hasAttribute('open');
  });

  function isRail() {
    return sidebar.classList.contains('is-rail');
  }

  function isFiltering() {
    return !!(filterInput && filterInput.value.trim() !== '');
  }

  function syncGroup(group) {
    const summary = group.querySelector('summary');
    if (summary) {
      summary.setAttribute('aria-expanded', group.open ? 'true' : 'false');
    }
  }

  function desiredOpen(key) {
    if (isRail()) return true;
    if (activeGroup && key === activeGroup) return true;
    if (Object.prototype.hasOwnProperty.call(groupState, key)) {
      return !!groupState[key];
    }
    return !!defaultOpen[key];
  }

  function applyOpenStates() {
    groups.forEach(function (group) {
      group.open = desiredOpen(groupKey(group));
      syncGroup(group);
    });
  }

  function clearGroupVisibility() {
    groups.forEach(function (group) {
      group.classList.remove('nav-filter-hidden');
      group.querySelectorAll('a.nav-link').forEach(function (link) {
        link.classList.remove('nav-filter-hidden');
      });
    });
    if (filterEmpty) filterEmpty.hidden = true;
  }

  function applyFilter() {
    if (!filterInput) return;
    const query = filterInput.value.trim().toLowerCase();
    if (!query) {
      clearGroupVisibility();
      applyOpenStates();
      return;
    }
    let anyVisible = false;
    groups.forEach(function (group) {
      const groupLabelEl = group.querySelector('.nav-group-label');
      const groupLabel = (groupLabelEl ? groupLabelEl.textContent : '').toLowerCase();
      const groupMatches = groupLabel.indexOf(query) !== -1;
      let visibleLinks = 0;
      group.querySelectorAll('a.nav-link').forEach(function (link) {
        const linkLabel = (link.getAttribute('title') || link.textContent || '').toLowerCase();
        const matches = groupMatches || linkLabel.indexOf(query) !== -1;
        link.classList.toggle('nav-filter-hidden', !matches);
        if (matches) visibleLinks++;
      });
      const showGroup = visibleLinks > 0;
      group.classList.toggle('nav-filter-hidden', !showGroup);
      if (showGroup) {
        anyVisible = true;
        group.open = true;
        syncGroup(group);
      }
    });
    if (filterEmpty) {
      filterEmpty.textContent = labelFilterEmpty;
      filterEmpty.hidden = anyVisible;
    }
  }

  groups.forEach(function (group) {
    const key = groupKey(group);
    const summary = group.querySelector('summary');
    if (summary) {
      summary.addEventListener('click', function (event) {
        if (!isRail() && activeGroup && key === activeGroup && group.open) {
          event.preventDefault();
          group.open = true;
          syncGroup(group);
        }
      });
    }
    group.addEventListener('toggle', function () {
      syncGroup(group);
      if (isFiltering()) return;
      if (isRail()) {
        if (!group.open) {
          group.open = true;
          syncGroup(group);
        }
        return;
      }
      if (activeGroup && key === activeGroup && !group.open) {
        group.open = true;
        syncGroup(group);
        return;
      }
      groupState[key] = group.open;
      storageSet(STORAGE_GROUPS, JSON.stringify(groupState));
    });
  });

  function setRail(rail, persist) {
    sidebar.classList.toggle('is-rail', !!rail);
    if (railToggle) {
      railToggle.setAttribute('aria-expanded', rail ? 'false' : 'true');
      const label = rail ? labelExpand : labelCollapse;
      railToggle.setAttribute('aria-label', label);
      railToggle.title = label;
      const icon = railToggle.querySelector('i');
      if (icon) {
        icon.classList.toggle('fa-angles-left', !rail);
        icon.classList.toggle('fa-angles-right', rail);
      }
    }
    if (isFiltering()) {
      applyFilter();
    } else {
      applyOpenStates();
    }
    if (persist) {
      storageSet(STORAGE_RAIL, rail ? '1' : '0');
    }
  }

  const savedRail = storageGet(STORAGE_RAIL);
  let initialRail = false;
  if (savedRail === '1') {
    initialRail = true;
  } else if (savedRail === '0') {
    initialRail = false;
  } else if (typeof window.matchMedia === 'function') {
    initialRail = window.matchMedia('(max-width: 900px)').matches;
  }
  setRail(initialRail, false);

  if (railToggle) {
    railToggle.addEventListener('click', function () {
      setRail(!isRail(), true);
    });
  }

  if (filterInput) {
    filterInput.addEventListener('input', applyFilter);
    filterInput.addEventListener('keydown', function (event) {
      if (event.key === 'Escape') {
        filterInput.value = '';
        applyFilter();
        filterInput.blur();
      }
    });
  }

  function isEditableTarget(target) {
    if (!target || !target.tagName) return false;
    const tag = target.tagName.toLowerCase();
    return tag === 'input' || tag === 'textarea' || tag === 'select' || target.isContentEditable;
  }

  document.addEventListener('keydown', function (event) {
    if (event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey) return;
    if (isEditableTarget(event.target)) return;
    if (!filterInput) return;
    event.preventDefault();
    if (isRail()) {
      setRail(false, true);
    }
    filterInput.focus();
    filterInput.select();
  });

  applyOpenStates();

  const updateDialog = document.getElementById('updateNoticeModal');
  if (updateDialog) {
    function openUpdateDialog() {
      if (updateDialog.open) return;
      if (typeof updateDialog.showModal === 'function') {
        updateDialog.showModal();
      } else {
        updateDialog.setAttribute('open', '');
      }
      const focusTarget = updateDialog.querySelector('[data-update-dismiss]')
        || updateDialog.querySelector('a, button');
      if (focusTarget && typeof focusTarget.focus === 'function') {
        focusTarget.focus();
      }
    }
    openUpdateDialog();
    updateDialog.querySelectorAll('[data-update-close]').forEach(function (button) {
      button.addEventListener('click', function () {
        if (typeof updateDialog.close === 'function') {
          updateDialog.close();
        } else {
          updateDialog.removeAttribute('open');
        }
      });
    });
  }
})();
