(function () {
  const page = document.getElementById('networkMapPage');
  if (!page) return;

  const apiEndpoint = page.getAttribute('data-api-endpoint') || '/network_map_api.php';
  const initialNode = document.getElementById('networkMapInitial');
  const i18nNode = document.getElementById('networkMapI18n');
  const initialErrorNode = document.getElementById('networkMapInitialError');
  let initialGraph = null;
  let initialError = '';
  let i18n = {};
  try {
    initialGraph = initialNode ? JSON.parse(initialNode.textContent || 'null') : null;
  } catch (err) {
    initialGraph = null;
  }
  try {
    i18n = i18nNode ? JSON.parse(i18nNode.textContent || '{}') : {};
  } catch (err) {
    i18n = {};
  }
  try {
    initialError = initialErrorNode ? JSON.parse(initialErrorNode.textContent || '""') : '';
  } catch (err) {
    initialError = '';
  }

  const canvasEl = document.getElementById('networkMapCanvas');
  const heatmapEl = document.getElementById('networkMapHeatmap');
  const sidePanelEl = document.getElementById('networkMapSidePanel');
  const panelTitleEl = document.getElementById('mapPanelTitle');
  const panelContentEl = document.getElementById('mapPanelContent');
  const breadcrumbEl = document.getElementById('mapBreadcrumb');
  const summaryEl = document.getElementById('mapSummary');
  const truncatedEl = document.getElementById('mapTruncated');
  const fallbackEl = document.getElementById('mapFallback');
  const warningsEl = document.getElementById('mapWarnings');
  const searchForm = document.getElementById('mapSearchForm');
  const searchInput = document.getElementById('mapSearchInput');
  const searchResultsEl = document.getElementById('mapSearchResults');
  const reloadBtn = document.getElementById('mapReload');
  const overlayCriticality = document.getElementById('overlayCriticality');
  const overlayAck = document.getElementById('overlayAck');
  const overlayBlast = document.getElementById('overlayBlast');
  const overlaySnmp = document.getElementById('overlaySnmp');
  const includeStaleEl = document.getElementById('mapIncludeStale');
  const includeFdbEl = document.getElementById('mapIncludeFdb');
  const depthEl = document.getElementById('mapDepth');
  const modeButtons = Array.from(document.querySelectorAll('[data-map-mode]'));

  let cy = null;
  let currentGraph = null;
  let requestSeq = 0;
  let viewMode = 'graph';
  let selectedNodeId = null;
  let selectedEdgeId = null;
  let selectedNodeData = null;
  let lastBlastCount = 0;

  function t(key, params) {
    let value = i18n[key] || key;
    if (params) {
      Object.keys(params).forEach(function (name) {
        value = value.replace('{' + name + '}', String(params[name]));
      });
    }
    return value;
  }

  function scopeState() {
    return {
      scopeType: 'sites',
      scopeId: null,
      clusterRole: null,
      depth: parseInt(depthEl ? depthEl.value : '1', 10) || 1,
      includeStale: includeStaleEl ? includeStaleEl.checked : true,
      includeFdb: includeFdbEl ? includeFdbEl.checked : true,
      limit: 150
    };
  }

  let currentScope = scopeState();

  function clearNode(el) {
    if (!el) return;
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function apiUrl(params) {
    const query = new URLSearchParams();
    Object.keys(params).forEach(function (key) {
      if (params[key] !== null && params[key] !== undefined && params[key] !== '') {
        query.set(key, params[key]);
      }
    });
    return apiEndpoint + '?' + query.toString();
  }

  function fetchJson(url) {
    return fetch(url, { credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
      .then(function (response) {
        return response.text().then(function (text) {
          let body = null;
          try { body = text ? JSON.parse(text) : null; } catch (err) { body = null; }
          return { response: response, body: body };
        });
      })
      .then(function (result) {
        if (!result.response.ok || !result.body || result.body.ok !== true) {
          const message = (result.body && result.body.error) ? String(result.body.error) : t('errorLoading');
          throw new Error(message);
        }
        return result.body.data;
      });
  }

  function showWarning(message) {
    if (!warningsEl) return;
    warningsEl.textContent = message || '';
    warningsEl.hidden = !message;
  }

  function translateWarning(message) {
    const raw = String(message || '');
    if (raw.indexOf('Estensioni siti/topologia non disponibili') !== -1) return t('fallbackSitesWarning');
    if (raw.indexOf('Schema esteso non disponibile') !== -1) return t('fallbackQueryWarning');
    return raw;
  }

  function translateLabel(label, node) {
    if (node && node.kind === 'site' && (node.site_id === 0 || node.site_id === null) && /Unassigned/i.test(String(label || ''))) {
      return t('unassignedSite');
    }
    if (node && node.kind === 'cluster') {
      if (node.cluster_role === 'unlinked') return t('unlinked');
      if (node.cluster_role === 'infra') return t('otherDevices');
      if (node.cluster_role === 'server') return t('server');
      if (node.cluster_role === 'workstation') return t('workstation');
      if (node.cluster_role === 'iot') return t('iot');
      if (node.cluster_role === 'other') return t('other');
    }
    return String(label || '');
  }

  function nodeLabel(node) {
    let label = translateLabel(node.label, node);
    if (node.kind === 'cluster' && node.host_count !== undefined) {
      label += ' (' + node.host_count + ')';
    }
    return label;
  }

  function fillFor(node) {
    if (node.kind === 'site') return '#1d4ed8';
    if (node.kind === 'network') return '#0891b2';
    if (node.kind === 'cluster') return node.cluster_role === 'unlinked' ? '#64748b' : '#475569';
    if (node.kind === 'host') {
      switch (String(node.device_role || '').toLowerCase()) {
        case 'router': return '#7c3aed';
        case 'switch': return '#2563eb';
        case 'firewall': return '#dc2626';
        case 'ap': return '#059669';
        case 'server': return '#0f766e';
        case 'workstation': return '#475569';
        case 'iot': return '#b45309';
        default: return '#64748b';
      }
    }
    return '#64748b';
  }

  function graphElements(data) {
    const nodes = Array.isArray(data.nodes) ? data.nodes : [];
    const edges = Array.isArray(data.edges) ? data.edges : [];
    const seen = new Set();
    const elements = [];
    nodes.forEach(function (node) {
      if (!node || !node.id || seen.has(node.id)) return;
      seen.add(node.id);
      const role = node.kind === 'host' ? ('role-' + String(node.device_role || 'unknown').toLowerCase()) : '';
      const classes = ['kind-' + node.kind, 'status-' + String(node.status || 'unknown'), role, node.in_maintenance ? 'in-maintenance' : ''].filter(Boolean).join(' ');
      elements.push({
        group: 'nodes',
        data: Object.assign({}, node, { displayLabel: nodeLabel(node), fillColor: fillFor(node), nodeKind: node.kind }),
        classes: classes
      });
    });
    edges.forEach(function (edge) {
      if (!edge || !edge.id || seen.has(edge.id)) return;
      if (!seen.has(edge.source) || !seen.has(edge.target)) return;
      seen.add(edge.id);
      const classes = [];
      if (edge.kind === 'aggregate') classes.push('edge-aggregate');
      if (Number(edge.stale_count || 0) > 0) classes.push('edge-stale');
      elements.push({
        group: 'edges',
        data: {
          id: edge.id,
          source: edge.source,
          target: edge.target,
          kind: edge.kind || 'topology',
          protocol: edge.protocol || null,
          protocols: edge.protocols || null,
          local_if: edge.local_if || null,
          remote_port: edge.remote_port || null,
          remote_sys_name: edge.remote_sys_name || null,
          remote_chassis_id: edge.remote_chassis_id || null,
          stale_count: Number(edge.stale_count || 0),
          count: Number(edge.count || 1),
          label: edge.label || ''
        },
        classes: classes.join(' ')
      });
    });
    return elements;
  }

  function cytoscapeStyle() {
    return [
      {
        selector: 'node',
        style: {
          'label': 'data(displayLabel)',
          'color': '#e6f1ff',
          'font-size': 11,
          'text-valign': 'bottom',
          'text-halign': 'center',
          'text-wrap': 'wrap',
          'text-max-width': 150,
          'text-background-color': '#070d16',
          'text-background-opacity': 0.78,
          'text-background-padding': '2px',
          'background-color': 'data(fillColor)',
          'border-width': 2,
          'border-color': '#8aa4c8',
          'width': 34,
          'height': 34
        }
      },
      { selector: 'node[kind="site"]', style: { 'width': 68, 'height': 56, 'shape': 'round-rectangle', 'font-size': 12, 'font-weight': 600 } },
      { selector: 'node[kind="network"]', style: { 'width': 62, 'height': 48, 'shape': 'round-rectangle' } },
      { selector: 'node[kind="cluster"]', style: { 'width': 110, 'height': 42, 'shape': 'round-rectangle', 'font-size': 11, 'font-weight': 600 } },
      { selector: 'node.kind-host', style: { 'width': 34, 'height': 34, 'shape': 'ellipse' } },
      { selector: 'node.kind-host.role-router, node.kind-host.role-switch, node.kind-host.role-firewall, node.kind-host.role-ap', style: { 'width': 44, 'height': 44, 'shape': 'diamond' } },
      { selector: 'node.kind-host.role-server, node.kind-host.role-workstation, node.kind-host.role-iot', style: { 'width': 38, 'height': 30, 'shape': 'round-rectangle' } },
      { selector: 'node.status-down', style: { 'border-color': '#fb7185', 'border-width': 3 } },
      { selector: 'node.status-degraded', style: { 'border-color': '#f59e0b', 'border-width': 2 } },
      { selector: 'node.status-unknown', style: { 'border-color': '#64748b' } },
      { selector: 'node.ov-crit-critical', style: { 'border-color': '#fb7185', 'border-width': 4 } },
      { selector: 'node.ov-crit-important', style: { 'border-color': '#f59e0b', 'border-width': 4 } },
      { selector: 'node.ov-crit-relevant', style: { 'border-color': '#facc15', 'border-width': 3 } },
      { selector: 'node.ov-crit-normal', style: { 'border-color': '#22d3ee', 'border-width': 2 } },
      { selector: 'node.ov-crit-negligible', style: { 'border-color': '#94a3b8', 'border-width': 1 } },
      { selector: 'node.ack-alert', style: { 'underlay-color': '#f59e0b', 'underlay-opacity': 0.30, 'underlay-padding': 7, 'border-color': '#f59e0b', 'border-width': 4 } },
      { selector: 'node.snmp-error', style: { 'border-style': 'dashed', 'border-color': '#fb7185', 'border-width': 4 } },
      { selector: 'node.snmp-unknown', style: { 'border-style': 'dotted', 'border-color': '#64748b' } },
      { selector: 'node.snmp-ok', style: { 'border-style': 'solid' } },
      { selector: 'node.in-maintenance', style: { 'border-color': '#a855f7', 'border-width': 3, 'underlay-color': '#a855f7', 'underlay-opacity': 0.22, 'underlay-padding': 6 } },
      { selector: 'node.blast-node', style: { 'underlay-color': '#fb7185', 'underlay-opacity': 0.30, 'underlay-padding': 8 } },
      { selector: 'node.blast-origin', style: { 'border-color': '#ffffff', 'border-width': 5 } },
      {
        selector: 'edge',
        style: {
          'width': 1.5,
          'line-color': '#3b82f6',
          'target-arrow-color': '#3b82f6',
          'target-arrow-shape': 'triangle',
          'curve-style': 'bezier',
          'opacity': 0.8
        }
      },
      { selector: 'edge.edge-aggregate', style: { 'width': 2.5, 'line-style': 'dashed', 'line-color': '#22d3ee', 'target-arrow-color': '#22d3ee' } },
      { selector: 'edge.edge-stale', style: { 'line-style': 'dotted', 'opacity': 0.5 } },
      { selector: 'edge:selected', style: { 'width': 3, 'line-color': '#ffffff', 'target-arrow-color': '#ffffff', 'opacity': 1 } }
    ];
  }

  function layoutConfig(data) {
    const count = data && Array.isArray(data.nodes) ? data.nodes.length : 0;
    if (count > 180) {
      return { name: 'grid', fit: true, padding: 30, avoidOverlap: true, nodeDimensionsIncludeLabels: true };
    }
    return {
      name: 'cose',
      animate: false,
      fit: true,
      padding: 35,
      nodeRepulsion: 9000,
      idealEdgeLength: 110,
      edgeElasticity: 100,
      gravity: 0.35,
      numIter: 700
    };
  }

  function updateModeButtons() {
    modeButtons.forEach(function (button) {
      const active = button.getAttribute('data-map-mode') === viewMode;
      button.classList.toggle('btn-primary', active);
      button.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
  }

  function renderHeatmap(data) {
    if (!heatmapEl) return false;
    const networkNodes = (data.nodes || []).filter(function (node) { return node.kind === 'network'; });
    if (!networkNodes.length) return false;
    clearNode(heatmapEl);
    heatmapEl.hidden = false;
    if (canvasEl) canvasEl.hidden = true;
    networkNodes.forEach(function (node) {
      const score = (Number(node.down_count || 0) * 5)
        + (Number(node.actionable_unacked || 0) * 3)
        + (node.event_spike ? 3 : 0)
        + (node.status === 'degraded' ? 2 : 0)
        + (node.status === 'down' ? 6 : 0);
      const level = score >= 8 ? 3 : (score >= 4 ? 2 : (score > 0 ? 1 : 0));
      const card = document.createElement('button');
      card.type = 'button';
      card.className = 'heat-card heat-level-' + level;
      card.setAttribute('aria-label', nodeLabel(node) + ' ' + (node.cidr || ''));
      const title = el('strong', 'heat-card-title', nodeLabel(node));
      card.appendChild(title);
      const meta = el('div', 'heat-card-meta muted', [node.cidr, node.vlan_id ? ('VLAN ' + node.vlan_id) : ''].filter(Boolean).join(' · '));
      card.appendChild(meta);
      const badges = el('div', 'heat-card-badges');
      badges.appendChild(el('span', 'badge', (i18n.hosts || 'Host') + ': ' + Number(node.host_count || 0)));
      if (Number(node.down_count || 0) > 0) {
        badges.appendChild(el('span', 'badge badge-down', String(i18n.down || 'DOWN') + ': ' + Number(node.down_count || 0)));
      }
      if (Number(node.actionable_unacked || 0) > 0) {
        badges.appendChild(el('span', 'badge', 'ACK: ' + Number(node.actionable_unacked || 0)));
      }
      if (node.event_spike) {
        badges.appendChild(el('span', 'badge', t('spike') || 'Spike'));
      }
      if (node.in_maintenance) {
        badges.appendChild(el('span', 'badge badge-maintenance', t('inMaintenance')));
      }
      card.appendChild(badges);
      card.addEventListener('click', function () {
        navigateTo({ scopeType: 'network', scopeId: node.network_id });
      });
      heatmapEl.appendChild(card);
    });
    return true;
  }

  function ensureCy(data) {
    if (cy) {
      cy.destroy();
      cy = null;
    }
    if (canvasEl) {
      clearNode(canvasEl);
      canvasEl.hidden = false;
    }
    if (heatmapEl) heatmapEl.hidden = true;
    const elements = graphElements(data);
    if (!elements.length) {
      if (canvasEl) {
        const empty = el('p', 'map-empty muted', t('noGraphElements'));
        canvasEl.appendChild(empty);
      }
      return null;
    }
    try {
      cy = window.cytoscape({
        container: canvasEl,
        elements: elements,
        style: cytoscapeStyle(),
        minZoom: 0.15,
        maxZoom: 2.5,
        wheelSensitivity: 0.25
      });
    } catch (err) {
      cy = null;
      showWarning(t('errorLoading') + ' ' + (err && err.message ? err.message : ''));
      return null;
    }
    try {
      cy.layout(layoutConfig(data)).run();
    } catch (err) {
      cy.layout({ name: 'grid', fit: true, padding: 30 }).run();
    }
    cy.on('tap', 'node', function (evt) {
      selectNode(evt.target);
    });
    cy.on('tap', 'edge', function (evt) {
      selectEdge(evt.target);
    });
    cy.on('tap', function (evt) {
      if (evt.target === cy) {
        clearSelection();
      }
    });
    cy.on('dbltap', 'node', function (evt) {
      const data = evt.target.data();
      if (data.kind === 'site' || data.kind === 'network' || data.kind === 'cluster') {
        drillDownNode(data);
      }
    });
    applyOverlays();
    return cy;
  }

  function renderGraph(data) {
    updateModeButtons();
    if (viewMode === 'heatmap' && renderHeatmap(data)) {
      if (cy) cy.resize();
      return;
    }
    viewMode = 'graph';
    updateModeButtons();
    ensureCy(data);
  }

  function clearSelection() {
    selectedNodeId = null;
    selectedEdgeId = null;
    selectedNodeData = null;
    lastBlastCount = 0;
    if (cy) cy.elements().unselect();
    applyOverlays();
    panelTitleEl.textContent = t('detail');
    clearNode(panelContentEl);
    panelContentEl.appendChild(el('p', 'muted', t('selectHint')));
  }

  function fitNode(node) {
    if (!cy || !node || !node.length) return;
    node.select();
    const neighborhood = node.closedNeighborhood();
    if (neighborhood && neighborhood.length) {
      cy.fit(neighborhood.length > 1 ? neighborhood : node, 80);
    }
  }

  function computeBlast(originId) {
    if (!cy) return new Set();
    const origin = cy.getElementById(originId);
    if (!origin || !origin.length) return new Set();
    const originData = origin.data();
    if (String(originData.status || '') !== 'down') return new Set();
    const visited = new Set([originId]);
    const queue = [originId];
    const blast = new Set();
    while (queue.length) {
      const current = queue.shift();
      cy.getElementById(current).connectedEdges().forEach(function (edge) {
        if (Number(edge.data('stale_count') || 0) > 0) return;
        const source = edge.data('source');
        const target = edge.data('target');
        const next = source === current ? target : source;
        if (next === originId || visited.has(next)) return;
        const nextNode = cy.getElementById(next);
        if (!nextNode || !nextNode.length) return;
        visited.add(next);
        blast.add(next);
        queue.push(next);
      });
    }
    return blast;
  }

  function applyOverlays() {
    if (!cy) return;
    const showCrit = overlayCriticality ? overlayCriticality.checked : false;
    const showAck = overlayAck ? overlayAck.checked : false;
    const showBlast = overlayBlast ? overlayBlast.checked : false;
    const showSnmp = overlaySnmp ? overlaySnmp.checked : false;
    let blastSet = new Set();
    if (showBlast && selectedNodeId) {
      blastSet = computeBlast(selectedNodeId);
    }
    lastBlastCount = blastSet.size;
    cy.batch(function () {
      cy.nodes().forEach(function (node) {
        node.classes().forEach(function (cls) {
          if (cls.indexOf('ov-crit-') === 0 || cls === 'ack-alert' || cls === 'snmp-error' || cls === 'snmp-unknown' || cls === 'snmp-ok' || cls === 'blast-node' || cls === 'blast-origin') {
            node.removeClass(cls);
          }
        });
        const data = node.data();
        if (showCrit && data.criticality) {
          node.addClass('ov-crit-' + String(data.criticality).toLowerCase());
        }
        if (showAck && Number(data.actionable_unacked || 0) > 0) {
          node.addClass('ack-alert');
        }
        if (showSnmp) {
          const snmpStatus = String(data.snmp_status || 'unknown');
          node.addClass(snmpStatus === 'error' ? 'snmp-error' : (snmpStatus === 'ok' ? 'snmp-ok' : 'snmp-unknown'));
        }
        if (showBlast && selectedNodeId) {
          if (node.id() === selectedNodeId) node.addClass('blast-origin');
          else if (blastSet.has(node.id())) node.addClass('blast-node');
        }
      });
    });
    updateBlastNotice();
  }

  function updateBlastNotice() {
    const existing = document.getElementById('mapBlastInfo');
    if (!overlayBlast || !overlayBlast.checked) {
      if (existing) existing.remove();
      return;
    }
    if (!selectedNodeId) return;
    let notice = existing;
    if (!notice) {
      notice = el('p', 'map-blast-info muted');
      notice.id = 'mapBlastInfo';
      panelContentEl.appendChild(notice);
    }
    if (lastBlastCount > 0) {
      notice.textContent = t('blastCount').replace('{n}', String(lastBlastCount));
      notice.className = 'map-blast-info alert alert-err';
    } else if (selectedNodeData && String(selectedNodeData.status || '') === 'down') {
      notice.textContent = t('blastHint');
      notice.className = 'map-blast-info muted';
    } else {
      notice.textContent = t('blastHint');
      notice.className = 'map-blast-info muted';
    }
  }

  function drillDownNode(data) {
    if (data.kind === 'site') {
      navigateTo({ scopeType: 'site', scopeId: Number(data.site_id || 0) });
    } else if (data.kind === 'network') {
      navigateTo({ scopeType: 'network', scopeId: Number(data.network_id || 0) });
    } else if (data.kind === 'cluster') {
      navigateTo({ scopeType: 'cluster', scopeId: Number(data.network_id || 0), clusterRole: data.cluster_role });
    }
  }

  function appendMaintenanceField(container, nodeOrHost) {
    const data = nodeOrHost || {};
    const maintenance = data.maintenance && typeof data.maintenance === 'object' ? data.maintenance : data;
    const windows = Array.isArray(maintenance.windows) && maintenance.windows.length
      ? maintenance.windows
      : (Array.isArray(data.maintenance_windows) ? data.maintenance_windows : []);
    const firstId = data.maintenance_window_id || (windows[0] && windows[0].id) || null;
    const firstName = data.maintenance_window_name || (windows[0] && windows[0].name) || null;
    if (!data.in_maintenance && !windows.length && !firstId) return;
    const row = el('div', 'map-panel-field');
    row.appendChild(el('span', 'muted', t('inMaintenance')));
    const wrap = el('span', 'map-panel-badges');
    const items = windows.length ? windows : (firstId ? [{ id: firstId, name: firstName || ('#' + firstId) }] : []);
    items.forEach(function (windowItem, index) {
      if (index > 0) wrap.appendChild(document.createTextNode(', '));
      const link = el('a', 'badge badge-maintenance', windowItem.name || ('#' + windowItem.id));
      link.href = '?page=maintenance&window_id=' + encodeURIComponent(String(windowItem.id));
      link.title = t('viewMaintenance');
      wrap.appendChild(link);
    });
    row.appendChild(wrap);
    container.appendChild(row);
  }

  function appendField(container, label, value) {
    const row = el('div', 'map-panel-field');
    row.appendChild(el('span', 'muted', label));
    if (value && value.nodeType) {
      row.appendChild(value);
    } else {
      row.appendChild(el('strong', '', value === null || value === undefined || value === '' ? '—' : String(value)));
    }
    container.appendChild(row);
  }

  function renderAggregateNodePanel(data) {
    panelTitleEl.textContent = translateLabel(data.label, data) || t('node');
    clearNode(panelContentEl);
    appendField(panelContentEl, t('node'), translateLabel(data.label, data));
    if (data.kind === 'site') {
      appendField(panelContentEl, 'Code', data.code || '—');
      appendField(panelContentEl, t('nodes'), data.host_count);
    }
    if (data.kind === 'network') {
      appendField(panelContentEl, 'CIDR', data.cidr || '—');
      appendField(panelContentEl, 'VLAN', data.vlan_id || '—');
      appendField(panelContentEl, t('nodes'), data.host_count);
    }
    if (data.kind === 'cluster') {
      appendField(panelContentEl, t('nodes'), data.host_count);
    }
    appendField(panelContentEl, String(i18n.down || 'DOWN'), data.down_count);
    appendField(panelContentEl, t('criticality'), data.criticality);
    appendField(panelContentEl, 'Actionable Unacked', data.actionable_unacked);
    appendField(panelContentEl, t('status'), data.status);
    appendMaintenanceField(panelContentEl, data);

    const actions = el('div', 'map-panel-actions');
    if (data.kind === 'site' || data.kind === 'network' || data.kind === 'cluster') {
      const openBtn = el('button', 'btn btn-sm btn-primary', data.kind === 'site' ? t('openNetworks') : (data.kind === 'network' ? t('openTopology') : t('expandCluster')));
      openBtn.type = 'button';
      openBtn.addEventListener('click', function () { drillDownNode(data); });
      actions.appendChild(openBtn);
    }
    panelContentEl.appendChild(actions);
    updateBlastNotice();
  }

  function renderHostDetail(host) {
    panelTitleEl.textContent = host.hostname || host.ip_address || t('node');
    clearNode(panelContentEl);
    appendField(panelContentEl, t('ip'), host.ip_address);
    appendField(panelContentEl, t('hostname'), host.hostname || '—');
    appendField(panelContentEl, t('deviceRole'), host.device_role || '—');
    appendField(panelContentEl, t('criticality'), host.criticality || '—');
    appendField(panelContentEl, t('risk'), host.risk_level || '—');
    appendField(panelContentEl, t('status'), host.status || '—');
    appendField(panelContentEl, t('site'), host.site_name || '—');
    appendField(panelContentEl, t('network'), host.network_name || '—');
    appendField(panelContentEl, t('snmpStatus'), host.snmp_status || 'unknown');
    if (host.snmp_error) appendField(panelContentEl, 'SNMP error', host.snmp_error);
    appendMaintenanceField(panelContentEl, host);

    const actions = el('div', 'map-panel-actions');
    const hostLink = el('a', 'btn btn-sm btn-primary', t('hostDetail'));
    hostLink.href = host.links && host.links.host_detail ? host.links.host_detail : ('?page=host_detail&id=' + host.id);
    actions.appendChild(hostLink);
    const eventsLink = el('a', 'btn btn-sm', t('reviewEvents'));
    eventsLink.href = host.links && host.links.events ? host.links.events : ('?page=events&only_unacknowledged=1');
    actions.appendChild(eventsLink);
    panelContentEl.appendChild(actions);

    const interfacesTitle = el('h4', '', t('interfacesPorts'));
    panelContentEl.appendChild(interfacesTitle);
    const interfaces = Array.isArray(host.interfaces) ? host.interfaces : [];
    const ports = Array.isArray(host.ports) ? host.ports : [];
    if (!interfaces.length && !ports.length) {
      panelContentEl.appendChild(el('p', 'muted', t('noInterfaces')));
    } else {
      const list = el('div', 'map-panel-list');
      interfaces.forEach(function (iface) {
        list.appendChild(el('span', 'badge', iface));
      });
      ports.forEach(function (port) {
        const text = String(port.protocol || '').toUpperCase() + '/' + String(port.port_number || '') + (port.service_name ? ' ' + port.service_name : '');
        list.appendChild(el('span', 'badge', text));
      });
      panelContentEl.appendChild(list);
    }

    const eventsTitle = el('h4', '', t('recentEvents'));
    panelContentEl.appendChild(eventsTitle);
    const events = Array.isArray(host.events) ? host.events : [];
    if (!events.length) {
      panelContentEl.appendChild(el('p', 'muted', t('noEvents')));
    } else {
      const list = el('ul', 'map-event-list');
      events.forEach(function (event) {
        const item = el('li', 'map-event-item');
        item.appendChild(el('span', 'badge ' + (event.requires_ack ? 'badge-down' : ''), event.severity || event.event_type || ''));
        item.appendChild(el('span', '', event.summary || ''));
        item.appendChild(el('span', 'muted', event.detected_at || ''));
        list.appendChild(item);
      });
      panelContentEl.appendChild(list);
    }
    updateBlastNotice();
  }

  function renderHostNodePanel(data) {
    panelTitleEl.textContent = translateLabel(data.label, data) || t('node');
    clearNode(panelContentEl);
    appendField(panelContentEl, t('ip'), data.ip_address);
    appendField(panelContentEl, t('hostname'), data.hostname || '—');
    appendField(panelContentEl, t('deviceRole'), data.device_role || '—');
    appendField(panelContentEl, t('criticality'), data.criticality || '—');
    appendField(panelContentEl, t('status'), data.status || '—');
    appendMaintenanceField(panelContentEl, data);
    panelContentEl.appendChild(el('p', 'muted', t('loading')));
    updateBlastNotice();
    fetchJson(apiUrl({ endpoint: 'host', id: data.host_id }))
      .then(function (host) {
        if (selectedNodeId === data.id) renderHostDetail(host);
      })
      .catch(function (err) {
        if (selectedNodeId !== data.id) return;
        clearNode(panelContentEl);
        panelContentEl.appendChild(el('div', 'alert alert-err', err && err.message ? err.message : t('errorLoading')));
        const hostLink = el('a', 'btn btn-sm btn-primary', t('hostDetail'));
        hostLink.href = '?page=host_detail&id=' + encodeURIComponent(String(data.host_id || ''));
        panelContentEl.appendChild(hostLink);
        updateBlastNotice();
      });
  }

  function selectNode(node) {
    if (!node || !node.length) return;
    if (cy) cy.elements().unselect();
    node.select();
    selectedNodeId = node.id();
    selectedEdgeId = null;
    selectedNodeData = node.data();
    applyOverlays();
    const data = node.data();
    if (data.kind === 'host') {
      renderHostNodePanel(data);
    } else {
      renderAggregateNodePanel(data);
    }
  }

  function renderEdgePanel(edge) {
    const data = edge.data();
    selectedEdgeId = edge.id();
    selectedNodeId = null;
    selectedNodeData = null;
    applyOverlays();
    panelTitleEl.textContent = t('edge') + ' ' + (data.protocol ? String(data.protocol).toUpperCase() : '');
    clearNode(panelContentEl);
    appendField(panelContentEl, t('protocol'), (data.protocols || []).length ? data.protocols.join(', ') : (data.protocol || '—'));
    appendField(panelContentEl, t('localIf'), data.local_if || '—');
    appendField(panelContentEl, t('remotePort'), data.remote_port || '—');
    appendField(panelContentEl, t('remoteSysName'), data.remote_sys_name || '—');
    appendField(panelContentEl, t('remoteChassis'), data.remote_chassis_id || '—');
    appendField(panelContentEl, t('staleCount'), data.stale_count);
    if (data.count && Number(data.count) > 1) appendField(panelContentEl, 'Links', data.count);
    const actions = el('div', 'map-panel-actions');
    [data.source, data.target].forEach(function (nodeId) {
      const match = /^host:(\d+)$/.exec(String(nodeId || ''));
      if (!match) return;
      const link = el('a', 'btn btn-sm', t('hostDetail') + ' #' + match[1]);
      link.href = '?page=host_detail&id=' + match[1];
      actions.appendChild(link);
    });
    if (actions.childNodes.length) panelContentEl.appendChild(actions);
    updateBlastNotice();
  }

  function selectEdge(edge) {
    if (!edge || !edge.length) return;
    if (cy) cy.elements().unselect();
    edge.select();
    renderEdgePanel(edge);
  }

  function updateBreadcrumb(crumbs) {
    clearNode(breadcrumbEl);
    const items = Array.isArray(crumbs) ? crumbs : [];
    items.forEach(function (crumb, index) {
      if (index > 0) breadcrumbEl.appendChild(el('span', 'map-breadcrumb-sep', '›'));
      const isLast = index === items.length - 1;
      let label = crumb.label || '';
      if (crumb.kind === 'site' && String(label).toLowerCase().indexOf('unassigned') !== -1) {
        label = t('unassignedSite');
      }
      if (crumb.kind === 'cluster') {
        label = translateLabel(label, { kind: 'cluster', cluster_role: crumb.cluster_role });
      }
      if (!isLast && crumb.scope_type) {
        const button = el('button', 'map-breadcrumb-link', label);
        button.type = 'button';
        button.addEventListener('click', function () {
          navigateTo({
            scopeType: crumb.scope_type,
            scopeId: crumb.scope_id !== null && crumb.scope_id !== undefined ? Number(crumb.scope_id) : null,
            clusterRole: crumb.cluster_role || null
          });
        });
        breadcrumbEl.appendChild(button);
      } else {
        breadcrumbEl.appendChild(el('span', 'map-breadcrumb-current', label));
      }
    });
  }

  function updateSummary(data) {
    const nodes = Array.isArray(data.nodes) ? data.nodes : [];
    const edges = Array.isArray(data.edges) ? data.edges : [];
    summaryEl.textContent = t('nodes') + ': ' + nodes.length + ' · ' + t('edges') + ': ' + edges.length;
    if (truncatedEl) {
      truncatedEl.hidden = !data.truncated;
      truncatedEl.title = data.truncated ? t('limitReached') : '';
    }
    if (fallbackEl) fallbackEl.hidden = !data.fallback;
    const warnings = Array.isArray(data.warnings) ? data.warnings : [];
    showWarning(warnings.map(translateWarning).filter(Boolean).join(' · '));
  }

  function loadGraph(scope) {
    currentScope = Object.assign({}, currentScope, scope || {});
    const seq = ++requestSeq;
    summaryEl.textContent = t('loading');
    showWarning('');
    const params = {
      endpoint: 'graph',
      scope_type: currentScope.scopeType,
      scope_id: currentScope.scopeId,
      cluster_role: currentScope.clusterRole,
      depth: currentScope.depth,
      include_stale: currentScope.includeStale ? 1 : 0,
      include_fdb: currentScope.includeFdb ? 1 : 0,
      limit: currentScope.limit
    };
    return fetchJson(apiUrl(params))
      .then(function (data) {
        if (seq !== requestSeq) return null;
        currentGraph = data;
        updateBreadcrumb(data.breadcrumb || []);
        updateSummary(data);
        clearSelectionWithoutPanel();
        renderGraph(data);
        if (depthEl && data.scope_type === 'host') depthEl.value = String(data.depth || currentScope.depth || 1);
        return data;
      })
      .catch(function (err) {
        if (seq !== requestSeq) return null;
        showWarning(err && err.message ? err.message : t('errorLoading'));
        summaryEl.textContent = t('errorLoading');
        if (cy) {
          cy.destroy();
          cy = null;
        }
        if (canvasEl) {
          clearNode(canvasEl);
          canvasEl.appendChild(el('p', 'map-empty muted', err && err.message ? err.message : t('errorLoading')));
        }
        return null;
      });
  }

  function clearSelectionWithoutPanel() {
    selectedNodeId = null;
    selectedEdgeId = null;
    selectedNodeData = null;
    lastBlastCount = 0;
    panelTitleEl.textContent = t('detail');
    clearNode(panelContentEl);
    panelContentEl.appendChild(el('p', 'muted', t('selectHint')));
  }

  function navigateTo(scope) {
    const next = {
      scopeType: scope.scopeType || 'sites',
      scopeId: scope.scopeId !== undefined ? scope.scopeId : null,
      clusterRole: scope.clusterRole || null
    };
    if (next.scopeType === 'sites') {
      next.scopeId = null;
      next.clusterRole = null;
    }
    if (next.scopeType !== 'cluster') next.clusterRole = null;
    viewMode = next.scopeType === 'site' && viewMode === 'heatmap' ? 'heatmap' : viewMode;
    return loadGraph(next);
  }

  function renderSearchResults(data) {
    clearNode(searchResultsEl);
    const hits = Array.isArray(data.hits) ? data.hits : [];
    if (!hits.length) {
      searchResultsEl.hidden = false;
      searchResultsEl.appendChild(el('div', 'map-search-empty muted', t('noSearchResults')));
      return;
    }
    searchResultsEl.hidden = false;
    hits.forEach(function (hit) {
      const button = el('button', 'map-search-hit');
      button.type = 'button';
      button.setAttribute('role', 'listitem');
      button.appendChild(el('span', 'badge', hit.kind));
      button.appendChild(el('strong', '', hit.label || ''));
      button.appendChild(el('span', 'muted', hit.detail || ''));
      button.addEventListener('click', function () {
        searchResultsEl.hidden = true;
        navigateSearchHit(hit);
      });
      searchResultsEl.appendChild(button);
    });
  }

  function navigateSearchHit(hit) {
    if (hit.kind === 'site') {
      navigateTo({ scopeType: 'site', scopeId: hit.scope_id });
      return;
    }
    if (hit.kind === 'network') {
      navigateTo({ scopeType: 'network', scopeId: hit.scope_id });
      return;
    }
    if (hit.kind === 'host' && hit.host_id) {
      const hostNodeId = 'host:' + hit.host_id;
      if (hit.network_id) {
        navigateTo({ scopeType: 'network', scopeId: hit.network_id }).then(function () {
          if (!cy) {
            navigateTo({ scopeType: 'host', scopeId: hit.host_id });
            return;
          }
          const node = cy.getElementById(hostNodeId);
          if (node && node.length) {
            selectNode(node);
            fitNode(node);
          } else {
            navigateTo({ scopeType: 'host', scopeId: hit.host_id });
          }
        });
      } else {
        navigateTo({ scopeType: 'host', scopeId: hit.host_id });
      }
    }
  }

  if (searchForm) {
    searchForm.addEventListener('submit', function (event) {
      event.preventDefault();
      const query = searchInput ? searchInput.value.trim() : '';
      if (query.length < 2) return;
      searchResultsEl.hidden = false;
      clearNode(searchResultsEl);
      searchResultsEl.appendChild(el('div', 'map-search-empty muted', t('searching')));
      fetchJson(apiUrl({ endpoint: 'search', q: query, limit: 25 }))
        .then(renderSearchResults)
        .catch(function (err) {
          clearNode(searchResultsEl);
          searchResultsEl.hidden = false;
          searchResultsEl.appendChild(el('div', 'alert alert-err', err && err.message ? err.message : t('errorLoading')));
        });
    });
  }

  if (reloadBtn) reloadBtn.addEventListener('click', function () { loadGraph({}); });
  [overlayCriticality, overlayAck, overlayBlast, overlaySnmp].forEach(function (checkbox) {
    if (checkbox) checkbox.addEventListener('change', function () {
      applyOverlays();
      if (viewMode === 'heatmap' && currentGraph) renderGraph(currentGraph);
    });
  });
  [includeStaleEl, includeFdbEl].forEach(function (checkbox) {
    if (checkbox) checkbox.addEventListener('change', function () {
      currentScope.includeStale = includeStaleEl ? includeStaleEl.checked : true;
      currentScope.includeFdb = includeFdbEl ? includeFdbEl.checked : true;
      loadGraph({ includeStale: currentScope.includeStale, includeFdb: currentScope.includeFdb });
    });
  });
  if (depthEl) depthEl.addEventListener('change', function () {
    currentScope.depth = parseInt(depthEl.value, 10) || 1;
    loadGraph({ depth: currentScope.depth });
  });
  modeButtons.forEach(function (button) {
    button.addEventListener('click', function () {
      const mode = button.getAttribute('data-map-mode') || 'graph';
      if (!currentGraph) return;
      if (mode === 'heatmap') {
        const hasNetworks = (currentGraph.nodes || []).some(function (node) { return node.kind === 'network'; });
        if (!hasNetworks) return;
      }
      viewMode = mode;
      renderGraph(currentGraph);
    });
  });

  function init() {
    if (!window.cytoscape) {
      showWarning(t('errorLoading') + ' Cytoscape.js non disponibile.');
      return;
    }
    if (initialGraph) {
      currentScope = {
        scopeType: initialGraph.scope_type || 'sites',
        scopeId: initialGraph.scope_id !== undefined ? initialGraph.scope_id : null,
        clusterRole: initialGraph.cluster_role || null,
        depth: parseInt(depthEl ? depthEl.value : '1', 10) || 1,
        includeStale: includeStaleEl ? includeStaleEl.checked : true,
        includeFdb: includeFdbEl ? includeFdbEl.checked : true,
        limit: initialGraph.limit || 150
      };
      currentGraph = initialGraph;
      updateBreadcrumb(initialGraph.breadcrumb || []);
      updateSummary(initialGraph);
      renderGraph(initialGraph);
    } else {
      if (initialError) showWarning(initialError);
      loadGraph({ scopeType: 'sites', scopeId: null, clusterRole: null });
    }
  }

  init();
})();
