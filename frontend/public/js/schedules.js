(function () {
  const page = document.getElementById('schedulesPage');
  if (!page) return;

  const labelActive = page.getAttribute('data-label-active') || 'Active';
  const labelPaused = page.getAttribute('data-label-paused') || 'Paused';
  const labelPauseAction = page.getAttribute('data-label-pause') || 'Pause';
  const labelEnableAction = page.getAttribute('data-label-enable') || 'Enable';
  const labelNetworkError = page.getAttribute('data-label-network-error') || 'Server communication error.';
  const feedback = document.getElementById('scheduleAjaxFeedback');

  function label(name, fallback) {
    return page.getAttribute('data-label-' + name) || fallback;
  }

  const labels = {
    tcpInvalid: label('tcp-invalid', 'Invalid TCP ports: {values}'),
    udpInvalid: label('udp-invalid', 'Invalid UDP ports: {values}'),
    cronRequired: label('cron-required', 'Cron expression is required for cron schedules.'),
    cronInvalid: label('cron-invalid', 'Invalid cron expression.'),
    cronWarning: label('cron-warning', 'Cron expression cannot be fully verified client-side: it will be validated by the server.'),
    intervalInvalid: label('interval-invalid', 'Invalid interval (1-10080 minutes).'),
    timeoutInvalid: label('timeout-invalid', 'Invalid timeout (0.1-30 seconds).'),
    concurrencyInvalid: label('concurrency-invalid', 'Invalid concurrency (1-500).'),
    nextRun: label('next-run', 'Next run:'),
    nextManual: label('next-manual', 'None (manual)'),
    nextPaused: label('next-paused', 'Schedule paused'),
    nextSave: label('next-save', 'Calculated on save'),
    nextUnavailable: label('next-unavailable', 'Preview unavailable'),
    contextScope: label('context-scope', 'Scope: single network (network_id)'),
    contextSite: label('context-site', 'Site:'),
    contextAgents: label('context-agents', 'Assigned agents:'),
    contextNoAgents: label('context-no-agents', 'No active agent assigned'),
    contextAgentsUnknown: label('context-agents-unknown', 'Agent information unavailable'),
    snmpHint: label('snmp-hint', 'UDP/161 included but no active agent with an SNMP profile is assigned to this network.'),
    snmpHintUnknown: label('snmp-hint-unknown', 'UDP/161 included: verify that an agent with an SNMP profile is assigned to the network.'),
    warnConcurrency: label('warn-concurrency', 'High concurrency ({n}): possible throttling or packet loss.'),
    warnTimeoutLow: label('warn-timeout-low', 'Very low timeout ({t}s): possible false negatives.'),
    warnTimeoutHigh: label('warn-timeout-high', 'High timeout ({t}s): slower scans.'),
    warnWide: label('warn-wide', 'Wide subnet ({cidr}): consider more conservative timeout/concurrency.'),
    warnInterval: label('warn-interval', 'Very short interval ({n} minutes): overlap and high load risk.'),
    warnCron: label('warn-cron', 'Very frequent cron expression: overlap and high load risk.')
  };

  let networkMeta = {};
  try {
    networkMeta = JSON.parse(page.getAttribute('data-network-meta') || '{}') || {};
  } catch (err) {
    networkMeta = {};
  }
  const agentsKnown = page.getAttribute('data-network-meta-agents-known') !== '0';

  document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (event) {
      const message = form.getAttribute('data-confirm') || '';
      if (message && !window.confirm(message)) {
        event.preventDefault();
      }
    });
  });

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

  function showFeedback(message, isError) {
    if (!feedback) return;
    feedback.textContent = message || '';
    feedback.className = isError ? 'alert alert-err' : 'alert alert-ok';
    feedback.hidden = !message;
    if (window._scheduleFeedbackTimer) {
      window.clearTimeout(window._scheduleFeedbackTimer);
    }
    if (message) {
      window._scheduleFeedbackTimer = window.setTimeout(function () {
        feedback.hidden = true;
      }, 5000);
    }
  }

  function formatTimestamp(value) {
    if (value === null || value === undefined) return '-';
    const text = String(value).trim();
    if (!text) return '-';
    return text.replace('T', ' ').slice(0, 19);
  }

  function parsePortSpec(raw) {
    const clean = String(raw || '').trim();
    if (!clean) return { value: '', invalid: [], intervals: [] };
    const tokens = clean.split(/[\s,]+/).filter(Boolean);
    const intervals = [];
    const invalid = [];
    tokens.forEach(function (token) {
      const match = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(token);
      if (!match) {
        invalid.push(token);
        return;
      }
      const start = parseInt(match[1], 10);
      const end = match[2] !== undefined ? parseInt(match[2], 10) : start;
      if (start < 1 || end < 1 || start > 65535 || end > 65535 || start > end) {
        invalid.push(token);
        return;
      }
      intervals.push([start, end]);
    });
    if (invalid.length) return { value: '', invalid: invalid, intervals: [] };
    intervals.sort(function (a, b) { return a[0] - b[0] || a[1] - b[1]; });
    const merged = [];
    intervals.forEach(function (interval) {
      if (!merged.length) {
        merged.push(interval.slice());
        return;
      }
      const last = merged[merged.length - 1];
      if (interval[0] <= last[1] + 1) {
        last[1] = Math.max(last[1], interval[1]);
      } else {
        merged.push(interval.slice());
      }
    });
    const value = merged.map(function (interval) {
      return interval[0] === interval[1] ? String(interval[0]) : interval[0] + '-' + interval[1];
    }).join(',');
    return { value: value, invalid: [], intervals: merged };
  }

  function portSpecIncludes(raw, port) {
    const parsed = parsePortSpec(raw);
    return parsed.intervals.some(function (interval) {
      return port >= interval[0] && port <= interval[1];
    });
  }

  function validateCronField(field, spec) {
    if (/[?LW#]/i.test(field)) {
      return { valid: true, unverifiable: true };
    }
    const names = spec.names || {};
    function parseValue(token) {
      const lowered = String(token || '').toLowerCase();
      if (Object.prototype.hasOwnProperty.call(names, lowered)) {
        return names[lowered];
      }
      if (!/^\d+$/.test(token)) return null;
      const value = parseInt(token, 10);
      if (value < spec.min || value > spec.max) return null;
      return value;
    }
    const parts = field.split(',');
    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i];
      const stepParts = part.split('/');
      if (stepParts.length > 2) return { valid: false, unverifiable: false };
      const base = stepParts[0];
      if (stepParts.length === 2) {
        if (!/^\d+$/.test(stepParts[1]) || parseInt(stepParts[1], 10) < 1) {
          return { valid: false, unverifiable: false };
        }
      }
      if (base === '*') continue;
      if (base.indexOf('-') !== -1) {
        const range = base.split('-');
        if (range.length !== 2) return { valid: false, unverifiable: false };
        const start = parseValue(range[0]);
        const end = parseValue(range[1]);
        if (start === null || end === null || start > end) {
          return { valid: false, unverifiable: false };
        }
      } else if (parseValue(base) === null) {
        return { valid: false, unverifiable: false };
      }
    }
    return { valid: true, unverifiable: false };
  }

  function validateCronClient(expr) {
    const trimmed = String(expr || '').trim();
    if (!trimmed) return { valid: false, unverifiable: false, error: labels.cronRequired };
    const fields = trimmed.split(/\s+/);
    if (fields.length !== 5) {
      return { valid: false, unverifiable: false, error: labels.cronInvalid };
    }
    const monthNames = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 };
    const dowNames = { sun: 0, mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6 };
    const specs = [
      { min: 0, max: 59 },
      { min: 0, max: 23 },
      { min: 1, max: 31 },
      { min: 1, max: 12, names: monthNames },
      { min: 0, max: 7, names: dowNames }
    ];
    let unverifiable = false;
    for (let i = 0; i < fields.length; i += 1) {
      const result = validateCronField(fields[i], specs[i]);
      if (!result.valid) {
        return { valid: false, unverifiable: false, error: labels.cronInvalid };
      }
      if (result.unverifiable) unverifiable = true;
    }
    return { valid: true, unverifiable: unverifiable, error: null };
  }

  function cidrPrefix(cidr) {
    const value = String(cidr || '').trim();
    const parts = value.split('/');
    if (parts.length !== 2 || !/^\d+$/.test(parts[1])) return null;
    const address = parts[0];
    const prefix = parseInt(parts[1], 10);
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(address)) {
      if (prefix < 0 || prefix > 32) return null;
      return { version: 4, prefix: prefix };
    }
    if (address.indexOf(':') !== -1) {
      if (prefix < 0 || prefix > 128) return null;
      return { version: 6, prefix: prefix };
    }
    return null;
  }

  const controllers = new WeakMap();

  function initScheduleForm(form) {
    if (!form || controllers.has(form)) return controllers.get(form);
    const mode = form.getAttribute('data-schedule-mode') || 'create';
    const networkSelect = form.querySelector('[name="network_id"]');
    const scanTypeSelect = form.querySelector('[name="scan_type"]');
    const tcpInput = form.querySelector('[name="tcp_ports_spec"]');
    const udpInput = form.querySelector('[name="udp_ports_spec"]');
    const timeoutInput = form.querySelector('[name="timeout_seconds"]');
    const concurrencyInput = form.querySelector('[name="concurrency"]');
    const scheduleTypeSelect = form.querySelector('[name="schedule_type"]');
    const intervalInput = form.querySelector('[name="interval_minutes"]');
    const cronInput = form.querySelector('[name="cron_expr"]');
    const intervalWrap = form.querySelector('[data-schedule-field-wrap="interval"]');
    const cronWrap = form.querySelector('[data-schedule-field-wrap="cron"]');
    const snmpHint = form.querySelector('[data-snmp-hint]');
    const guardrails = form.querySelector('[data-schedule-guardrails]');
    const cronWarning = form.querySelector('[data-cron-warning]');
    const nextRunEl = form.querySelector('[data-schedule-next-run]');
    const contextEl = form.querySelector('[data-network-context]');
    let previewSeq = 0;
    let previewTimer = null;
    let currentEnabled = true;

    function field(name) {
      return form.querySelector('[name="' + name + '"]');
    }

    function setError(name, message) {
      const errorEl = form.querySelector('[data-field-error="' + name + '"]');
      if (errorEl) {
        errorEl.textContent = message || '';
        errorEl.hidden = !message;
      }
      const inputs = form.querySelectorAll('[data-schedule-field="' + name + '"]');
      inputs.forEach(function (input) {
        if (message) input.setAttribute('aria-invalid', 'true');
        else input.removeAttribute('aria-invalid');
      });
    }

    function clearErrors() {
      form.querySelectorAll('[data-field-error]').forEach(function (errorEl) {
        errorEl.textContent = '';
        errorEl.hidden = true;
      });
      form.querySelectorAll('[data-schedule-field]').forEach(function (input) {
        input.removeAttribute('aria-invalid');
      });
      if (cronWarning) cronWarning.hidden = true;
    }

    function validatePortField(input, name, template) {
      if (!input) return true;
      const parsed = parsePortSpec(input.value);
      if (parsed.invalid.length) {
        setError(name, template.replace('{values}', parsed.invalid.join(', ')));
        return false;
      }
      clearFieldError(name);
      input.value = parsed.value;
      return true;
    }

    function clearFieldError(name) {
      setError(name, '');
    }

    function validateTimeout(showError) {
      if (!timeoutInput) return true;
      const raw = timeoutInput.value.trim();
      const value = Number(raw);
      const invalid = raw === '' || !isFinite(value) || value < 0.1 || value > 30;
      if (showError) {
        if (invalid) setError('timeout_seconds', labels.timeoutInvalid);
        else clearFieldError('timeout_seconds');
      }
      return !invalid;
    }

    function validateConcurrency(showError) {
      if (!concurrencyInput) return true;
      const raw = concurrencyInput.value.trim();
      const value = parseInt(raw, 10);
      const invalid = !/^\d+$/.test(raw) || !isFinite(value) || value < 1 || value > 500;
      if (showError) {
        if (invalid) setError('concurrency', labels.concurrencyInvalid);
        else clearFieldError('concurrency');
      }
      return !invalid;
    }

    function syncTimingFields() {
      if (!scheduleTypeSelect) return;
      const type = scheduleTypeSelect.value;
      const intervalActive = type === 'interval';
      const cronActive = type === 'cron';
      if (intervalWrap) intervalWrap.hidden = !intervalActive;
      if (cronWrap) cronWrap.hidden = !cronActive;
      if (intervalInput) {
        intervalInput.disabled = !intervalActive;
        intervalInput.required = intervalActive;
      }
      if (cronInput) {
        cronInput.disabled = !cronActive;
        cronInput.required = cronActive;
      }
      if (!intervalActive) clearFieldError('interval_minutes');
      if (!cronActive) {
        clearFieldError('cron_expr');
        if (cronWarning) cronWarning.hidden = true;
      }
    }

    function validateTiming(showErrors) {
      if (!scheduleTypeSelect) return true;
      const type = scheduleTypeSelect.value;
      if (type === 'interval') {
        if (cronWarning) cronWarning.hidden = true;
        const raw = intervalInput ? intervalInput.value.trim() : '';
        const value = parseInt(raw, 10);
        const invalid = !/^\d+$/.test(raw) || !isFinite(value) || value < 1 || value > 10080;
        if (showErrors) {
          if (invalid) setError('interval_minutes', labels.intervalInvalid);
          else clearFieldError('interval_minutes');
        }
        return !invalid;
      }
      if (type === 'cron') {
        const result = validateCronClient(cronInput ? cronInput.value : '');
        if (showErrors) {
          if (!result.valid) setError('cron_expr', result.error || labels.cronInvalid);
          else clearFieldError('cron_expr');
        }
        if (cronWarning) {
          cronWarning.textContent = result.valid && result.unverifiable ? labels.cronWarning : '';
          cronWarning.hidden = !(result.valid && result.unverifiable);
        }
        return result.valid;
      }
      if (cronWarning) cronWarning.hidden = true;
      clearFieldError('interval_minutes');
      clearFieldError('cron_expr');
      return true;
    }

    function currentNetworkMeta() {
      if (!networkSelect) return null;
      return networkMeta[String(networkSelect.value)] || null;
    }

    function updateContext() {
      if (!contextEl) return;
      const meta = currentNetworkMeta();
      if (!meta) {
        contextEl.textContent = '';
        return;
      }
      let text = labels.contextScope + ': ' + meta.name + (meta.cidr ? ' (' + meta.cidr + ')' : '');
      if (meta.site_name) {
        text += ' · ' + labels.contextSite + ' ' + meta.site_name;
      }
      if (!agentsKnown) {
        text += ' · ' + labels.contextAgents + ' ' + labels.contextAgentsUnknown;
      } else if (Array.isArray(meta.agents) && meta.agents.length) {
        const names = meta.agents.map(function (agent) {
          return agent.zone ? agent.name + ' [' + agent.zone + ']' : agent.name;
        });
        text += ' · ' + labels.contextAgents + ' ' + names.join(', ');
      } else {
        text += ' · ' + labels.contextAgents + ' ' + labels.contextNoAgents;
      }
      contextEl.textContent = text;
    }

    function updateSnmpHint() {
      if (!snmpHint) return;
      const scanType = scanTypeSelect ? scanTypeSelect.value : 'both';
      const udpActive = scanType === 'both' || scanType === 'udp';
      const includes161 = udpActive && udpInput && portSpecIncludes(udpInput.value, 161);
      if (!includes161) {
        snmpHint.hidden = true;
        snmpHint.textContent = '';
        return;
      }
      const meta = currentNetworkMeta();
      if (!agentsKnown) {
        snmpHint.textContent = labels.snmpHintUnknown;
        snmpHint.hidden = false;
        return;
      }
      if (meta && meta.has_snmp_agent) {
        snmpHint.hidden = true;
        snmpHint.textContent = '';
        return;
      }
      snmpHint.textContent = labels.snmpHint;
      snmpHint.hidden = false;
    }

    function guardrailLines() {
      const lines = [];
      const timeout = timeoutInput ? Number(timeoutInput.value) : NaN;
      if (isFinite(timeout) && timeout > 0) {
        if (timeout < 0.5) lines.push(labels.warnTimeoutLow.replace('{t}', String(timeout)));
        else if (timeout > 5) lines.push(labels.warnTimeoutHigh.replace('{t}', String(timeout)));
      }
      const concurrency = concurrencyInput ? parseInt(concurrencyInput.value, 10) : NaN;
      if (isFinite(concurrency) && concurrency > 100) {
        lines.push(labels.warnConcurrency.replace('{n}', String(concurrency)));
      }
      const meta = currentNetworkMeta();
      if (meta && meta.cidr) {
        const cidrInfo = cidrPrefix(meta.cidr);
        if (cidrInfo && ((cidrInfo.version === 4 && cidrInfo.prefix <= 22) || (cidrInfo.version === 6 && cidrInfo.prefix <= 112))) {
          lines.push(labels.warnWide.replace('{cidr}', meta.cidr));
        }
      }
      if (scheduleTypeSelect && scheduleTypeSelect.value === 'interval' && intervalInput) {
        const minutes = parseInt(intervalInput.value, 10);
        if (/^\d+$/.test(intervalInput.value.trim()) && isFinite(minutes) && minutes >= 1 && minutes < 5) {
          lines.push(labels.warnInterval.replace('{n}', String(minutes)));
        }
      }
      if (scheduleTypeSelect && scheduleTypeSelect.value === 'cron' && cronInput) {
        const fields = cronInput.value.trim().split(/\s+/);
        if (fields.length === 5 && (fields[0] === '*' || /^\*\/[1-4]$/.test(fields[0]))) {
          lines.push(labels.warnCron);
        }
      }
      return lines;
    }

    function updateGuardrails() {
      if (!guardrails) return;
      const lines = guardrailLines();
      while (guardrails.firstChild) guardrails.removeChild(guardrails.firstChild);
      if (!lines.length) {
        guardrails.hidden = true;
        return;
      }
      lines.forEach(function (line) {
        const row = document.createElement('div');
        row.textContent = line;
        guardrails.appendChild(row);
      });
      guardrails.hidden = false;
    }

    function setNextRunText(value) {
      if (!nextRunEl) return;
      while (nextRunEl.firstChild) nextRunEl.removeChild(nextRunEl.firstChild);
      nextRunEl.appendChild(document.createTextNode(labels.nextRun + ' '));
      const strong = document.createElement('strong');
      strong.textContent = value;
      nextRunEl.appendChild(strong);
    }

    function previewNow() {
      if (!nextRunEl || !scheduleTypeSelect) return;
      const type = scheduleTypeSelect.value;
      if (!validateTiming(false)) {
        setNextRunText(labels.nextUnavailable);
        return;
      }
      if (type === 'manual') {
        setNextRunText(labels.nextManual);
        return;
      }
      if (!currentEnabled) {
        setNextRunText(labels.nextPaused);
        return;
      }
      const seq = ++previewSeq;
      if (previewTimer) window.clearTimeout(previewTimer);
      previewTimer = window.setTimeout(function () {
        const params = new URLSearchParams();
        params.set('schedule_type', type);
        if (type === 'interval' && intervalInput) params.set('interval_minutes', intervalInput.value.trim());
        if (type === 'cron' && cronInput) params.set('cron_expr', cronInput.value.trim());
        params.set('is_enabled', currentEnabled ? '1' : '0');
        fetch('/schedule_preview.php?' + params.toString(), {
          method: 'GET',
          headers: { 'Accept': 'application/json' },
          credentials: 'same-origin'
        })
          .then(parseJsonResponse)
          .then(function (result) {
            if (seq !== previewSeq) return;
            if (!result.response.ok || !result.body || result.body.ok !== true) {
              setNextRunText(labels.nextUnavailable);
              return;
            }
            const data = result.body.data || {};
            if (!currentEnabled) {
              setNextRunText(labels.nextPaused);
            } else if (data.next_run_at) {
              setNextRunText(formatTimestamp(data.next_run_at));
            } else if (type === 'manual') {
              setNextRunText(labels.nextManual);
            } else {
              setNextRunText(labels.nextSave);
            }
          })
          .catch(function () {
            if (seq !== previewSeq) return;
            setNextRunText(labels.nextUnavailable);
          });
      }, 250);
    }

    function validateAll() {
      let firstInvalid = null;
      if (!validatePortField(tcpInput, 'tcp_ports_spec', labels.tcpInvalid)) firstInvalid = firstInvalid || tcpInput;
      if (!validatePortField(udpInput, 'udp_ports_spec', labels.udpInvalid)) firstInvalid = firstInvalid || udpInput;
      if (!validateTimeout(true)) firstInvalid = firstInvalid || timeoutInput;
      if (!validateConcurrency(true)) firstInvalid = firstInvalid || concurrencyInput;
      if (!validateTiming(true)) {
        firstInvalid = firstInvalid || (scheduleTypeSelect && scheduleTypeSelect.value === 'cron' ? cronInput : intervalInput);
      }
      if (firstInvalid && typeof firstInvalid.focus === 'function') firstInvalid.focus();
      return !firstInvalid;
    }

    if (scanTypeSelect) {
      scanTypeSelect.addEventListener('change', updateSnmpHint);
    }
    if (tcpInput) {
      tcpInput.addEventListener('input', function () {
        clearFieldError('tcp_ports_spec');
        updateGuardrails();
      });
      tcpInput.addEventListener('blur', function () {
        validatePortField(tcpInput, 'tcp_ports_spec', labels.tcpInvalid);
      });
    }
    if (udpInput) {
      udpInput.addEventListener('input', function () {
        clearFieldError('udp_ports_spec');
        updateSnmpHint();
        updateGuardrails();
      });
      udpInput.addEventListener('blur', function () {
        validatePortField(udpInput, 'udp_ports_spec', labels.udpInvalid);
        updateSnmpHint();
      });
    }
    if (timeoutInput) {
      timeoutInput.addEventListener('input', function () {
        clearFieldError('timeout_seconds');
        updateGuardrails();
      });
      timeoutInput.addEventListener('blur', function () {
        validateTimeout(true);
        updateGuardrails();
      });
    }
    if (concurrencyInput) {
      concurrencyInput.addEventListener('input', function () {
        clearFieldError('concurrency');
        updateGuardrails();
      });
      concurrencyInput.addEventListener('blur', function () {
        validateConcurrency(true);
        updateGuardrails();
      });
    }
    if (scheduleTypeSelect) {
      scheduleTypeSelect.addEventListener('change', function () {
        syncTimingFields();
        validateTiming(true);
        updateGuardrails();
        previewNow();
      });
    }
    if (intervalInput) {
      intervalInput.addEventListener('input', function () {
        clearFieldError('interval_minutes');
        updateGuardrails();
        previewNow();
      });
      intervalInput.addEventListener('blur', function () {
        validateTiming(true);
        updateGuardrails();
        previewNow();
      });
    }
    if (cronInput) {
      cronInput.addEventListener('input', function () {
        clearFieldError('cron_expr');
        if (cronWarning) cronWarning.hidden = true;
        updateGuardrails();
        previewNow();
      });
      cronInput.addEventListener('blur', function () {
        validateTiming(true);
        updateGuardrails();
        previewNow();
      });
    }
    if (networkSelect) {
      networkSelect.addEventListener('change', function () {
        updateContext();
        updateSnmpHint();
        updateGuardrails();
      });
    }
    form.querySelectorAll('[data-port-preset]').forEach(function (button) {
      button.addEventListener('click', function () {
        if (tcpInput) {
          tcpInput.value = button.getAttribute('data-tcp-ports') || '';
          clearFieldError('tcp_ports_spec');
        }
        if (udpInput) {
          udpInput.value = button.getAttribute('data-udp-ports') || '';
          clearFieldError('udp_ports_spec');
        }
        updateSnmpHint();
        updateGuardrails();
      });
    });
    form.addEventListener('submit', function (event) {
      if (!validateAll()) {
        event.preventDefault();
      }
    });

    const controller = {
      form: form,
      mode: mode,
      populate: function (values) {
        clearErrors();
        Object.keys(values).forEach(function (key) {
          const input = field(key);
          if (!input) return;
          if (input.type === 'checkbox') input.checked = String(values[key]) === '1' || values[key] === true;
          else input.value = values[key] === null || values[key] === undefined ? '' : String(values[key]);
        });
        if (Object.prototype.hasOwnProperty.call(values, 'current_enabled')) {
          currentEnabled = String(values.current_enabled) !== '0';
        }
        syncTimingFields();
        updateContext();
        updateSnmpHint();
        updateGuardrails();
        if (values.next_run_at) {
          setNextRunText(formatTimestamp(values.next_run_at));
        } else if (!currentEnabled) {
          setNextRunText(labels.nextPaused);
        } else if (scheduleTypeSelect && scheduleTypeSelect.value === 'manual') {
          setNextRunText(labels.nextManual);
        } else {
          setNextRunText(labels.nextSave);
        }
      },
      refresh: function () {
        syncTimingFields();
        updateContext();
        updateSnmpHint();
        updateGuardrails();
      },
      preview: previewNow
    };
    controllers.set(form, controller);
    syncTimingFields();
    updateContext();
    updateSnmpHint();
    updateGuardrails();
    if (!nextRunEl) return controller;
    if (mode === 'create') {
      setNextRunText(labels.nextSave);
    }
    const dialog = form.closest('dialog');
    if (dialog) {
      dialog.addEventListener('toggle', function () {
        if (dialog.open && mode === 'create') previewNow();
      });
    }
    return controller;
  }

  document.querySelectorAll('[data-schedule-form]').forEach(initScheduleForm);

  const editForm = document.getElementById('editScheduleForm');
  document.querySelectorAll('[data-edit-schedule]').forEach(function (button) {
    button.addEventListener('click', function () {
      const controller = editForm ? controllers.get(editForm) || initScheduleForm(editForm) : null;
      if (!controller) return;
      controller.populate({
        schedule_id: button.getAttribute('data-schedule-id') || '',
        network_id: button.getAttribute('data-schedule-network-id') || '',
        name: button.getAttribute('data-schedule-name') || '',
        scan_type: button.getAttribute('data-schedule-scan-type') || 'both',
        scan_mode: button.getAttribute('data-schedule-scan-mode') || 'standard',
        tcp_ports_spec: button.getAttribute('data-schedule-tcp-ports') || '',
        udp_ports_spec: button.getAttribute('data-schedule-udp-ports') || '',
        timeout_seconds: button.getAttribute('data-schedule-timeout') || '1.0',
        concurrency: button.getAttribute('data-schedule-concurrency') || '50',
        schedule_type: button.getAttribute('data-schedule-type') || 'interval',
        interval_minutes: button.getAttribute('data-schedule-interval') || '',
        cron_expr: button.getAttribute('data-schedule-cron') || '',
        next_run_at: button.getAttribute('data-schedule-next-run') || '',
        current_enabled: button.getAttribute('data-schedule-current-enabled') || '1'
      });
    }, true);
  });

  function updateToggleRow(button, enabled, nextRunAt) {
    const rowId = button.getAttribute('data-schedule-id') || '';
    const row = rowId ? page.querySelector('tr[data-schedule-row="' + rowId + '"]') : button.closest('tr');
    if (row) {
      const status = row.querySelector('[data-schedule-status]');
      if (status) {
        status.className = 'badge ' + (enabled ? 'badge-up' : 'badge-down');
        status.textContent = enabled ? labelActive : labelPaused;
      }
      const next = row.querySelector('[data-schedule-next]');
      if (next && nextRunAt !== undefined) {
        next.textContent = formatTimestamp(nextRunAt);
      }
      const editButton = row.querySelector('[data-edit-schedule]');
      if (editButton) {
        editButton.setAttribute('data-schedule-current-enabled', enabled ? '1' : '0');
        if (nextRunAt !== undefined) {
          editButton.setAttribute('data-schedule-next-run', nextRunAt || '');
        }
      }
    }
    const labelText = enabled ? labelPauseAction : labelEnableAction;
    button.setAttribute('data-schedule-enabled', enabled ? '1' : '0');
    button.title = labelText;
    button.setAttribute('aria-label', labelText);
    const text = button.querySelector('span');
    if (text) text.textContent = labelText;
    const icon = button.querySelector('i');
    if (icon) {
      icon.classList.remove('fa-pause', 'fa-play');
      icon.classList.add(enabled ? 'fa-pause' : 'fa-play');
    }
  }

  document.querySelectorAll('[data-schedule-toggle]').forEach(function (button) {
    button.addEventListener('click', function () {
      const scheduleId = parseInt(button.getAttribute('data-schedule-id') || '0', 10);
      if (!scheduleId) return;
      const currentlyEnabled = button.getAttribute('data-schedule-enabled') === '1';
      const targetEnabled = !currentlyEnabled;
      button.disabled = true;
      fetch('/schedule_action.php', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({ schedule_id: scheduleId, is_enabled: targetEnabled })
      })
        .then(parseJsonResponse)
        .then(function (result) {
          if (!result.response.ok || !result.body || result.body.ok !== true) {
            const message = (result.body && result.body.error) ? String(result.body.error) : labelNetworkError;
            throw new Error(message);
          }
          const data = result.body.data || {};
          const enabled = data.is_enabled === undefined ? targetEnabled : Boolean(data.is_enabled);
          updateToggleRow(button, enabled, data.next_run_at);
          showFeedback(result.body.message || '', false);
        })
        .catch(function (err) {
          const message = (err && err.message) ? err.message : labelNetworkError;
          showFeedback(message, true);
        })
        .finally(function () {
          button.disabled = false;
        });
    });
  });
})();
