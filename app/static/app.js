const pageBody = document.getElementById('pageBody');
const themeSelect = document.getElementById('themeSelect');
const textInput = document.getElementById('textInput');
const scanTextBtn = document.getElementById('scanTextBtn');
const scanFileBtn = document.getElementById('scanFileBtn');
const fileInput = document.getElementById('fileInput');
const fileName = document.getElementById('fileName');
const proxyBtn = document.getElementById('proxyBtn');
const proxyMethod = document.getElementById('proxyMethod');
const proxyUrl = document.getElementById('proxyUrl');
const proxyHeaders = document.getElementById('proxyHeaders');
const proxyBody = document.getElementById('proxyBody');
const proxyMeta = document.getElementById('proxyMeta');

const savedTheme = localStorage.getItem('agentGuardTheme') || 'default';
applyTheme(savedTheme);
themeSelect.value = savedTheme;
themeSelect.addEventListener('change', () => {
  applyTheme(themeSelect.value, true);
  localStorage.setItem('agentGuardTheme', themeSelect.value);
});

fileInput.addEventListener('change', () => {
  fileName.textContent = fileInput.files?.[0]?.name || '选择 MCP JSON / 文本文件';
});

proxyBtn.addEventListener('click', async () => {
  const url = proxyUrl.value.trim();
  if (!url) return alert('请先填写第三方 API URL');
  setLoading(true);
  proxyMeta.textContent = '正在请求第三方 API 并检测响应...';
  try {
    const headers = parseJsonOrEmpty(proxyHeaders.value, 'Headers JSON');
    const bodyText = proxyBody.value.trim();
    const payload = {
      url,
      method: proxyMethod.value,
      headers,
      return_mode: 'sanitized',
    };
    if (bodyText) {
      try {
        payload.json_body = JSON.parse(bodyText);
      } catch {
        payload.body = bodyText;
      }
    }
    const proxyResult = await postJson('/api/proxy/request', payload);
    proxyMeta.textContent = `上游状态码：${proxyResult.upstream_status}；${proxyResult.blocked ? '已阻断' : '已返回安全响应'}；风险分：${proxyResult.risk_score}/100`;
    renderResult(proxyResult.scan_result);
    document.getElementById('sanitizedPreview').textContent = pretty(proxyResult.response) || '响应被阻断或无内容';
    document.getElementById('rawJson').textContent = JSON.stringify(proxyResult, null, 2);
  } catch (err) {
    proxyMeta.textContent = '请求失败';
    alert(`API 中转检测失败: ${err.message}`);
  } finally {
    setLoading(false);
  }
});

scanTextBtn.addEventListener('click', async () => {
  const text = textInput.value.trim();
  if (!text) return alert('请先输入要扫描的文本');
  setLoading(true);
  try {
    const result = await postJson('/api/scan/text', { text });
    renderResult(result);
  } catch (err) {
    alert(`扫描失败: ${err.message}`);
  } finally {
    setLoading(false);
  }
});

scanFileBtn.addEventListener('click', async () => {
  const file = fileInput.files?.[0];
  if (!file) return alert('请先选择文件');
  setLoading(true);
  try {
    const body = new FormData();
    body.append('file', file);
    const res = await fetch('/api/scan/file', { method: 'POST', body });
    if (!res.ok) throw new Error(await res.text());
    renderResult(await res.json());
  } catch (err) {
    alert(`上传扫描失败: ${err.message}`);
  } finally {
    setLoading(false);
  }
});

async function postJson(url, payload) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}

function renderResult(result) {
  document.getElementById('riskScore').textContent = `${result.risk_score}/100`;
  const blocked = document.getElementById('blocked');
  blocked.textContent = result.blocked ? '阻断' : '放行';
  blocked.className = `mt-2 text-2xl font-semibold ${result.blocked ? 'text-red-600' : 'text-emerald-600'}`;
  document.getElementById('maxSeverity').textContent = result.max_severity;
  document.getElementById('findingCount').textContent = result.findings.length;
  document.getElementById('summary').textContent = result.summary;

  const body = document.getElementById('findingsBody');
  body.innerHTML = '';
  if (!result.findings.length) {
    body.innerHTML = '<tr><td class="px-3 py-4 text-slate-500" colspan="6">未发现风险项</td></tr>';
  } else {
    for (const finding of result.findings) {
      const tr = document.createElement('tr');
      tr.className = 'align-top';
      tr.innerHTML = `
        <td class="px-3 py-2"><span class="rounded-full px-2 py-1 text-xs font-medium ${severityClass(finding.severity)}">${escapeHtml(finding.severity)}</span></td>
        <td class="px-3 py-2 text-slate-700">${escapeHtml(finding.category)}</td>
        <td class="px-3 py-2 font-medium text-slate-900">${escapeHtml(finding.title)}</td>
        <td class="max-w-xs px-3 py-2 font-mono text-xs text-slate-600">${escapeHtml(finding.evidence || '')}</td>
        <td class="px-3 py-2 font-mono text-xs text-slate-500">${escapeHtml(finding.location || '')}</td>
        <td class="max-w-sm px-3 py-2 text-slate-600">${escapeHtml(finding.remediation || '')}</td>
      `;
      body.appendChild(tr);
    }
  }

  document.getElementById('sanitizedPreview').textContent = pretty(result.sanitized) || '无脱敏内容或无需脱敏';
  document.getElementById('rawJson').textContent = JSON.stringify(result, null, 2);
}

function applyTheme(theme, animate = false) {
  pageBody.classList.remove('theme-default', 'theme-dark', 'theme-blue', 'theme-green');
  pageBody.classList.add(`theme-${theme}`);
  if (animate) {
    pageBody.classList.remove('theme-switching');
    void pageBody.offsetWidth;
    pageBody.classList.add('theme-switching');
    window.setTimeout(() => pageBody.classList.remove('theme-switching'), 560);
  }
}

function severityClass(severity) {
  if (severity === 'critical' || severity === 'high') return 'bg-red-100 text-red-700 ring-1 ring-red-200';
  if (severity === 'medium') return 'bg-amber-100 text-amber-800 ring-1 ring-amber-200';
  if (severity === 'low') return 'bg-slate-100 text-slate-700 ring-1 ring-slate-200';
  return 'bg-blue-50 text-blue-700 ring-1 ring-blue-100';
}

function pretty(value) {
  if (value === null || value === undefined) return '';
  return typeof value === 'string' ? value : JSON.stringify(value, null, 2);
}

function setLoading(loading) {
  scanTextBtn.disabled = loading;
  scanFileBtn.disabled = loading;
  proxyBtn.disabled = loading;
  scanTextBtn.textContent = loading ? '扫描中...' : '扫描文本';
  scanFileBtn.textContent = loading ? '扫描中...' : '上传并扫描';
  proxyBtn.textContent = loading ? '处理中...' : '一键请求并检测';
}

function parseJsonOrEmpty(value, label) {
  const trimmed = value.trim();
  if (!trimmed) return {};
  try {
    return JSON.parse(trimmed);
  } catch (err) {
    throw new Error(`${label} 格式不是合法 JSON`);
  }
}

function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#039;');
}
