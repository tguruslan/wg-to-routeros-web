const interfaceNameEl = document.getElementById('interfaceName');
const listenPortEl = document.getElementById('listenPort');
const mtuEl = document.getElementById('mtu');
const resolveDnsEl = document.getElementById('resolveDns');
const dropZone = document.getElementById('dropZone');
const fileInput = document.getElementById('fileInput');
const browseBtn = document.getElementById('browseBtn');
const wgInput = document.getElementById('wgInput');
const rosOutput = document.getElementById('rosOutput');
const convertBtn = document.getElementById('convertBtn');
const clearBtn = document.getElementById('clearBtn');
const copyBtn = document.getElementById('copyBtn');
const downloadBtn = document.getElementById('downloadBtn');
const statusMsg = document.getElementById('statusMsg');

function showStatus(text, type = 'success') {
  statusMsg.textContent = text;
  statusMsg.className = `status ${type}`;
  statusMsg.hidden = false;
}

function hideStatus() {
  statusMsg.hidden = true;
}

/**
 * Парсер WireGuard .conf з підтримкою повторюваних ключів (аналог ConfigParserMultiOpt).
 */
function parseWireGuardConfig(text) {
  const sections = {};
  let currentSection = null;

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;

    const sectionMatch = line.match(/^\[([^\]]+)\]$/);
    if (sectionMatch) {
      currentSection = sectionMatch[1].trim().toLowerCase();
      if (!sections[currentSection]) sections[currentSection] = {};
      continue;
    }

    if (!currentSection) continue;

    const eqIdx = line.indexOf('=');
    if (eqIdx === -1) continue;

    const key = line.slice(0, eqIdx).trim().toLowerCase();
    const val = line.slice(eqIdx + 1).trim();

    if (!sections[currentSection][key]) {
      sections[currentSection][key] = [val];
    } else {
      sections[currentSection][key].push(val);
    }
  }

  return sections;
}

function getSingle(sections, section, key) {
  const vals = sections[section]?.[key];
  if (!vals || !vals.length) {
    throw new Error(`Відсутній обов'язковий параметр [${section}] ${key}`);
  }
  return vals[0];
}

function getOptionalSingle(sections, section, key) {
  const vals = sections[section]?.[key];
  return vals && vals.length ? vals[0] : '';
}

function getList(sections, section, key) {
  const vals = sections[section]?.[key];
  if (!vals || !vals.length) {
    throw new Error(`Відсутній обов'язковий параметр [${section}] ${key}`);
  }
  return vals
    .join(',')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function isIPv4(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d+$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

function isIPv6(ip) {
  return ip.includes(':');
}

/**
 * Обчислює адресу мережі для IPv4 CIDR (аналог ipaddress.ip_network(cidr, strict=False)).
 */
function ipv4NetworkAddress(cidr) {
  const [ipPart, prefixPart] = cidr.split('/');
  const prefix = prefixPart !== undefined ? Number(prefixPart) : 32;
  if (!isIPv4(ipPart) || Number.isNaN(prefix) || prefix < 0 || prefix > 32) {
    throw new Error(`Некоректна IPv4 адреса: ${cidr}`);
  }

  const octets = ipPart.split('.').map(Number);
  const ipInt =
    (((octets[0] << 24) >>> 0) |
      (octets[1] << 16) |
      (octets[2] << 8) |
      octets[3]) >>> 0;

  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const netInt = (ipInt & mask) >>> 0;

  return [
    (netInt >>> 24) & 255,
    (netInt >>> 16) & 255,
    (netInt >>> 8) & 255,
    netInt & 255,
  ].join('.');
}

function parseEndpoint(endpoint) {
  // Підтримка IPv6 у форматі [addr]:port та IPv4/host:port
  const v6Match = endpoint.match(/^\[([^\]]+)\]:(\d+)$/);
  if (v6Match) {
    return { host: v6Match[1], port: v6Match[2] };
  }
  const lastColon = endpoint.lastIndexOf(':');
  if (lastColon === -1) {
    throw new Error(`Некоректний Endpoint: ${endpoint}`);
  }
  return {
    host: endpoint.slice(0, lastColon).trim(),
    port: endpoint.slice(lastColon + 1).trim(),
  };
}

async function resolveHostToIPv4(host) {
  if (isIPv4(host) || isIPv6(host)) {
    return { ip: host, resolved: false };
  }

  const res = await fetch(
    `https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`
  );
  if (!res.ok) throw new Error('DNS запит не вдався');
  const data = await res.json();
  const aRecord = (data.Answer || []).find((r) => r.type === 1 && r.data);
  if (!aRecord) throw new Error('A-запис не знайдено');
  return { ip: aRecord.data, resolved: true };
}

async function generate() {
  hideStatus();

  const raw = wgInput.value.trim();
  if (!raw) {
    showStatus('Вставте конфігурацію WireGuard або завантажте .conf файл.', 'error');
    return;
  }

  const dName = interfaceNameEl.value.trim();
  if (!dName) {
    showStatus('Вкажіть назву інтерфейсу / таблиці маршрутизації.', 'error');
    return;
  }

  const listenPort = listenPortEl.value.trim() || '13231';
  const mtu = mtuEl.value.trim() || '1280';

  try {
    const sections = parseWireGuardConfig(raw);
    const privateKey = getSingle(sections, 'interface', 'privatekey');
    const publicKey = getSingle(sections, 'peer', 'publickey');
    const presharedKey = getOptionalSingle(sections, 'peer', 'presharedkey');
    const persistentKeepalive = getOptionalSingle(sections, 'peer', 'persistentkeepalive');
    const endpointRaw = getSingle(sections, 'peer', 'endpoint');
    const addresses = getList(sections, 'interface', 'address');
    const allowedIps = getList(sections, 'peer', 'allowedips');

    const { host, port } = parseEndpoint(endpointRaw);
    let endpointAddress = host;
    let dnsWarning = '';

    if (resolveDnsEl.checked && !isIPv4(host) && !isIPv6(host)) {
      convertBtn.disabled = true;
      convertBtn.textContent = 'Резолв DNS...';
      try {
        const resolved = await resolveHostToIPv4(host);
        endpointAddress = resolved.ip;
      } catch {
        dnsWarning = `Не вдалося зарезолвити ${host} через DoH — залишено доменне ім'я (RouterOS v7 його підтримує).`;
      } finally {
        convertBtn.disabled = false;
        convertBtn.textContent = 'Конвертувати';
      }
    }

    const lines = [];
    let hasIPv6 = false;

    lines.push(`/routing table add disabled=no fib name=${dName}`);
    lines.push(
      `/interface wireguard add listen-port=${listenPort} mtu=${mtu} name=${dName} private-key="${privateKey}"`
    );
    lines.push(
      `/interface wireguard peers add allowed-address=${allowedIps.join(',')} endpoint-address=${endpointAddress} endpoint-port=${port} interface=${dName} public-key="${publicKey}"`
    );
    let peerCmd = `/interface wireguard peers add allowed-address=${allowedIps.join(',')} endpoint-address=${endpointAddress} endpoint-port=${port} interface=${dName} public-key="${publicKey}"`;
    if (presharedKey) {
      peerCmd += ` preshared-key="${presharedKey}"`;
    }
    if (persistentKeepalive) {
      const keepaliveVal = /^\d+$/.test(persistentKeepalive) ? `${persistentKeepalive}s` : persistentKeepalive;
      peerCmd += ` persistent-keepalive=${keepaliveVal}`;
    }
    lines.push(peerCmd);

    for (const ip of addresses) {
      const bareIp = ip.split('/')[0];
      if (isIPv4(bareIp)) {
        const network = ipv4NetworkAddress(ip);
        lines.push(`/ip address add address=${ip} interface=${dName} network=${network}`);
      } else {
        hasIPv6 = true;
        lines.push(`/ipv6 address add address=${ip} advertise=no interface=${dName}`);
      }
    }

    lines.push(`/ip firewall nat add action=masquerade chain=srcnat out-interface=${dName}`);
    lines.push(
      `/ip firewall mangle add action=mark-routing chain=prerouting dst-address-list=${dName} new-routing-mark=${dName} passthrough=no`
    );
    lines.push(
      `/ip route add disabled=no distance=1 dst-address=0.0.0.0/0 gateway=${dName} pref-src="" routing-table=${dName} scope=30 target-scope=10`
    );

    if (hasIPv6) {
      lines.push(`/ipv6 firewall nat add action=masquerade chain=srcnat out-interface=${dName}`);
      lines.push(
        `/ipv6 firewall mangle add action=mark-routing chain=prerouting dst-address-list=${dName} new-routing-mark=${dName} passthrough=no`
      );
      lines.push(
        `/ipv6 route add disabled=no distance=1 dst-address=::/0 gateway=${dName} routing-table=${dName} scope=30 target-scope=10`
      );
    }

    for (const aIp of allowedIps) {
      const bareIp = aIp.split('/')[0];
      if (isIPv4(bareIp)) {
        lines.push(`/ip firewall address-list add address=${aIp} list=${dName}`);
      } else {
        lines.push(`/ipv6 firewall address-list add address=${aIp} list=${dName}`);
      }
    }

    rosOutput.value = lines.join('\n') + '\n';
    copyBtn.disabled = false;
    downloadBtn.disabled = false;

    if (dnsWarning) {
      showStatus(dnsWarning, 'warning');
    } else {
      showStatus('Конфігурацію успішно згенеровано!', 'success');
    }
  } catch (err) {
    showStatus(err.message, 'error');
  }
}

function loadFile(file) {
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    wgInput.value = reader.result;
    generate();
  };
  reader.readAsText(file);
}

browseBtn.addEventListener('click', () => fileInput.click());
fileInput.addEventListener('change', (e) => loadFile(e.target.files[0]));

dropZone.addEventListener('dragover', (e) => {
  e.preventDefault();
  dropZone.classList.add('dragover');
});
dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
dropZone.addEventListener('drop', (e) => {
  e.preventDefault();
  dropZone.classList.remove('dragover');
  loadFile(e.dataTransfer.files[0]);
});

convertBtn.addEventListener('click', generate);

clearBtn.addEventListener('click', () => {
  wgInput.value = '';
  rosOutput.value = '';
  fileInput.value = '';
  copyBtn.disabled = true;
  downloadBtn.disabled = true;
  hideStatus();
});

copyBtn.addEventListener('click', async () => {
  if (!rosOutput.value) return;
  await navigator.clipboard.writeText(rosOutput.value);
  const original = copyBtn.textContent;
  copyBtn.textContent = 'Скопійовано!';
  setTimeout(() => (copyBtn.textContent = original), 1500);
});

downloadBtn.addEventListener('click', () => {
  if (!rosOutput.value) return;
  const name = (interfaceNameEl.value.trim() || 'wireguard') + '-mikrotik.rsc';
  const blob = new Blob([rosOutput.value], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
});
