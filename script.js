/**
 * PacketPulse SOC - Version 1
 * 
 * All analysis runs locally in the browser. No data is uploaded or sent externally.
 */

// ============ Configuration ============
const DEFAULT_SETTINGS = {
  volume: 50,
  destinations: 10,
  ports: 10,
  icmp: 30,
  dns: 30,
  repeated: 40
};

let settings = { ...DEFAULT_SETTINGS };
let packets = [];
let missingFields = [];
let alerts = [];

// Column aliases for tolerant parsing of Wireshark CSV exports
const COLUMN_ALIASES = {
  source: ['source', 'source ip', 'src', 'ip.src', 'source address', 'ip source'],
  destination: ['destination', 'destination ip', 'dst', 'ip.dst', 'destination address', 'ip destination'],
  protocol: ['protocol'],
  length: ['length', 'frame length', 'frame.len', 'size'],
  info: ['info']
};

// ============ Utilities ============
function escapeHtml(text) {
  if (text == null) return '';
  const div = document.createElement('div');
  div.textContent = String(text);
  return div.innerHTML;
}

function normalizeHeader(header) {
  return String(header).trim().toLowerCase();
}

function parseCSVLine(line) {
  const fields = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && i + 1 < line.length && line[i + 1] === '"') {
        current += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      fields.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  fields.push(current);
  return fields;
}

function parseCSV(text) {
  const lines = text.split(/\r?\n/).filter(l => l.trim().length > 0);
  if (lines.length === 0) return { headers: [], rows: [] };
  
  const headers = parseCSVLine(lines[0]).map(h => h.trim());
  const rows = [];
  for (let i = 1; i < lines.length; i++) {
    const fields = parseCSVLine(lines[i]);
    const row = [];
    for (let j = 0; j < headers.length; j++) {
      row.push(fields[j] !== undefined ? fields[j] : '');
    }
    rows.push(row);
  }
  return { headers, rows };
}

function findColumnIndex(headers, field) {
  const aliases = COLUMN_ALIASES[field] || [];
  const normalized = headers.map(normalizeHeader);
  for (const alias of aliases) {
    const idx = normalized.indexOf(alias);
    if (idx !== -1) return idx;
  }
  return -1;
}

// ============ Data Model ============
function buildPacket(row, colMap) {
  const get = (field) => {
    const idx = colMap[field];
    return idx !== -1 ? String(row[idx] || '').trim() : '';
  };
  
  const source = get('source');
  const destination = get('destination');
  const protocol = get('protocol') || 'Other';
  const length = get('length');
  const info = get('info');
  
  return {
    source,
    destination,
    protocol: protocol || 'Other',
    length: parseInt(length, 10) || 0,
    info,
    raw: row
  };
}

// ============ Detection Rules ============
function runDetection(packets, settings) {
  const detectedAlerts = [];
  
  if (packets.length === 0) return detectedAlerts;
  
  const sourceCounts = {};
  const sourceDestCounts = {};
  const sourceDestPairCounts = {};
  const sourceDestPairProtocols = {};
  const sourceIcmpCounts = {};
  const sourceDnsCounts = {};
  const sourceDestPorts = {};
  
  for (const pkt of packets) {
    const src = pkt.source || 'Unknown';
    const dst = pkt.destination || 'Unknown';
    const proto = pkt.protocol || 'Other';
    const key = `${src}|${dst}`;
    
    sourceCounts[src] = (sourceCounts[src] || 0) + 1;
    
    if (!sourceDestCounts[src]) sourceDestCounts[src] = new Set();
    sourceDestCounts[src].add(dst);
    
    sourceDestPairCounts[key] = (sourceDestPairCounts[key] || 0) + 1;
    if (!sourceDestPairProtocols[key]) sourceDestPairProtocols[key] = {};
    sourceDestPairProtocols[key][proto] = (sourceDestPairProtocols[key][proto] || 0) + 1;
    
    if (proto === 'ICMP') {
      sourceIcmpCounts[src] = (sourceIcmpCounts[src] || 0) + 1;
    }
    
    if (proto === 'DNS') {
      sourceDnsCounts[src] = (sourceDnsCounts[src] || 0) + 1;
    }
    
    const portMatch = pkt.info.match(/Dst port:\s*(\d+)/i) || pkt.info.match(/port\s+(\d+)/i);
    if (portMatch) {
      const port = portMatch[1];
      if (!sourceDestPorts[key]) sourceDestPorts[key] = new Set();
      sourceDestPorts[key].add(port);
    }
  }
  
  // Rule 1: High packet volume
  for (const [src, count] of Object.entries(sourceCounts)) {
    if (count > settings.volume) {
      detectedAlerts.push({
        name: 'High Packet Volume',
        severity: 'Medium',
        source: src,
        destination: '',
        protocol: 'Multiple',
        observed: `${count} packets from ${src}`,
        threshold: settings.volume,
        why: 'A host generating significantly more traffic than expected may warrant investigation.',
        benign: ['Legitimate file transfer', 'Software updates', 'Backups', 'Automated scripts', 'Misconfiguration'],
        investigation: ['Identify the source device.', 'Determine whether the behaviour is expected.', 'Review protocols and destination ports.', 'Check endpoint telemetry if available.']
      });
    }
  }
  
  // Rule 2: Possible host scanning
  for (const [src, dests] of Object.entries(sourceDestCounts)) {
    if (dests.size > settings.destinations) {
      detectedAlerts.push({
        name: 'Possible Network Scanning',
        severity: 'Medium',
        source: src,
        destination: '',
        protocol: 'Multiple',
        observed: `${dests.size} unique destination IP addresses`,
        threshold: settings.destinations,
        why: 'A single host communicating with many destination systems may indicate network discovery or scanning behaviour.',
        benign: ['Network management software', 'Vulnerability scanner', 'Asset discovery system', 'Monitoring software'],
        investigation: ['Identify the source device.', 'Determine whether the behaviour is expected.', 'Review protocols and destination ports.', 'Check whether the source is an authorised scanner.']
      });
    }
  }
  
  // Rule 3: Possible port scanning (only if port info available)
  const hasPortInfo = Object.values(sourceDestPorts).some(s => s.size > 0);
  if (hasPortInfo) {
    for (const [key, ports] of Object.entries(sourceDestPorts)) {
      if (ports.size > settings.ports) {
        const [src, dst] = key.split('|');
        detectedAlerts.push({
          name: 'Possible Port Scanning',
          severity: 'Medium',
          source: src,
          destination: dst,
          protocol: 'TCP',
          observed: `${ports.size} unique destination ports on ${dst}`,
          threshold: settings.ports,
          why: 'One source contacting many different ports on the same destination may indicate port scanning.',
          benign: ['Legitimate service discovery', 'Application behaviour', 'Software updates', 'Monitoring tools'],
          investigation: ['Identify the source and destination devices.', 'Determine whether the behaviour is expected.', 'Review which ports are being contacted.', 'Check endpoint telemetry if available.']
        });
      }
    }
  }
  
  // Rule 4: High ICMP activity
  for (const [src, count] of Object.entries(sourceIcmpCounts)) {
    if (count > settings.icmp) {
      detectedAlerts.push({
        name: 'High ICMP Activity',
        severity: 'Low',
        source: src,
        destination: '',
        protocol: 'ICMP',
        observed: `${count} ICMP packets from ${src}`,
        threshold: settings.icmp,
        why: 'Unusually high ICMP traffic may indicate network discovery or troubleshooting activity.',
        benign: ['Troubleshooting', 'Monitoring', 'Ping sweeps', 'Network discovery'],
        investigation: ['Identify the source device.', 'Determine whether ICMP activity is expected.', 'Review the pattern of ICMP packets.', 'Check for denial-of-service indicators.']
      });
    }
  }
  
  // Rule 5: High DNS query activity
  for (const [src, count] of Object.entries(sourceDnsCounts)) {
    if (count > settings.dns) {
      detectedAlerts.push({
        name: 'High DNS Query Activity',
        severity: 'Low',
        source: src,
        destination: '',
        protocol: 'DNS',
        observed: `${count} DNS packets from ${src}`,
        threshold: settings.dns,
        why: 'Unusually high DNS activity may indicate automated lookups or suspicious beaconing.',
        benign: ['Normal browsing', 'Software updates', 'Automated applications', 'Misconfigured systems'],
        investigation: ['Identify the source device.', 'Review the domains being queried.', 'Check for unusual domain patterns.', 'Correlate with DNS logs if available.']
      });
    }
  }
  
  // Rule 6: Repeated source-to-destination communication
  for (const [key, count] of Object.entries(sourceDestPairCounts)) {
    if (count > settings.repeated) {
      const [src, dst] = key.split('|');
      const protos = sourceDestPairProtocols[key];
      const topProto = Object.entries(protos).sort((a, b) => b[1] - a[1])[0];
      detectedAlerts.push({
        name: 'Repeated Source-to-Destination Communication',
        severity: 'Informational',
        source: src,
        destination: dst,
        protocol: topProto ? topProto[0] : 'Multiple',
        observed: `${count} packets from ${src} to ${dst}`,
        threshold: settings.repeated,
        why: 'Repeated communication between the same hosts may represent normal application traffic or unusual automated activity.',
        benign: ['Normal application traffic', 'Database replication', 'Backup traffic', 'Streaming'],
        investigation: ['Identify both devices.', 'Determine whether the communication is expected.', 'Review the protocol and ports used.', 'Check endpoint telemetry if available.']
      });
    }
  }
  
  return detectedAlerts;
}

function computeScore(alerts) {
  let score = 0;
  const contributions = [];
  
  const byType = {};
  for (const a of alerts) {
    byType[a.name] = (byType[a.name] || 0) + 1;
  }
  
  if (byType['High Packet Volume']) { score += 20; contributions.push('+20 High packet volume'); }
  if (byType['Possible Network Scanning']) { score += 15; contributions.push('+15 Large number of destinations'); }
  if (byType['Possible Port Scanning']) { score += 15; contributions.push('+15 Possible port scanning'); }
  if (byType['High ICMP Activity']) { score += 15; contributions.push('+15 High ICMP activity'); }
  if (byType['High DNS Query Activity']) { score += 15; contributions.push('+15 High DNS activity'); }
  if (byType['Repeated Source-to-Destination Communication']) { score += 10; contributions.push('+10 Repeated source-to-destination communication'); }
  
  return { score, contributions };
}

function getScoreLabel(score) {
  if (score === 0) return { label: 'Normal Activity', color: '#4ade80' };
  if (score < 40) return { label: 'Low Activity', color: '#22d3ee' };
  if (score < 60) return { label: 'Elevated Activity', color: '#fbbf24' };
  if (score < 80) return { label: 'Heightened Activity', color: '#f97316' };
  return { label: 'Significant Activity', color: '#f87171' };
}

// ============ Rendering ============
function renderDashboard(packets) {
  const total = packets.length;
  const sources = new Set(packets.map(p => p.source).filter(Boolean));
  const dests = new Set(packets.map(p => p.destination).filter(Boolean));
  
  const sourceCounts = {};
  for (const p of packets) sourceCounts[p.source] = (sourceCounts[p.source] || 0) + 1;
  const topSource = Object.entries(sourceCounts).sort((a, b) => b[1] - a[1])[0];
  
  const destCounts = {};
  for (const p of packets) destCounts[p.destination] = (destCounts[p.destination] || 0) + 1;
  const topDest = Object.entries(destCounts).sort((a, b) => b[1] - a[1])[0];
  
  const protocolCounts = {};
  for (const p of packets) protocolCounts[p.protocol] = (protocolCounts[p.protocol] || 0) + 1;
  const topProto = Object.entries(protocolCounts).sort((a, b) => b[1] - a[1])[0];
  
  const lengths = packets.map(p => p.length).filter(l => l > 0);
  const avgLen = lengths.length > 0 ? (lengths.reduce((a, b) => a + b, 0) / lengths.length).toFixed(1) : 'N/A';
  
  document.getElementById('dash-total-packets').textContent = total;
  document.getElementById('dash-unique-sources').textContent = sources.size;
  document.getElementById('dash-unique-dests').textContent = dests.size;
  document.getElementById('dash-top-source').textContent = topSource ? `${topSource[0]} (${topSource[1]})` : '—';
  document.getElementById('dash-top-dest').textContent = topDest ? `${topDest[0]} (${topDest[1]})` : '—';
  document.getElementById('dash-top-protocol').textContent = topProto ? `${topProto[0]} (${topProto[1]})` : '—';
  document.getElementById('dash-avg-length').textContent = avgLen;
  
  renderBarChart('chart-top-sources', Object.entries(sourceCounts).sort((a, b) => b[1] - a[1]).slice(0, 10));
  renderBarChart('chart-top-dests', Object.entries(destCounts).sort((a, b) => b[1] - a[1]).slice(0, 10));
  renderBarChart('chart-protocols', Object.entries(protocolCounts).sort((a, b) => b[1] - a[1]));
}

function renderBarChart(elementId, data) {
  const el = document.getElementById(elementId);
  el.innerHTML = '';
  if (!data || data.length === 0) {
    el.innerHTML = '<div style="color: var(--text-muted); font-size: 0.85rem;">No data</div>';
    return;
  }
  const max = Math.max(...data.map(d => d[1]));
  for (const [label, value] of data) {
    const pct = (value / max) * 100;
    const row = document.createElement('div');
    row.className = 'bar-row';
    row.innerHTML = `
      <div class="bar-fill" style="width: ${pct}%"></div>
      <span class="bar-label">${escapeHtml(String(label))}</span>
      <span class="bar-value">${value}</span>
    `;
    el.appendChild(row);
  }
}

function renderAlerts(alerts, scoreInfo) {
  const tbody = document.getElementById('alerts-body');
  const noAlerts = document.getElementById('no-alerts');
  const scoreBox = document.getElementById('investigation-score');
  
  const labelInfo = getScoreLabel(scoreInfo.score);
  scoreBox.innerHTML = `
    <div class="score-part">
      <div class="score-label">Investigation Score</div>
      <div class="score-value" style="color: ${labelInfo.color}">${scoreInfo.score}</div>
      <div class="score-label-text">${labelInfo.label}</div>
    </div>
    <div class="score-contributions">${scoreInfo.contributions.join(' • ') || 'No alerts contributed to the score.'}</div>
  `;
  
  tbody.innerHTML = '';
  
  if (alerts.length === 0) {
    noAlerts.hidden = false;
    return;
  }
  noAlerts.hidden = true;
  
  for (const alert of alerts) {
    const row = document.createElement('tr');
    row.dataset.protocol = (alert.protocol || '').toLowerCase();
    const sevClass = `sev-${alert.severity.toLowerCase()}`;
    row.innerHTML = `
      <td><strong>${escapeHtml(alert.name)}</strong></td>
      <td><span class="severity-badge ${sevClass}">${escapeHtml(alert.severity)}</span></td>
      <td>${escapeHtml(alert.source)}</td>
      <td>${escapeHtml(alert.destination) || '—'}</td>
      <td>${escapeHtml(alert.observed)}</td>
      <td>${escapeHtml(String(alert.threshold))}</td>
      <td>${escapeHtml(alert.why)}</td>
      <td>${escapeHtml(alert.benign.join('; '))}</td>
      <td>${escapeHtml(alert.investigation.join('; '))}</td>
    `;
    tbody.appendChild(row);
  }
}

// ============ Sample Data ============
const SAMPLES = {
  normal: 'No.,Time,Source,Destination,Protocol,Length,Info\n1,0.000000,192.168.1.10,192.168.1.1,TCP,66,HTTP GET /index.html\n2,0.001500,192.168.1.1,192.168.1.10,TCP,54,HTTP 200 OK\n3,0.002000,192.168.1.10,192.168.1.1,TCP,66,HTTP GET /style.css\n4,0.003500,192.168.1.1,192.168.1.10,TCP,54,HTTP 200 OK\n5,0.004000,192.168.1.10,192.168.1.1,TCP,66,HTTP GET /script.js\n6,0.005500,192.168.1.1,192.168.1.10,TCP,54,HTTP 200 OK\n7,0.006000,192.168.1.10,192.168.1.1,TCP,66,HTTP GET /favicon.ico\n8,0.007500,192.168.1.1,192.168.1.10,TCP,54,HTTP 404 Not Found\n9,0.008000,192.168.1.20,192.168.1.1,DNS,68,Standard query A example.com\n10,0.009500,192.168.1.1,192.168.1.20,DNS,78,Standard query response A 93.184.216.34\n11,0.010000,192.168.1.30,192.168.1.1,TCP,66,SSH connection\n12,0.011500,192.168.1.1,192.168.1.30,TCP,54,SSH response\n13,0.012000,192.168.1.40,192.168.1.50,TCP,66,HTTPS TLS handshake\n14,0.013500,192.168.1.50,192.168.1.40,TCP,54,HTTPS TLS response\n15,0.014000,192.168.1.10,192.168.1.1,TCP,66,HTTP POST /login\n16,0.015500,192.168.1.1,192.168.1.10,TCP,54,HTTP 200 OK\n17,0.016000,192.168.1.20,192.168.1.1,DNS,68,Standard query A google.com\n18,0.017500,192.168.1.1,192.168.1.20,DNS,78,Standard query response A 142.250.190.46\n19,0.018000,192.168.1.30,192.168.1.1,TCP,66,SSH connection\n20,0.019500,192.168.1.1,192.168.1.30,TCP,54,SSH response\n',
  'high-volume': 'No.,Time,Source,Destination,Protocol,Length,Info\n1,0.000000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /index.html\n2,0.001000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n3,0.002000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /style.css\n4,0.003000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n5,0.004000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /script.js\n6,0.005000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n7,0.006000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /image.png\n8,0.007000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n9,0.008000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /data.json\n10,0.009000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n11,0.010000,192.168.1.25,192.168.1.50,TCP,66,HTTP POST /upload\n12,0.011000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n13,0.012000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /index.html\n14,0.013000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n15,0.014000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /style.css\n16,0.015000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n17,0.016000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /script.js\n18,0.017000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n19,0.018000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /image.png\n20,0.019000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n21,0.020000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /data.json\n22,0.021000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n23,0.022000,192.168.1.25,192.168.1.50,TCP,66,HTTP POST /upload\n24,0.023000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n25,0.024000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /index.html\n26,0.025000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n27,0.026000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /style.css\n28,0.027000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n29,0.028000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /script.js\n30,0.029000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n31,0.030000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /image.png\n32,0.031000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n33,0.032000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /data.json\n34,0.033000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n35,0.034000,192.168.1.25,192.168.1.50,TCP,66,HTTP POST /upload\n36,0.035000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n37,0.036000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /index.html\n38,0.037000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n39,0.038000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /style.css\n40,0.039000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n41,0.040000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /script.js\n42,0.041000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n43,0.042000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /image.png\n44,0.043000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n45,0.044000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /data.json\n46,0.045000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n47,0.046000,192.168.1.25,192.168.1.50,TCP,66,HTTP POST /upload\n48,0.047000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n49,0.048000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /index.html\n50,0.049000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n51,0.050000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /style.css\n52,0.051000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n',
  mixed: 'No.,Time,Source,Destination,Protocol,Length,Info\n1,0.000000,192.168.1.10,192.168.1.1,TCP,66,HTTP GET /index.html\n2,0.001000,192.168.1.1,192.168.1.10,TCP,54,HTTP 200 OK\n3,0.002000,192.168.1.20,192.168.1.1,DNS,68,Standard query A example.com\n4,0.003000,192.168.1.1,192.168.1.20,DNS,78,Standard query response A 93.184.216.34\n5,0.004000,192.168.1.30,192.168.1.1,TCP,66,SSH connection\n6,0.005000,192.168.1.1,192.168.1.30,TCP,54,SSH response\n7,0.006000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /index.html\n8,0.007000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n9,0.008000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /style.css\n10,0.009000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n11,0.010000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /script.js\n12,0.011000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n13,0.012000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /image.png\n14,0.013000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n15,0.014000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /data.json\n16,0.015000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n17,0.016000,192.168.1.25,192.168.1.50,TCP,66,HTTP POST /upload\n18,0.017000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n19,0.018000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /index.html\n20,0.019000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n21,0.020000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /style.css\n22,0.021000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n23,0.022000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /script.js\n24,0.023000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n25,0.024000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /image.png\n26,0.025000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n27,0.026000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /data.json\n28,0.027000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n29,0.028000,192.168.1.25,192.168.1.50,TCP,66,HTTP POST /upload\n30,0.029000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n31,0.030000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /index.html\n32,0.031000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n33,0.032000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /style.css\n34,0.033000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n35,0.034000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /script.js\n36,0.035000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n37,0.036000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /image.png\n38,0.037000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n39,0.038000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /data.json\n40,0.039000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n41,0.040000,192.168.1.25,192.168.1.50,TCP,66,HTTP POST /upload\n42,0.041000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n43,0.042000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /index.html\n44,0.043000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n45,0.044000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /style.css\n46,0.045000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n47,0.046000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /script.js\n48,0.047000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n49,0.048000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /image.png\n50,0.049000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n51,0.050000,192.168.1.25,192.168.1.50,TCP,66,HTTP GET /data.json\n52,0.051000,192.168.1.25,192.168.1.50,TCP,54,HTTP 200 OK\n53,0.052000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n54,0.053000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n55,0.054000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n56,0.055000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n57,0.056000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n58,0.057000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n59,0.058000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n60,0.059000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n61,0.060000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n62,0.061000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n63,0.062000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n64,0.063000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n65,0.064000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n66,0.065000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n67,0.066000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n68,0.067000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n69,0.068000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n70,0.069000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n71,0.070000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n72,0.071000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n73,0.072000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n74,0.073000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n75,0.074000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n76,0.075000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n77,0.076000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n78,0.077000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n79,0.078000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n80,0.079000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n81,0.080000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n82,0.081000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n83,0.082000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n84,0.083000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n85,0.084000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n86,0.085000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n87,0.086000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n88,0.087000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n89,0.088000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n90,0.089000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n91,0.090000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n92,0.091000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n93,0.092000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n94,0.093000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n95,0.094000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n96,0.095000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n97,0.096000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n98,0.097000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n99,0.098000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n100,0.099000,192.168.1.60,192.168.1.1,ICMP,68,Echo request\n101,0.100000,192.168.1.70,192.168.1.10,TCP,66,Dst port: 22\n102,0.101000,192.168.1.70,192.168.1.10,TCP,66,Dst port: 80\n103,0.102000,192.168.1.70,192.168.1.10,TCP,66,Dst port: 443\n104,0.103000,192.168.1.70,192.168.1.10,TCP,66,Dst port: 8080\n105,0.104000,192.168.1.70,192.168.1.10,TCP,66,Dst port: 3389\n106,0.105000,192.168.1.70,192.168.1.10,TCP,66,Dst port: 5900\n107,0.106000,192.168.1.70,192.168.1.10,TCP,66,Dst port: 21\n108,0.107000,192.168.1.70,192.168.1.10,TCP,66,Dst port: 25\n109,0.108000,192.168.1.70,192.168.1.10,TCP,66,Dst port: 53\n110,0.109000,192.168.1.70,192.168.1.10,TCP,66,Dst port: 110\n111,0.110000,192.168.1.70,192.168.1.10,TCP,66,Dst port: 143\n112,0.111000,192.168.1.70,192.168.1.20,TCP,66,Dst port: 22\n113,0.112000,192.168.1.70,192.168.1.20,TCP,66,Dst port: 80\n114,0.113000,192.168.1.70,192.168.1.20,TCP,66,Dst port: 443\n115,0.114000,192.168.1.70,192.168.1.20,TCP,66,Dst port: 3389\n116,0.115000,192.168.1.70,192.168.1.20,TCP,66,Dst port: 21\n'
};

// ============ File Handling ============
function handleFile(file) {
  if (!file) return;
  const name = file.name.toLowerCase();
  if (!name.endsWith('.csv')) {
    showFeedback('Please upload a CSV file.', 'error');
    return;
  }
  
  const reader = new FileReader();
  reader.onload = (e) => {
    processCSV(e.target.result, file.name);
  };
  reader.onerror = () => {
    showFeedback('Failed to read the file.', 'error');
  };
  reader.readAsText(file);
}

function processCSV(text, filename) {
  const { headers, rows } = parseCSV(text);
  
  if (headers.length === 0) {
    showFeedback('The CSV file appears to be empty or malformed.', 'error');
    return;
  }
  
  const colMap = {
    source: findColumnIndex(headers, 'source'),
    destination: findColumnIndex(headers, 'destination'),
    protocol: findColumnIndex(headers, 'protocol'),
    length: findColumnIndex(headers, 'length'),
    info: findColumnIndex(headers, 'info')
  };
  
  missingFields = [];
  if (colMap.source === -1) missingFields.push('Source');
  if (colMap.destination === -1) missingFields.push('Destination');
  if (colMap.protocol === -1) missingFields.push('Protocol');
  if (colMap.length === -1) missingFields.push('Length');
  if (colMap.info === -1) missingFields.push('Info');
  
  packets = rows.map(row => buildPacket(row, colMap));
  
  document.getElementById('info-filename').textContent = filename;
  document.getElementById('info-packet-count').textContent = packets.length;
  document.getElementById('info-parse-status').textContent = 'Parsed successfully';
  document.getElementById('info-missing-fields').textContent = missingFields.length > 0 ? missingFields.join(', ') : 'None';
  document.getElementById('file-info').hidden = false;
  
  if (missingFields.includes('Source') || missingFields.includes('Destination')) {
    showFeedback('Warning: Missing required fields (Source/Destination). Some analysis will be limited.', 'warning');
  } else {
    showFeedback(`Successfully loaded ${packets.length} packets from ${filename}.`, 'success');
  }
  
  runAnalysis();
}

function runAnalysis() {
  alerts = runDetection(packets, settings);
  const scoreInfo = computeScore(alerts);
  
  renderDashboard(packets);
  renderAlerts(alerts, scoreInfo);
  
  document.getElementById('dashboard').hidden = false;
  document.getElementById('filters').hidden = false;
  document.getElementById('alerts').hidden = false;
  
  const protocolSelect = document.getElementById('filter-protocol');
  const currentVal = protocolSelect.value;
  protocolSelect.innerHTML = '<option value="">All Protocols</option>';
  const protocols = [...new Set(packets.map(p => p.protocol))].sort();
  for (const proto of protocols) {
    const opt = document.createElement('option');
    opt.value = proto;
    opt.textContent = proto;
    protocolSelect.appendChild(opt);
  }
  protocolSelect.value = currentVal;
  
  applyFilters();
}

// ============ Filters ============
function applyFilters() {
  const fsrc = document.getElementById('filter-source').value.toLowerCase();
  const fdest = document.getElementById('filter-dest').value.toLowerCase();
  const fproto = document.getElementById('filter-protocol').value.toLowerCase();
  const fsev = document.getElementById('filter-severity').value.toLowerCase();
  const fsearch = document.getElementById('filter-search').value.toLowerCase();
  
  const tbody = document.getElementById('alerts-body');
  const rows = tbody.querySelectorAll('tr');
  let count = 0;
  
  rows.forEach(row => {
    const source = row.children[2].textContent.toLowerCase();
    const dest = row.children[3].textContent.toLowerCase();
    const sev = row.children[1].textContent.toLowerCase();
    const rowProto = row.dataset.protocol || '';
    const text = row.textContent.toLowerCase();
    
    let match = true;
    if (fsrc && !source.includes(fsrc)) match = false;
    if (fdest && (dest === '—' || !dest.includes(fdest))) match = false;
    if (fproto && rowProto !== fproto && !text.includes(fproto)) match = false;
    if (fsev && sev !== fsev) match = false;
    if (fsearch && !text.includes(fsearch)) match = false;
    
    row.hidden = !match;
    if (match) count++;
  });
  
  document.getElementById('filter-count').textContent = `${count} of ${rows.length} alerts visible`;
}

// ============ Initialization ============
function showFeedback(message, type) {
  const el = document.getElementById('upload-feedback');
  el.textContent = message;
  el.className = 'feedback ' + type;
  el.hidden = false;
}

function loadSample(name) {
  const csv = SAMPLES[name];
  if (!csv) return;
  processCSV(csv, `Demo Data - ${name}.csv`);
}

document.addEventListener('DOMContentLoaded', () => {
  const fileInput = document.getElementById('csv-file');
  const dropZone = document.getElementById('drop-zone');
  
  fileInput.addEventListener('change', (e) => {
    if (e.target.files.length > 0) handleFile(e.target.files[0]);
  });
  
  ['dragenter', 'dragover'].forEach(evt => {
    dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropZone.classList.add('dragover');
    });
  });
  
  ['dragleave', 'drop'].forEach(evt => {
    dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropZone.classList.remove('dragover');
    });
  });
  
  dropZone.addEventListener('drop', (e) => {
    if (e.dataTransfer.files.length > 0) handleFile(e.dataTransfer.files[0]);
  });
  
  dropZone.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      fileInput.click();
    }
  });
  
  document.getElementById('threshold-volume').addEventListener('change', () => {
    settings.volume = parseInt(document.getElementById('threshold-volume').value, 10) || DEFAULT_SETTINGS.volume;
    if (packets.length > 0) runAnalysis();
  });
  document.getElementById('threshold-destinations').addEventListener('change', () => {
    settings.destinations = parseInt(document.getElementById('threshold-destinations').value, 10) || DEFAULT_SETTINGS.destinations;
    if (packets.length > 0) runAnalysis();
  });
  document.getElementById('threshold-ports').addEventListener('change', () => {
    settings.ports = parseInt(document.getElementById('threshold-ports').value, 10) || DEFAULT_SETTINGS.ports;
    if (packets.length > 0) runAnalysis();
  });
  document.getElementById('threshold-icmp').addEventListener('change', () => {
    settings.icmp = parseInt(document.getElementById('threshold-icmp').value, 10) || DEFAULT_SETTINGS.icmp;
    if (packets.length > 0) runAnalysis();
  });
  document.getElementById('threshold-dns').addEventListener('change', () => {
    settings.dns = parseInt(document.getElementById('threshold-dns').value, 10) || DEFAULT_SETTINGS.dns;
    if (packets.length > 0) runAnalysis();
  });
  document.getElementById('threshold-repeated').addEventListener('change', () => {
    settings.repeated = parseInt(document.getElementById('threshold-repeated').value, 10) || DEFAULT_SETTINGS.repeated;
    if (packets.length > 0) runAnalysis();
  });
  
  document.getElementById('reset-defaults').addEventListener('click', () => {
    settings = { ...DEFAULT_SETTINGS };
    document.getElementById('threshold-volume').value = DEFAULT_SETTINGS.volume;
    document.getElementById('threshold-destinations').value = DEFAULT_SETTINGS.destinations;
    document.getElementById('threshold-ports').value = DEFAULT_SETTINGS.ports;
    document.getElementById('threshold-icmp').value = DEFAULT_SETTINGS.icmp;
    document.getElementById('threshold-dns').value = DEFAULT_SETTINGS.dns;
    document.getElementById('threshold-repeated').value = DEFAULT_SETTINGS.repeated;
    if (packets.length > 0) runAnalysis();
  });
  
  document.getElementById('filter-source').addEventListener('input', applyFilters);
  document.getElementById('filter-dest').addEventListener('input', applyFilters);
  document.getElementById('filter-protocol').addEventListener('change', applyFilters);
  document.getElementById('filter-severity').addEventListener('change', applyFilters);
  document.getElementById('filter-search').addEventListener('input', applyFilters);
  document.getElementById('clear-filters').addEventListener('click', () => {
    document.getElementById('filter-source').value = '';
    document.getElementById('filter-dest').value = '';
    document.getElementById('filter-protocol').value = '';
    document.getElementById('filter-severity').value = '';
    document.getElementById('filter-search').value = '';
    applyFilters();
  });
  
  document.querySelectorAll('.btn-sample').forEach(btn => {
    btn.addEventListener('click', () => loadSample(btn.dataset.sample));
  });
});
