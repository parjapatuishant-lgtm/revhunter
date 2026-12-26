import './style.css';
import {
  computeEntropyAndHistogram,
  computeHashes,
  createSampleElfBytes,
  createSampleXorHex,
  detectFormatAndHeaders,
  extractStrings,
  parseHexInput,
  xorBruteForce,
} from './analyzer.js';

// --- Theme Toggle ---
const themeToggle = document.getElementById('theme-toggle');
const themeIcon = document.getElementById('theme-icon');
const themeLabel = document.getElementById('theme-label');

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  localStorage.setItem('revhunter_theme', theme);
  if (themeIcon && themeLabel) {
    themeIcon.textContent = theme === 'light' ? '🌙' : '☀️';
    themeLabel.textContent = theme === 'light' ? 'Black' : 'White';
  }
}
applyTheme(localStorage.getItem('revhunter_theme') || 'dark');
themeToggle?.addEventListener('click', () => {
  const cur = document.documentElement.getAttribute('data-theme') || 'dark';
  applyTheme(cur === 'dark' ? 'light' : 'dark');
});

// --- Tabs ---
document.querySelectorAll('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
    document.querySelectorAll('.panel').forEach((p) => p.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById(`panel-${btn.dataset.tab}`)?.classList.add('active');
  });
});

function esc(s) {
  return String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
}

// --- Active Binary State ---
let currentBytes = null;
let currentStrings = [];
let hexOffset = 0;
const HEX_PAGE_SIZE = 256;

async function analyzeBuffer(name, bytes) {
  currentBytes = bytes;
  hexOffset = 0;

  const fmt = detectFormatAndHeaders(bytes);
  const ent = computeEntropyAndHistogram(bytes);
  const hashes = await computeHashes(bytes);

  // Update file strip
  document.getElementById('file-strip').classList.remove('hidden');
  document.getElementById('file-name').textContent = name;
  document.getElementById('file-size').textContent = `${bytes.length.toLocaleString()} bytes`;
  document.getElementById('file-format').textContent = fmt.format;
  document.getElementById('file-entropy').textContent = `Entropy: ${ent.entropy.toFixed(2)} / 8.00`;

  // Headers card
  const detailRows = Object.entries(fmt.details)
    .map(([k, v]) => `<div class="kv-row"><span class="kv-key">${esc(k)}</span><span>${esc(v)}</span></div>`)
    .join('');
  document.getElementById('header-info').innerHTML = `
    <div class="kv-row"><span class="kv-key">Format</span><span>${esc(fmt.format)}</span></div>
    <div class="kv-row"><span class="kv-key">Magic Bytes</span><span>${esc(fmt.magic)}</span></div>
    ${detailRows}
  `;

  // Hashes card
  document.getElementById('hash-info').innerHTML = `
    <div class="kv-row"><span class="kv-key">SHA-256</span><span>${hashes.sha256}</span></div>
    <div class="kv-row"><span class="kv-key">SHA-1</span><span>${hashes.sha1}</span></div>
    <div class="kv-row"><span class="kv-key">SHA-512</span><span>${hashes.sha512.slice(0, 64)}...</span></div>
  `;

  // Entropy summary & canvas chart
  document.getElementById('entropy-summary').innerHTML =
    `Shannon Entropy: <strong>${ent.entropy.toFixed(3)}</strong> &mdash; <span class="badge-${ent.level}">${esc(ent.verdict)}</span>`;
  drawHistogram(ent.counts);

  // Render Hex & Strings
  renderHexDump();
  refreshStrings();
}

function drawHistogram(counts) {
  const canvas = document.getElementById('entropy-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const w = canvas.width;
  const h = canvas.height;
  ctx.clearRect(0, 0, w, h);

  let max = 1;
  for (let i = 0; i < 256; i++) {
    if (counts[i] > max) max = counts[i];
  }

  const barW = w / 256;
  for (let i = 0; i < 256; i++) {
    const bh = (counts[i] / max) * (h - 14);
    ctx.fillStyle = i >= 0x20 && i <= 0x7e ? '#22d3ee' : '#f97316';
    ctx.fillRect(i * barW, h - bh, Math.max(1, barW - 0.5), bh);
  }
}

// --- Hex & ASCII Dump ---
function renderHexDump() {
  const pre = document.getElementById('hex-dump');
  const pageInfo = document.getElementById('hex-page-info');
  if (!currentBytes) return;

  const query = document.getElementById('hex-search').value.trim().toLowerCase();
  const end = Math.min(currentBytes.length, hexOffset + HEX_PAGE_SIZE);
  pageInfo.textContent = `Offset 0x${hexOffset.toString(16).padStart(6, '0')} - 0x${end.toString(16).padStart(6, '0')}`;

  const lines = [];
  for (let off = hexOffset; off < end; off += 16) {
    const slice = currentBytes.slice(off, Math.min(end, off + 16));
    const hexParts = [];
    let ascii = '';
    for (let i = 0; i < 16; i++) {
      if (i < slice.length) {
        const b = slice[i];
        hexParts.push(b.toString(16).padStart(2, '0'));
        ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.';
      } else {
        hexParts.push('  ');
        ascii += ' ';
      }
    }
    const lineStr = `${off.toString(16).padStart(8, '0')}  ${hexParts.slice(0, 8).join(' ')}  ${hexParts.slice(8).join(' ')}  |${ascii}|`;
    if (query && lineStr.toLowerCase().includes(query)) {
      lines.push(`<span class="hex-hl">${esc(lineStr)}</span>`);
    } else {
      lines.push(esc(lineStr));
    }
  }
  pre.innerHTML = lines.join('\n');
}

document.getElementById('hex-prev').addEventListener('click', () => {
  if (!currentBytes) return;
  hexOffset = Math.max(0, hexOffset - HEX_PAGE_SIZE);
  renderHexDump();
});

document.getElementById('hex-next').addEventListener('click', () => {
  if (!currentBytes) return;
  if (hexOffset + HEX_PAGE_SIZE < currentBytes.length) {
    hexOffset += HEX_PAGE_SIZE;
    renderHexDump();
  }
});

document.getElementById('hex-search').addEventListener('input', renderHexDump);

// --- Strings & IOCs ---
function refreshStrings() {
  if (!currentBytes) return;
  const minLen = parseInt(document.getElementById('str-min-len').value, 10) || 4;
  currentStrings = extractStrings(currentBytes, minLen);
  renderStringsList();
}

function renderStringsList() {
  const box = document.getElementById('strings-list');
  const tagFilter = document.getElementById('str-tag-filter').value;
  const q = document.getElementById('str-search').value.trim().toLowerCase();

  const filtered = currentStrings.filter((s) => {
    if (tagFilter !== 'ALL' && s.tag !== tagFilter) return false;
    if (q && !s.text.toLowerCase().includes(q)) return false;
    return true;
  });

  if (!filtered.length) {
    box.innerHTML = '<p class="muted">No matching strings found.</p>';
    return;
  }

  box.innerHTML = filtered
    .slice(0, 200)
    .map(
      (s) => `
    <div class="str-row">
      <span class="mono-muted">${s.offset}</span>
      <span class="str-tag ${s.tag}">${s.tag}</span>
      <span>${esc(s.text)}</span>
    </div>`
    )
    .join('');
}

document.getElementById('str-min-len').addEventListener('change', refreshStrings);
document.getElementById('str-tag-filter').addEventListener('change', renderStringsList);
document.getElementById('str-search').addEventListener('input', renderStringsList);

document.getElementById('copy-strings-btn').addEventListener('click', async () => {
  if (!currentStrings.length) return;
  const text = currentStrings.map((s) => `${s.offset} [${s.tag}] ${s.text}`).join('\n');
  try {
    await navigator.clipboard.writeText(text);
    const btn = document.getElementById('copy-strings-btn');
    btn.textContent = 'Copied!';
    setTimeout(() => (btn.textContent = 'Copy All'), 1500);
  } catch {
    // ignore
  }
});

// --- File Drop & Sample Loader ---
const dropZone = document.getElementById('drop-zone');
const fileInput = document.getElementById('file-input');

document.getElementById('choose-file-btn').addEventListener('click', () => fileInput.click());
fileInput.addEventListener('change', async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  const buf = new Uint8Array(await file.arrayBuffer());
  analyzeBuffer(file.name, buf);
});

dropZone.addEventListener('dragover', (e) => {
  e.preventDefault();
  dropZone.classList.add('dragover');
});
dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
dropZone.addEventListener('drop', async (e) => {
  e.preventDefault();
  dropZone.classList.remove('dragover');
  const file = e.dataTransfer.files?.[0];
  if (!file) return;
  const buf = new Uint8Array(await file.arrayBuffer());
  analyzeBuffer(file.name, buf);
});

document.getElementById('load-sample-elf').addEventListener('click', () => {
  analyzeBuffer('sample_beacon_x64.elf', createSampleElfBytes());
});

// --- XOR Brute-Forcer ---
document.getElementById('xor-sample-btn').addEventListener('click', () => {
  document.getElementById('xor-hex-input').value = createSampleXorHex();
});

document.getElementById('xor-run-btn').addEventListener('click', () => {
  const hex = document.getElementById('xor-hex-input').value.trim();
  const out = document.getElementById('xor-results');
  const bytes = parseHexInput(hex);
  if (!bytes.length) {
    out.innerHTML = '<p class="muted">Enter valid hex bytes first.</p>';
    return;
  }
  const top = xorBruteForce(bytes);
  out.innerHTML = top
    .map(
      (c, idx) => `
    <div class="xor-row">
      <span class="${idx === 0 ? 'badge-ok' : 'mono-muted'}">[Key ${c.keyHex}]</span>
      <span>${esc(c.preview)}</span>
    </div>`
    )
    .join('');
});

// --- Multi-Format Byte & Endian Converter ---
function renderConversions(bytes) {
  const box = document.getElementById('conv-results');
  const hex = Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join(' ');
  const text = Array.from(bytes).map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.')).join('');
  const b64 = btoa(Array.from(bytes).map((b) => String.fromCharCode(b)).join(''));
  const rot13 = text.replace(/[a-zA-Z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
  const revHex = Array.from(bytes).reverse().map((b) => b.toString(16).padStart(2, '0')).join(' ');

  box.innerHTML = `
    <div class="kv-row"><span class="kv-key">ASCII</span><span>${esc(text)}</span></div>
    <div class="kv-row"><span class="kv-key">Hex</span><span>${esc(hex)}</span></div>
    <div class="kv-row"><span class="kv-key">Reversed (Endian)</span><span>${esc(revHex)}</span></div>
    <div class="kv-row"><span class="kv-key">Base64</span><span>${esc(b64)}</span></div>
    <div class="kv-row"><span class="kv-key">ROT13</span><span>${esc(rot13)}</span></div>
  `;
}

document.getElementById('conv-text-btn').addEventListener('click', () => {
  const val = document.getElementById('conv-input').value;
  renderConversions(new TextEncoder().encode(val));
});

document.getElementById('conv-hex-btn').addEventListener('click', () => {
  const val = document.getElementById('conv-input').value;
  renderConversions(parseHexInput(val));
});

document.getElementById('conv-b64-btn').addEventListener('click', () => {
  try {
    const bin = atob(document.getElementById('conv-input').value.trim());
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    renderConversions(bytes);
  } catch {
    document.getElementById('conv-results').innerHTML = '<p class="badge-bad">Invalid Base64 string.</p>';
  }
});

// Auto-load sample ELF on initial boot so the workbench is immediately rich & interactive
analyzeBuffer('sample_beacon_x64.elf', createSampleElfBytes());
