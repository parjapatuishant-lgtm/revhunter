// Client-side Binary, Header, Entropy, Strings & XOR Analysis Engine

export function detectFormatAndHeaders(bytes) {
  const info = {
    format: 'Unknown / Raw Data',
    magic: Array.from(bytes.slice(0, 8))
      .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
      .join(' '),
    details: {},
  };

  if (bytes.length < 4) return info;

  // ELF (0x7F 'E' 'L' 'F')
  if (bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) {
    info.format = 'ELF Executable / Shared Object';
    const is64 = bytes[4] === 2;
    const little = bytes[5] === 1;
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    info.details['Class'] = is64 ? 'ELF64' : bytes[4] === 1 ? 'ELF32' : 'Unknown';
    info.details['Endianness'] = little ? 'Little-Endian (LSB)' : 'Big-Endian (MSB)';

    if (bytes.length >= 24) {
      const eType = view.getUint16(16, little);
      const eMachine = view.getUint16(18, little);
      const types = { 1: 'REL (Relocatable)', 2: 'EXEC (Executable)', 3: 'DYN (Shared / PIE)', 4: 'CORE' };
      const machines = { 0x03: 'x86', 0x28: 'ARM', 0x3e: 'x86-64 (AMD64)', 0xb7: 'AArch64 (ARM64)', 0xf3: 'RISC-V' };
      info.details['Type'] = types[eType] || `0x${eType.toString(16)}`;
      info.details['Architecture'] = machines[eMachine] || `0x${eMachine.toString(16)}`;

      if (is64 && bytes.length >= 32) {
        const entry = view.getBigUint64(24, little);
        info.details['Entry Point'] = `0x${entry.toString(16)}`;
      } else if (!is64 && bytes.length >= 28) {
        const entry = view.getUint32(24, little);
        info.details['Entry Point'] = `0x${entry.toString(16)}`;
      }
    }
    return info;
  }

  // PE / MZ (0x4D 0x5A)
  if (bytes[0] === 0x4d && bytes[1] === 0x5a) {
    info.format = 'PE / DOS Executable (EXE / DLL)';
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (bytes.length >= 64) {
      const lfanew = view.getUint32(60, true);
      if (lfanew + 24 < bytes.length && bytes[lfanew] === 0x50 && bytes[lfanew + 1] === 0x45) {
        const machine = view.getUint16(lfanew + 4, true);
        const sections = view.getUint16(lfanew + 6, true);
        const chars = view.getUint16(lfanew + 22, true);
        const machMap = { 0x014c: 'x86 (32-bit)', 0x8664: 'x64 (AMD64)', 0xaa64: 'ARM64' };
        info.details['Architecture'] = machMap[machine] || `0x${machine.toString(16)}`;
        info.details['Sections'] = String(sections);
        info.details['Kind'] = chars & 0x2000 ? 'DLL (Dynamic Library)' : 'EXE (Executable)';
      }
    }
    return info;
  }

  // Other common signatures
  const sigs = [
    [[0x00, 0x61, 0x73, 0x6d], 'WebAssembly (WASM) Module'],
    [[0x50, 0x4b, 0x03, 0x04], 'ZIP / APK / JAR Archive'],
    [[0x25, 0x50, 0x44, 0x46], 'PDF Document'],
    [[0x89, 0x50, 0x4e, 0x47], 'PNG Image'],
    [[0x1f, 0x8b], 'GZIP Compressed Data'],
    [[0xca, 0xfe, 0xba, 0xbe], 'Mach-O Universal / Java Class'],
    [[0xcf, 0xfa, 0xed, 0xfe], 'Mach-O 64-bit Binary'],
    [[0x53, 0x51, 0x4c, 0x69], 'SQLite 3 Database'],
  ];

  for (const [sig, label] of sigs) {
    if (sig.every((v, idx) => bytes[idx] === v)) {
      info.format = label;
      break;
    }
  }
  return info;
}

export function computeEntropyAndHistogram(bytes) {
  const counts = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) counts[bytes[i]]++;

  let entropy = 0;
  if (bytes.length > 0) {
    for (let i = 0; i < 256; i++) {
      if (counts[i] === 0) continue;
      const p = counts[i] / bytes.length;
      entropy -= p * Math.log2(p);
    }
  }

  let verdict = 'Low (Plaintext / Sparse)';
  let level = 'ok';
  if (entropy > 7.2) {
    verdict = 'Very High (Likely Packed / Encrypted / Compressed)';
    level = 'bad';
  } else if (entropy > 5.8) {
    verdict = 'Moderate-High (Compiled Machine Code)';
    level = 'warn';
  }

  return { entropy, verdict, level, counts };
}

export async function computeHashes(bytes) {
  const buf = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
  const toHex = (ab) =>
    Array.from(new Uint8Array(ab))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');

  const [sha256, sha1, sha512] = await Promise.all([
    crypto.subtle.digest('SHA-256', buf),
    crypto.subtle.digest('SHA-1', buf),
    crypto.subtle.digest('SHA-512', buf),
  ]);

  return {
    sha256: toHex(sha256),
    sha1: toHex(sha1),
    sha512: toHex(sha512),
  };
}

export function extractStrings(bytes, minLen = 4, maxResults = 500) {
  const results = [];
  let cur = [];
  let startOffset = 0;

  const classify = (s) => {
    if (/https?:\/\/[^\s]+/i.test(s)) return 'URL';
    if (/\b(?:\d{1,3}\.){3}\d{1,3}\b/.test(s)) return 'IP';
    if (/^\/[a-zA-Z0-9_.\-/]+/.test(s)) return 'PATH';
    if (/flag\{|ctf\{|AKIA|ghp_|password|secret|token/i.test(s)) return 'SECRET';
    return 'STR';
  };

  for (let i = 0; i <= bytes.length; i++) {
    const b = i < bytes.length ? bytes[i] : 0;
    if (b >= 0x20 && b <= 0x7e) {
      if (cur.length === 0) startOffset = i;
      cur.push(String.fromCharCode(b));
    } else {
      if (cur.length >= minLen) {
        const text = cur.join('');
        results.push({
          offset: `0x${startOffset.toString(16).padStart(6, '0')}`,
          text,
          tag: classify(text),
        });
        if (results.length >= maxResults) break;
      }
      cur = [];
    }
  }
  return results;
}

export function xorBruteForce(bytes) {
  const slice = bytes.slice(0, Math.min(bytes.length, 512));
  const candidates = [];

  for (let key = 0; key < 256; key++) {
    let printable = 0;
    let bonus = 0;
    let out = '';
    for (let i = 0; i < slice.length; i++) {
      const dec = slice[i] ^ key;
      if (dec >= 0x20 && dec <= 0x7e) {
        printable++;
        if (dec >= 97 && dec <= 122) bonus += 0.9; // lowercase
        else if (dec === 95 || dec === 32 || dec === 123 || dec === 125) bonus += 1.2; // _ space { }
        else if (dec >= 48 && dec <= 57) bonus += 0.4; // digits
        out += String.fromCharCode(dec);
      } else {
        out += '.';
      }
    }
    const score = slice.length ? (printable + bonus) / slice.length : 0;
    candidates.push({
      keyHex: `0x${key.toString(16).padStart(2, '0').toUpperCase()}`,
      keyDec: key,
      score,
      preview: out.slice(0, 120),
    });
  }

  candidates.sort((a, b) => b.score - a.score);
  return candidates.slice(0, 10);
}

export function parseHexInput(hexStr) {
  const clean = hexStr.replace(/[^0-9a-fA-F]/g, '');
  const bytes = new Uint8Array(Math.floor(clean.length / 2));
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

export function createSampleElfBytes() {
  // Valid minimal ELF64 header + realistic embedded strings/IOCs + XOR payload
  const buf = new Uint8Array(256);
  const view = new DataView(buf.buffer);
  // Magic
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  view.setUint16(16, 3, true); // DYN
  view.setUint16(18, 0x3e, true); // x86-64
  view.setUint32(20, 1, true);
  view.setBigUint64(24, 0x401080n, true); // Entry

  const sampleText =
    '/lib64/ld-linux-x86-64.so.2\x00' +
    'https://api.example-c2.invalid/beacon\x00' +
    '192.168.10.45\x00' +
    'flag{ishant_revhunter_elf64_sample}\x00' +
    'UPX!_check_entropy_demo_padding_';
  for (let i = 0; i < sampleText.length && 64 + i < buf.length; i++) {
    buf[64 + i] = sampleText.charCodeAt(i);
  }
  return buf;
}

export function createSampleXorHex() {
  // "flag{xor_key_0x42_cracked_by_revhunter}" XORed with 0x42
  const plain = 'flag{xor_key_0x42_cracked_by_revhunter}';
  return Array.from(plain)
    .map((ch) => (ch.charCodeAt(0) ^ 0x42).toString(16).padStart(2, '0'))
    .join(' ');
}
