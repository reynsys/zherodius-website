// Checks for the Zherodius install page: the install file's signature, the setup line the board sends, MD5.
// Install file = image written from address 0, then 160 bytes made by ZherodiuS firmware/scripts/make-install.sh:
// "ZHINS1\0\0", board (32), version (16), image length (4, little end), signature length (1), signature (DER).

// the Zherodius update key (ZherodiuS firmware/main/update_pub.pem): the same key signs updates and install files
const PUB = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfOEuzSG+cSiA7q2pJQAK76BPBoMgBO3wr/4lnQLlngap+B3eK3RThjnodc3MBob1N672zyBG89NmNYZ4LIBQBw==";

const text = (b) => new TextDecoder().decode(b).replace(/\0+$/, "");

// DER signature (SEQUENCE of two INTEGERs) to the 64 bytes r|s that WebCrypto wants
function derToRaw(der) {
  if (der[0] !== 0x30) return null;
  let i = 2, out = new Uint8Array(64);
  for (let k = 0; k < 2; k++) {
    if (der[i] !== 0x02) return null;
    let n = der[i + 1], v = der.subarray(i + 2, i + 2 + n);
    while (v.length > 32 && v[0] === 0) v = v.subarray(1);
    if (v.length > 32) return null;
    out.set(v, k * 32 + 32 - v.length);
    i += 2 + n;
  }
  return out;
}

// returns { image, version } when the file is signed by us and made for this board, otherwise null
export async function checkInstallFile(file, board) {
  if (file.length < 1024 + 160) return null;
  const t = file.subarray(file.length - 160), head = t.subarray(0, 60);
  if (text(head.subarray(0, 8)) !== "ZHINS1") return null;
  if (text(head.subarray(8, 40)) !== board) return null;
  const version = text(head.subarray(40, 56));
  const len = new DataView(head.buffer, head.byteOffset + 56, 4).getUint32(0, true);
  if (len !== file.length - 160) return null;
  const sl = t[60];
  if (sl < 8 || sl > 72) return null;
  const raw = derToRaw(t.subarray(61, 61 + sl));
  if (!raw) return null;
  const key = await crypto.subtle.importKey("spki", Uint8Array.from(atob(PUB), (c) => c.charCodeAt(0)),
    { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const signed = new Uint8Array(len + 60);
  signed.set(file.subarray(0, len)); signed.set(head, len);
  const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, raw, signed);
  return ok ? { image: file.slice(0, len), version } : null;
}

// the line the board sends every 3 seconds while its setup Wi-Fi is open (ZherodiuS firmware/main/wifi.c)
export function findSetup(s) {
  const m = /ZH-SETUP (Zherodius-[0-9A-F]{6}) ([2-9A-HJKMNP-Z]{4}-[2-9A-HJKMNP-Z]{4})\r?\n/.exec(s);
  return m ? { ssid: m[1], pass: m[2] } : null;
}

// MD5 as lowercase hex (esptool-js compares it with what the board reads back after writing)
export function md5(data) {
  const K = new Uint32Array(64), S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
  for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32);
  const n = data.length, total = ((n + 8) >>> 6) + 1 << 6, m = new Uint8Array(total);
  m.set(data); m[n] = 0x80;
  const dv = new DataView(m.buffer);
  dv.setUint32(total - 8, (n * 8) >>> 0, true); dv.setUint32(total - 4, Math.floor(n / 2 ** 29), true);
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  for (let o = 0; o < total; o += 64) {
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * i) % 16; }
      F = (F + A + K[i] + dv.getUint32(o + g * 4, true)) | 0;
      A = D; D = C; C = B;
      const s = S[(i >> 4) * 4 + (i & 3)];
      B = (B + ((F << s) | (F >>> (32 - s)))) | 0;
    }
    a0 = (a0 + A) | 0; b0 = (b0 + B) | 0; c0 = (c0 + C) | 0; d0 = (d0 + D) | 0;
  }
  const out = new DataView(new ArrayBuffer(16));
  [a0, b0, c0, d0].forEach((v, i) => out.setUint32(i * 4, v, true));
  return [...new Uint8Array(out.buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
