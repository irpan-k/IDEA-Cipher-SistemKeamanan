// ============================================================
// IMPLEMENTASI ALGORITMA IDEA — TANPA LIBRARY EKSTERNAL
// International Data Encryption Algorithm
// Lai, X. & Massey, J.L. (1991)
// ============================================================

let currentMode = "encrypt";

function setMode(mode) {
    currentMode = mode;
    document
        .getElementById("btn-enc")
        .classList.toggle("active", mode === "encrypt");
    document
        .getElementById("btn-dec")
        .classList.toggle("active", mode === "decrypt");
    document.getElementById("input-label").innerHTML =
        mode === "encrypt"
            ? 'Plaintext <span class="label-hint">(teks bebas)</span>'
            : 'Ciphertext <span class="label-hint">(hex string)</span>';
    document.getElementById("output-label").innerHTML =
        mode === "encrypt"
            ? 'Ciphertext Output <span class="label-hint">(hex)</span>'
            : 'Plaintext Output <span class="label-hint">(teks asli)</span>';
    document.getElementById("main-btn").textContent =
        mode === "encrypt" ? "🔒 Enkripsi Pesan" : "🔓 Dekripsi Pesan";
    document.getElementById("main-btn").className =
        "btn-main" + (mode === "decrypt" ? " decrypt-mode" : "");
    document.getElementById("input-text").placeholder =
        mode === "encrypt"
            ? "Masukkan pesan yang ingin dienkripsi..."
            : "Masukkan hex ciphertext (contoh: 1a2b3c4d...)";
    clearOutput();
}

// ── OPERASI DASAR IDEA ─────────────────────────────────────

// Perkalian modulo (2^16 + 1) = modulo 65537
// Konvensi: 0 dianggap 2^16 = 65536
function mulMod(a, b) {
    a = a & 0xffff;
    b = b & 0xffff;
    if (a === 0) a = 65536;
    if (b === 0) b = 65536;
    let result = (a * b) % 65537;
    if (result === 65536) result = 0;
    return result;
}

// Penjumlahan modulo 2^16 = modulo 65536
function addMod(a, b) {
    return (a + b) & 0xffff;
}

// XOR biasa 16-bit
function xor16(a, b) {
    return (a ^ b) & 0xffff;
}

// Invers multiplikatif modulo 65537 (Extended Euclidean Algorithm)
function mulInv(a) {
    if (a === 0) return 0;
    if (a === 1) return 1;
    let t = 0,
        newt = 1;
    let r = 65537,
        newr = a;
    while (newr !== 0) {
        const q = Math.floor(r / newr);
        [t, newt] = [newt, t - q * newt];
        [r, newr] = [newr, r - q * newr];
    }
    if (t < 0) t += 65537;
    return t;
}

// Invers aditif modulo 65536
function addInv(a) {
    return (65536 - a) & 0xffff;
}

// ── KEY EXPANSION ──────────────────────────────────────────

// Menghasilkan 52 subkunci 16-bit dari kunci 128-bit
function generateSubkeys(keyBytes) {
    const subkeys = [];
    // Kunci 128-bit = 16 byte = array BigInt 128-bit
    // Simpan sebagai array 8 nilai 16-bit
    let keyBits = [];
    for (let i = 0; i < 8; i++) {
        keyBits.push(
            ((keyBytes[i * 2] & 0xff) << 8) | (keyBytes[i * 2 + 1] & 0xff),
        );
    }

    // Generate subkeys: ambil 8 per iterasi, rotasi 25 bit kiri
    while (subkeys.length < 52) {
        for (let i = 0; i < 8 && subkeys.length < 52; i++) {
            subkeys.push(keyBits[i]);
        }
        // Rotasi 25 bit ke kiri (pada 128-bit = 8 kata 16-bit)
        // Kita perlu shift array 16-bit kiri 25 posisi bit
        // 25 bit = 1 word (16) + 9 bit
        const wordShift = 1;
        const bitShift = 9;
        const newKeyBits = new Array(8);
        for (let i = 0; i < 8; i++) {
            const hi = keyBits[(i + wordShift) % 8];
            const lo = keyBits[(i + wordShift + 1) % 8];
            newKeyBits[i] =
                ((hi << bitShift) | (lo >>> (16 - bitShift))) & 0xffff;
        }
        keyBits = newKeyBits;
    }
    return subkeys;
}

// ── SATU PUTARAN IDEA ──────────────────────────────────────

function ideaRound(x1, x2, x3, x4, k) {
    // Tahap 1: Operasi dengan subkunci K1, K2, K3, K4
    const y1 = mulMod(x1, k[0]);
    const y2 = addMod(x2, k[1]);
    const y3 = addMod(x3, k[2]);
    const y4 = mulMod(x4, k[3]);

    // Tahap 2: Struktur Multiplication-Addition (MA)
    const t1 = xor16(y1, y3);
    const t2 = xor16(y2, y4);

    const t3 = mulMod(t1, k[4]);
    const t4 = addMod(t2, t3);
    const t5 = mulMod(t4, k[5]);
    const t6 = addMod(t3, t5);

    // Mengembalikan output langkah 11, 12, 13, 14 
    return [xor16(y1, t5), xor16(y2, t6), xor16(y3, t5), xor16(y4, t6)];
}

// ── ENKRIPSI 1 BLOK 64-bit ─────────────────────────────────

function encryptBlock(block, subkeys) {
    // block = array 4 nilai 16-bit [x1,x2,x3,x4]
    let [x1, x2, x3, x4] = block;

    for (let r = 0; r < 8; r++) {
        const k = subkeys.slice(r * 6, r * 6 + 6);
        [x1, x2, x3, x4] = ideaRound(x1, x2, x3, x4, k);
        // Swap x2 dan x3 setelah putaran (kecuali putaran terakhir)
        if (r < 7) [x2, x3] = [x3, x2];
    }

    // Output transformation: 4 subkunci terakhir (indeks 48-51)
    const ok = subkeys.slice(48, 52);
    const o1 = mulMod(x1, ok[0]);
    const o2 = addMod(x2, ok[1]);
    const o3 = addMod(x3, ok[2]);
    const o4 = mulMod(x4, ok[3]);

    return [o1, o2, o3, o4];
}

// ── GENERATE SUBKUNCI DEKRIPSI ─────────────────────────────

function generateDecryptSubkeys(encSubkeys) {
    const dk = new Array(52);

    // Dekripsi Putaran 1 sampai 8
    for (let r = 0; r < 8; r++) {
        const dbase = r * 6;
        const ebase = (8 - r) * 6; // Mengambil subkunci enkripsi dari bawah ke atas

        // K1, K2, K3, K4
        dk[dbase] = mulInv(encSubkeys[ebase]);

        if (r === 0) {
            // Khusus putaran 1 dekripsi (dari Output Transformation Enkripsi), K2 dan K3 tidak disilang
            dk[dbase + 1] = addInv(encSubkeys[ebase + 1]);
            dk[dbase + 2] = addInv(encSubkeys[ebase + 2]);
        } else {
            // Untuk putaran lainnya, posisi K2 dan K3 disilang (swapped)
            dk[dbase + 1] = addInv(encSubkeys[ebase + 2]);
            dk[dbase + 2] = addInv(encSubkeys[ebase + 1]);
        }
        dk[dbase + 3] = mulInv(encSubkeys[ebase + 3]);

        // K5 dan K6 (Struktur MA) diambil dari putaran enkripsi sebelumnya
        dk[dbase + 4] = encSubkeys[ebase - 6 + 4];
        dk[dbase + 5] = encSubkeys[ebase - 6 + 5];
    }

    // Transformasi Output Dekripsi (Menggunakan invers putaran 1 Enkripsi)
    dk[48] = mulInv(encSubkeys[0]);
    dk[49] = addInv(encSubkeys[1]);
    dk[50] = addInv(encSubkeys[2]);
    dk[51] = mulInv(encSubkeys[3]);

    return dk;
}

// ── ENKRIPSI STRING → HEX ─────────────────────────────────

function stringToBytes(str) {
    const bytes = [];
    for (const ch of str) {
        const code = ch.charCodeAt(0);
        if (code < 128) {
            bytes.push(code);
        } else {
            // UTF-8 encoding sederhana
            bytes.push((code >> 6) | 0xc0, (code & 0x3f) | 0x80);
        }
    }
    return bytes;
}

function bytesToString(bytes) {
    let str = "";
    let i = 0;
    while (i < bytes.length) {
        if (bytes[i] < 0x80) {
            str += String.fromCharCode(bytes[i]);
            i++;
        } else if ((bytes[i] & 0xe0) === 0xc0 && i + 1 < bytes.length) {
            str += String.fromCharCode(
                ((bytes[i] & 0x1f) << 6) | (bytes[i + 1] & 0x3f),
            );
            i += 2;
        } else {
            str += String.fromCharCode(bytes[i]);
            i++;
        }
    }
    return str.replace(/\0+$/, "");
}

function ideaEncrypt(text, keyStr) {
    const keyBytes = stringToBytes(keyStr);
    while (keyBytes.length < 16) keyBytes.push(0);
    const subkeys = generateSubkeys(keyBytes);

    let plainBytes = stringToBytes(text);
    // Padding ke kelipatan 8 byte (64-bit block)
    while (plainBytes.length % 8 !== 0) plainBytes.push(0);

    const cipherBytes = [];
    for (let i = 0; i < plainBytes.length; i += 8) {
        const block = [
            (plainBytes[i] << 8) | plainBytes[i + 1],
            (plainBytes[i + 2] << 8) | plainBytes[i + 3],
            (plainBytes[i + 4] << 8) | plainBytes[i + 5],
            (plainBytes[i + 6] << 8) | plainBytes[i + 7],
        ];
        const enc = encryptBlock(block, subkeys);
        for (const word of enc) {
            cipherBytes.push((word >> 8) & 0xff, word & 0xff);
        }
    }

    return { cipherBytes, subkeys, plainBytes };
}

function ideaDecrypt(hexStr, keyStr) {
    const keyBytes = stringToBytes(keyStr);
    while (keyBytes.length < 16) keyBytes.push(0);
    const encSubkeys = generateSubkeys(keyBytes);
    const decSubkeys = generateDecryptSubkeys(encSubkeys);

    // Hex → bytes
    const cipherBytes = [];
    const clean = hexStr.replace(/\s/g, "");
    for (let i = 0; i < clean.length; i += 2) {
        cipherBytes.push(parseInt(clean.substring(i, i + 2), 16));
    }

    const plainBytes = [];
    for (let i = 0; i < cipherBytes.length; i += 8) {
        const block = [
            (cipherBytes[i] << 8) | cipherBytes[i + 1],
            (cipherBytes[i + 2] << 8) | cipherBytes[i + 3],
            (cipherBytes[i + 4] << 8) | cipherBytes[i + 5],
            (cipherBytes[i + 6] << 8) | cipherBytes[i + 7],
        ];
        const dec = encryptBlock(block, decSubkeys);
        for (const word of dec) {
            plainBytes.push((word >> 8) & 0xff, word & 0xff);
        }
    }

    return bytesToString(plainBytes);
}

function bytesToHex(bytes) {
    return bytes
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("")
        .toUpperCase();
}

// ── UI FUNCTIONS ───────────────────────────────────────────

function updateKeyLen() {
    const k = document.getElementById("key-input").value;
    const el = document.getElementById("key-len");
    el.textContent = `${k.length}/16`;
    el.className =
        "key-length " + (k.length === 16 ? "ok" : k.length > 0 ? "bad" : "");
}

function generateKey() {
    const chars =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$";
    let key = "";
    for (let i = 0; i < 16; i++)
        key += chars[Math.floor(Math.random() * chars.length)];
    document.getElementById("key-input").value = key;
    updateKeyLen();
}

function showError(msg) {
    const el = document.getElementById("error-msg");
    el.textContent = msg;
    el.style.display = "block";
}

function hideError() {
    document.getElementById("error-msg").style.display = "none";
}

function clearOutput() {
    const ob = document.getElementById("output-box");
    ob.innerHTML = 'Hasil akan muncul di sini...<button class="copy-btn" onclick="copyOutput()" style="display: none" id="copy-btn">Copy</button>';
    ob.className = "output-box empty";
    document.getElementById("steps-panel").classList.remove("visible");
    document.getElementById("subkeys-panel").classList.remove("visible");
    hideError();
}

function clearAll() {
    document.getElementById("input-text").value = "";
    document.getElementById("key-input").value = "";
    updateKeyLen();
    clearOutput();
}

function copyOutput() {
    const text = document.getElementById("output-box").dataset.value || "";
    navigator.clipboard.writeText(text).then(() => {
        const btn = document.getElementById("copy-btn");
        btn.textContent = "Copied!";
        setTimeout(() => (btn.textContent = "Copy"), 1500);
    });
}

function processIDEA() {
    hideError();
    const input = document.getElementById("input-text").value.trim();
    const key = document.getElementById("key-input").value;

    if (!input) {
        showError("Teks input tidak boleh kosong.");
        return;
    }
    if (key.length !== 16) {
        showError("Kunci harus tepat 16 karakter (128-bit). Saat ini: " + key.length + " karakter.");
        return;
    }

    try {
        const start = performance.now();

        if (currentMode === "encrypt") {
            const { cipherBytes, subkeys, plainBytes } = ideaEncrypt(input, key);
            const hex = bytesToHex(cipherBytes);
            const elapsed = (performance.now() - start).toFixed(2);

            const ob = document.getElementById("output-box");
            ob.dataset.value = hex;
            ob.className = "output-box";
            ob.innerHTML = hex + '<button class="copy-btn" onclick="copyOutput()" id="copy-btn" style="display: block;">Copy</button>';

            showSteps("encrypt", input, key, hex, cipherBytes, plainBytes, subkeys, elapsed);
            showSubkeys(subkeys);

        } else {
            if (!/^[0-9a-fA-F\s]+$/.test(input) || input.replace(/\s/g, "").length % 16 !== 0) {
                showError("Input dekripsi harus berupa hex string yang valid (kelipatan 16 karakter hex = 8 byte per blok).");
                return;
            }

            const result = ideaDecrypt(input, key);
            const elapsed = (performance.now() - start).toFixed(2);

            const ob = document.getElementById("output-box");
            ob.dataset.value = result;
            ob.className = "output-box";
            ob.style.color = "var(--accent3)";
            ob.innerHTML = result + '<button class="copy-btn" onclick="copyOutput()" id="copy-btn" style="display: block;">Copy</button>';

            const keyBytes = stringToBytes(key);
            while (keyBytes.length < 16) keyBytes.push(0);
            const subkeys = generateSubkeys(keyBytes);
            showSteps("decrypt", input, key, result, [], [], subkeys, elapsed);
            showSubkeys(subkeys);
        }
    } catch (e) {
        showError("Terjadi kesalahan: " + e.message);
    }
}

function showSteps(
    mode,
    input,
    key,
    output,
    cipherBytes,
    plainBytes,
    subkeys,
    elapsed,
) {
    const panel = document.getElementById("steps-panel");
    const body = document.getElementById("steps-body");
    const statsRow = document.getElementById("stats-row");
    panel.classList.add("visible");

    const keyBytes = stringToBytes(key);
    while (keyBytes.length < 16) keyBytes.push(0);
    const keyHex = bytesToHex(keyBytes);

    const blocks =
        mode === "encrypt"
            ? Math.ceil(plainBytes.length / 8)
            : Math.ceil(input.replace(/\s/g, "").length / 16);

    const steps =
        mode === "encrypt"
            ? [
                {
                    label: "Input Plaintext",
                    val: `"${input}" (${stringToBytes(input).length} byte)`,
                },
                { label: "Kunci (128-bit / hex)", val: keyHex },
                {
                    label: "Key Expansion",
                    val: `52 subkunci 16-bit digenerate dari kunci 128-bit (rotasi siklik 25-bit)`,
                },
                {
                    label: "Pembagian Blok",
                    val: `${blocks} blok × 64-bit (8 byte), padding null jika diperlukan`,
                },
                {
                    label: "8 Putaran Enkripsi",
                    val: `Setiap blok: XOR ⊕ · Penjumlahan mod 2¹⁶ · Perkalian mod 65537 · MA Structure`,
                },
                {
                    label: "Output Transformation",
                    val: `4 subkunci terakhir (K49–K52) diterapkan pada hasil putaran ke-8`,
                },
                { label: "Ciphertext (hex)", val: output },
            ]
            : [
                { label: "Input Ciphertext (hex)", val: input },
                { label: "Kunci (128-bit / hex)", val: keyHex },
                {
                    label: "Subkunci Dekripsi",
                    val: `52 subkunci diinvers dan dibalik urutan (invers multiplikatif mod 65537 + invers aditif mod 65536)`,
                },
                {
                    label: "Pembagian Blok",
                    val: `${blocks} blok × 64-bit (8 byte)`,
                },
                {
                    label: "8 Putaran Dekripsi",
                    val: `Proses sama dengan enkripsi menggunakan subkunci yang telah diinvers`,
                },
                {
                    label: "Output Transformation",
                    val: `Transformasi output dengan 4 subkunci invers terakhir`,
                },
                { label: "Plaintext Hasil", val: `"${output}"` },
            ];

    body.innerHTML = steps
        .map(
            (s, i) => `
    <div class="step-row">
      <div class="step-num">${String(i + 1).padStart(2, "0")}</div>
      <div class="step-content">
        <div class="step-label">${s.label}</div>
        <div class="step-val">${s.val}</div>
      </div>
    </div>
  `,
        )
        .join("");

    statsRow.innerHTML = `
    <div class="stat"><div class="stat-val">${blocks}</div><div class="stat-label">Blok 64-bit</div></div>
    <div class="stat"><div class="stat-val">52</div><div class="stat-label">Subkunci</div></div>
    <div class="stat"><div class="stat-val">8</div><div class="stat-label">Putaran</div></div>
    <div class="stat"><div class="stat-val">${elapsed}ms</div><div class="stat-label">Waktu Proses</div></div>
  `;
}

function showSubkeys(subkeys) {
    const panel = document.getElementById("subkeys-panel");
    const grid = document.getElementById("subkeys-grid");
    panel.classList.add("visible");

    grid.innerHTML = subkeys
        .map((sk, i) => {
            const round = Math.floor(i / 6) + 1;
            const pos = (i % 6) + 1;
            const label = i < 48 ? `R${round}K${pos}` : `OT${i - 47}`;
            return `<div class="subkey-cell" title="Subkunci K${i + 1}"><span class="sk-idx">${label}</span>${sk.toString(16).toUpperCase().padStart(4, "0")}</div>`;
        })
        .join("");
}

// Init
updateKeyLen();