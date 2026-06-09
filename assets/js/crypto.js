// =====================================================================
// crypto.js — mesin kriptografi: util acak, RSA (BigInt), dan Mode Password
// =====================================================================

/* ###################################################################
   PETA KODE (urutan pembacaan untuk presentasi):
     0) Util acak & cek dukungan browser
     1) INTI RSA      : matematika RSA pakai BigInt (keygen, enkripsi,
                        dekripsi, padding) + alur hybrid file .rsa
     2) MODE PASSWORD : AES-256-GCM + PBKDF2 untuk file .cvault
     3) UI            : navigasi, file, password, progres, hasil

   Ringkasan inti:
     RSA  -> aman karena memfaktorkan n = p×q sangat sulit
             enkripsi: c = m^e mod n   dekripsi: m = c^d mod n
     PWD  -> password diubah jadi kunci AES via PBKDF2 (200rb iterasi)
   Semua berjalan di browser; tidak ada data yang dikirim ke server.
################################################################### */

/* ===================================================================
   0) Util acak & cek dukungan
=================================================================== */
if(!window.crypto || !window.crypto.subtle){
  alert('Browser tidak mendukung Web Crypto API. Pakai Chrome/Edge/Firefox terbaru lewat http(s), bukan file://.');
}
// Sumber angka acak yang aman secara kriptografis (bukan Math.random!).
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
// Bandingkan dua array byte (dipakai mencocokkan "tanda tangan" file).
function eqBytes(a,b){ if(a.length!==b.length) return false; for(let i=0;i<a.length;i++) if(a[i]!==b[i]) return false; return true; }

/* ===================================================================
   1) INTI RSA — ditulis sendiri pakai BigInt agar bisa dijelaskan
   -------------------------------------------------------------------
   Angka di RSA itu RATUSAN digit, melebihi batas Number biasa di JS.
   Maka dipakai tipe "BigInt": ditandai akhiran 'n' (mis. 65537n).
=================================================================== */

// Membuat BigInt acak sepanjang `bits` bit.
// - a[0] |= 0x80  -> set bit paling kiri = 1, jadi angkanya benar-benar
//                    sepanjang `bits` (tidak diawali nol).
// - a[bytes-1]|=1 -> set bit paling kanan = 1, jadi angkanya GANJIL
//                    (semua prima > 2 itu ganjil, biar pencarian cepat).
function randomBits(bits){
  const bytes = bits >> 3; const a = rand(bytes);   // bits/8 = jumlah byte
  a[0] |= 0x80; a[bytes-1] |= 1;
  let x = 0n; for(const b of a) x = (x<<8n)|BigInt(b); return x;  // byte -> BigInt
}

// Pangkat modular: menghitung (base^exp) mod m.
// Tidak mungkin menghitung base^exp dulu (angkanya bisa triliunan digit),
// jadi dipakai metode "square-and-multiply": proses exp bit demi bit,
// tiap langkah dikuadratkan & di-mod, jadi angka tetap kecil. Inilah
// operasi inti enkripsi/dekripsi RSA: c = m^e mod n  dan  m = c^d mod n.
function modPow(base, exp, m){
  let r = 1n; base %= m;
  while(exp > 0n){
    if(exp & 1n) r = (r*base)%m;     // kalau bit sekarang = 1, kalikan
    exp >>= 1n;                      // geser ke bit berikutnya
    base = (base*base)%m;            // kuadratkan basis untuk bit berikut
  }
  return r;
}

// Uji keprimaan Miller-Rabin (probabilistik).
// Mengecek satu per satu mustahil untuk angka ratusan digit, jadi tes ini
// mencoba `k` saksi acak. Kalau lolos semua, peluang n bukan prima sangat
// kecil (< 1 dibanding 4^k). k=20 sudah lebih dari cukup aman.
function isProbablePrime(n, k=20){
  if(n < 2n) return false;
  // Saring cepat: buang kelipatan prima-prima kecil sebelum tes berat.
  for(const p of [2n,3n,5n,7n,11n,13n,17n,19n,23n,29n,31n,37n]){ if(n % p === 0n) return n === p; }
  // Tulis n-1 = d * 2^r dengan d ganjil.
  let d = n-1n, r = 0n; while((d & 1n) === 0n){ d >>= 1n; r++; }
  for(let i=0;i<k;i++){
    const a = 2n + (randomBits(64) % (n-4n));   // saksi acak
    let x = modPow(a, d, n);
    if(x === 1n || x === n-1n) continue;        // lolos untuk saksi ini
    let ok = false;
    for(let j=0n;j<r-1n;j++){ x = (x*x)%n; if(x === n-1n){ ok=true; break; } }
    if(!ok) return false;                       // pasti BUKAN prima
  }
  return true;                                  // kemungkinan besar prima
}

// Terus membuat angka acak sampai ketemu yang prima.
function generatePrime(bits){ while(true){ const c = randomBits(bits); if(isProbablePrime(c)) return c; } }

// Algoritma Euclid yang diperluas: cari gcd(a,b) sekaligus koefisien x,y
// sehingga a*x + b*y = gcd. Dipakai untuk mencari invers modular.
function egcd(a,b){ if(b===0n) return [a,1n,0n]; const [g,x,y]=egcd(b,a%b); return [g,y,x-(a/b)*y]; }

// Invers modular: cari d sehingga (a*d) mod m = 1. Inilah cara menghitung
// kunci privat d dari e dan φ(n).  (((x%m)+m)%m = pastikan hasilnya positif)
function modInverse(a,m){ let [g,x]=egcd(((a%m)+m)%m,m); if(g!==1n) throw new Error('tidak ada invers'); return ((x%m)+m)%m; }

// === MEMBUAT PASANGAN KUNCI RSA (5 langkah klasik) ===
function generateKeyPair(bits){
  const e = 65537n;                    // (3) eksponen publik standar
  let p,q,n,phi,d;
  while(true){
    p = generatePrime(bits/2);         // (1) dua bilangan prima besar acak
    q = generatePrime(bits/2);
    if(p === q) continue;              // p & q harus berbeda
    n = p*q;                           // (2a) modulus n = p × q
    phi = (p-1n)*(q-1n);               // (2b) φ(n) = (p-1)(q-1)
    if(phi % e === 0n) continue;       //  e harus coprime dengan φ(n)
    d = modInverse(e, phi);            // (4) d = e⁻¹ mod φ(n)
    break;
  }
  // (5) Kunci publik = (e, n)  ·  Kunci privat = (d, n)
  // p, q, phi dikembalikan hanya untuk ditampilkan saat presentasi.
  return { p,q,n,e,d,phi,bits };
}

// ---- Konversi antar bentuk (RSA bekerja dengan angka, file berupa byte) ----
function bytesToBig(b){ let x=0n; for(const v of b) x=(x<<8n)|BigInt(v); return x; }                 // byte[]  -> BigInt
function bigToBytes(x,len){ const out=new Uint8Array(len); for(let i=len-1;i>=0;i--){ out[i]=Number(x & 0xffn); x>>=8n; } return out; }  // BigInt -> byte[] (panjang tetap)
function bigToHex(x){ let h=x.toString(16); if(h.length%2) h='0'+h; return h; }                      // BigInt -> teks heksadesimal

// Menyimpan kunci sebagai teks bergaya PEM. Isinya = JSON {n, e/d, bits}
// di-encode base64, lalu dipotong 64 karakter per baris (mirip kunci asli).
function makePEM(label, obj){ const b64=btoa(JSON.stringify(obj)); return `-----BEGIN CRYPTOVAULT ${label}-----\n${b64.match(/.{1,64}/g).join('\n')}\n-----END CRYPTOVAULT ${label}-----`; }
// Kebalikannya: ambil bagian base64 di antara BEGIN/END, decode, jadi objek lagi.
function parsePEM(text){ const m=text.match(/-----BEGIN[^-]+-----([\s\S]*?)-----END/); if(!m) throw new Error('Format kunci tidak dikenali.'); return JSON.parse(atob(m[1].replace(/\s+/g,''))); }

/* ---- Padding PKCS#1 v1.5 ----
   RSA "telanjang" itu rawan: input sama selalu menghasilkan output sama.
   Maka kunci AES dibungkus dulu jadi blok sepanjang k byte (= ukuran n):
      EM = 0x00 | 0x02 | PS (byte acak, tanpa nol) | 0x00 | kunci AES
   Byte acak (PS) bikin hasil enkripsi beda-beda walau kuncinya sama,
   dan 0x00 pemisah menandai di mana kunci AES dimulai. */
function padPKCS1(msg, k){
  const ps = k - 3 - msg.length; if(ps < 8) throw new Error('kunci terlalu kecil');  // minimal 8 byte acak
  const em = new Uint8Array(k); em[0]=0x00; em[1]=0x02;
  for(let i=0;i<ps;i++){ let b=rand(1)[0]; while(b===0) b=rand(1)[0]; em[2+i]=b; }    // isi PS, hindari 0
  em[2+ps]=0x00; em.set(msg, 3+ps); return em;                                        // 0x00 pemisah + pesan
}
// Membuka padding: pastikan diawali 00 02, lalu lewati PS sampai 0x00,
// sisanya adalah kunci AES asli. Kalau pola salah -> kunci privat salah.
function unpadPKCS1(em){ if(em[0]!==0x00||em[1]!==0x02) throw new Error('padding rusak'); let i=2; while(i<em.length&&em[i]!==0x00) i++; if(i>=em.length) throw new Error('padding rusak'); return em.subarray(i+1); }

// ---- AES-256-GCM mentah (dipakai Mode RSA & Mode Password) ----
// GCM = mode AES yang sekaligus mengenkripsi DAN membuat "tanda tangan"
// anti-rusak; kalau ciphertext diubah 1 byte saja, dekripsi otomatis gagal.
// IV (12 byte acak) wajib unik tiap enkripsi.
const MAGIC_RSA = new TextEncoder().encode('RSAVLT1\0');
async function aesEncryptRaw(keyBytes, plain){ const key=await crypto.subtle.importKey('raw',keyBytes,'AES-GCM',false,['encrypt']); const iv=rand(12); const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},key,plain)); return {iv,ct}; }
async function aesDecryptRaw(keyBytes, iv, ct){ const key=await crypto.subtle.importKey('raw',keyBytes,'AES-GCM',false,['decrypt']); return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv},key,ct)); }

// ---- Membungkus nama+isi file jadi satu blok sebelum dienkripsi ----
// Format: [panjang nama (2 byte)] [nama file] [isi file]
// Tujuannya supaya nama file asli ikut terenkripsi & bisa dipulihkan.
function packPlain(name, data){
  const nameB = new TextEncoder().encode(name);
  const plain = new Uint8Array(2 + nameB.length + data.length);
  new DataView(plain.buffer).setUint16(0, nameB.length, false);   // tulis panjang nama (big-endian)
  plain.set(nameB,2); plain.set(data, 2+nameB.length); return plain;
}
function unpackPlain(plain){
  const nameLen = new DataView(plain.buffer, plain.byteOffset).getUint16(0,false);  // baca panjang nama
  const name = new TextDecoder().decode(plain.subarray(2,2+nameLen));
  return { name, content: plain.subarray(2+nameLen) };
}

/* === ENKRIPSI HYBRID (Mode RSA) ===
   Langkah: AES mengunci isi file (cepat), lalu RSA mengunci kunci AES.
   Format file .rsa: MAGIC(8) | bits(2) | blok RSA(k) | iv(12) | ciphertext */
async function rsaEncryptFile(pub, file){
  const data = new Uint8Array(await file.arrayBuffer());   // baca isi file jadi byte
  const plain = packPlain(file.name, data);                // gabung nama + isi

  const aesKey = rand(32);                                 // 1) buat kunci AES 256-bit acak
  const { iv, ct } = await aesEncryptRaw(aesKey, plain);   // 2) AES mengunci isi file

  const k = pub.bits/8;                                    // ukuran modulus dalam byte
  const c = modPow(bytesToBig(padPKCS1(aesKey,k)), pub.e, pub.n);  // 3) RSA: c = (kunci AES)^e mod n
  const rsaBlock = bigToBytes(c, k);

  // 4) susun semua bagian jadi satu file
  const out = new Uint8Array(MAGIC_RSA.length + 2 + k + 12 + ct.length);
  let o=0; out.set(MAGIC_RSA,o); o+=MAGIC_RSA.length;
  new DataView(out.buffer).setUint16(o, pub.bits, false); o+=2;   // simpan ukuran kunci
  out.set(rsaBlock,o); o+=k; out.set(iv,o); o+=12; out.set(ct,o);
  return out;
}
// Dekripsi: kebalikannya. RSA membuka kunci AES, lalu AES membuka isi file.
async function rsaDecryptFile(priv, file){
  const blob = new Uint8Array(await file.arrayBuffer());
  // cek "tanda tangan" file di 8 byte pertama
  if(blob.length < MAGIC_RSA.length+2 || !eqBytes(blob.subarray(0,MAGIC_RSA.length), MAGIC_RSA)) throw new Error('File ini bukan file .rsa atau rusak.');
  let o = MAGIC_RSA.length;
  const bits = new DataView(blob.buffer, blob.byteOffset).getUint16(o, false); o+=2;
  const k = bits/8;
  if(priv.bits && priv.bits !== bits) throw new Error('Ukuran kunci privat tidak cocok dengan file ini.');
  const rsaBlock = blob.subarray(o,o+k); o+=k;             // potong tiap bagian sesuai urutan
  const iv = blob.subarray(o,o+12); o+=12;
  const ct = blob.subarray(o);

  const m = modPow(bytesToBig(rsaBlock), priv.d, priv.n);  // 1) RSA: m = c^d mod n  -> kunci AES (masih ber-padding)
  let aesKey;
  try { aesKey = unpadPKCS1(bigToBytes(m,k)); }            // 2) buka padding -> kunci AES asli
  catch(e){ throw new Error('Kunci privat salah (gagal membuka kunci AES).'); }
  let plain;
  try { plain = await aesDecryptRaw(aesKey, iv, ct); }     // 3) AES membuka isi file
  catch(e){ throw new Error('Kunci privat salah atau file sudah dimodifikasi.'); }
  return unpackPlain(plain);                               // pisahkan nama & isi
}

/* ===================================================================
   2) MODE PASSWORD — AES-256-GCM + PBKDF2 (simetris)
   -------------------------------------------------------------------
   Beda dengan RSA: di sini tidak ada kunci publik/privat. Satu password
   yang sama dipakai untuk mengunci dan membuka.
      Format .cvault: MAGIC(8) | salt(16) | iv(12) | ciphertext
=================================================================== */
const MAGIC_PWD = new TextEncoder().encode('CVAULT2\0');

// Mengubah password (teks) menjadi kunci AES-256 lewat PBKDF2.
// - salt acak: bikin kunci beda walau passwordnya kebetulan sama.
// - 200.000 iterasi: sengaja dibuat "berat" supaya penyerang yang
//   menebak password satu per satu (brute force) jadi sangat lambat.
async function deriveKey(password, salt){
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2', salt, iterations:200000, hash:'SHA-256'}, base, {name:'AES-GCM', length:256}, false, ['encrypt','decrypt']);
}

// Enkripsi: turunkan kunci dari password+salt, lalu AES-GCM mengunci file.
async function pwdEncryptFile(password, file){
  const data = new Uint8Array(await file.arrayBuffer());
  const plain = packPlain(file.name, data);          // gabung nama + isi
  const salt = rand(16);                             // salt acak (disimpan di file)
  const key = await deriveKey(password, salt);       // password -> kunci AES
  const iv = rand(12);                               // IV acak (disimpan di file)
  const ct = new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM', iv}, key, plain));
  // susun: MAGIC + salt + iv + ciphertext (salt & iv tidak rahasia, aman disimpan)
  const out = new Uint8Array(MAGIC_PWD.length + 16 + 12 + ct.length);
  let o=0; out.set(MAGIC_PWD,o); o+=MAGIC_PWD.length; out.set(salt,o); o+=16; out.set(iv,o); o+=12; out.set(ct,o);
  return out;
}
// Dekripsi: ambil salt & iv dari file, turunkan kunci dari password yang
// dimasukkan, lalu AES-GCM membuka. Kalau password salah / file diubah,
// GCM otomatis menggagalkan dekripsi (dilempar sebagai error).
async function pwdDecryptFile(password, file){
  const blob = new Uint8Array(await file.arrayBuffer());
  if(blob.length < MAGIC_PWD.length+28 || !eqBytes(blob.subarray(0,MAGIC_PWD.length), MAGIC_PWD)) throw new Error('File ini bukan file .cvault atau rusak.');
  let o = MAGIC_PWD.length;
  const salt = blob.subarray(o,o+16); o+=16;         // baca salt
  const iv = blob.subarray(o,o+12); o+=12;           // baca iv
  const ct = blob.subarray(o);
  const key = await deriveKey(password, salt);       // password yang dicoba -> kunci
  let plain;
  try { plain = new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM', iv}, key, ct)); }
  catch(e){ throw new Error('Password salah atau file sudah dimodifikasi.'); }
  return unpackPlain(plain);
}

export {
  generateKeyPair, makePEM, parsePEM, bigToHex,
  rsaEncryptFile, rsaDecryptFile,
  pwdEncryptFile, pwdDecryptFile
};
