// =====================================================================
// ui.js — logika antarmuka (DOM): navigasi, file, password, hasil
// =====================================================================
import {
  generateKeyPair, makePEM, parsePEM, bigToHex,
  rsaEncryptFile, rsaDecryptFile,
  pwdEncryptFile, pwdDecryptFile
} from './crypto.js';
import { iconSVG, renderIcons } from './icons.js';

/* ===================================================================
   3) UI — mode, tab, kunci, file, password, hasil
=================================================================== */
let keySize = 2048;
let lastKeys = null;
let selectedFiles = { renc:null, rdec:null, penc:null, pdec:null };

// Pindah antara Mode RSA dan Mode Password (menyembunyikan section lain).
function switchMode(mode){
  document.getElementById('section-rsa').style.display = mode==='rsa' ? '' : 'none';
  document.getElementById('section-pwd').style.display = mode==='pwd' ? '' : 'none';
  document.querySelectorAll('.mode-btn').forEach(b=>{
    const on = b.dataset.mode===mode;
    b.classList.toggle('active', on);
    b.classList.toggle('violet', b.dataset.mode==='rsa');
  });
}
// Pindah tab (Buat Kunci/Enkripsi/Dekripsi/Panduan) di dalam satu section.
function switchTab(section, tab){
  document.querySelectorAll(`#section-${section} .panel`).forEach(p=>p.classList.remove('active'));
  document.querySelectorAll(`#section-${section} .tab`).forEach(t=>t.classList.remove('active'));
  document.getElementById(`panel-${section}-${tab}`).classList.add('active');
  document.querySelector(`#section-${section} .tab[data-tab="${tab}"]`).classList.add('active');
}
function selectKeysize(bits){
  keySize = bits;
  document.querySelectorAll('.keysize-opt').forEach(o=>o.classList.toggle('selected', +o.dataset.bits===bits));
}

/* ---- Generate kunci RSA ----
   Catatan: mencari bilangan prima besar memblokir thread (~1-3 detik).
   Maka tampilkan dulu pesan loading, lalu pakai setTimeout(...,60) agar
   browser sempat MENGGAMBAR pesan itu sebelum kerja berat dimulai. */
function doGenerate(){
  const btn = document.getElementById('btn-gen'); btn.disabled = true;
  document.getElementById('key-out').style.display = 'none';
  document.getElementById('prog-gen').classList.add('visible');
  document.getElementById('prog-text-gen').textContent = `Mencari bilangan prima ${keySize}-bit...`;
  setTimeout(()=>{
    try{
      const t0 = performance.now();
      const kp = generateKeyPair(keySize);                 // <- inti: buat pasangan kunci
      const took = Math.round(performance.now()-t0);
      // bungkus kunci jadi teks PEM (publik berisi e, privat berisi d; n di keduanya)
      const pub  = makePEM('RSA PUBLIC KEY',  { t:'pub',  bits:kp.bits, n:bigToHex(kp.n), e:bigToHex(kp.e) });
      const priv = makePEM('RSA PRIVATE KEY', { t:'priv', bits:kp.bits, n:bigToHex(kp.n), d:bigToHex(kp.d) });
      lastKeys = { pub, priv };
      document.getElementById('pem-pub').textContent = pub;
      document.getElementById('pem-priv').textContent = priv;
      renderMath(kp, took);                                 // tampilkan p,q,n,φ,e,d untuk presentasi
      document.getElementById('key-renc').value = pub;      // otomatis isi field enkripsi
      document.getElementById('key-rdec').value = priv;     // & dekripsi biar demo mulus
      document.getElementById('prog-gen').classList.remove('visible');
      document.getElementById('key-out').style.display = '';
    }catch(e){ document.getElementById('prog-gen').classList.remove('visible'); alert('Gagal membuat kunci: '+e.message); }
    btn.disabled = false;
  }, 60);
}
function shortHex(x){ const h = bigToHex(x); return h.length<=44 ? h : h.slice(0,22)+' … '+h.slice(-18); }
function renderMath(kp, took){
  document.getElementById('math-box').innerHTML = `
    <div class="math-row"><span class="mk">p</span> <span class="mv">(prima 1) = ${shortHex(kp.p)}</span></div>
    <div class="math-row"><span class="mk">q</span> <span class="mv">(prima 2) = ${shortHex(kp.q)}</span></div>
    <div class="math-row"><span class="mk">n = p×q</span> <span class="mv">= ${shortHex(kp.n)}</span></div>
    <div class="math-row"><span class="mk">φ(n)=(p−1)(q−1)</span> <span class="mv">= ${shortHex(kp.phi)}</span></div>
    <div class="math-row"><span class="mk">e</span> <span class="mv">= ${kp.e.toString()} (publik)</span></div>
    <div class="math-row"><span class="mk">d = e⁻¹ mod φ(n)</span> <span class="mv">= ${shortHex(kp.d)} (privat)</span></div>
    <div class="math-row"><span class="mk">waktu generate</span> <span class="mv">= ${took} ms · kunci ${kp.bits}-bit</span></div>`;
}
function toggleMath(){
  const b = document.getElementById('math-box'); b.classList.toggle('visible');
  document.querySelector('.math-toggle').textContent = (b.classList.contains('visible')?'▾':'▸')+' Lihat angka di balik kunci';
}
function copyKey(ev, which){ const txt = which==='pub'?lastKeys.pub:lastKeys.priv; navigator.clipboard.writeText(txt).then(()=>flash(ev.target,'Tersalin!')).catch(()=>flash(ev.target,'Gagal')); }
function downloadKey(which){ const txt = which==='pub'?lastKeys.pub:lastKeys.priv; downloadBytes(new TextEncoder().encode(txt), which==='pub'?'kunci-publik.pem':'kunci-privat.pem'); }
function flash(el,msg){ const o=el.textContent; el.textContent=msg; setTimeout(()=>el.textContent=o,1200); }

/* ---- Password helpers ---- */
function togglePwd(id, ev){ const el=document.getElementById(id); const show=el.type==='password'; el.type=show?'text':'password'; ev.target.textContent=show?'sembunyi':'lihat'; }
function onPwdInput(){
  const v = document.getElementById('pass-penc').value;
  let s=0; if(v.length>=8)s++; if(v.length>=12)s++; if(/[a-z]/.test(v)&&/[A-Z]/.test(v))s++; if(/[0-9]/.test(v))s++; if(/[^a-zA-Z0-9]/.test(v))s++;
  const fill=document.getElementById('pwd-strength-fill'), hint=document.getElementById('pwd-hint');
  const pct=[0,20,40,60,80,100][s];
  const col=s<=2?'var(--danger)':(s<=3?'var(--warning)':'var(--success)');
  const lbl=v.length===0?'Gunakan minimal 12 karakter, campuran huruf, angka & simbol.':(s<=2?'Lemah':(s<=3?'Sedang':'Kuat'));
  fill.style.width=pct+'%'; fill.style.background=col; hint.textContent=lbl; hint.style.color=v.length===0?'var(--text-muted)':col;
}

/* ---- File handling (generik utk semua key) ---- */
const EXT_RSA='.rsa', EXT_PWD='.cvault';
function handleFile(key){ const i=document.getElementById(`file-${key}`); if(i.files&&i.files[0]) setFile(key,i.files[0]); }
function setFile(key,file){
  selectedFiles[key]=file;
  const t=file.type; let name='file';
  if(t.startsWith('image/'))name='image'; else if(t.startsWith('video/'))name='film'; else if(t.startsWith('audio/'))name='music';
  else if(t.includes('pdf'))name='file-text'; else if(t.includes('zip')||t.includes('rar'))name='archive';
  if(file.name.endsWith(EXT_RSA)||file.name.endsWith(EXT_PWD))name='lock';
  document.getElementById(`file-icon-${key}`).innerHTML=iconSVG(name,22);
  document.getElementById(`file-name-${key}`).textContent=file.name;
  document.getElementById(`file-size-${key}`).textContent=formatSize(file.size);
  document.getElementById(`drop-${key}`).style.display='none';
  document.getElementById(`preview-${key}`).classList.add('visible');
  resetResult(key);
}
function clearFile(key){
  selectedFiles[key]=null; document.getElementById(`file-${key}`).value='';
  document.getElementById(`drop-${key}`).style.display='';
  document.getElementById(`preview-${key}`).classList.remove('visible');
  resetResult(key);
}
function handleDrag(e,id){ e.preventDefault(); document.getElementById(id).classList.add('dragover'); }
function handleDragLeave(id){ document.getElementById(id).classList.remove('dragover'); }
function handleDrop(e,key){ e.preventDefault(); document.getElementById(`drop-${key}`).classList.remove('dragover'); const f=e.dataTransfer.files[0]; if(f) setFile(key,f); }
function formatSize(b){ if(b<1024)return b+' B'; if(b<1048576)return (b/1024).toFixed(1)+' KB'; if(b<1073741824)return (b/1048576).toFixed(1)+' MB'; return (b/1073741824).toFixed(1)+' GB'; }

function downloadBytes(bytes, filename){
  const blob = new Blob([bytes], {type:'application/octet-stream'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a'); a.href=url; a.download=filename;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(()=>URL.revokeObjectURL(url),1500);
}

/* ---- Aksi RSA ---- */
async function doEncryptRSA(){
  const file=selectedFiles.renc, keyTxt=document.getElementById('key-renc').value.trim();
  if(!keyTxt) return showResult('renc',false,'Tempel kunci publik terlebih dahulu.');
  if(!file)   return showResult('renc',false,'Pilih file terlebih dahulu.');
  let pub; try{ const o=parsePEM(keyTxt); if(o.t!=='pub') throw 0; pub={bits:o.bits,n:BigInt('0x'+o.n),e:BigInt('0x'+o.e)}; }
  catch(e){ return showResult('renc',false,'Kunci publik tidak valid. Pastikan menempel KUNCI PUBLIK.'); }
  const btn=document.getElementById('btn-renc'); btn.disabled=true; resetResult('renc'); startProgress('renc','Mengenkripsi...');
  try{ const out=await rsaEncryptFile(pub,file); const fn=file.name+EXT_RSA; finishProgress('renc',true); downloadBytes(out,fn);
    showResult('renc',true,`Berhasil dienkripsi & di-download:<br><strong>${escapeHtml(fn)}</strong><br>Hanya pemilik kunci privat yang bisa membuka.`);
  }catch(e){ finishProgress('renc',false); showResult('renc',false,escapeHtml(e.message)); }
  btn.disabled=false;
}
async function doDecryptRSA(){
  const file=selectedFiles.rdec, keyTxt=document.getElementById('key-rdec').value.trim();
  if(!keyTxt) return showResult('rdec',false,'Tempel kunci privat terlebih dahulu.');
  if(!file)   return showResult('rdec',false,'Pilih file .rsa terlebih dahulu.');
  let priv; try{ const o=parsePEM(keyTxt); if(o.t!=='priv') throw 0; priv={bits:o.bits,n:BigInt('0x'+o.n),d:BigInt('0x'+o.d)}; }
  catch(e){ return showResult('rdec',false,'Kunci privat tidak valid. Pastikan menempel KUNCI PRIVAT.'); }
  const btn=document.getElementById('btn-rdec'); btn.disabled=true; resetResult('rdec'); startProgress('rdec','Mendekripsi...');
  try{ const {name,content}=await rsaDecryptFile(priv,file); finishProgress('rdec',true); downloadBytes(content,name);
    showResult('rdec',true,`Berhasil didekripsi & di-download:<br><strong>${escapeHtml(name)}</strong>`);
  }catch(e){ finishProgress('rdec',false); showResult('rdec',false,escapeHtml(e.message)); }
  btn.disabled=false;
}

/* ---- Aksi Password ---- */
async function doEncryptPwd(){
  const file=selectedFiles.penc, pass=document.getElementById('pass-penc').value;
  if(!pass)  return showResult('penc',false,'Masukkan password terlebih dahulu.');
  if(!file)  return showResult('penc',false,'Pilih file terlebih dahulu.');
  const btn=document.getElementById('btn-penc'); btn.disabled=true; resetResult('penc'); startProgress('penc','Mengenkripsi...');
  try{ const out=await pwdEncryptFile(pass,file); const fn=file.name+EXT_PWD; finishProgress('penc',true); downloadBytes(out,fn);
    showResult('penc',true,`Berhasil dienkripsi & di-download:<br><strong>${escapeHtml(fn)}</strong><br>Buka dengan password yang sama.`);
  }catch(e){ finishProgress('penc',false); showResult('penc',false,escapeHtml(e.message)); }
  btn.disabled=false;
}
async function doDecryptPwd(){
  const file=selectedFiles.pdec, pass=document.getElementById('pass-pdec').value;
  if(!pass)  return showResult('pdec',false,'Masukkan password terlebih dahulu.');
  if(!file)  return showResult('pdec',false,'Pilih file .cvault terlebih dahulu.');
  const btn=document.getElementById('btn-pdec'); btn.disabled=true; resetResult('pdec'); startProgress('pdec','Mendekripsi...');
  try{ const {name,content}=await pwdDecryptFile(pass,file); finishProgress('pdec',true); downloadBytes(content,name);
    showResult('pdec',true,`Berhasil didekripsi & di-download:<br><strong>${escapeHtml(name)}</strong>`);
  }catch(e){ finishProgress('pdec',false); showResult('pdec',false,escapeHtml(e.message)); }
  btn.disabled=false;
}

/* ---- progress & hasil ---- */
const timers={};
function startProgress(key,text){
  const wrap=document.getElementById(`prog-${key}`); wrap.classList.add('visible');
  document.getElementById(`prog-text-${key}`).textContent=text;
  const fill=document.getElementById(`prog-fill-${key}`), pct=document.getElementById(`prog-pct-${key}`);
  let p=0; fill.style.width='0%'; pct.textContent='0%';
  timers[key]=setInterval(()=>{ p=Math.min(p+Math.random()*14,90); fill.style.width=p+'%'; pct.textContent=Math.round(p)+'%'; },110);
}
function finishProgress(key,ok){
  clearInterval(timers[key]);
  document.getElementById(`prog-fill-${key}`).style.width='100%';
  document.getElementById(`prog-pct-${key}`).textContent='100%';
  document.getElementById(`prog-text-${key}`).textContent=ok?'Selesai':'Gagal';
}
function showResult(key,ok,html){
  const el=document.getElementById(`result-${key}`); el.className=`result-box ${ok?'success':'error'}`;
  el.innerHTML=`<div class="result-title">${ok?'<span style="color:var(--success)">'+iconSVG('check-circle',18)+'</span> Berhasil':'<span style="color:var(--danger)">'+iconSVG('x-circle',18)+'</span> Gagal'}</div><div class="result-detail">${html}</div>`;
}
function resetResult(key){
  const el=document.getElementById(`result-${key}`); if(el){ el.className='result-box'; el.innerHTML=''; }
  const p=document.getElementById(`prog-${key}`); if(p) p.classList.remove('visible');
}
function escapeHtml(s){ return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

// Ekspos handler ke window agar atribut onclick/onchange di HTML tetap berfungsi
Object.assign(window, {
  switchMode, switchTab, selectKeysize, doGenerate, toggleMath, copyKey, downloadKey,
  togglePwd, onPwdInput, handleFile, clearFile, handleDrag, handleDragLeave, handleDrop,
  doEncryptRSA, doDecryptRSA, doEncryptPwd, doDecryptPwd
});

// Render ikon Feather saat modul dimuat (DOM sudah siap karena type="module" otomatis defer)
renderIcons();
