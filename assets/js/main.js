// =====================================================================
// main.js — entry point. Memuat UI yang sekaligus menarik crypto.js & icons.js
// ---------------------------------------------------------------------
// Struktur modul:
//   icons.js  -> pustaka ikon Feather (SVG inline)
//   crypto.js -> RSA (BigInt) + Mode Password (AES-256-GCM + PBKDF2)
//   ui.js     -> kontrol antarmuka, memanggil crypto.js & icons.js
//   main.js   -> titik masuk aplikasi
//
// Catatan: ES modules butuh dijalankan lewat http(s) (mis. GitHub Pages
// atau `python -m http.server`), tidak bisa dari file:// langsung.
// =====================================================================
import './ui.js';
