// Secure Personal Vault - Client-Side App Logic (Vanilla JS + Web Crypto API)

// --- STATE MANAGEMENT ---
let state = {
  masterPassword: '',
  isUnlocked: false,
  vaultData: { passwords: [], phonebook: [], finances: [], docs: [], images: [] },
  view: 'dashboard',
  searchQuery: '',
  autoLockTime: 300000, // 5 minutes default
  visibleSecrets: {},
  toast: { show: false, message: '', type: 'success' },
  
  // Modals state
  activeModal: null, // null, 'password', 'contact', 'finance', 'doc'
  editItem: null,
  activeFinanceTab: 'Wallet', // 'Wallet', 'Bank Account', 'Card'
  activeDocTab: 'CNIC', // 'CNIC', 'Passport', 'Secure Note'
  
  // Lightbox view state
  lightboxImage: null, // null or decrypted image object
  
  // Password generator widget inside Dashboard
  pwGenerator: {
    length: 16,
    nums: true,
    syms: true,
    upper: true,
    generated: ''
  }
};

// Activity Timer Ref
let activityTimer = null;
let toastTimer = null;

// --- CRYPTOGRAPHY HELPERS (Web Crypto API) ---
function bufToHex(buffer) {
  return Array.prototype.map.call(new Uint8Array(buffer), x => ('00' + x.toString(16)).slice(-2)).join('');
}

function hexToBuf(hexString) {
  const result = new Uint8Array(hexString.length / 2);
  for (let i = 0; i < hexString.length; i += 2) {
    result[i / 2] = parseInt(hexString.substr(i, 2), 16);
  }
  return result.buffer;
}

function generateSalt() {
  const salt = window.crypto.getRandomValues(new Uint8Array(16));
  return bufToHex(salt);
}

async function deriveKey(password, saltHex) {
  const enc = new TextEncoder();
  const passwordKey = await window.crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    { name: "PBKDF2" },
    false,
    ["deriveKey", "deriveBits"]
  );
  const salt = hexToBuf(saltHex);
  return await window.crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: salt,
      iterations: 100000,
      hash: "SHA-256"
    },
    passwordKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptData(plainText, password) {
  const saltHex = generateSalt();
  const aesKey = await deriveKey(password, saltHex);
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const enc = new TextEncoder();
  const encrypted = await window.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv },
    aesKey,
    enc.encode(plainText)
  );
  return {
    ciphertext: bufToHex(encrypted),
    iv: bufToHex(iv),
    salt: saltHex
  };
}

async function decryptData(encryptedObj, password) {
  const { ciphertext, iv, salt } = encryptedObj;
  if (!ciphertext || !iv || !salt) throw new Error("Invalid encrypted data format");
  const aesKey = await deriveKey(password, salt);
  const decrypted = await window.crypto.subtle.decrypt(
    { name: "AES-GCM", iv: hexToBuf(iv) },
    aesKey,
    hexToBuf(ciphertext)
  );
  const dec = new TextDecoder();
  return dec.decode(decrypted);
}

async function hashPassword(password, saltHex) {
  const enc = new TextEncoder();
  const salt = hexToBuf(saltHex);
  const pwBuf = enc.encode(password);
  const combined = new Uint8Array(pwBuf.length + salt.byteLength);
  combined.set(pwBuf);
  combined.set(new Uint8Array(salt), pwBuf.length);
  const hashBuffer = await window.crypto.subtle.digest('SHA-256', combined);
  return bufToHex(hashBuffer);
}

// --- SVG ICONS DB ---
const ICONS = {
  shield: `<svg class="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="24" height="24"><path d="M20 13c0 5-3.5 7.5-7.66 9.7a1 1 0 0 1-.68 0C7.5 20.5 4 18 4 13V6a1 1 0 0 1 .76-.97l8-2a1 1 0 0 1 .48 0l8 2A1 1 0 0 1 20 6z"/></svg>`,
  key: `<svg class="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="24" height="24"><path d="m21 2-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>`,
  phone: `<svg class="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="24" height="24"><path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72 12.84 12.84 0 0 0 .7 2.81 2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45 12.84 12.84 0 0 0 2.81.7A2 2 0 0 1 22 16.92z"/></svg>`,
  card: `<svg class="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="24" height="24"><rect width="20" height="14" x="2" y="5" rx="2"/><line x1="2" x2="22" y1="10" y2="10"/></svg>`,
  doc: `<svg class="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="24" height="24"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/></svg>`,
  image: `<svg class="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="24" height="24"><rect width="18" height="18" x="3" y="3" rx="2" ry="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/></svg>`,
  settings: `<svg class="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="24" height="24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>`,
  logout: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="18" height="18"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" x2="9" y1="12" y2="12"/></svg>`,
  eye: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="16" height="16"><path d="M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0z"/><circle cx="12" cy="12" r="3"/></svg>`,
  eyeOff: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="16" height="16"><path d="M9.88 9.88a3 3 0 1 0 4.24 4.24M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68M6.61 6.61A13.52 13.52 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61M2 2l20 20"/></svg>`,
  copy: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="16" height="16"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>`,
  edit: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="16" height="16"><path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>`,
  trash: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="16" height="16"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/><line x1="10" x2="10" y1="11" y2="17"/><line x1="14" x2="14" y1="11" y2="17"/></svg>`,
  plus: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="16" height="16"><line x1="12" x2="12" y1="5" y2="19"/><line x1="5" x2="19" y1="12" y2="12"/></svg>`,
  search: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="16" height="16"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>`,
  externalLink: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="10" height="10"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" x2="21" y1="14" y2="3"/></svg>`,
  refresh: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="16" height="16"><path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 16h5v5"/></svg>`,
  close: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="18" height="18"><line x1="18" x2="6" y1="6" y2="18"/><line x1="6" x2="18" y1="6" y2="18"/></svg>`,
  warning: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="24" height="24"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" x2="12" y1="9" y2="13"/><line x1="12" x2="12.01" y1="17" y2="17"/></svg>`,
  info: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="18" height="18"><circle cx="12" cy="12" r="10"/><line x1="12" x2="12" y1="16" y2="12"/><line x1="12" x2="12.01" y1="8" y2="8"/></svg>`,
  download: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="16" height="16"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/></svg>`,
  mail: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="14" height="14"><rect width="20" height="16" x="2" y="4" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/></svg>`,
  mapPin: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="14" height="14"><path d="M20 10c0 6-8 12-8 12s-8-6-8-12a8 8 0 0 1 16 0Z"/><circle cx="12" cy="10" r="3"/></svg>`,
  check: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="18" height="18"><polyline points="20 6 9 17 4 12"/></svg>`,
  
  // Custom brand logo templates (using SVG paths)
  easypaisa: `<svg width="32" height="32" viewBox="0 0 120 120" fill="none" xmlns="http://www.w3.org/2000/svg" style="display:inline-block;vertical-align:middle;"><rect width="120" height="120" rx="28" fill="#00a651"/><circle cx="60" cy="60" r="42" stroke="white" stroke-width="7"/><path d="M60 28C67 28 84 38 84 56C84 75 67 92 60 92C53 92 36 75 36 56C36 38 53 28 60 28Z" fill="white"/><path d="M60 38C63.5 38 72 45 72 56C72 67.5 63.5 80 60 80C56.5 80 48 67.5 48 56C48 45 56.5 38 60 38Z" fill="#00a651"/><circle cx="60" cy="56" r="6" fill="white"/></svg>`,
  jazzcash: `<svg width="32" height="32" viewBox="0 0 120 120" fill="none" xmlns="http://www.w3.org/2000/svg" style="display:inline-block;vertical-align:middle;"><rect width="120" height="120" rx="28" fill="#1e1e1e"/><circle cx="60" cy="60" r="42" stroke="#ffcc00" stroke-width="6"/><path d="M38 60C38 47.8 47.8 38 60 38C72.2 38 82 47.8 82 60" stroke="#ef4444" stroke-width="10" stroke-linecap="round"/><path d="M82 60C82 72.2 72.2 82 60 82C47.8 82 38 72.2 38 60" stroke="#ffcc00" stroke-width="10" stroke-linecap="round"/><circle cx="60" cy="60" r="12" fill="#ffcc00"/></svg>`,
  sadapay: `<svg width="32" height="32" viewBox="0 0 120 120" fill="none" xmlns="http://www.w3.org/2000/svg" style="display:inline-block;vertical-align:middle;"><rect width="120" height="120" rx="28" fill="#ff6859"/><circle cx="48" cy="60" r="22" fill="white" fill-opacity="0.85"/><circle cx="72" cy="60" r="22" fill="white" fill-opacity="0.6"/></svg>`,
  nayapay: `<svg width="32" height="32" viewBox="0 0 120 120" fill="none" xmlns="http://www.w3.org/2000/svg" style="display:inline-block;vertical-align:middle;"><rect width="120" height="120" rx="28" fill="#00bcd4"/><path d="M40 35H55L80 72V35H92V85H77L52 48V85H40V35Z" fill="white"/></svg>`,
  hbl: `<svg width="32" height="32" viewBox="0 0 120 120" fill="none" xmlns="http://www.w3.org/2000/svg" style="display:inline-block;vertical-align:middle;"><rect width="120" height="120" rx="28" fill="#006a4e"/><path d="M60 25L90 55L60 85L30 55L60 25Z" fill="white" fill-opacity="0.2"/><path d="M60 35L80 55L60 75L40 55L60 35Z" fill="white"/><path d="M60 45L70 55L60 65L50 55L60 45Z" fill="#006a4e"/></svg>`
};

// --- NOTIFICATION TOAST ---
function showToast(message, type = 'success') {
  if (toastTimer) clearTimeout(toastTimer);
  
  state.toast = { show: true, message, type };
  
  const existingToast = document.getElementById('global-toast');
  if (existingToast) existingToast.remove();
  
  const toastDiv = document.createElement('div');
  toastDiv.id = 'global-toast';
  toastDiv.className = `toast ${type === 'error' ? 'toast-error' : ''}`;
  toastDiv.innerHTML = `
    ${type === 'error' ? ICONS.warning : ICONS.check}
    <span>${message}</span>
  `;
  document.body.appendChild(toastDiv);
  
  toastTimer = setTimeout(() => {
    toastDiv.style.opacity = '0';
    toastDiv.style.transform = 'translateY(20px)';
    setTimeout(() => {
      toastDiv.remove();
      state.toast.show = false;
    }, 300);
  }, 3000);
}

// --- ACTIVITY RESET & AUTO LOCK ---
function resetActivityTimer() {
  if (!state.isUnlocked || state.autoLockTime === 0) {
    if (activityTimer) clearTimeout(activityTimer);
    return;
  }
  
  if (activityTimer) clearTimeout(activityTimer);
  activityTimer = setTimeout(() => {
    lockVault("Vault locked due to inactivity.");
  }, state.autoLockTime);
}

function initActivityListeners() {
  const events = ['mousemove', 'keydown', 'mousedown', 'touchstart'];
  events.forEach(e => window.addEventListener(e, resetActivityTimer));
  resetActivityTimer();
}

function removeActivityListeners() {
  const events = ['mousemove', 'keydown', 'mousedown', 'touchstart'];
  events.forEach(e => window.removeEventListener(e, resetActivityTimer));
  if (activityTimer) clearTimeout(activityTimer);
}

// --- IN-MEMORY DATABASE CRYPTO SYNC ---
async function saveVaultData(newVaultData) {
  try {
    state.vaultData = newVaultData;
    const plainText = JSON.stringify(newVaultData);
    const encrypted = await encryptData(plainText, state.masterPassword);
    localStorage.setItem('vault_data', JSON.stringify(encrypted));
  } catch (err) {
    showToast("Failed to encrypt and save data.", "error");
  }
}

// --- CORE VAULT ACTIONS ---
async function handleUnlock(password, isNew = false) {
  try {
    if (isNew) {
      const emptyDb = { passwords: [], phonebook: [], finances: [], docs: [], images: [] };
      const encrypted = await encryptData(JSON.stringify(emptyDb), password);
      localStorage.setItem('vault_data', JSON.stringify(encrypted));
      state.vaultData = emptyDb;
      state.masterPassword = password;
      state.isUnlocked = true;
      initActivityListeners();
      showToast("Secure Vault created & unlocked!");
      render();
    } else {
      const encryptedObj = JSON.parse(localStorage.getItem('vault_data') || '{}');
      const decryptedStr = await decryptData(encryptedObj, password);
      const parsedDb = JSON.parse(decryptedStr);
      
      state.vaultData = {
        passwords: parsedDb.passwords || [],
        phonebook: parsedDb.phonebook || [],
        finances: parsedDb.finances || [],
        docs: parsedDb.docs || [],
        images: parsedDb.images || []
      };
      state.masterPassword = password;
      state.isUnlocked = true;
      initActivityListeners();
      showToast("Vault decrypted successfully.");
      render();
    }
  } catch (err) {
    console.error(err);
    showToast("Decryption failed. Password incorrect.", "error");
    const lockPw = document.getElementById('lock-password');
    if (lockPw) {
      lockPw.value = '';
      lockPw.focus();
    }
  }
}

function lockVault(message = "Vault locked.") {
  state.masterPassword = '';
  state.isUnlocked = false;
  state.vaultData = { passwords: [], phonebook: [], finances: [], docs: [], images: [] };
  state.view = 'dashboard';
  removeActivityListeners();
  showToast(message);
  render();
}

// --- HTML HELPERS ---
function getFinIconMarkup(type, bank) {
  const val = (type === 'Wallet' ? bank : bank)?.toLowerCase() || '';
  if (val.includes('easypaisa')) return ICONS.easypaisa;
  if (val.includes('jazzcash')) return ICONS.jazzcash;
  if (val.includes('sadapay')) return ICONS.sadapay;
  if (val.includes('nayapay')) return ICONS.nayapay;
  if (val.includes('hbl')) return ICONS.hbl;
  return ICONS.card;
}

// Copy to Clipboard Action
window.copyToClipboard = (text, msg) => {
  navigator.clipboard.writeText(text);
  showToast(msg);
  resetActivityTimer();
};

// Toggle Secret Visibility
window.toggleVisibility = (id) => {
  state.visibleSecrets[id] = !state.visibleSecrets[id];
  render();
  resetActivityTimer();
};

// Navigate view
window.navigateTo = (viewName) => {
  state.view = viewName;
  state.searchQuery = ''; // Clear search when navigating
  render();
  resetActivityTimer();
};

// --- IMAGE COMPRESSION HELPER ---
function compressImage(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.readAsDataURL(file);
    reader.onload = (event) => {
      const img = new Image();
      img.src = event.target.result;
      img.onload = () => {
        const canvas = document.createElement('canvas');
        let width = img.width;
        let height = img.height;
        
        // Scale down if exceeds 1000px width or height (prevents huge storage hits)
        const MAX_SIZE = 1000;
        if (width > height) {
          if (width > MAX_SIZE) {
            height *= MAX_SIZE / width;
            width = MAX_SIZE;
          }
        } else {
          if (height > MAX_SIZE) {
            width *= MAX_SIZE / height;
            height = MAX_SIZE;
          }
        }
        
        canvas.width = width;
        canvas.height = height;
        const ctx = canvas.getContext('2d');
        ctx.drawImage(img, 0, 0, width, height);
        
        // Compress JPEG to 70% quality
        const compressedBase64 = canvas.toDataURL('image/jpeg', 0.7);
        resolve(compressedBase64);
      };
      img.onerror = (err) => reject(err);
    };
    reader.onerror = (err) => reject(err);
  });
}

// --- VIEW RENDERERS ---

// 1. Lock Screen Setup/Unlock Renders
function renderLockScreen() {
  const hash = localStorage.getItem('vault_hash');
  const isSetup = !hash;
  const root = document.getElementById('root');
  
  if (isSetup) {
    root.innerHTML = `
      <div class="lock-screen-container">
        <div class="lock-card">
          <div class="lock-logo">
            ${ICONS.shield}
            <span>SecureVault</span>
          </div>
          <p class="lock-subtitle">Set up your local Master Password</p>
          
          <div style="background: rgba(245, 158, 11, 0.1); border: 1px solid rgba(245, 158, 11, 0.2); border-radius: 12px; padding: 14px; margin-bottom: 24px; font-size: 0.85rem; color: var(--accent-amber); display: flex; gap: 10px; text-align: left;">
            ${ICONS.warning}
            <div>
              <strong>Important:</strong> All data is encrypted locally. There are no servers and no password recovery. If you forget this password, your stored data will be permanently lost. Keep a copy in a safe offline place.
            </div>
          </div>

          <form id="setup-form">
            <div class="input-group">
              <label class="input-label">Master Password</label>
              <div class="input-wrapper">
                <input
                  type="password"
                  id="setup-password"
                  class="input-field"
                  placeholder="Create a strong password (min 8 chars)"
                  required
                  autofocus
                />
              </div>
            </div>

            <div class="input-group">
              <label class="input-label">Confirm Password</label>
              <div class="input-wrapper">
                <input
                  type="password"
                  id="setup-confirm"
                  class="input-field"
                  placeholder="Verify your password"
                  required
                />
              </div>
            </div>

            <button type="submit" class="btn btn-primary" style="gap: 10px; margin-top: 10px;">
              ${ICONS.key}
              Create Secure Vault
            </button>
          </form>
        </div>
      </div>
    `;
    
    document.getElementById('setup-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const pw = document.getElementById('setup-password').value;
      const confirm = document.getElementById('setup-confirm').value;
      
      if (pw.length < 8) {
        alert("Password must be at least 8 characters long.");
        return;
      }
      if (pw !== confirm) {
        alert("Passwords do not match.");
        return;
      }
      
      const salt = generateSalt();
      const hash = await hashPassword(pw, salt);
      localStorage.setItem('vault_salt', salt);
      localStorage.setItem('vault_hash', hash);
      localStorage.setItem('vault_timeout', '300000'); // 5 mins default
      state.autoLockTime = 300000;
      
      await handleUnlock(pw, true);
    });
  } else {
    root.innerHTML = `
      <div class="lock-screen-container">
        <div class="lock-card">
          <div class="lock-logo">
            ${ICONS.shield}
            <span>SecureVault</span>
          </div>
          <p class="lock-subtitle">Enter your Master Password to unlock</p>
          
          <form id="unlock-form">
            <div class="input-group" style="margin-bottom: 24px;">
              <label class="input-label">Master Password</label>
              <div class="input-wrapper">
                <input
                  type="password"
                  id="lock-password"
                  class="input-field"
                  placeholder="Enter password to decrypt data"
                  required
                  autofocus
                />
              </div>
            </div>

            <button type="submit" class="btn btn-primary" style="gap: 10px;">
              ${ICONS.key}
              Unlock Vault
            </button>
          </form>
          
          <div style="margin-top: 30px; border-top: 1px solid rgba(255,255,255,0.05); padding-top: 20px;">
            <p style="font-size: 0.8rem; color: var(--text-muted);">
              Locked for security. Data is stored fully offline on your device.
            </p>
          </div>
        </div>
      </div>
    `;
    
    document.getElementById('unlock-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const pw = document.getElementById('lock-password').value;
      
      const savedHash = localStorage.getItem('vault_hash');
      const savedSalt = localStorage.getItem('vault_salt');
      const computedHash = await hashPassword(pw, savedSalt);
      
      if (computedHash === savedHash) {
        await handleUnlock(pw, false);
      } else {
        showToast("Incorrect Master Password. Access Denied.", "error");
        document.getElementById('lock-password').value = '';
      }
    });
  }
}

// 2. Global Shell Layout
function renderAppShell() {
  const root = document.getElementById('root');
  
  root.innerHTML = `
    <div class="app-container">
      <!-- Sidebar -->
      <div class="sidebar">
        <div class="sidebar-header">
          ${ICONS.shield}
          <span class="sidebar-logo">SecureVault</span>
        </div>

        <nav class="sidebar-nav">
          <button class="nav-item ${state.view === 'dashboard' ? 'active' : ''}" onclick="navigateTo('dashboard')">
            ${ICONS.shield} Dashboard
          </button>
          <button class="nav-item ${state.view === 'passwords' ? 'active' : ''}" onclick="navigateTo('passwords')">
            ${ICONS.key} Passwords
          </button>
          <button class="nav-item ${state.view === 'phonebook' ? 'active' : ''}" onclick="navigateTo('phonebook')">
            ${ICONS.phone} Phone Book
          </button>
          <button class="nav-item ${state.view === 'finances' ? 'active' : ''}" onclick="navigateTo('finances')">
            ${ICONS.card} Banks & Wallets
          </button>
          <button class="nav-item ${state.view === 'docs' ? 'active' : ''}" onclick="navigateTo('docs')">
            ${ICONS.doc} Documents
          </button>
          <button class="nav-item ${state.view === 'gallery' ? 'active' : ''}" onclick="navigateTo('gallery')">
            ${ICONS.image} Photo Vault
          </button>
          <button class="nav-item ${state.view === 'settings' ? 'active' : ''}" onclick="navigateTo('settings')">
            ${ICONS.settings} Settings
          </button>
        </nav>

        <div class="sidebar-footer">
          <div class="user-badge">
            <span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--accent-green);margin-right:6px;"></span>
            <span>Vault Unlocked</span>
          </div>
          <button class="btn btn-secondary" onclick="vault.lock()" style="padding: 8px 12px; font-size: 0.85rem; gap: 6px;">
            ${ICONS.logout} Lock Vault
          </button>
        </div>
      </div>

      <!-- Main Frame -->
      <div class="content-panel">
        <header class="content-header">
          <h2 class="content-title" id="content-title-slot">Loading...</h2>
          <div class="header-actions">
            <span style="font-size: 0.8rem; color: var(--text-secondary); background: rgba(255,255,255,0.05); padding: 6px 12px; borderRadius: 20px; border: 1px solid var(--border-glass);">
              Offline Shield Active
            </span>
          </div>
        </header>
        <div class="view-container" id="content-view-slot"></div>
      </div>
    </div>
  `;
}

// 3. Dashboard View Renderer
function renderDashboard() {
  document.getElementById('content-title-slot').innerText = "Dashboard Overview";
  const viewSlot = document.getElementById('content-view-slot');
  
  const passwords = state.vaultData.passwords || [];
  const phonebook = state.vaultData.phonebook || [];
  const finances = state.vaultData.finances || [];
  const docs = state.vaultData.docs || [];
  const images = state.vaultData.images || [];
  
  // Audits Weak Passwords
  const weakPasswords = passwords.filter(p => {
    if (!p.password) return false;
    return p.password.length < 8 || /^[a-zA-Z]+$/.test(p.password) || /^\d+$/.test(p.password);
  });
  
  const score = passwords.length === 0 ? '100%' : `${Math.round(((passwords.length - weakPasswords.length) / passwords.length) * 100)}%`;

  // Search Results Container
  let searchHtml = '';
  if (state.searchQuery.trim()) {
    const q = state.searchQuery.toLowerCase();
    const pwMatches = passwords.filter(p => p.title?.toLowerCase().includes(q) || p.username?.toLowerCase().includes(q));
    const phoneMatches = phonebook.filter(p => p.name?.toLowerCase().includes(q) || p.phone?.toLowerCase().includes(q));
    const finMatches = finances.filter(f => f.title?.toLowerCase().includes(q) || f.bankName?.toLowerCase().includes(q) || f.accountNumber?.includes(q));
    const docMatches = docs.filter(d => d.title?.toLowerCase().includes(q) || d.docNumber?.includes(q));
    const imgMatches = images.filter(i => i.title?.toLowerCase().includes(q));
    
    searchHtml = `
      <div style="margin-top: 20px; display: flex; flex-direction: column; gap: 16px;">
        <h4 style="font-size: 0.9rem; color: var(--text-secondary); border-bottom: 1px solid rgba(255,255,255,0.05); padding-bottom: 8px;">
          Search Matches for "${state.searchQuery}"
        </h4>
        ${pwMatches.length > 0 ? `
          <div>
            <div style="font-size: 0.8rem; color: var(--accent-blue); font-weight: bold; text-transform: uppercase; margin-bottom: 6px;">Passwords</div>
            ${pwMatches.map(p => `<div class="password-checker-item" onclick="navigateTo('passwords')"><span>${p.title} <span style="color:var(--text-muted);">(${p.username})</span></span> ${ICONS.key}</div>`).join('')}
          </div>
        ` : ''}
        ${phoneMatches.length > 0 ? `
          <div>
            <div style="font-size: 0.8rem; color: var(--accent-green); font-weight: bold; text-transform: uppercase; margin-bottom: 6px;">Contacts</div>
            ${phoneMatches.map(p => `<div class="password-checker-item" onclick="navigateTo('phonebook')"><span>${p.name} <span style="color:var(--text-muted);">(${p.phone})</span></span> ${ICONS.phone}</div>`).join('')}
          </div>
        ` : ''}
        ${finMatches.length > 0 ? `
          <div>
            <div style="font-size: 0.8rem; color: var(--accent-purple); font-weight: bold; text-transform: uppercase; margin-bottom: 6px;">Banks & Wallets</div>
            ${finMatches.map(f => `<div class="password-checker-item" onclick="navigateTo('finances')" style="display:flex; justify-content:space-between; align-items:center;"><span>${f.title} <span style="color:var(--text-muted);">(${f.bankName} - ${f.accountNumber || f.walletMobile})</span></span> ${getFinIconMarkup(f.type, f.bankName)}</div>`).join('')}
          </div>
        ` : ''}
        ${docMatches.length > 0 ? `
          <div>
            <div style="font-size: 0.8rem; color: var(--accent-amber); font-weight: bold; text-transform: uppercase; margin-bottom: 6px;">Documents</div>
            ${docMatches.map(d => `<div class="password-checker-item" onclick="navigateTo('docs')"><span>${d.title} <span style="color:var(--text-muted);">(${d.docType})</span></span> ${ICONS.doc}</div>`).join('')}
          </div>
        ` : ''}
        ${imgMatches.length > 0 ? `
          <div>
            <div style="font-size: 0.8rem; color: var(--accent-amber); font-weight: bold; text-transform: uppercase; margin-bottom: 6px;">Encrypted Images</div>
            ${imgMatches.map(i => `<div class="password-checker-item" onclick="navigateTo('gallery')"><span>${i.title}</span> ${ICONS.image}</div>`).join('')}
          </div>
        ` : ''}
        ${pwMatches.length === 0 && phoneMatches.length === 0 && finMatches.length === 0 && docMatches.length === 0 && imgMatches.length === 0 ? `
          <div style="color: var(--text-muted); text-align: center; font-size: 0.9rem;">No records matched.</div>
        ` : ''}
      </div>
    `;
  }

  viewSlot.innerHTML = `
    <!-- Metrics -->
    <div class="metrics-row" style="grid-template-columns: repeat(5, 1fr);">
      <div class="metric-card" onclick="navigateTo('passwords')" style="cursor:pointer; padding: 16px;">
        <div class="metric-icon icon-blue">${ICONS.key}</div>
        <div>
          <div class="metric-value" style="font-size:1.3rem;">${passwords.length}</div>
          <div class="metric-label" style="font-size:0.75rem;">Passwords</div>
        </div>
      </div>
      <div class="metric-card" onclick="navigateTo('phonebook')" style="cursor:pointer; padding: 16px;">
        <div class="metric-icon icon-green">${ICONS.phone}</div>
        <div>
          <div class="metric-value" style="font-size:1.3rem;">${phonebook.length}</div>
          <div class="metric-label" style="font-size:0.75rem;">Contacts</div>
        </div>
      </div>
      <div class="metric-card" onclick="navigateTo('finances')" style="cursor:pointer; padding: 16px;">
        <div class="metric-icon icon-purple">${ICONS.card}</div>
        <div>
          <div class="metric-value" style="font-size:1.3rem;">${finances.length}</div>
          <div class="metric-label" style="font-size:0.75rem;">Wallets & Banks</div>
        </div>
      </div>
      <div class="metric-card" onclick="navigateTo('docs')" style="cursor:pointer; padding: 16px;">
        <div class="metric-icon icon-amber">${ICONS.doc}</div>
        <div>
          <div class="metric-value" style="font-size:1.3rem;">${docs.length}</div>
          <div class="metric-label" style="font-size:0.75rem;">Documents</div>
        </div>
      </div>
      <div class="metric-card" onclick="navigateTo('gallery')" style="cursor:pointer; padding: 16px;">
        <div class="metric-icon icon-purple" style="background:rgba(139, 92, 246, 0.15); color:var(--accent-purple);">${ICONS.image}</div>
        <div>
          <div class="metric-value" style="font-size:1.3rem;">${images.length}</div>
          <div class="metric-label" style="font-size:0.75rem;">Secure Photos</div>
        </div>
      </div>
    </div>

    <!-- Search Panel -->
    <div class="panel-card" style="margin-bottom: 30px;">
      <div class="input-group" style="margin:0;">
        <label class="input-label">Global Vault Search</label>
        <div class="input-wrapper">
          <input
            type="text"
            id="dash-search"
            class="input-field"
            placeholder="Search anything: websites, emails, bank accounts, CNIC..."
            value="${state.searchQuery}"
            style="padding-left: 46px;"
          />
          <span class="search-icon" style="left:16px; top:50%; transform:translateY(-50%); position:absolute;">${ICONS.search}</span>
        </div>
      </div>
      <div id="search-results-slot">${searchHtml}</div>
    </div>

    <div class="grid-cols-2">
      <!-- Password Generator -->
      <div class="panel-card">
        <h3 style="display:flex; align-items:center; gap:8px; margin-bottom:16px;">
          ${ICONS.refresh} Secure Password Generator
        </h3>
        <div style="display:flex; gap:10px; margin-bottom:20px;">
          <input
            type="text"
            id="gen-pw-output"
            readonly
            value="${state.pwGenerator.generated}"
            class="input-field"
            style="font-family: monospace; font-size:1.1rem; letter-spacing:0.05em;"
          />
          <button class="btn btn-secondary" onclick="vault.copyGenerated()" style="width:auto; padding:0 16px;" title="Copy">
            ${ICONS.copy}
          </button>
          <button class="btn btn-primary" onclick="vault.triggerGenerate()" style="width:auto; padding:0 16px;" title="Generate">
            ${ICONS.refresh}
          </button>
        </div>
        <div style="display:flex; flex-direction:column; gap:12px;">
          <div style="display:flex; justify-content:space-between; align-items:center;">
            <span style="font-size:0.9rem; color:var(--text-secondary);">Length: <span id="gen-len-label">${state.pwGenerator.length}</span></span>
            <input
              type="range"
              id="gen-len-range"
              min="8"
              max="32"
              value="${state.pwGenerator.length}"
              style="width:150px;"
            />
          </div>
          <div style="display:flex; justify-content:space-between;">
            <label style="display:flex; align-items:center; gap:8px; font-size:0.85rem; cursor:pointer;">
              <input type="checkbox" id="gen-upper" ${state.pwGenerator.upper ? 'checked' : ''} /> Uppercase
            </label>
            <label style="display:flex; align-items:center; gap:8px; font-size:0.85rem; cursor:pointer;">
              <input type="checkbox" id="gen-nums" ${state.pwGenerator.nums ? 'checked' : ''} /> Numbers
            </label>
            <label style="display:flex; align-items:center; gap:8px; font-size:0.85rem; cursor:pointer;">
              <input type="checkbox" id="gen-syms" ${state.pwGenerator.syms ? 'checked' : ''} /> Symbols
            </label>
          </div>
        </div>
      </div>

      <!-- Security Audit -->
      <div class="panel-card">
        <h3 style="display:flex; align-items:center; gap:8px; margin-bottom:16px;">
          ${ICONS.shield} Security Vault Health
        </h3>
        ${passwords.length + phonebook.length + finances.length + docs.length === 0 ? `
          <div style="color:var(--text-muted); text-align:center; padding:30px 0;">Your vault is empty.</div>
        ` : `
          <div style="display:flex; flex-direction:column; gap:16px;">
            <div style="display:flex; justify-content:space-between; align-items:center; background:rgba(255,255,255,0.02); padding:12px 16px; border-radius:12px; border:1px solid var(--border-glass);">
              <div>
                <div style="font-size:0.8rem; color:var(--text-muted);">SECURITY SCORE</div>
                <div style="font-size:1.5rem; font-weight:bold; color:${weakPasswords.length > 0 ? 'var(--accent-amber)' : 'var(--accent-green)'};">${score}</div>
              </div>
              <div style="text-align:right;">
                <div style="font-size:0.8rem; color:var(--text-muted);">WEAK PASSWORDS</div>
                <div style="font-size:1.2rem; font-weight:bold; color:${weakPasswords.length > 0 ? 'var(--accent-red)' : 'var(--accent-green)'};">${weakPasswords.length}</div>
              </div>
            </div>
            ${weakPasswords.length > 0 ? `
              <div>
                <div style="font-size:0.85rem; font-weight:600; color:var(--accent-amber); display:flex; align-items:center; gap:6px; margin-bottom:8px;">
                  ${ICONS.warning} Action Recommended:
                </div>
                <div style="max-height:110px; overflow-y:auto; display:flex; flex-direction:column; gap:6px; padding-right:4px;">
                  ${weakPasswords.map(p => `
                    <div style="display:flex; justify-content:space-between; padding:6px 10px; background:rgba(239, 68, 68, 0.05); border:1px solid rgba(239, 68, 68, 0.1); border-radius:6px; font-size:0.8rem;">
                      <span>${p.title} (${p.username})</span>
                      <span style="color:var(--accent-red); font-weight:bold;">Weak</span>
                    </div>
                  `).join('')}
                </div>
              </div>
            ` : `
              <div style="color:var(--accent-green); font-size:0.85rem; display:flex; align-items:center; gap:8px;">
                ${ICONS.check} All saved passwords are secure!
              </div>
            `}
          </div>
        `}
      </div>
    </div>
  `;

  if (!state.pwGenerator.generated) {
    generatePwString();
  }

  function generatePwString() {
    let charset = "abcdefghijklmnopqrstuvwxyz";
    if (state.pwGenerator.upper) charset += "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    if (state.pwGenerator.nums) charset += "0123456789";
    if (state.pwGenerator.syms) charset += "!@#$%^&*()_+-=[]{}|;:,.<>?";
    let res = '';
    for (let i = 0; i < state.pwGenerator.length; i++) {
      res += charset.charAt(Math.floor(Math.random() * charset.length));
    }
    state.pwGenerator.generated = res;
    const out = document.getElementById('gen-pw-output');
    if (out) out.value = res;
  }

  const searchInp = document.getElementById('dash-search');
  if (searchInp) {
    searchInp.addEventListener('input', (e) => {
      state.searchQuery = e.target.value;
      renderDashboard();
      const temp = document.getElementById('dash-search');
      if (temp) {
        temp.focus();
        temp.selectionStart = temp.selectionEnd = temp.value.length;
      }
    });
  }

  const genLen = document.getElementById('gen-len-range');
  if (genLen) {
    genLen.addEventListener('input', (e) => {
      state.pwGenerator.length = parseInt(e.target.value);
      document.getElementById('gen-len-label').innerText = state.pwGenerator.length;
      generatePwString();
    });
  }
  
  ['gen-upper', 'gen-nums', 'gen-syms'].forEach(id => {
    const cb = document.getElementById(id);
    if (cb) {
      cb.addEventListener('change', () => {
        state.pwGenerator.upper = document.getElementById('gen-upper').checked;
        state.pwGenerator.nums = document.getElementById('gen-nums').checked;
        state.pwGenerator.syms = document.getElementById('gen-syms').checked;
        generatePwString();
      });
    }
  });
}

// 4. Passwords View Renderer
function renderPasswords() {
  document.getElementById('content-title-slot').innerText = "My Stored Passwords";
  const viewSlot = document.getElementById('content-view-slot');
  
  const passwords = state.vaultData.passwords || [];
  
  const filtered = passwords.filter(p => {
    const q = state.searchQuery.toLowerCase();
    return p.title?.toLowerCase().includes(q) || 
           p.username?.toLowerCase().includes(q) || 
           p.url?.toLowerCase().includes(q) ||
           (p.recoveryEmail && p.recoveryEmail.toLowerCase().includes(q));
  });

  viewSlot.innerHTML = `
    <div class="vault-header-row">
      <div class="search-bar-container">
        <input
          type="text"
          id="pw-search"
          class="search-input"
          placeholder="Search passwords or emails..."
          value="${state.searchQuery}"
        />
        <span class="search-icon">${ICONS.search}</span>
      </div>
      <button class="add-btn" onclick="vault.openModal('password')">
        ${ICONS.plus} Add Password / Account
      </button>
    </div>

    ${filtered.length === 0 ? `
      <div style="text-align:center; padding:60px 0; color:var(--text-muted);">
        ${passwords.length === 0 ? "No passwords saved yet. Click 'Add Password' to start." : "No records match search."}
      </div>
    ` : `
      <div class="vault-grid">
        ${filtered.map(p => `
          <div class="vault-card">
            <div class="card-header">
              <div class="card-title-group">
                <div class="card-title-icon" style="color:var(--accent-blue);">${ICONS.key}</div>
                <div>
                  <div class="card-title-text" title="${p.title}">${p.title}</div>
                  ${p.url ? `<a href="${p.url.startsWith('http') ? p.url : `https://${p.url}`}" target="_blank" class="card-subtitle" style="display:flex;align-items:center;gap:4px;text-decoration:none;color:var(--accent-blue);">${p.url} ${ICONS.externalLink}</a>` : ''}
                </div>
              </div>
              <span class="strength-badge strength-strong" style="font-size:0.65rem; padding:2px 8px; background:rgba(255,255,255,0.05); color:var(--text-secondary);">${p.category || 'Personal'}</span>
            </div>

            <div class="card-body">
              <div class="card-field">
                <span class="field-label">${p.category === 'Email Account' ? 'Email Address' : 'Username'}</span>
                <div class="field-value-row">
                  <span class="field-value">${p.username}</span>
                  <button class="action-btn" onclick="copyToClipboard('${p.username.replace(/'/g, "\\'")}', 'Username copied')" title="Copy">${ICONS.copy}</button>
                </div>
              </div>

              <div class="card-field">
                <span class="field-label">Password</span>
                <div class="field-value-row">
                  <span class="field-value" style="letter-spacing:${state.visibleSecrets[p.id] ? 'normal' : '0.2em'}">${state.visibleSecrets[p.id] ? p.password : '••••••••••••'}</span>
                  <div style="display:flex; gap:4px;">
                    <button class="action-btn" onclick="toggleVisibility('${p.id}')">${state.visibleSecrets[p.id] ? ICONS.eyeOff : ICONS.eye}</button>
                    <button class="action-btn" onclick="copyToClipboard('${p.password.replace(/'/g, "\\'")}', 'Password copied')" title="Copy">${ICONS.copy}</button>
                  </div>
                </div>
              </div>

              <!-- ADVANCED UPGRADE: EMAIL ACCOUNT SPECIFIC DETAILS -->
              ${p.category === 'Email Account' && (p.recoveryEmail || p.recoveryPhone || p.backupCodes) ? `
                <div style="background:rgba(0,0,0,0.15); padding:10px; border-radius:8px; border:1px solid var(--border-glass); display:flex; flex-direction:column; gap:6px; margin-top:4px;">
                  <span style="font-size:0.75rem; font-weight:bold; color:var(--accent-blue); display:flex; align-items:center; gap:4px;">
                    ${ICONS.shield} Recovery & 2FA Info
                  </span>
                  ${p.recoveryEmail ? `
                    <div style="display:flex; justify-content:space-between; font-size:0.8rem;">
                      <span style="color:var(--text-muted);">Recovery Email:</span>
                      <div style="display:flex; gap:6px;">
                        <span>${p.recoveryEmail}</span>
                        <button class="action-btn" style="padding:0;" onclick="copyToClipboard('${p.recoveryEmail}', 'Recovery email copied')">${ICONS.copy}</button>
                      </div>
                    </div>
                  ` : ''}
                  ${p.recoveryPhone ? `
                    <div style="display:flex; justify-content:space-between; font-size:0.8rem;">
                      <span style="color:var(--text-muted);">Recovery Phone:</span>
                      <div style="display:flex; gap:6px;">
                        <span>${p.recoveryPhone}</span>
                        <button class="action-btn" style="padding:0;" onclick="copyToClipboard('${p.recoveryPhone}', 'Recovery phone copied')">${ICONS.copy}</button>
                      </div>
                    </div>
                  ` : ''}
                  ${p.backupCodes ? `
                    <div class="card-field" style="margin-top:4px; border-top:1px solid rgba(255,255,255,0.05); padding-top:4px;">
                      <span class="field-label" style="font-size:0.65rem;">2FA Backup / Recovery Codes</span>
                      <div class="field-value-row" style="padding:4px 8px;">
                        <span class="field-value" style="font-size:0.8rem;">${state.visibleSecrets[p.id + '_2fa'] ? p.backupCodes : '••••••••••••'}</span>
                        <div style="display:flex; gap:4px;">
                          <button class="action-btn" style="padding:0 4px;" onclick="toggleVisibility('${p.id}_2fa')">${state.visibleSecrets[p.id + '_2fa'] ? ICONS.eyeOff : ICONS.eye}</button>
                          <button class="action-btn" style="padding:0 4px;" onclick="copyToClipboard('${p.backupCodes.replace(/\n/g, ' ')}', 'Backup codes copied')">${ICONS.copy}</button>
                        </div>
                      </div>
                    </div>
                  ` : ''}
                </div>
              ` : ''}

              ${p.notes ? `
                <div class="card-field">
                  <span class="field-label">Notes</span>
                  <p style="font-size: 0.8rem; color: var(--text-secondary); background: rgba(0,0,0,0.1); padding: 8px 12px; borderRadius: 6px; white-space: pre-wrap;">${p.notes}</p>
                </div>
              ` : ''}
            </div>

            <div class="card-actions">
              <button class="action-btn btn-edit" onclick="vault.openEdit('password', '${p.id}')" title="Edit">${ICONS.edit}</button>
              <button class="action-btn btn-delete" onclick="vault.deleteItem('password', '${p.id}')" title="Delete">${ICONS.trash}</button>
            </div>
          </div>
        `).join('')}
      </div>
    `}
  `;

  const inp = document.getElementById('pw-search');
  if (inp) {
    inp.addEventListener('input', (e) => {
      state.searchQuery = e.target.value;
      renderPasswords();
      const temp = document.getElementById('pw-search');
      if (temp) {
        temp.focus();
        temp.selectionStart = temp.selectionEnd = temp.value.length;
      }
    });
  }
}

// 5. Phone Book View Renderer
function renderPhoneBook() {
  document.getElementById('content-title-slot').innerText = "Phone Directory";
  const viewSlot = document.getElementById('content-view-slot');
  
  const phonebook = state.vaultData.phonebook || [];
  
  const filtered = phonebook.filter(p => {
    const q = state.searchQuery.toLowerCase();
    return p.name?.toLowerCase().includes(q) || p.phone?.includes(q) || p.email?.toLowerCase().includes(q);
  });

  viewSlot.innerHTML = `
    <div class="vault-header-row">
      <div class="search-bar-container">
        <input
          type="text"
          id="phone-search"
          class="search-input"
          placeholder="Search contacts..."
          value="${state.searchQuery}"
        />
        <span class="search-icon">${ICONS.search}</span>
      </div>
      <button class="add-btn" onclick="vault.openModal('contact')">
        ${ICONS.plus} Add Contact
      </button>
    </div>

    ${filtered.length === 0 ? `
      <div style="text-align:center; padding:60px 0; color:var(--text-muted);">
        ${phonebook.length === 0 ? "No contacts saved yet. Click 'Add Contact' to start." : "No records match search."}
      </div>
    ` : `
      <div class="vault-grid">
        ${filtered.map(p => {
          const initials = p.name ? p.name.split(' ').map(n => n[0]).join('').substring(0, 2).toUpperCase() : '?';
          return `
            <div class="vault-card">
              <div class="card-header">
                <div class="card-title-group">
                  <div class="card-title-icon" style="background:rgba(16, 185, 129, 0.15); color:var(--accent-green); font-weight:800;">${initials}</div>
                  <div>
                    <div class="card-title-text" title="${p.name}">${p.name}</div>
                    <div class="card-subtitle" style="color:var(--accent-green); font-weight:600;">${p.relationship || 'Family'}</div>
                  </div>
                </div>
              </div>

              <div class="card-body">
                <div class="card-field">
                  <span class="field-label">Phone Number</span>
                  <div class="field-value-row">
                    <span class="field-value" style="font-weight:600;">${p.phone}</span>
                    <button class="action-btn" onclick="copyToClipboard('${p.phone}', 'Phone number copied')" title="Copy">${ICONS.copy}</button>
                  </div>
                </div>

                ${p.email ? `
                  <div class="card-field">
                    <span class="field-label">Email</span>
                    <div class="field-value-row">
                      <span class="field-value">${p.email}</span>
                      <button class="action-btn" onclick="copyToClipboard('${p.email}', 'Email copied')" title="Copy">${ICONS.copy}</button>
                    </div>
                  </div>
                ` : ''}

                ${p.address ? `
                  <div class="card-field">
                    <span class="field-label">Address</span>
                    <div style="display:flex; gap:8px; background:rgba(0,0,0,0.1); padding:8px 12px; border-radius:6px; font-size:0.8rem; color:var(--text-secondary);">
                      <span style="flex-shrink:0; margin-top:2px;">${ICONS.mapPin}</span>
                      <span>${p.address}</span>
                    </div>
                  </div>
                ` : ''}

                ${p.notes ? `
                  <div class="card-field">
                    <span class="field-label">Notes</span>
                    <p style="font-size: 0.8rem; color: var(--text-secondary); background: rgba(0,0,0,0.1); padding: 8px 12px; borderRadius: 6px; white-space: pre-wrap;">${p.notes}</p>
                  </div>
                ` : ''}
              </div>

              <div class="card-actions">
                <button class="action-btn btn-edit" onclick="vault.openEdit('contact', '${p.id}')" title="Edit">${ICONS.edit}</button>
                <button class="action-btn btn-delete" onclick="vault.deleteItem('contact', '${p.id}')" title="Delete">${ICONS.trash}</button>
              </div>
            </div>
          `;
        }).join('')}
      </div>
    `}
  `;

  const inp = document.getElementById('phone-search');
  if (inp) {
    inp.addEventListener('input', (e) => {
      state.searchQuery = e.target.value;
      renderPhoneBook();
      const temp = document.getElementById('phone-search');
      if (temp) {
        temp.focus();
        temp.selectionStart = temp.selectionEnd = temp.value.length;
      }
    });
  }
}

// 6. Finances View Renderer
function renderFinances() {
  document.getElementById('content-title-slot').innerText = "Banks & Mobile Wallets";
  const viewSlot = document.getElementById('content-view-slot');
  
  const finances = state.vaultData.finances || [];
  
  const filtered = finances.filter(f => {
    const q = state.searchQuery.toLowerCase();
    return f.title?.toLowerCase().includes(q) || f.bankName?.toLowerCase().includes(q) || f.walletProvider?.toLowerCase().includes(q);
  });

  viewSlot.innerHTML = `
    <div class="vault-header-row">
      <div class="search-bar-container">
        <input
          type="text"
          id="fin-search"
          class="search-input"
          placeholder="Search bank name or card number..."
          value="${state.searchQuery}"
        />
        <span class="search-icon">${ICONS.search}</span>
      </div>
      <button class="add-btn" onclick="vault.openModal('finance')">
        ${ICONS.plus} Add Wallet / Bank
      </button>
    </div>

    ${filtered.length === 0 ? `
      <div style="text-align:center; padding:60px 0; color:var(--text-muted);">
        ${finances.length === 0 ? "No financial records saved yet. Click 'Add Wallet / Bank' to start." : "No records match search."}
      </div>
    ` : `
      <div class="vault-grid">
        ${filtered.map(f => {
          let themeClass = 'card-generic';
          if (f.type === 'Wallet') {
            const prov = f.walletProvider?.toLowerCase() || '';
            if (prov.includes('easypaisa')) themeClass = 'card-easypaisa';
            else if (prov.includes('jazzcash')) themeClass = 'card-jazzcash';
            else if (prov.includes('sadapay')) themeClass = 'card-sadapay';
            else if (prov.includes('nayapay')) themeClass = 'card-nayapay';
          } else if (f.type === 'Bank Account') {
            if (f.bankName?.toLowerCase().includes('hbl')) themeClass = 'card-hbl';
          }

          let numDisplay = '';
          let holderDisplay = '';
          let footerSecret = '';
          let footerSecretLabel = '';

          if (f.type === 'Wallet') {
            numDisplay = f.walletMobile || '•••• ••• ••••';
            holderDisplay = f.walletTitle || 'Account Title';
            footerSecretLabel = 'App PIN';
            footerSecret = state.visibleSecrets[f.id] ? f.walletPin : '••••';
          } else if (f.type === 'Bank Account') {
            numDisplay = f.bankAccountNumber || 'Account Number';
            holderDisplay = f.bankAccountTitle || 'Account Title';
            footerSecretLabel = 'Branch';
            footerSecret = f.bankName || 'Active';
          } else if (f.type === 'Card') {
            const clean = (f.cardNumber || '').replace(/\s+/g, '');
            numDisplay = clean.match(/.{1,4}/g)?.join(' ') || '•••• •••• •••• ••••';
            holderDisplay = f.cardHolder || 'CARDHOLDER NAME';
            footerSecretLabel = 'Expires';
            footerSecret = f.cardExpiry || '••/••';
          }

          return `
            <div class="vault-card" style="gap:14px;">
              <!-- Visual Mock Card -->
              <div class="bank-card ${themeClass}">
                <div class="bank-card-header">
                  <div class="bank-logo-wrap">${getFinIconMarkup(f.type, f.walletProvider || f.bankName)}</div>
                  <div class="bank-card-type">${f.type === 'Wallet' ? `${f.walletProvider} Wallet` : f.type}</div>
                </div>

                <div class="bank-card-number">${numDisplay}</div>

                <div class="bank-card-footer">
                  <div class="bank-card-holder">
                    <span class="label">Holder</span>
                    <span class="val" style="font-size:0.8rem; max-width:140px; display:inline-block; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${holderDisplay}</span>
                  </div>
                  <div class="bank-card-expiry">
                    <span class="label">${footerSecretLabel}</span>
                    <span class="val">${footerSecret}</span>
                  </div>
                </div>
              </div>

              <!-- Data Details -->
              <div class="card-body" style="padding:0 6px;">
                <div style="display:flex; justify-content:space-between; align-items:center;">
                  <span style="font-weight:700; font-size:1rem;">${f.title}</span>
                </div>

                ${f.type === 'Wallet' ? `
                  <div class="card-field" style="margin-top:4px;">
                    <span class="field-label">Wallet PIN / Password</span>
                    <div class="field-value-row">
                      <span class="field-value">${state.visibleSecrets[f.id] ? f.walletPin : '••••'}</span>
                      <div style="display:flex; gap:4px;">
                        <button class="action-btn" onclick="toggleVisibility('${f.id}')">${state.visibleSecrets[f.id] ? ICONS.eyeOff : ICONS.eye}</button>
                        <button class="action-btn" onclick="copyToClipboard('${f.walletPin}', 'Wallet PIN copied')" title="Copy">${ICONS.copy}</button>
                      </div>
                    </div>
                  </div>
                ` : ''}

                ${f.type === 'Bank Account' ? `
                  ${f.bankIban ? `
                    <div class="card-field">
                      <span class="field-label">IBAN</span>
                      <div class="field-value-row">
                        <span class="field-value" style="font-size:0.8rem;">${f.bankIban}</span>
                        <button class="action-btn" onclick="copyToClipboard('${f.bankIban}', 'IBAN copied')" title="Copy">${ICONS.copy}</button>
                      </div>
                    </div>
                  ` : ''}
                  ${f.bankUsername || f.bankPassword ? `
                    <div style="background:rgba(0,0,0,0.15); padding:8px 10px; border-radius:8px; border:1px solid var(--border-glass); display:flex; flex-direction:column; gap:6px; margin-top:4px;">
                      <span style="font-size:0.75rem; font-weight:bold; color:var(--accent-blue); display:flex; align-items:center; gap:4px;">${ICONS.shield} Netbanking Login</span>
                      ${f.bankUsername ? `<div style="display:flex; justify-content:space-between; font-size:0.8rem;"><span style="color:var(--text-muted);">User:</span><span>${f.bankUsername}</span></div>` : ''}
                      ${f.bankPassword ? `<div style="display:flex; justify-content:space-between; font-size:0.8rem;"><span style="color:var(--text-muted);">Pass:</span><div style="display:flex; gap:6px;"><span>${state.visibleSecrets[f.id] ? f.bankPassword : '••••••'}</span><button class="action-btn" style="padding:0;" onclick="toggleVisibility('${f.id}')">${state.visibleSecrets[f.id] ? ICONS.eyeOff : ICONS.eye}</button><button class="action-btn" style="padding:0;" onclick="copyToClipboard('${f.bankPassword}', 'Netbanking password copied')">${ICONS.copy}</button></div></div>` : ''}
                    </div>
                  ` : ''}
                ` : ''}

                ${f.type === 'Card' ? `
                  <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
                    <div class="card-field">
                      <span class="field-label">CVV</span>
                      <div class="field-value-row">
                        <span class="field-value">${state.visibleSecrets[f.id] ? f.cardCvv : '•••'}</span>
                        <button class="action-btn" onclick="copyToClipboard('${f.cardCvv}', 'CVV copied')">${ICONS.copy}</button>
                      </div>
                    </div>
                    <div class="card-field">
                      <span class="field-label">ATM PIN</span>
                      <div class="field-value-row">
                        <span class="field-value">${state.visibleSecrets[f.id] ? f.cardPin : '••••'}</span>
                        <div style="display:flex; gap:2px;">
                          <button class="action-btn" onclick="toggleVisibility('${f.id}')">${state.visibleSecrets[f.id] ? ICONS.eyeOff : ICONS.eye}</button>
                          <button class="action-btn" onclick="copyToClipboard('${f.cardPin}', 'Card PIN copied')">${ICONS.copy}</button>
                        </div>
                      </div>
                    </div>
                  </div>
                ` : ''}

                ${f.notes ? `<p style="font-size:0.8rem; color:var(--text-secondary); background:rgba(0,0,0,0.1); padding:6px 10px; border-radius:6px; white-space:pre-wrap; margin-top:8px;">${f.notes}</p>` : ''}
              </div>

              <div class="card-actions" style="margin-top:auto;">
                <button class="action-btn btn-edit" onclick="vault.openEdit('finance', '${f.id}')" title="Edit">${ICONS.edit}</button>
                <button class="action-btn btn-delete" onclick="vault.deleteItem('finance', '${f.id}')" title="Delete">${ICONS.trash}</button>
              </div>
            </div>
          `;
        }).join('')}
      </div>
    `}
  `;

  const inp = document.getElementById('fin-search');
  if (inp) {
    inp.addEventListener('input', (e) => {
      state.searchQuery = e.target.value;
      renderFinances();
      const temp = document.getElementById('fin-search');
      if (temp) {
        temp.focus();
        temp.selectionStart = temp.selectionEnd = temp.value.length;
      }
    });
  }
}

// 7. Documents View Renderer
function renderDocs() {
  document.getElementById('content-title-slot').innerText = "Secure Documents & Notes";
  const viewSlot = document.getElementById('content-view-slot');
  
  const docs = state.vaultData.docs || [];
  const filtered = docs.filter(d => {
    const q = state.searchQuery.toLowerCase();
    return d.title?.toLowerCase().includes(q) || d.docNumber?.includes(q) || d.content?.toLowerCase().includes(q);
  });

  viewSlot.innerHTML = `
    <div class="vault-header-row">
      <div class="search-bar-container">
        <input
          type="text"
          id="docs-search"
          class="search-input"
          placeholder="Search CNIC or notes..."
          value="${state.searchQuery}"
        />
        <span class="search-icon">${ICONS.search}</span>
      </div>
      <button class="add-btn" onclick="vault.openModal('doc')">
        ${ICONS.plus} Add Document
      </button>
    </div>

    ${filtered.length === 0 ? `
      <div style="text-align:center; padding:60px 0; color:var(--text-muted);">
        ${docs.length === 0 ? "No secure documents saved yet. Click 'Add Document' to start." : "No records match search."}
      </div>
    ` : `
      <div class="vault-grid" style="grid-template-columns: repeat(auto-fill, minmax(340px, 1fr));">
        ${filtered.map(d => `
          <div class="vault-card" style="gap:12px;">
            <div class="card-header">
              <div class="card-title-group">
                <div class="card-title-icon" style="background:rgba(245, 158, 11, 0.15); color:var(--accent-amber);">${ICONS.doc}</div>
                <div>
                  <div class="card-title-text" title="${d.title}">${d.title}</div>
                  <div class="card-subtitle">${d.docType}</div>
                </div>
              </div>
            </div>

            <div class="card-body" style="flex-grow:1;">
              ${d.docType === 'CNIC' ? `
                <div style="display:flex; flex-direction:column; gap:8px;">
                  <div class="card-field">
                    <span class="field-label">CNIC Number</span>
                    <div class="field-value-row">
                      <span class="field-value" style="font-family:monospace; font-weight:bold;">${d.docNumber}</span>
                      <button class="action-btn" onclick="copyToClipboard('${d.docNumber}', 'CNIC Number copied')">${ICONS.copy}</button>
                    </div>
                  </div>
                  <div class="grid-cols-2" style="gap:8px;">
                    <div class="card-field"><span class="field-label">Name</span><div style="font-size:0.85rem; font-weight:600;">${d.cnicName}</div></div>
                    ${d.cnicDob ? `<div class="card-field"><span class="field-label">Date of Birth</span><div style="font-size:0.85rem;">${d.cnicDob}</div></div>` : ''}
                  </div>
                  <div class="grid-cols-2" style="gap:8px;">
                    ${d.cnicIssueDate ? `<div class="card-field"><span class="field-label">Issue Date</span><div style="font-size:0.85rem;">${d.cnicIssueDate}</div></div>` : ''}
                    ${d.cnicExpiryDate ? `<div class="card-field"><span class="field-label">Expiry Date</span><div style="font-size:0.85rem;">${d.cnicExpiryDate}</div></div>` : ''}
                  </div>
                  ${d.cnicFamilyNumber ? `<div class="card-field"><span class="field-label">Family Number</span><div class="field-value-row"><span class="field-value">${d.cnicFamilyNumber}</span><button class="action-btn" onclick="copyToClipboard('${d.cnicFamilyNumber}', 'Family number copied')">${ICONS.copy}</button></div></div>` : ''}
                </div>
              ` : ''}

              ${d.docType === 'Passport' ? `
                <div style="display:flex; flex-direction:column; gap:8px;">
                  <div class="card-field">
                    <span class="field-label">Passport Number</span>
                    <div class="field-value-row">
                      <span class="field-value" style="font-family:monospace; font-weight:bold;">${d.docNumber}</span>
                      <button class="action-btn" onclick="copyToClipboard('${d.docNumber}', 'Passport number copied')">${ICONS.copy}</button>
                    </div>
                  </div>
                  <div class="card-field"><span class="field-label">Name</span><div style="font-size:0.85rem; font-weight:600;">${d.passportName}</div></div>
                  <div class="grid-cols-2" style="gap:8px;">
                    <div class="card-field"><span class="field-label">Country</span><div style="font-size:0.85rem;">${d.passportCountry}</div></div>
                    ${d.passportExpiry ? `<div class="card-field"><span class="field-label">Expiry</span><div style="font-size:0.85rem;">${d.passportExpiry}</div></div>` : ''}
                  </div>
                </div>
              ` : ''}

              ${d.docType === 'Secure Note' ? `
                <div class="card-field" style="height:100%; min-height:120px;">
                  <span class="field-label">Note Content</span>
                  <div style="font-size:0.85rem; color:var(--text-secondary); background:rgba(0,0,0,0.15); padding:10px 12px; border-radius:8px; white-space:pre-wrap; height:130px; overflow-y:auto; border:1px solid var(--border-glass);">${d.content}</div>
                </div>
              ` : ''}
            </div>

            <div class="card-actions">
              ${d.docType === 'Secure Note' ? `<button class="action-btn" onclick="copyToClipboard(\`${d.content.replace(/`/g, '\\`').replace(/\$/g, '\\$')}\`, 'Note copied')" style="margin-right:auto;" title="Copy">${ICONS.copy}</button>` : ''}
              <button class="action-btn btn-edit" onclick="vault.openEdit('doc', '${d.id}')" title="Edit">${ICONS.edit}</button>
              <button class="action-btn btn-delete" onclick="vault.deleteItem('doc', '${d.id}')" title="Delete">${ICONS.trash}</button>
            </div>
          </div>
        `).join('')}
      </div>
    `}
  `;

  const inp = document.getElementById('docs-search');
  if (inp) {
    inp.addEventListener('input', (e) => {
      state.searchQuery = e.target.value;
      renderDocs();
      const temp = document.getElementById('docs-search');
      if (temp) {
        temp.focus();
        temp.selectionStart = temp.selectionEnd = temp.value.length;
      }
    });
  }
}

// 7.5 ADVANCED UPGRADE: Secure Gallery View Renderer
function renderGallery() {
  document.getElementById('content-title-slot').innerText = "Secure Photo Vault";
  const viewSlot = document.getElementById('content-view-slot');
  
  const images = state.vaultData.images || [];
  const filtered = images.filter(i => i.title?.toLowerCase().includes(state.searchQuery.toLowerCase()));

  viewSlot.innerHTML = `
    <!-- Drag/Dropzone -->
    <div class="dropzone" id="gallery-dropzone">
      <div style="font-size: 1.5rem; margin-bottom: 8px; color: var(--accent-blue); display:flex; align-items:center; justify-content:center; gap:8px;">
        ${ICONS.image} Select Personal Images
      </div>
      <p style="font-size:0.85rem; color:var(--text-secondary);">
        Select photos to compress and encrypt locally. Supported: PNG, JPG, JPEG, WEBP.
      </p>
      <input type="file" id="file-uploader" accept="image/*" multiple style="display:none;" />
    </div>

    <!-- Search filter -->
    <div class="vault-header-row">
      <div class="search-bar-container" style="width:100%; max-width:400px;">
        <input
          type="text"
          id="gallery-search"
          class="search-input"
          placeholder="Search encrypted photos..."
          value="${state.searchQuery}"
        />
        <span class="search-icon">${ICONS.search}</span>
      </div>
    </div>

    ${filtered.length === 0 ? `
      <div style="text-align:center; padding:40px 0; color:var(--text-muted);">
        ${images.length === 0 ? "No secure images uploaded yet. Select images above to start." : "No matching photos found."}
      </div>
    ` : `
      <div class="gallery-grid">
        ${filtered.map(i => `
          <div class="gallery-card" onclick="vault.openLightbox('${i.id}')">
            <img src="${i.dataUrl}" alt="${i.title}" loading="lazy" />
            <div class="gallery-card-overlay">
              <div class="gallery-title" title="${i.title}">${i.title}</div>
              <div style="display:flex; gap:6px;" onclick="event.stopPropagation();">
                <button class="action-btn" onclick="vault.downloadImage('${i.id}')" title="Download Decrypted" style="color:white; padding:4px;">${ICONS.download}</button>
                <button class="action-btn" onclick="vault.deleteImage('${i.id}')" title="Delete" style="color:var(--accent-red); padding:4px;">${ICONS.trash}</button>
              </div>
            </div>
          </div>
        `).join('')}
      </div>
    `}
  `;

  // Attach drag-drop handlers
  const dz = document.getElementById('gallery-dropzone');
  const fl = document.getElementById('file-uploader');
  
  if (dz && fl) {
    dz.addEventListener('click', () => fl.click());
    
    fl.addEventListener('change', async (e) => {
      const files = Array.from(e.target.files);
      if (files.length === 0) return;
      
      showToast(`Uploading and encrypting ${files.length} images...`);
      
      const newImages = [...(state.vaultData.images || [])];
      
      for (const file of files) {
        try {
          const compressedBase64 = await compressImage(file);
          const newImg = {
            id: 'img_' + Date.now() + '_' + Math.random().toString(36).substr(2, 9),
            title: file.name.substring(0, file.name.lastIndexOf('.')) || file.name,
            dataUrl: compressedBase64,
            createdAt: new Date().toISOString()
          };
          newImages.unshift(newImg);
        } catch (err) {
          console.error("Compression failed:", err);
          showToast(`Failed to upload ${file.name}`, "error");
        }
      }
      
      await saveVaultData({ ...state.vaultData, images: newImages });
      showToast(`${files.length} images encrypted successfully!`);
      renderGallery();
    });
  }

  const inp = document.getElementById('gallery-search');
  if (inp) {
    inp.addEventListener('input', (e) => {
      state.searchQuery = e.target.value;
      renderGallery();
      const temp = document.getElementById('gallery-search');
      if (temp) {
        temp.focus();
        temp.selectionStart = temp.selectionEnd = temp.value.length;
      }
    });
  }
}

// 7.6 ADVANCED UPGRADE: Lightbox Renderer
function renderLightbox() {
  const existing = document.getElementById('lightbox-overlay-element');
  if (existing) existing.remove();
  
  if (!state.lightboxImage) return;

  const lb = document.createElement('div');
  lb.id = 'lightbox-overlay-element';
  lb.className = 'lightbox-overlay';
  lb.innerHTML = `
    <div class="lightbox-content">
      <img src="${state.lightboxImage.dataUrl}" alt="${state.lightboxImage.title}" class="lightbox-img" />
      <button class="modal-close" onclick="vault.closeLightbox()" style="position:absolute; top:-25px; right:-25px; color:white; background:rgba(0,0,0,0.5);">${ICONS.close}</button>
    </div>
    <div style="color:white; margin-top:16px; font-weight:600; font-size:1.1rem; text-align:center;">
      ${state.lightboxImage.title}
    </div>
    <div class="lightbox-actions">
      <button class="btn btn-secondary" onclick="vault.downloadImage('${state.lightboxImage.id}')" style="width:auto; gap:8px;">
        ${ICONS.download} Save Decrypted Copy
      </button>
      <button class="btn btn-danger" onclick="vault.deleteImage('${state.lightboxImage.id}', true)" style="width:auto; gap:8px;">
        ${ICONS.trash} Delete Photo
      </button>
    </div>
  `;
  document.body.appendChild(lb);
}

// 8. Settings View Renderer
function renderSettings() {
  document.getElementById('content-title-slot').innerText = "Vault Control Panel";
  const viewSlot = document.getElementById('content-view-slot');

  // ADVANCED UPGRADE: Calculate localStorage consumption
  let totalBytes = 0;
  for (let key in localStorage) {
    if (localStorage.hasOwnProperty(key)) {
      totalBytes += (localStorage[key].length + key.length) * 2; // UTF-16 characters = 2 bytes approx
    }
  }
  const kbTotal = Math.round(totalBytes / 1024);
  const quotaLimit = 5120; // 5MB standard browser limit in KB
  const percentUsed = Math.min(100, Math.max(1, (kbTotal / quotaLimit) * 100));

  let fillBarColor = 'var(--accent-blue)';
  if (percentUsed > 85) fillBarColor = 'var(--accent-red)';
  else if (percentUsed > 60) fillBarColor = 'var(--accent-amber)';

  viewSlot.innerHTML = `
    <!-- Quota Bar Checker -->
    <div class="panel-card settings-section">
      <h3 class="settings-section-title" style="display:flex; align-items:center; gap:8px;">
        ${ICONS.shield} Storage Vault Allocation
      </h3>
      <div class="settings-row" style="flex-direction:column; align-items:start; padding:10px 0;">
        <div style="display:flex; justify-content:space-between; width:100%; font-size:0.9rem; font-weight:600;">
          <span style="color:var(--text-secondary);">Encrypted Storage Utilization</span>
          <span style="color:${fillBarColor};">${kbTotal} KB / ${quotaLimit} KB (${Math.round(percentUsed)}%)</span>
        </div>
        <div class="storage-track">
          <div class="storage-fill" style="width:${percentUsed}%; background-color:${fillBarColor}; box-shadow: 0 0 10px ${fillBarColor}40;"></div>
        </div>
        <p style="font-size:0.8rem; color:var(--text-muted); margin-top:8px;">
          Note: Photos are compressed automatically before encryption to ensure optimal local storage space.
        </p>
      </div>
    </div>

    <!-- Auto Lock settings -->
    <div class="panel-card settings-section">
      <h3 class="settings-section-title" style="display:flex; align-items:center; gap:8px;">
        ${ICONS.settings} Vault Timeout Options
      </h3>
      <div class="settings-row">
        <div class="settings-info">
          <div class="settings-name">Auto-Lock Inactivity Timeout</div>
          <div class="settings-desc">Lock the application automatically when you are inactive.</div>
        </div>
        <div class="settings-action">
          <select class="input-field" id="settings-timeout" style="width:180px; padding:10px 16px;">
            <option value="60000" ${state.autoLockTime === 60000 ? 'selected' : ''}>1 Minute</option>
            <option value="300000" ${state.autoLockTime === 300000 ? 'selected' : ''}>5 Minutes</option>
            <option value="900000" ${state.autoLockTime === 900000 ? 'selected' : ''}>15 Minutes</option>
            <option value="1800000" ${state.autoLockTime === 1800000 ? 'selected' : ''}>30 Minutes</option>
            <option value="0" ${state.autoLockTime === 0 ? 'selected' : ''}>Never Lock</option>
          </select>
        </div>
      </div>
    </div>

    <div class="grid-cols-2" style="align-items:start;">
      <!-- Change Master Password -->
      <div class="panel-card">
        <h3 class="settings-section-title" style="display:flex; align-items:center; gap:8px;">
          ${ICONS.key} Change Master Password
        </h3>
        <form id="change-pw-form">
          <div class="input-group">
            <label class="input-label">Current Master Password</label>
            <input type="password" id="cur-pw" class="input-field" required />
          </div>
          <div class="input-group">
            <label class="input-label">New Master Password</label>
            <input type="password" id="new-pw" class="input-field" placeholder="Min 8 characters" required />
          </div>
          <div class="input-group">
            <label class="input-label">Confirm New Password</label>
            <input type="password" id="confirm-new-pw" class="input-field" required />
          </div>
          <button type="submit" class="btn btn-primary" style="margin-top:10px;">Update Master Password</button>
        </form>
      </div>

      <div style="display:flex; flex-direction:column; gap:20px;">
        <!-- Backup -->
        <div class="panel-card">
          <h3 class="settings-section-title" style="display:flex; align-items:center; gap:8px;">
            ${ICONS.check} Vault Backup & Restore
          </h3>
          <p style="font-size:0.85rem; color:var(--text-secondary); margin-bottom:20px;">
            Export a highly secure, encrypted copy of your vault data that you can store in the cloud or external drives.
          </p>
          <div style="display:flex; flex-direction:column; gap:12px;">
            <button class="btn btn-secondary" onclick="vault.exportBackup()" style="gap:8px;">
              ${ICONS.copy} Export Encrypted Vault (.json)
            </button>
            <div style="position:relative;">
              <input type="file" id="import-file-inp" accept=".json" style="display:none;" />
              <label for="import-file-inp" class="btn btn-secondary" style="display:flex; gap:8px; cursor:pointer; border:1px solid var(--border-glass);">
                ${ICONS.plus} Import Vault Backup (.json)
              </label>
            </div>
          </div>
        </div>

        <!-- Danger Zone -->
        <div class="panel-card" style="border:1px solid rgba(239, 68, 68, 0.2);">
          <h3 class="settings-section-title" style="display:flex; align-items:center; gap:8px; color:var(--accent-red);">
            ${ICONS.warning} Danger Zone
          </h3>
          <p style="font-size:0.85rem; color:var(--text-secondary); margin-bottom:16px;">
            Permanently wipe all records from this application instance on this computer.
          </p>
          <button class="btn btn-danger" onclick="vault.wipeData()" style="gap:8px;">
            ${ICONS.trash} Wipe All Vault Data
          </button>
        </div>
      </div>
    </div>
  `;

  const timeoutSelect = document.getElementById('settings-timeout');
  if (timeoutSelect) {
    timeoutSelect.addEventListener('change', (e) => {
      const val = parseInt(e.target.value);
      state.autoLockTime = val;
      localStorage.setItem('vault_timeout', val.toString());
      resetActivityTimer();
      showToast(`Auto-lock timeout updated.`);
    });
  }

  const cpwForm = document.getElementById('change-pw-form');
  if (cpwForm) {
    cpwForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const current = document.getElementById('cur-pw').value;
      const newPassword = document.getElementById('new-pw').value;
      const confirm = document.getElementById('confirm-new-pw').value;

      if (newPassword.length < 8) {
        alert("New password must be at least 8 characters long.");
        return;
      }
      if (newPassword !== confirm) {
        alert("New passwords do not match.");
        return;
      }

      const savedHash = localStorage.getItem('vault_hash');
      const savedSalt = localStorage.getItem('vault_salt');
      const computedHash = await hashPassword(current, savedSalt);

      if (computedHash !== savedHash) {
        alert("Current master password is incorrect.");
        return;
      }

      try {
        const plainTextDb = JSON.stringify(state.vaultData);
        const encrypted = await encryptData(plainTextDb, newPassword);
        const newSalt = encrypted.salt;
        const newHash = await hashPassword(newPassword, newSalt);

        localStorage.setItem('vault_salt', newSalt);
        localStorage.setItem('vault_hash', newHash);
        localStorage.setItem('vault_data', JSON.stringify(encrypted));

        state.masterPassword = newPassword;
        showToast("Master password changed successfully!");
        renderSettings();
      } catch (err) {
        alert("Cryptography error. Failed to change password.");
      }
    });
  }

  const fileInp = document.getElementById('import-file-inp');
  if (fileInp) {
    fileInp.addEventListener('change', (e) => {
      const file = e.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = (event) => {
        try {
          const backup = JSON.parse(event.target.result);
          if (backup.app !== "SecureVaultBackup") {
            alert("Invalid backup file format.");
            return;
          }
          if (window.confirm("Importing this backup will overwrite ALL your current records. Proceed?")) {
            localStorage.setItem('vault_hash', backup.vault_hash);
            localStorage.setItem('vault_salt', backup.vault_salt);
            localStorage.setItem('vault_data', JSON.stringify(backup.vault_data));
            showToast("Database imported. Locking vault...");
            setTimeout(() => {
              lockVault("Backup imported successfully.");
            }, 1500);
          }
        } catch (err) {
          alert("Corrupted backup file.");
        }
      };
      reader.readAsText(file);
    });
  }
}

// --- GLOBAL MODALS HANDLER ---
function renderModal() {
  const existing = document.getElementById('modal-overlay-element');
  if (existing) existing.remove();
  
  if (!state.activeModal) return;

  const overlay = document.createElement('div');
  overlay.id = 'modal-overlay-element';
  overlay.className = 'modal-overlay';
  
  let modalBody = '';
  let titleText = '';

  const item = state.editItem || {};

  // Form HTML Generation depending on active modal
  if (state.activeModal === 'password') {
    titleText = state.editItem ? 'Edit Account Entry' : 'Add Account Entry';
    
    // ADVANCED UPGRADE: Render specialized email options in modal
    const emailFields = `
      <div id="email-extra-fields" style="background: rgba(0,0,0,0.1); border-radius: 12px; padding: 16px; margin: 10px 0 16px 0; border: 1px dashed var(--border-glass); display: ${item.category === 'Email Account' || (!state.editItem && document.getElementById('m-cat')?.value === 'Email Account') ? 'block' : 'none'};">
        <span style="font-size:0.8rem; font-weight:bold; color:var(--accent-blue); display:block; margin-bottom:12px;">Email Account Config (Google, Outlook, Yahoo)</span>
        <div class="grid-cols-2" style="gap:16px;">
          <div class="input-group" style="margin:0;">
            <label class="input-label" style="font-size:0.7rem;">Recovery Email Address</label>
            <input type="email" id="m-recovery-email" class="input-field" value="${item.recoveryEmail || ''}" placeholder="e.g. backup@gmail.com" />
          </div>
          <div class="input-group" style="margin:0;">
            <label class="input-label" style="font-size:0.7rem;">Recovery Phone Number</label>
            <input type="text" id="m-recovery-phone" class="input-field" value="${item.recoveryPhone || ''}" placeholder="e.g. +92 300 1234567" />
          </div>
        </div>
        <div class="input-group" style="margin:12px 0 0 0;">
          <label class="input-label" style="font-size:0.7rem;">2FA Backup / Recovery Codes</label>
          <textarea id="m-backup-codes" class="input-field" placeholder="List your backup codes (one per line)..." style="height:60px; resize:vertical; font-family:monospace; font-size:0.85rem;">${item.backupCodes || ''}</textarea>
        </div>
      </div>
    `;

    modalBody = `
      <form id="modal-form-pw">
        <div class="input-group">
          <label class="input-label">Title / App Name *</label>
          <input type="text" id="m-title" class="input-field" value="${item.title || ''}" placeholder="e.g. Google Main, Outlook Work" required />
        </div>
        <div class="input-group">
          <label class="input-label">Website URL</label>
          <input type="text" id="m-url" class="input-field" value="${item.url || ''}" placeholder="e.g. accounts.google.com" />
        </div>
        <div class="grid-cols-2">
          <div class="input-group">
            <label class="input-label">Category</label>
            <select id="m-cat" class="input-field" onchange="vault.handleCategoryChange(this.value)">
              <option value="Personal" ${item.category === 'Personal' ? 'selected' : ''}>Personal</option>
              <option value="Work" ${item.category === 'Work' ? 'selected' : ''}>Work</option>
              <option value="Social Media" ${item.category === 'Social Media' ? 'selected' : ''}>Social Media</option>
              <option value="Email Account" ${item.category === 'Email Account' ? 'selected' : ''}>Email Account</option>
              <option value="Finance" ${item.category === 'Finance' ? 'selected' : ''}>Finance</option>
              <option value="Entertainment" ${item.category === 'Entertainment' ? 'selected' : ''}>Entertainment</option>
              <option value="Shopping" ${item.category === 'Shopping' ? 'selected' : ''}>Shopping</option>
              <option value="Other" ${item.category === 'Other' ? 'selected' : ''}>Other</option>
            </select>
          </div>
          <div class="input-group">
            <label class="input-label" id="m-user-label">${item.category === 'Email Account' ? 'Email Address *' : 'Username / Email *'}</label>
            <input type="text" id="m-user" class="input-field" value="${item.username || ''}" required />
          </div>
        </div>
        ${emailFields}
        <div class="input-group">
          <label class="input-label">Password *</label>
          <div class="input-wrapper">
            <input type="text" id="m-pw" class="input-field" value="${item.password || ''}" required style="padding-right:76px;" />
            <button type="button" class="input-icon-btn" onclick="vault.generateFormPw()" style="right:8px;" title="Generate">${ICONS.refresh}</button>
          </div>
        </div>
        <div class="input-group">
          <label class="input-label">Notes</label>
          <textarea id="m-notes" class="input-field" placeholder="Any extra information (optional)..." style="height:70px; resize:none;">${item.notes || ''}</textarea>
        </div>
        <div class="modal-footer" style="padding-bottom:0; padding-right:0;">
          <button type="button" class="btn btn-secondary" onclick="vault.closeModal()" style="width:auto;">Cancel</button>
          <button type="submit" class="btn btn-primary" style="width:auto;">Save Entry</button>
        </div>
      </form>
    `;
  } else if (state.activeModal === 'contact') {
    titleText = state.editItem ? 'Edit Contact' : 'Add New Contact';
    modalBody = `
      <form id="modal-form-contact">
        <div class="input-group">
          <label class="input-label">Full Name *</label>
          <input type="text" id="m-c-name" class="input-field" value="${item.name || ''}" placeholder="e.g. Qaseem Khan" required />
        </div>
        <div class="grid-cols-2">
          <div class="input-group">
            <label class="input-label">Phone Number *</label>
            <input type="text" id="m-c-phone" class="input-field" value="${item.phone || ''}" placeholder="e.g. 03001234567" required />
          </div>
          <div class="input-group">
            <label class="input-label">Group Tag</label>
            <select id="m-c-rel" class="input-field">
              <option value="Family" ${item.relationship === 'Family' ? 'selected' : ''}>Family</option>
              <option value="Friends" ${item.relationship === 'Friends' ? 'selected' : ''}>Friends</option>
              <option value="Work" ${item.relationship === 'Work' ? 'selected' : ''}>Work</option>
              <option value="Emergency" ${item.relationship === 'Emergency' ? 'selected' : ''}>Emergency</option>
              <option value="Other" ${item.relationship === 'Other' ? 'selected' : ''}>Other</option>
            </select>
          </div>
        </div>
        <div class="input-group">
          <label class="input-label">Email Address</label>
          <input type="email" id="m-c-email" class="input-field" value="${item.email || ''}" placeholder="email@address.com" />
        </div>
        <div class="input-group">
          <label class="input-label">Address</label>
          <input type="text" id="m-c-addr" class="input-field" value="${item.address || ''}" placeholder="City, Pakistan" />
        </div>
        <div class="input-group">
          <label class="input-label">Notes</label>
          <textarea id="m-c-notes" class="input-field" style="height:70px; resize:none;">${item.notes || ''}</textarea>
        </div>
        <div class="modal-footer" style="padding-bottom:0; padding-right:0;">
          <button type="button" class="btn btn-secondary" onclick="vault.closeModal()" style="width:auto;">Cancel</button>
          <button type="submit" class="btn btn-primary" style="width:auto;">Save Contact</button>
        </div>
      </form>
    `;
  } else if (state.activeModal === 'finance') {
    titleText = state.editItem ? 'Edit Wallet / Bank Details' : 'Add Wallet / Bank Details';
    
    const tabSelector = !state.editItem ? `
      <div style="display:flex; gap:10px; margin-bottom:20px; background:rgba(0,0,0,0.2); padding:6px; border-radius:12px;">
        ${['Wallet', 'Bank Account', 'Card'].map(tabName => `
          <button type="button" class="btn" style="background:${state.activeFinanceTab === tabName ? 'var(--bg-tertiary)' : 'transparent'}; color:${state.activeFinanceTab === tabName ? 'var(--text-primary)' : 'var(--text-secondary)'}; border:none; padding:8px 16px; border-radius:8px; box-shadow:none; font-size:0.9rem;" onclick="vault.changeFinanceTab('${tabName}')">
            ${tabName === 'Wallet' ? 'Mobile Wallet' : tabName}
          </button>
        `).join('')}
      </div>
    ` : '';

    let formFields = '';
    
    if (state.activeFinanceTab === 'Wallet') {
      formFields = `
        <div class="grid-cols-2">
          <div class="input-group">
            <label class="input-label">Mobile Wallet *</label>
            <select id="m-f-provider" class="input-field">
              <option value="Easypaisa" ${item.walletProvider === 'Easypaisa' ? 'selected' : ''}>Easypaisa</option>
              <option value="JazzCash" ${item.walletProvider === 'JazzCash' ? 'selected' : ''}>JazzCash</option>
              <option value="SadaPay" ${item.walletProvider === 'SadaPay' ? 'selected' : ''}>SadaPay</option>
              <option value="NayaPay" ${item.walletProvider === 'NayaPay' ? 'selected' : ''}>NayaPay</option>
              <option value="Other" ${item.walletProvider === 'Other' ? 'selected' : ''}>Other</option>
            </select>
          </div>
          <div class="input-group">
            <label class="input-label">Registered Mobile No *</label>
            <input type="text" id="m-f-mobile" class="input-field" value="${item.walletMobile || ''}" placeholder="e.g. 03001234567" required />
          </div>
        </div>
        <div class="grid-cols-2">
          <div class="input-group">
            <label class="input-label">Account Title Name *</label>
            <input type="text" id="m-f-wtitle" class="input-field" value="${item.walletTitle || ''}" placeholder="Full Name" required />
          </div>
          <div class="input-group">
            <label class="input-label">App PIN / Login Password *</label>
            <input type="text" id="m-f-pin" class="input-field" value="${item.walletPin || ''}" placeholder="Wallet PIN" required />
          </div>
        </div>
      `;
    } else if (state.activeFinanceTab === 'Bank Account') {
      formFields = `
        <div class="grid-cols-2">
          <div class="input-group">
            <label class="input-label">Bank Name *</label>
            <select id="m-f-bank" class="input-field">
              <option value="HBL" ${item.bankName === 'HBL' ? 'selected' : ''}>HBL (Habib Bank)</option>
              <option value="Meezan Bank" ${item.bankName === 'Meezan Bank' ? 'selected' : ''}>Meezan Bank</option>
              <option value="Bank Alfalah" ${item.bankName === 'Bank Alfalah' ? 'selected' : ''}>Bank Alfalah</option>
              <option value="UBL" ${item.bankName === 'UBL' ? 'selected' : ''}>UBL</option>
              <option value="Allied Bank" ${item.bankName === 'Allied Bank' ? 'selected' : ''}>Allied Bank</option>
              <option value="MCB" ${item.bankName === 'MCB' ? 'selected' : ''}>MCB</option>
              <option value="Standard Chartered" ${item.bankName === 'Standard Chartered' ? 'selected' : ''}>Standard Chartered</option>
              <option value="Other" ${item.bankName === 'Other' ? 'selected' : ''}>Other</option>
            </select>
          </div>
          <div class="input-group">
            <label class="input-label">Account Number *</label>
            <input type="text" id="m-f-accnum" class="input-field" value="${item.bankAccountNumber || ''}" placeholder="Account No" required />
          </div>
        </div>
        <div class="grid-cols-2">
          <div class="input-group">
            <label class="input-label">Account Title Name *</label>
            <input type="text" id="m-f-acctitle" class="input-field" value="${item.bankAccountTitle || ''}" required />
          </div>
          <div class="input-group">
            <label class="input-label">IBAN</label>
            <input type="text" id="m-f-iban" class="input-field" value="${item.bankIban || ''}" placeholder="PK00..." />
          </div>
        </div>
        <div style="background:rgba(0,0,0,0.1); border-radius:12px; padding:12px; margin-bottom:14px; border:1px solid var(--border-glass);">
          <span style="font-size:0.75rem; font-weight:bold; color:var(--accent-blue); display:block; margin-bottom:10px;">Netbanking Login Details</span>
          <div class="grid-cols-2" style="gap:12px;">
            <div class="input-group" style="margin:0;"><label class="input-label" style="font-size:0.7rem;">Username</label><input type="text" id="m-f-user" class="input-field" value="${item.bankUsername || ''}" /></div>
            <div class="input-group" style="margin:0;"><label class="input-label" style="font-size:0.7rem;">Password</label><input type="text" id="m-f-pass" class="input-field" value="${item.bankPassword || ''}" /></div>
          </div>
        </div>
      `;
    } else if (state.activeFinanceTab === 'Card') {
      formFields = `
        <div class="grid-cols-2">
          <div class="input-group">
            <label class="input-label">Card Network *</label>
            <select id="m-f-cardnet" class="input-field">
              <option value="Visa" ${item.cardIssuer === 'Visa' ? 'selected' : ''}>Visa</option>
              <option value="Mastercard" ${item.cardIssuer === 'Mastercard' ? 'selected' : ''}>Mastercard</option>
              <option value="PayPak" ${item.cardIssuer === 'PayPak' ? 'selected' : ''}>PayPak</option>
              <option value="UnionPay" ${item.cardIssuer === 'UnionPay' ? 'selected' : ''}>UnionPay</option>
              <option value="Other" ${item.cardIssuer === 'Other' ? 'selected' : ''}>Other</option>
            </select>
          </div>
          <div class="input-group">
            <label class="input-label">Cardholder Name *</label>
            <input type="text" id="m-f-cardholder" class="input-field" value="${item.cardHolder || ''}" placeholder="NAME ON CARD" required />
          </div>
        </div>
        <div class="input-group">
          <label class="input-label">Card Number *</label>
          <input type="text" id="m-f-cardnum" class="input-field" value="${item.cardNumber || ''}" placeholder="16-digit card number" maxLength="19" required />
        </div>
        <div style="display:grid; grid-template-columns:1fr 1fr 1fr; gap:12px;">
          <div class="input-group"><label class="input-label">Expiry (MM/YY) *</label><input type="text" id="m-f-expiry" class="input-field" value="${item.cardExpiry || ''}" placeholder="MM/YY" maxLength="5" required /></div>
          <div class="input-group"><label class="input-label">CVV *</label><input type="text" id="m-f-cvv" class="input-field" value="${item.cardCvv || ''}" placeholder="3 digits" maxLength="4" required /></div>
          <div class="input-group"><label class="input-label">ATM PIN</label><input type="text" id="m-f-cardpin" class="input-field" value="${item.cardPin || ''}" placeholder="4 digits" maxLength="6" /></div>
        </div>
      `;
    }

    modalBody = `
      <form id="modal-form-finance">
        ${tabSelector}
        <div class="input-group">
          <label class="input-label">Custom Display Label</label>
          <input type="text" id="m-f-title" class="input-field" value="${item.title || ''}" placeholder="e.g. Easypaisa Personal, Salary Account" />
        </div>
        ${formFields}
        <div class="input-group">
          <label class="input-label">Notes</label>
          <textarea id="m-f-notes" class="input-field" style="height:70px; resize:none;">${item.notes || ''}</textarea>
        </div>
        <div class="modal-footer" style="padding-bottom:0; padding-right:0;">
          <button type="button" class="btn btn-secondary" onclick="vault.closeModal()" style="width:auto;">Cancel</button>
          <submit class="btn btn-primary" style="width:auto; cursor:pointer;" onclick="document.getElementById('modal-form-finance').requestSubmit()">Save details</submit>
        </div>
      </form>
    `;
  } else if (state.activeModal === 'doc') {
    titleText = state.editItem ? 'Edit Document Info' : 'Add Secure Document';
    const tabSelector = !state.editItem ? `
      <div style="display:flex; gap:10px; margin-bottom:20px; background:rgba(0,0,0,0.2); padding:6px; border-radius:12px;">
        ${['CNIC', 'Passport', 'Secure Note'].map(tabName => `
          <button type="button" class="btn" style="background:${state.activeDocTab === tabName ? 'var(--bg-tertiary)' : 'transparent'}; color:${state.activeDocTab === tabName ? 'var(--text-primary)' : 'var(--text-secondary)'}; border:none; padding:8px 16px; border-radius:8px; box-shadow:none; font-size:0.9rem;" onclick="vault.changeDocTab('${tabName}')">
            ${tabName === 'Secure Note' ? 'Secure Note' : tabName}
          </button>
        `).join('')}
      </div>
    ` : '';

    let formFields = '';
    
    if (state.activeDocTab === 'CNIC') {
      formFields = `
        <div class="grid-cols-2">
          <div class="input-group">
            <label class="input-label">CNIC Number *</label>
            <input type="text" id="m-d-cnicnum" class="input-field" value="${item.docNumber || ''}" placeholder="xxxxx-xxxxxxx-x" required />
          </div>
          <div class="input-group">
            <label class="input-label">Full Name *</label>
            <input type="text" id="m-d-cnicname" class="input-field" value="${item.cnicName || ''}" required />
          </div>
        </div>
        <div class="grid-cols-2">
          <div class="input-group"><label class="input-label">Date of Birth</label><input type="date" id="m-d-dob" class="input-field" value="${item.cnicDob || ''}" /></div>
          <div class="input-group"><label class="input-label">Family Number (on back)</label><input type="text" id="m-d-family" class="input-field" value="${item.cnicFamilyNumber || ''}" /></div>
        </div>
        <div class="grid-cols-2">
          <div class="input-group"><label class="input-label">Issue Date</label><input type="date" id="m-d-issue" class="input-field" value="${item.cnicIssueDate || ''}" /></div>
          <div class="input-group"><label class="input-label">Expiry Date</label><input type="date" id="m-d-expiry" class="input-field" value="${item.cnicExpiryDate || ''}" /></div>
        </div>
      `;
    } else if (state.activeDocTab === 'Passport') {
      formFields = `
        <div class="grid-cols-2">
          <div class="input-group">
            <label class="input-label">Passport Number *</label>
            <input type="text" id="m-d-passnum" class="input-field" value="${item.docNumber || ''}" required />
          </div>
          <div class="input-group">
            <label class="input-label">Full Name *</label>
            <input type="text" id="m-d-passname" class="input-field" value="${item.passportName || ''}" required />
          </div>
        </div>
        <div class="grid-cols-2">
          <div class="input-group"><label class="input-label">Issuing Country</label><input type="text" id="m-d-passcountry" class="input-field" value="${item.passportCountry || 'Pakistan'}" /></div>
          <div class="input-group"><label class="input-label">Expiry Date</label><input type="date" id="m-d-passexpiry" class="input-field" value="${item.passportExpiry || ''}" /></div>
        </div>
      `;
    } else if (state.activeDocTab === 'Secure Note') {
      formFields = `
        <div class="input-group">
          <label class="input-label">Note Content *</label>
          <textarea id="m-d-content" class="input-field" placeholder="Enter secure encrypted note text..." style="height:180px; resize:vertical; font-family:monospace;" required>${item.content || ''}</textarea>
        </div>
      `;
    }

    modalBody = `
      <form id="modal-form-doc">
        ${tabSelector}
        <div class="input-group">
          <label class="input-label">Custom Label Name</label>
          <input type="text" id="m-d-title" class="input-field" value="${item.title || ''}" placeholder="e.g. My Personal Note, CNIC Copy" />
        </div>
        ${formFields}
        <div class="modal-footer" style="padding-bottom:0; padding-right:0;">
          <button type="button" class="btn btn-secondary" onclick="vault.closeModal()" style="width:auto;">Cancel</button>
          <submit class="btn btn-primary" style="width:auto; cursor:pointer;" onclick="document.getElementById('modal-form-doc').requestSubmit()">Save document</submit>
        </div>
      </form>
    `;
  }

  overlay.innerHTML = `
    <div class="modal-content">
      <div class="modal-header">
        <h3>${titleText}</h3>
        <button class="modal-close" onclick="vault.closeModal()">${ICONS.close}</button>
      </div>
      <div class="modal-body">
        ${modalBody}
      </div>
    </div>
  `;
  
  document.body.appendChild(overlay);

  const pwF = document.getElementById('modal-form-pw');
  if (pwF) {
    pwF.addEventListener('submit', (e) => {
      e.preventDefault();
      const title = document.getElementById('m-title').value;
      const url = document.getElementById('m-url').value;
      const category = document.getElementById('m-cat').value;
      const username = document.getElementById('m-user').value;
      const password = document.getElementById('m-pw').value;
      const notes = document.getElementById('m-notes').value;
      
      let recoveryEmail = '';
      let recoveryPhone = '';
      let backupCodes = '';
      
      if (category === 'Email Account') {
        recoveryEmail = document.getElementById('m-recovery-email').value;
        recoveryPhone = document.getElementById('m-recovery-phone').value;
        backupCodes = document.getElementById('m-backup-codes').value;
      }
      
      const db = state.vaultData.passwords || [];
      let updated;
      
      if (state.editItem) {
        updated = db.map(p => p.id === state.editItem.id ? { 
          ...p, title, url, category, username, password, notes, recoveryEmail, recoveryPhone, backupCodes, updatedAt: new Date().toISOString() 
        } : p);
        showToast("Entry updated successfully.");
      } else {
        const newItem = {
          id: 'pw_' + Date.now() + '_' + Math.random().toString(36).substr(2, 9),
          title, url, category, username, password, notes, recoveryEmail, recoveryPhone, backupCodes,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        };
        updated = [newItem, ...db];
        showToast("Entry added successfully.");
      }
      
      saveVaultData({ ...state.vaultData, passwords: updated });
      closeModal();
    });
  }

  const conF = document.getElementById('modal-form-contact');
  if (conF) {
    conF.addEventListener('submit', (e) => {
      e.preventDefault();
      const name = document.getElementById('m-c-name').value;
      const phone = document.getElementById('m-c-phone').value;
      const relationship = document.getElementById('m-c-rel').value;
      const email = document.getElementById('m-c-email').value;
      const address = document.getElementById('m-c-addr').value;
      const notes = document.getElementById('m-c-notes').value;
      
      const db = state.vaultData.phonebook || [];
      let updated;
      
      if (state.editItem) {
        updated = db.map(p => p.id === state.editItem.id ? { ...p, name, phone, relationship, email, address, notes, updatedAt: new Date().toISOString() } : p);
        showToast("Contact updated.");
      } else {
        const newItem = {
          id: 'con_' + Date.now() + '_' + Math.random().toString(36).substr(2, 9),
          name, phone, relationship, email, address, notes,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        };
        updated = [newItem, ...db];
        showToast("Contact added.");
      }
      
      saveVaultData({ ...state.vaultData, phonebook: updated });
      closeModal();
    });
  }

  const finF = document.getElementById('modal-form-finance');
  if (finF) {
    finF.addEventListener('submit', (e) => {
      e.preventDefault();
      const customTitle = document.getElementById('m-f-title').value;
      const notes = document.getElementById('m-f-notes').value;
      
      let newItem = {
        id: state.editItem ? state.editItem.id : 'fin_' + Date.now() + '_' + Math.random().toString(36).substr(2, 9),
        type: state.activeFinanceTab,
        notes,
        updatedAt: new Date().toISOString()
      };

      if (state.activeFinanceTab === 'Wallet') {
        const provider = document.getElementById('m-f-provider').value;
        const mobile = document.getElementById('m-f-mobile').value;
        const wtitle = document.getElementById('m-f-wtitle').value;
        const pin = document.getElementById('m-f-pin').value;
        
        newItem.title = customTitle || `${provider} Wallet`;
        newItem.walletProvider = provider;
        newItem.walletMobile = mobile;
        newItem.walletTitle = wtitle;
        newItem.walletPin = pin;
      } else if (state.activeFinanceTab === 'Bank Account') {
        const bank = document.getElementById('m-f-bank').value;
        const accnum = document.getElementById('m-f-accnum').value;
        const acctitle = document.getElementById('m-f-acctitle').value;
        const iban = document.getElementById('m-f-iban').value;
        const user = document.getElementById('m-f-user').value;
        const pass = document.getElementById('m-f-pass').value;

        newItem.title = customTitle || `${bank} Account`;
        newItem.bankName = bank;
        newItem.bankAccountNumber = accnum;
        newItem.bankAccountTitle = acctitle;
        newItem.bankIban = iban;
        newItem.bankUsername = user;
        newItem.bankPassword = pass;
      } else if (state.activeFinanceTab === 'Card') {
        const network = document.getElementById('m-f-cardnet').value;
        const holder = document.getElementById('m-f-cardholder').value;
        const num = document.getElementById('m-f-cardnum').value.replace(/\s/g, '');
        const expiry = document.getElementById('m-f-expiry').value;
        const cvv = document.getElementById('m-f-cvv').value;
        const cardpin = document.getElementById('m-f-cardpin').value;

        newItem.title = customTitle || `${network} Card`;
        newItem.cardIssuer = network;
        newItem.cardHolder = holder;
        newItem.cardNumber = num;
        newItem.cardExpiry = expiry;
        newItem.cardCvv = cvv;
        newItem.cardPin = cardpin;
      }

      const db = state.vaultData.finances || [];
      let updated;
      
      if (state.editItem) {
        updated = db.map(f => f.id === state.editItem.id ? { ...f, ...newItem } : f);
        showToast("Financial record updated.");
      } else {
        newItem.createdAt = new Date().toISOString();
        updated = [newItem, ...db];
        showToast("Financial record added.");
      }

      saveVaultData({ ...state.vaultData, finances: updated });
      closeModal();
    });

    const cardInp = document.getElementById('m-f-cardnum');
    if (cardInp) {
      cardInp.addEventListener('input', (e) => {
        let v = e.target.value.replace(/\s+/g, '').replace(/[^0-9]/gi, '');
        let matches = v.match(/\d{4,16}/g);
        let match = (matches && matches[0]) || '';
        let parts = [];
        for (let i = 0, len = match.length; i < len; i += 4) {
          parts.push(match.substring(i, i + 4));
        }
        e.target.value = parts.length > 0 ? parts.join(' ') : v;
      });
    }
  }

  const docF = document.getElementById('modal-form-doc');
  if (docF) {
    docF.addEventListener('submit', (e) => {
      e.preventDefault();
      const customTitle = document.getElementById('m-d-title').value;
      
      let newItem = {
        id: state.editItem ? state.editItem.id : 'doc_' + Date.now() + '_' + Math.random().toString(36).substr(2, 9),
        docType: state.activeDocTab,
        updatedAt: new Date().toISOString()
      };

      if (state.activeDocTab === 'CNIC') {
        const num = document.getElementById('m-d-cnicnum').value;
        const name = document.getElementById('m-d-cnicname').value;
        const dob = document.getElementById('m-d-dob').value;
        const fam = document.getElementById('m-d-family').value;
        const issue = document.getElementById('m-d-issue').value;
        const expiry = document.getElementById('m-d-expiry').value;

        newItem.title = customTitle || `CNIC: ${name}`;
        newItem.docNumber = num;
        newItem.cnicName = name;
        newItem.cnicDob = dob;
        newItem.cnicFamilyNumber = fam;
        newItem.cnicIssueDate = issue;
        newItem.cnicExpiryDate = expiry;
      } else if (state.activeDocTab === 'Passport') {
        const num = document.getElementById('m-d-passnum').value;
        const name = document.getElementById('m-d-passname').value;
        const country = document.getElementById('m-d-passcountry').value;
        const expiry = document.getElementById('m-d-passexpiry').value;

        newItem.title = customTitle || `Passport: ${name}`;
        newItem.docNumber = num;
        newItem.passportName = name;
        newItem.passportCountry = country;
        newItem.passportExpiry = expiry;
      } else if (state.activeDocTab === 'Secure Note') {
        const content = document.getElementById('m-d-content').value;
        newItem.title = customTitle || "Secure Note";
        newItem.content = content;
      }

      const db = state.vaultData.docs || [];
      let updated;
      
      if (state.editItem) {
        updated = db.map(d => d.id === state.editItem.id ? { ...d, ...newItem } : d);
        showToast("Document updated.");
      } else {
        newItem.createdAt = new Date().toISOString();
        updated = [newItem, ...db];
        showToast("Document added.");
      }

      saveVaultData({ ...state.vaultData, docs: updated });
      closeModal();
    });

    const cnicInp = document.getElementById('m-d-cnicnum');
    if (cnicInp) {
      cnicInp.addEventListener('input', (e) => {
        let v = e.target.value.replace(/\s+/g, '').replace(/[^0-9]/gi, '');
        let parts = [];
        if (v.length > 0) parts.push(v.substring(0, 5));
        if (v.length > 5) parts.push(v.substring(5, 12));
        if (v.length > 12) parts.push(v.substring(12, 13));
        e.target.value = parts.join('-');
      });
    }
  }
}

function closeModal() {
  state.activeModal = null;
  state.editItem = null;
  const overlay = document.getElementById('modal-overlay-element');
  if (overlay) overlay.remove();
}

// Global modal helpers connected to window namespace
window.vault = {
  lock: () => lockVault(),
  openModal: (type) => {
    state.activeModal = type;
    state.editItem = null;
    state.activeFinanceTab = 'Wallet';
    state.activeDocTab = 'CNIC';
    renderModal();
    resetActivityTimer();
  },
  openEdit: (type, id) => {
    state.activeModal = type;
    let item = null;
    if (type === 'password') item = state.vaultData.passwords.find(p => p.id === id);
    else if (type === 'contact') item = state.vaultData.phonebook.find(p => p.id === id);
    else if (type === 'finance') {
      item = state.vaultData.finances.find(f => f.id === id);
      state.activeFinanceTab = item.type;
    } else if (type === 'doc') {
      item = state.vaultData.docs.find(d => d.id === id);
      state.activeDocTab = item.docType;
    }
    state.editItem = item;
    renderModal();
    resetActivityTimer();
  },
  deleteItem: (type, id) => {
    if (!window.confirm("Delete this entry?")) return;
    
    let key = '';
    let msg = '';
    if (type === 'password') { key = 'passwords'; msg = 'Password deleted.'; }
    else if (type === 'contact') { key = 'phonebook'; msg = 'Contact deleted.'; }
    else if (type === 'finance') { key = 'finances'; msg = 'Financial card deleted.'; }
    else if (type === 'doc') { key = 'docs'; msg = 'Document deleted.'; }

    const updated = state.vaultData[key].filter(x => x.id !== id);
    saveVaultData({ ...state.vaultData, [key]: updated });
    showToast(msg);
    render();
    resetActivityTimer();
  },
  closeModal: () => {
    closeModal();
    resetActivityTimer();
  },
  changeFinanceTab: (tabName) => {
    state.activeFinanceTab = tabName;
    renderModal();
    resetActivityTimer();
  },
  changeDocTab: (tabName) => {
    state.activeDocTab = tabName;
    renderModal();
    resetActivityTimer();
  },
  generateFormPw: () => {
    const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()_+-=";
    let res = "";
    for (let i = 0; i < 16; i++) {
      res += charset.charAt(Math.floor(Math.random() * charset.length));
    }
    const inp = document.getElementById('m-pw');
    if (inp) inp.value = res;
    resetActivityTimer();
  },
  
  // ADVANCED UPGRADE: Email template category check
  handleCategoryChange: (value) => {
    const extra = document.getElementById('email-extra-fields');
    const label = document.getElementById('m-user-label');
    if (extra && label) {
      if (value === 'Email Account') {
        extra.style.display = 'block';
        label.innerText = 'Email Address *';
      } else {
        extra.style.display = 'none';
        label.innerText = 'Username / Email *';
      }
    }
  },

  // ADVANCED UPGRADE: Lightbox open/close
  openLightbox: (id) => {
    const img = state.vaultData.images.find(i => i.id === id);
    if (!img) return;
    state.lightboxImage = img;
    renderLightbox();
    resetActivityTimer();
  },
  closeLightbox: () => {
    state.lightboxImage = null;
    const lb = document.getElementById('lightbox-overlay-element');
    if (lb) lb.remove();
    resetActivityTimer();
  },

  // ADVANCED UPGRADE: Gallery actions
  deleteImage: (id, fromLightbox = false) => {
    if (!window.confirm("Are you sure you want to permanently delete this secure photo?")) return;
    const updated = state.vaultData.images.filter(img => img.id !== id);
    saveVaultData({ ...state.vaultData, images: updated });
    showToast("Photo deleted.");
    
    if (fromLightbox) {
      window.vault.closeLightbox();
    }
    renderGallery();
  },

  downloadImage: (id) => {
    const img = state.vaultData.images.find(i => i.id === id);
    if (!img) return;
    
    try {
      const downloadAnchor = document.createElement('a');
      downloadAnchor.setAttribute("href", img.dataUrl);
      downloadAnchor.setAttribute("download", `${img.title}.jpg`);
      document.body.appendChild(downloadAnchor);
      downloadAnchor.click();
      downloadAnchor.remove();
      showToast("Photo downloaded successfully.");
    } catch (err) {
      alert("Failed to download image.");
    }
  },
  
  // Dashboard Widget Actions
  triggerGenerate: () => {
    let charset = "abcdefghijklmnopqrstuvwxyz";
    if (state.pwGenerator.upper) charset += "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    if (state.pwGenerator.nums) charset += "0123456789";
    if (state.pwGenerator.syms) charset += "!@#$%^&*()_+-=[]{}|;:,.<>?";
    let res = '';
    for (let i = 0; i < state.pwGenerator.length; i++) {
      res += charset.charAt(Math.floor(Math.random() * charset.length));
    }
    state.pwGenerator.generated = res;
    const out = document.getElementById('gen-pw-output');
    if (out) out.value = res;
    resetActivityTimer();
  },
  copyGenerated: () => {
    const text = state.pwGenerator.generated;
    if (text) {
      copyToClipboard(text, "Generated password copied!");
    }
  },
  
  // Settings view helpers
  exportBackup: () => {
    try {
      const backup = {
        app: "SecureVaultBackup",
        version: "1.0.0",
        timestamp: new Date().toISOString(),
        vault_hash: localStorage.getItem('vault_hash'),
        vault_salt: localStorage.getItem('vault_salt'),
        vault_data: JSON.parse(localStorage.getItem('vault_data') || '{}')
      };
      const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(backup, null, 2));
      const downloadAnchor = document.createElement('a');
      downloadAnchor.setAttribute("href", dataStr);
      downloadAnchor.setAttribute("download", `secure_vault_backup_${new Date().toISOString().slice(0,10)}.json`);
      document.body.appendChild(downloadAnchor);
      downloadAnchor.click();
      downloadAnchor.remove();
      showToast('Backup file downloaded.');
    } catch (err) {
      alert("Failed to export backup.");
    }
    resetActivityTimer();
  },
  wipeData: () => {
    if (window.confirm("WARNING: This will permanently delete ALL data. This CANNOT be undone.\n\nProceed?")) {
      const check = window.prompt("Type 'DELETE EVERYTHING' to confirm:");
      if (check === 'DELETE EVERYTHING') {
        localStorage.clear();
        showToast('All local data wiped.');
        setTimeout(() => { window.location.reload(); }, 1500);
      } else {
        alert("Verification failed. Wipe cancelled.");
      }
    }
    resetActivityTimer();
  }
};

// --- MAIN RENDER CYCLE ---
function render() {
  if (!state.isUnlocked) {
    renderLockScreen();
    return;
  }
  
  renderAppShell();
  
  if (state.view === 'dashboard') renderDashboard();
  else if (state.view === 'passwords') renderPasswords();
  else if (state.view === 'phonebook') renderPhoneBook();
  else if (state.view === 'finances') renderFinances();
  else if (state.view === 'docs') renderDocs();
  else if (state.view === 'gallery') renderGallery();
  else if (state.view === 'settings') renderSettings();
}

// --- BOOTSTRAP APP ---
window.addEventListener('DOMContentLoaded', () => {
  const savedTimeout = localStorage.getItem('vault_timeout');
  if (savedTimeout) {
    state.autoLockTime = parseInt(savedTimeout);
  }
  render();
});
