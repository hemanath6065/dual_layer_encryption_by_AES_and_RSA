// Global variables
let currentUser = null;
let privateKey = null;
let sidebarOpen = true;

// Utility: ArrayBuffer <-> Base64
function arrayBufferToBase64(buffer) {
  let binary = '';
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToArrayBuffer(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

// Generate RSA key pair (2048-bit)
async function generateRSAKeyPair() {
  return await window.crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256'
    },
    true,
    ['encrypt', 'decrypt']
  );
}

// Tab switching for auth
document.querySelectorAll('.tab-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById(`${btn.dataset.tab}-tab`).classList.add('active');
  });
});

// Register
document.getElementById('register-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const username = document.getElementById('reg-username').value.trim();
  const email = document.getElementById('reg-email').value.trim();
  const password = document.getElementById('reg-password').value;
  if (password.length < 8) {
    alert('Password must be at least 8 characters');
    return;
  }
  try {
    const keyPair = await generateRSAKeyPair();
    const publicKeyExported = await window.crypto.subtle.exportKey('spki', keyPair.publicKey);
    const publicKeyBase64 = arrayBufferToBase64(publicKeyExported);
    const privateKeyExported = await window.crypto.subtle.exportKey('pkcs8', keyPair.privateKey);
    localStorage.setItem('privateKey', arrayBufferToBase64(privateKeyExported));  // Demo storage
    const res = await fetch('/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, email, password, publicKey: publicKeyBase64 })
    });
    const data = await res.json();
    if (res.ok) {
      alert('Registration successful! Please log in.');
      document.getElementById('register-form').reset();
    } else {
      alert(data.error);
    }
  } catch (err) {
    alert('Registration failed: ' + err.message);
  }
});

// Login
document.getElementById('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const username = document.getElementById('login-username').value.trim();
  const password = document.getElementById('login-password').value;
  try {
    const res = await fetch('/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    const data = await res.json();
    if (res.ok) {
      currentUser = { id: data.id, username: data.username, publicKey: data.publicKey };
      const privateKeyBase64 = localStorage.getItem('privateKey');
      if (!privateKeyBase64) {
        alert('Private key not found. Register again to generate a new key pair.');
        return;
      }
      const privateKeyExported = base64ToArrayBuffer(privateKeyBase64);
      privateKey = await window.crypto.subtle.importKey(
        'pkcs8',
        privateKeyExported,
        { name: 'RSA-OAEP', hash: 'SHA-256' },
        true,
        ['decrypt']
      );
      document.getElementById('user-name').textContent = `@${currentUser.username}`;
      document.getElementById('auth-section').style.display = 'none';
      document.getElementById('dashboard').style.display = 'flex';
      loadMessages();
    } else {
      alert(data.error);
    }
  } catch (err) {
    alert('Login failed: ' + err.message);
  }
});

// Encrypt & Send
document.getElementById('encrypt-btn').addEventListener('click', async () => {
  const message = document.getElementById('message-text').value.trim();
  if (!message) {
    alert('Please enter a message');
    return;
  }
  try {
    // Generate AES key
    const aesKey = await window.crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt']
    );
    // Encrypt with AES-GCM
    const encoder = new TextEncoder();
    const encoded = encoder.encode(message);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encryptedData = await window.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      aesKey,
      encoded
    );
    // Prep full encrypted data (IV + ciphertext)
    const fullEncryptedBuffer = new ArrayBuffer(iv.byteLength + encryptedData.byteLength);
    const fullEncrypted = new Uint8Array(fullEncryptedBuffer);
    fullEncrypted.set(iv, 0);
    fullEncrypted.set(new Uint8Array(encryptedData), iv.byteLength);
    const encryptedDataBase64 = arrayBufferToBase64(fullEncryptedBuffer);
    // Encrypt AES key with RSA public
    const publicKeyExported = base64ToArrayBuffer(currentUser.publicKey);
    const rsaPublicKey = await window.crypto.subtle.importKey(
      'spki',
      publicKeyExported,
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      true,
      ['encrypt']
    );
    const aesKeyExported = await window.crypto.subtle.exportKey('raw', aesKey);
    const encryptedAesKey = await window.crypto.subtle.encrypt(
      { name: 'RSA-OAEP' },
      rsaPublicKey,
      aesKeyExported
    );
    const encryptedAesKeyBase64 = arrayBufferToBase64(encryptedAesKey);
    // Store
    const res = await fetch('/store', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: currentUser.id, encryptedData: encryptedDataBase64, encryptedAesKey: encryptedAesKeyBase64 })
    });
    const storeData = await res.json();
    if (res.ok) {
      document.getElementById('message-text').value = '';
      loadMessages();  // Reload to show new message
    } else {
      alert(storeData.error || 'Storage failed');
    }
  } catch (err) {
    alert('Encryption failed: ' + err.message);
  }
});

// Load messages and update UI
async function loadMessages() {
  try {
    const res = await fetch(`/messages/${currentUser.id}`);
    if (!res.ok) throw new Error('Failed to fetch messages');
    const messages = await res.json();
    
    // Update sidebar previews
    const sidebarList = document.getElementById('messages-list');
    sidebarList.innerHTML = messages.length ? '' : '<div class="message-preview"><p>No secure messages yet.</p></div>';
    messages.slice(0, 10).forEach((msg) => {  // Limit to recent 10 for sidebar
      const div = document.createElement('div');
      div.className = 'message-preview';
      div.innerHTML = `
        <div>
          <strong>ID: ${msg.id}</strong>
          <p style="font-size: 12px; color: var(--text-secondary);">${new Date(msg.created_at).toLocaleString()}</p>
        </div>
        <i class="fas fa-lock"></i>
      `;
      div.addEventListener('click', () => scrollToMessage(msg.id));  // Optional: scroll to message
      sidebarList.appendChild(div);
    });

    // Update chat bubbles
    const chat = document.getElementById('chat-messages');
    chat.innerHTML = messages.length ? '' : '<p style="text-align: center; color: var(--text-secondary);">Start a secure conversation</p>';
    messages.reverse().forEach((msg) => {  // Newest at bottom
      const bubble = document.createElement('div');
      bubble.className = 'message-bubble encrypted';
      bubble.id = `msg-${msg.id}`;
      bubble.innerHTML = `
        <div class="message-header">
          <span>${new Date(msg.created_at).toLocaleTimeString()}</span>
          <button class="decrypt-btn" onclick="decryptAndReveal('${msg.id}', '${msg.encrypted_data}', '${msg.encrypted_aes_key}')">
            <i class="fas fa-eye"></i> Reveal
          </button>
        </div>
        <div class="message-content">🔒 Encrypted Message</div>
      `;
      chat.appendChild(bubble);
    });
    chat.scrollTop = chat.scrollHeight;  // Auto-scroll to bottom
  } catch (err) {
    console.error(err);
    alert('Failed to load messages');
  }
}

// Decrypt and reveal inline
window.decryptAndReveal = async (msgId, encryptedDataBase64, encryptedAesKeyBase64) => {
  try {
    const fullEncryptedBuffer = base64ToArrayBuffer(encryptedDataBase64);
    const fullEncryptedBytes = new Uint8Array(fullEncryptedBuffer);
    const iv = fullEncryptedBytes.slice(0, 12);
    const encryptedContent = fullEncryptedBytes.slice(12).buffer;
    // Decrypt AES key
    const encryptedAesKey = base64ToArrayBuffer(encryptedAesKeyBase64);
    const aesKeyExported = await window.crypto.subtle.decrypt(
      { name: 'RSA-OAEP' },
      privateKey,
      encryptedAesKey
    );
    const aesKey = await window.crypto.subtle.importKey(
      'raw',
      aesKeyExported,
      { name: 'AES-GCM' },
      true,
      ['decrypt']
    );
    // Decrypt data
    const decrypted = await window.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      aesKey,
      encryptedContent
    );
    const decoder = new TextDecoder();
    const message = decoder.decode(decrypted);
    
    // Update UI inline
    const bubble = document.getElementById(`msg-${msgId}`);
    const header = bubble.querySelector('.message-header');
    const content = bubble.querySelector('.message-content');
    header.innerHTML = `<span>${new Date().toLocaleTimeString()} (Revealed)</span>`;
    content.textContent = message;
    bubble.classList.remove('encrypted');
    bubble.classList.add('revealed');
  } catch (err) {
    alert('Decryption failed: ' + err.message);
  }
};

// Optional: Scroll to message on sidebar click
function scrollToMessage(msgId) {
  const msgEl = document.getElementById(`msg-${msgId}`);
  if (msgEl) {
    msgEl.scrollIntoView({ behavior: 'smooth' });
  }
}

// Sidebar toggle (mobile)
document.getElementById('toggle-sidebar').addEventListener('click', () => {
  const sidebar = document.querySelector('.sidebar');
  sidebar.classList.toggle('collapsed');
  sidebarOpen = !sidebarOpen;
});

// Auto-resize textarea
document.getElementById('message-text').addEventListener('input', (e) => {
  e.target.style.height = 'auto';
  e.target.style.height = Math.min(e.target.scrollHeight, 100) + 'px';
});

// Logout
document.getElementById('logout').addEventListener('click', () => {
  currentUser = null;
  privateKey = null;
  document.getElementById('dashboard').style.display = 'none';
  document.getElementById('auth-section').style.display = 'flex';
  document.querySelector('.tab-btn').click();  // Default to register
  document.getElementById('login-form').reset();
  document.getElementById('register-form').reset();
  if (sidebarOpen) document.querySelector('.sidebar').classList.remove('collapsed');
});