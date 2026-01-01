const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcrypt');
const cors = require('cors');
const bodyParser = require('body-parser');

const app = express();
const port = 3000;

app.use(cors());
app.use(bodyParser.json({ limit: '10mb' }));
app.use(express.static('public'));

// Update these with your MySQL credentials
const dbConfig = {
  host: 'localhost',
  user: 'root',
  password: 'password',  // Change this
  database: 'secure_app',
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
};

const pool = mysql.createPool(dbConfig);

// Register endpoint
app.post('/register', async (req, res) => {
  const { username, email, password, publicKey } = req.body;
  if (!username || !email || !password || !publicKey) {
    return res.status(400).json({ error: 'Missing required fields' });
  }
  try {
    const hash = await bcrypt.hash(password, 10);
    const [result] = await pool.execute(
      'INSERT INTO users (username, email, password_hash, rsa_public_key) VALUES (?, ?, ?, ?)',
      [username, email, hash, publicKey]
    );
    res.json({ id: result.insertId, message: 'Registration successful' });
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY') {
      res.status(400).json({ error: 'Username or email already exists' });
    } else {
      res.status(500).json({ error: err.message });
    }
  }
});

// Login endpoint
app.post('/login', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: 'Missing credentials' });
  }
  try {
    const [rows] = await pool.execute('SELECT * FROM users WHERE username = ?', [username]);
    if (rows.length === 0) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    const user = rows[0];
    const match = await bcrypt.compare(password, user.password_hash);
    if (!match) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    res.json({ id: user.id, username: user.username, publicKey: user.rsa_public_key });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Store encrypted message
app.post('/store', async (req, res) => {
  const { userId, encryptedData, encryptedAesKey } = req.body;
  if (!userId || !encryptedData || !encryptedAesKey) {
    return res.status(400).json({ error: 'Missing required fields' });
  }
  try {
    const [result] = await pool.execute(
      'INSERT INTO messages (user_id, encrypted_data, encrypted_aes_key, created_at) VALUES (?, ?, ?, NOW())',
      [userId, encryptedData, encryptedAesKey]
    );
    res.json({ id: result.insertId, message: 'Message stored securely' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Retrieve messages
app.get('/messages/:userId', async (req, res) => {
  const { userId } = req.params;
  try {
    const [rows] = await pool.execute(
      'SELECT id, encrypted_data, encrypted_aes_key, created_at FROM messages WHERE user_id = ? ORDER BY created_at DESC',
      [userId]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.listen(port, () => {
  console.log(`Server running on http://localhost:${port}`);
});