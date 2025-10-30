require('dotenv').config();
const express = require('express');
const jwt = require('jsonwebtoken');

const app = express();
app.use(express.json());

const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET;

// =========================================
// 1. Dummy Users
// =========================================
const users = [
  { id: 1, username: 'admin', password: 'admin123', role: 'Admin' },
  { id: 2, username: 'moderator', password: 'mod123', role: 'Moderator' },
  { id: 3, username: 'user', password: 'user123', role: 'User' },
];

// =========================================
// 2. Login Route - Returns JWT
// =========================================
app.post('/login', (req, res) => {
  const { username, password } = req.body;

  const user = users.find(u => u.username === username && u.password === password);
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });

  const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: '1h' });

  res.json({ message: 'Login successful', token });
});

// =========================================
// 3. JWT Verification Middleware
// =========================================
const verifyToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  if (!authHeader) return res.status(401).json({ error: 'No token provided' });

  const token = authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Invalid token format' });

  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) return res.status(403).json({ error: 'Failed to authenticate token' });
    req.user = decoded; // Save decoded token
    next();
  });
};

// =========================================
// 4. Role-Based Authorization Middleware
// =========================================
const authorizeRoles = (...allowedRoles) => {
  return (req, res, next) => {
    if (!req.user) return res.status(401).json({ error: 'User not authenticated' });
    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ error: `Access denied: Requires ${allowedRoles.join(', ')}` });
    }
    next();
  };
};

// =========================================
// 5. Protected Routes
// =========================================
app.get('/admin-dashboard', verifyToken, authorizeRoles('Admin'), (req, res) => {
  res.json({ message: '✅ Welcome to Admin Dashboard', user: req.user });
});

app.get('/moderator-tools', verifyToken, authorizeRoles('Admin', 'Moderator'), (req, res) => {
  res.json({ message: '✅ Welcome to Moderator Tools', user: req.user });
});

app.get('/user-profile', verifyToken, authorizeRoles('Admin', 'Moderator', 'User'), (req, res) => {
  res.json({ message: '✅ Welcome to User Profile', user: req.user });
});

// =========================================
// 6. Start Server
// =========================================
app.listen(PORT, () => console.log(`🚀 Server running on http://localhost:${PORT}`));
