const express = require('express');
const router = express.Router();
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");

// fake DB
let adminUser = {
  email: "admin@milksys.com",
  password: bcrypt.hashSync("Admin@123", 10),
  role: "ADMIN",
  isActive: true
};

// tracking
let failedAttempts = [];
let activeSessions = [];

// login
router.post('/login', (req, res) => {
  const { email, password } = req.body;

  if (!adminUser.isActive) {
    return res.status(403).json({ error: "Admin cannot be deactivated" });
  }

  if (email !== adminUser.email) {
    failedAttempts.push({ email, time: new Date() });
    console.log("❌ Failed login attempt:", email);
    return res.status(401).json({ error: "Invalid credentials" });
  }

  const isMatch = bcrypt.compareSync(password, adminUser.password);

  if (!isMatch) {
    failedAttempts.push({ email, time: new Date() });
    console.log("❌ Wrong password attempt");
    return res.status(401).json({ error: "Invalid credentials" });
  }

  const token = jwt.sign(
    { email: adminUser.email, role: adminUser.role },
    "SECRET_KEY",
    { expiresIn: "30m" }
  );

  activeSessions.push({
    email,
    token,
    loginTime: new Date()
  });

  console.log("✅ Successful login");
  console.log("👥 Active sessions:", activeSessions.length);

  res.json({ token });
});

// password reset
router.post('/reset-password', (req, res) => {
  const { newPassword } = req.body;

  adminUser.password = bcrypt.hashSync(newPassword, 10);

  console.log("🔁 Password reset successful");

  res.json({ message: "Password updated successfully" });
});

// ✅ MUST BE LAST
module.exports = router;