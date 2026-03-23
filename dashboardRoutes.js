const express = require('express');
const router = express.Router();
const verifyToken = require('./authMiddleware');

// 🔐 Protected route
router.get('/', verifyToken, (req, res) => {

  console.log(`[AUDIT] Dashboard accessed by ${req.user.email}`);

  res.json({
    milk_collected: 1200,
    payments: 50000,
    active_users: 25,
    alerts: "System running normally"
  });
});

module.exports = router;