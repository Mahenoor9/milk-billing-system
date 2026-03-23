
# 🥛 Milk Billing & Procurement System (Admin Module)

## 📌 Overview

This project implements the **Admin Login & Role Control module** for a Milk Billing and Procurement System.
It focuses on **secure authentication, session management, and admin-level access control**.

---

## 🚀 Features Implemented

### 🔐 Secure Admin Authentication

* Admin login with **bcrypt password hashing**
* **JWT-based authentication**
* Role enforced as **ADMIN only**

---

### 🖥️ Admin Dashboard

* Dashboard loads after successful login
* Protected route (accessible only with valid token)
* Displays system data (milk collected, payments, users, alerts)

---

### 🚫 Failed Login Tracking

* All failed login attempts are logged
* Includes timestamp and attempt details

---

### ⏳ Session Management

* JWT tokens expire after **30 minutes**
* Ensures automatic session timeout

---

### 👥 Concurrent Session Tracking

* Active admin sessions are tracked
* Displays number of active logins

---

### 🔁 Password Reset

* Admin can reset password via UI
* Password is securely re-hashed using bcrypt

---

### 📜 Audit Logging

* Admin actions (like login and dashboard access) are logged in console
* Provides traceability for system usage

---

### 🛑 Admin Protection

* Admin account cannot be deactivated
* Ensures continuous system control

---

### 🧭 Module Navigation (UI)

* Sidebar includes:

  * Dashboard
  * Billing *(placeholder)*
  * Procurement *(placeholder)*
  * Users *(placeholder)*

---

## 🛠️ Tech Stack

* **Backend:** Node.js, Express.js
* **Authentication:** JWT (jsonwebtoken), bcryptjs
* **Frontend:** HTML, Tailwind CSS
* **Security:** Helmet, Rate Limiting

---

## 📂 Project Structure

```
milkbillingsys/
│
├── server.js
├── authRoutes.js
├── dashboardRoutes.js
├── authMiddleware.js
│
└── public/
    ├── login.html
    ├── dashboard.html
    ├── billing.html
    ├── procurement.html
    └── users.html
```

---

## ⚙️ Installation & Setup

### 1️⃣ Install dependencies

```bash
npm install
```

### 2️⃣ Run the server

```bash
node server.js
```

### 3️⃣ Open in browser

```
http://localhost:3000/login.html
```

---

## 🔑 Default Admin Credentials

```
Email: admin@milksys.com
Password: Admin@123
```

---

## 🧪 Testing

* ✔ Login with correct credentials
* ❌ Try wrong password (check logs)
* 🔁 Reset password and login again
* 🔐 Access dashboard with/without token

---

## ⚠️ Notes

* This project is **assignment-level implementation**
* Database is simulated using in-memory objects
* Modules like Billing, Procurement, and Users are **UI placeholders**

---

## 🚀 Future Enhancements

* Integrate real database (PostgreSQL / MongoDB)
* Implement full CRUD for users and billing
* Add email-based password reset
* Advanced audit logging system
* Multi-role support

---

## 👩‍💻 Author

Developed as part of an academic assignment for demonstrating **secure admin authentication and system control**.
=======

