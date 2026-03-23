const bcrypt = require('bcrypt');
const crypto = require('crypto');
const db = require('../config/database');

const SALT_ROUNDS = 12;
const SESSION_TIMEOUT_MINUTES = 30;
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_DURATION_MINUTES = 15;

class AuthService {

    async hashPassword(password) {
        return await bcrypt.hash(password, SALT_ROUNDS);
    }

    async comparePassword(password, hash) {
        return await bcrypt.compare(password, hash);
    }

    generateSessionToken() {
        return crypto.randomBytes(32).toString('hex');
    }

    generateResetToken() {
        return crypto.randomBytes(32).toString('hex');
    }

    async checkAccountLockout(username) {
        const lockoutThreshold = new Date(Date.now() - LOCKOUT_DURATION_MINUTES * 60 * 1000);

        const result = await db.query(
            `SELECT COUNT(*) as failed_count
             FROM login_attempts
             WHERE username = $1
             AND success = false
             AND attempt_time > $2`,
            [username, lockoutThreshold]
        );

        const failedCount = parseInt(result.rows[0].failed_count);

        if (failedCount >= MAX_FAILED_ATTEMPTS) {
            return {
                locked: true,
                message: `Account locked due to ${MAX_FAILED_ATTEMPTS} failed attempts. Try again after ${LOCKOUT_DURATION_MINUTES} minutes.`
            };
        }

        return { locked: false };
    }

    async logLoginAttempt(username, ipAddress, userAgent, success, failureReason = null) {
        await db.query(
            `INSERT INTO login_attempts (username, ip_address, user_agent, success, failure_reason)
             VALUES ($1, $2, $3, $4, $5)`,
            [username, ipAddress, userAgent, success, failureReason]
        );
    }

    async login(username, password, ipAddress, userAgent) {
        try {
            const lockoutStatus = await this.checkAccountLockout(username);
            if (lockoutStatus.locked) {
                await this.logLoginAttempt(username, ipAddress, userAgent, false, 'Account locked');
                return { success: false, error: lockoutStatus.message };
            }

            const userResult = await db.query(
                `SELECT id, username, email, password_hash, role, is_active, last_login
                 FROM users
                 WHERE username = $1`,
                [username]
            );

            if (userResult.rows.length === 0) {
                await this.logLoginAttempt(username, ipAddress, userAgent, false, 'User not found');
                return { success: false, error: 'Invalid username or password' };
            }

            const user = userResult.rows[0];

            if (!user.is_active) {
                await this.logLoginAttempt(username, ipAddress, userAgent, false, 'Account inactive');
                return { success: false, error: 'Account is inactive' };
            }

            if (user.role !== 'ADMIN') {
                await this.logLoginAttempt(username, ipAddress, userAgent, false, 'Not an admin');
                return { success: false, error: 'Access denied. Admin role required.' };
            }

            const passwordMatch = await this.comparePassword(password, user.password_hash);

            if (!passwordMatch) {
                await this.logLoginAttempt(username, ipAddress, userAgent, false, 'Invalid password');
                return { success: false, error: 'Invalid username or password' };
            }

            const sessionToken = this.generateSessionToken();
            const expiresAt = new Date(Date.now() + SESSION_TIMEOUT_MINUTES * 60 * 1000);

            await db.query(
                `INSERT INTO sessions (user_id, session_token, ip_address, user_agent, expires_at)
                 VALUES ($1, $2, $3, $4, $5)`,
                [user.id, sessionToken, ipAddress, userAgent, expiresAt]
            );

            await db.query(
                `UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = $1`,
                [user.id]
            );

            await this.logLoginAttempt(username, ipAddress, userAgent, true);

            await this.auditLog(user.id, 'LOGIN', 'Authentication', null, null, null, null, ipAddress, userAgent);

            return {
                success: true,
                user: {
                    id: user.id,
                    username: user.username,
                    email: user.email,
                    role: user.role
                },
                sessionToken,
                expiresAt
            };

        } catch (error) {
            console.error('Login error:', error);
            return { success: false, error: 'An error occurred during login' };
        }
    }

    async validateSession(sessionToken) {
        try {
            const result = await db.query(
                `SELECT s.id, s.user_id, s.expires_at, s.last_activity,
                        u.username, u.email, u.role, u.is_active
                 FROM sessions s
                 JOIN users u ON s.user_id = u.id
                 WHERE s.session_token = $1
                 AND s.is_active = true`,
                [sessionToken]
            );

            if (result.rows.length === 0) {
                return { valid: false, error: 'Invalid session' };
            }

            const session = result.rows[0];

            if (new Date() > new Date(session.expires_at)) {
                await db.query(
                    `UPDATE sessions SET is_active = false WHERE id = $1`,
                    [session.id]
                );
                return { valid: false, error: 'Session expired' };
            }

            if (!session.is_active) {
                return { valid: false, error: 'Account is inactive' };
            }

            const inactivityTimeout = new Date(session.last_activity);
            inactivityTimeout.setMinutes(inactivityTimeout.getMinutes() + SESSION_TIMEOUT_MINUTES);

            if (new Date() > inactivityTimeout) {
                await db.query(
                    `UPDATE sessions SET is_active = false WHERE id = $1`,
                    [session.id]
                );
                return { valid: false, error: 'Session timed out due to inactivity' };
            }

            await db.query(
                `UPDATE sessions SET last_activity = CURRENT_TIMESTAMP WHERE id = $1`,
                [session.id]
            );

            return {
                valid: true,
                user: {
                    id: session.user_id,
                    username: session.username,
                    email: session.email,
                    role: session.role
                }
            };

        } catch (error) {
            console.error('Session validation error:', error);
            return { valid: false, error: 'Session validation failed' };
        }
    }

    async logout(sessionToken) {
        try {
            const sessionResult = await db.query(
                `SELECT user_id FROM sessions WHERE session_token = $1`,
                [sessionToken]
            );

            if (sessionResult.rows.length > 0) {
                await db.query(
                    `UPDATE sessions SET is_active = false WHERE session_token = $1`,
                    [sessionToken]
                );

                await this.auditLog(
                    sessionResult.rows[0].user_id,
                    'LOGOUT',
                    'Authentication',
                    null, null, null, null, null, null
                );
            }

            return { success: true };
        } catch (error) {
            console.error('Logout error:', error);
            return { success: false, error: 'Logout failed' };
        }
    }

    async getConcurrentSessions(userId) {
        const result = await db.query(
            `SELECT id, ip_address, user_agent, created_at, last_activity
             FROM sessions
             WHERE user_id = $1
             AND is_active = true
             AND expires_at > CURRENT_TIMESTAMP
             ORDER BY last_activity DESC`,
            [userId]
        );

        return result.rows;
    }

    async requestPasswordReset(email) {
        try {
            const userResult = await db.query(
                `SELECT id, username, role FROM users WHERE email = $1 AND is_active = true`,
                [email]
            );

            if (userResult.rows.length === 0) {
                return { success: true, message: 'If the email exists, a reset link has been sent' };
            }

            const user = userResult.rows[0];
            const resetToken = this.generateResetToken();
            const expiresAt = new Date(Date.now() + 60 * 60 * 1000);

            await db.query(
                `INSERT INTO password_reset_tokens (user_id, token, expires_at)
                 VALUES ($1, $2, $3)`,
                [user.id, resetToken, expiresAt]
            );

            await this.auditLog(user.id, 'PASSWORD_RESET_REQUESTED', 'Authentication', null, null, null, null, null, null);

            return {
                success: true,
                resetToken,
                message: 'If the email exists, a reset link has been sent'
            };

        } catch (error) {
            console.error('Password reset request error:', error);
            return { success: false, error: 'Failed to process password reset request' };
        }
    }

    async resetPassword(token, newPassword) {
        try {
            const tokenResult = await db.query(
                `SELECT id, user_id, expires_at, used
                 FROM password_reset_tokens
                 WHERE token = $1`,
                [token]
            );

            if (tokenResult.rows.length === 0) {
                return { success: false, error: 'Invalid reset token' };
            }

            const resetToken = tokenResult.rows[0];

            if (resetToken.used) {
                return { success: false, error: 'Reset token already used' };
            }

            if (new Date() > new Date(resetToken.expires_at)) {
                return { success: false, error: 'Reset token expired' };
            }

            const passwordHash = await this.hashPassword(newPassword);

            await db.query(
                `UPDATE users SET password_hash = $1 WHERE id = $2`,
                [passwordHash, resetToken.user_id]
            );

            await db.query(
                `UPDATE password_reset_tokens SET used = true, used_at = CURRENT_TIMESTAMP WHERE id = $1`,
                [resetToken.id]
            );

            await db.query(
                `UPDATE sessions SET is_active = false WHERE user_id = $1`,
                [resetToken.user_id]
            );

            await this.auditLog(resetToken.user_id, 'PASSWORD_RESET_COMPLETED', 'Authentication', null, null, null, null, null, null);

            return { success: true, message: 'Password reset successful' };

        } catch (error) {
            console.error('Password reset error:', error);
            return { success: false, error: 'Failed to reset password' };
        }
    }

    async auditLog(userId, action, module, entityType, entityId, oldValue, newValue, ipAddress, userAgent) {
        try {
            await db.query(
                `INSERT INTO audit_logs (user_id, action, module, entity_type, entity_id, old_value, new_value, ip_address, user_agent)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
                [userId, action, module, entityType, entityId, oldValue, newValue, ipAddress, userAgent]
            );
        } catch (error) {
            console.error('Audit log error:', error);
        }
    }
}

module.exports = new AuthService();