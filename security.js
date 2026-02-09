// ============================================
// SISTEMA DE SEGURIDAD MEJORADO
// ============================================

// Configuración de seguridad
const SECURITY_CONFIG = {
    MAX_LOGIN_ATTEMPTS: 5,
    LOCKOUT_DURATION: 300000, // 5 minutos en milisegundos
    SESSION_TIMEOUT: 1800000, // 30 minutos en milisegundos
    PASSWORD_MIN_LENGTH: 8,
    PASSWORD_REQUIRE_UPPERCASE: true,
    PASSWORD_REQUIRE_NUMBER: true
};

// Función simple de hash para contraseñas (SHA-256 básico)
async function hashPassword(password) {
    const encoder = new TextEncoder();
    const data = encoder.encode(password);
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

// Base de datos de usuarios con contraseñas hasheadas y roles
// En producción, esto debería estar en un servidor seguro
const USER_DATABASE = {
    'admin': {
        passwordHash: null, // Se calculará al iniciar
        role: 'admin',
        createdAt: new Date().toISOString(),
        lastLogin: null
    },
    'usuario': {
        passwordHash: null,
        role: 'user',
        createdAt: new Date().toISOString(),
        lastLogin: null
    },
    'test': {
        passwordHash: null,
        role: 'user',
        createdAt: new Date().toISOString(),
        lastLogin: null
    }
};

// Contraseñas en texto plano para hash inicial (solo para desarrollo)
const PLAINTEXT_PASSWORDS = {
    'admin': 'AdminSecure2026!',
    'usuario': 'Usuario123!',
    'test': 'Test123!'
};

// Inicializar hashes de contraseñas
async function initializePasswordHashes() {
    for (const username in USER_DATABASE) {
        if (PLAINTEXT_PASSWORDS[username]) {
            USER_DATABASE[username].passwordHash = await hashPassword(PLAINTEXT_PASSWORDS[username]);
        }
    }
}

// Sistema de rate limiting y bloqueo
const loginAttempts = {
    attempts: {},
    lockouts: {}
};

// Función para verificar intentos de login
function checkLoginAttempts(username) {
    const now = Date.now();
    const userAttempts = loginAttempts.attempts[username] || { count: 0, resetTime: now };
    
    // Resetear contador si ha pasado suficiente tiempo
    if (now > userAttempts.resetTime) {
        loginAttempts.attempts[username] = { count: 0, resetTime: now + 60000 }; // Reset cada minuto
        return { allowed: true, remaining: SECURITY_CONFIG.MAX_LOGIN_ATTEMPTS };
    }
    
    // Verificar si está bloqueado
    if (loginAttempts.lockouts[username] && now < loginAttempts.lockouts[username]) {
        const remainingTime = Math.ceil((loginAttempts.lockouts[username] - now) / 1000);
        return { allowed: false, remaining: 0, lockoutTime: remainingTime };
    }
    
    const remaining = SECURITY_CONFIG.MAX_LOGIN_ATTEMPTS - userAttempts.attempts[username].count;
    return { allowed: true, remaining: remaining };
}

// Función para registrar intento fallido
function recordFailedAttempt(username) {
    const now = Date.now();
    if (!loginAttempts.attempts[username]) {
        loginAttempts.attempts[username] = { count: 0, resetTime: now + 60000 };
    }
    
    loginAttempts.attempts[username].count++;
    
    if (loginAttempts.attempts[username].count >= SECURITY_CONFIG.MAX_LOGIN_ATTEMPTS) {
        loginAttempts.lockouts[username] = now + SECURITY_CONFIG.LOCKOUT_DURATION;
        logActivity('security', `Usuario ${username} bloqueado por demasiados intentos fallidos`, 'error');
    }
}

// Función para limpiar intentos exitosos
function clearLoginAttempts(username) {
    delete loginAttempts.attempts[username];
    delete loginAttempts.lockouts[username];
}

// Sistema de logs de actividad
function logActivity(type, message, level = 'info') {
    const logs = JSON.parse(localStorage.getItem('activityLogs') || '[]');
    logs.push({
        timestamp: new Date().toISOString(),
        type: type,
        message: message,
        level: level,
        user: sessionStorage.getItem('username') || 'system',
        ip: 'N/A' // En producción se obtendría del servidor
    });
    
    // Mantener solo los últimos 100 logs
    if (logs.length > 100) {
        logs.shift();
    }
    
    localStorage.setItem('activityLogs', JSON.stringify(logs));
}

// Función para sanitizar entrada de texto (protección mejorada contra XSS)
function sanitizeInput(input) {
    if (typeof input !== 'string') return '';
    
    // Escapar caracteres HTML peligrosos
    const div = document.createElement('div');
    div.textContent = input;
    return div.innerHTML;
}

// Función para validar usuario (solo letras, números y guiones bajos)
function validateUsername(username) {
    const pattern = /^[a-zA-Z0-9_]+$/;
    return pattern.test(username) && username.length >= 3 && username.length <= 20;
}

// Función mejorada para validar contraseña
function validatePassword(password) {
    if (password.length < SECURITY_CONFIG.PASSWORD_MIN_LENGTH) {
        return { valid: false, message: `La contraseña debe tener al menos ${SECURITY_CONFIG.PASSWORD_MIN_LENGTH} caracteres` };
    }
    
    if (password.length > 50) {
        return { valid: false, message: 'La contraseña no puede exceder 50 caracteres' };
    }
    
    if (SECURITY_CONFIG.PASSWORD_REQUIRE_UPPERCASE && !/[A-Z]/.test(password)) {
        return { valid: false, message: 'La contraseña debe contener al menos una letra mayúscula' };
    }
    
    if (SECURITY_CONFIG.PASSWORD_REQUIRE_NUMBER && !/[0-9]/.test(password)) {
        return { valid: false, message: 'La contraseña debe contener al menos un número' };
    }
    
    return { valid: true };
}

// Función para generar token de sesión
function generateSessionToken() {
    const array = new Uint8Array(32);
    crypto.getRandomValues(array);
    return Array.from(array, byte => byte.toString(16).padStart(2, '0')).join('');
}

// Función para manejar el login mejorado
async function handleLogin(event) {
    event.preventDefault();
    
    const usernameInput = document.getElementById('username');
    const passwordInput = document.getElementById('password');
    const errorDiv = document.getElementById('login-error');
    const loginBtn = document.getElementById('login-btn');
    const lockoutMessage = document.getElementById('lockout-message');
    
    const username = usernameInput.value.trim().toLowerCase();
    const password = passwordInput.value;
    
    // Limpiar mensajes de error anteriores
    errorDiv.textContent = '';
    errorDiv.classList.remove('show');
    lockoutMessage.classList.add('hidden');
    
    // Verificar bloqueo por intentos fallidos
    const attemptCheck = checkLoginAttempts(username);
    if (!attemptCheck.allowed) {
        lockoutMessage.classList.remove('hidden');
        document.getElementById('lockout-timer').textContent = attemptCheck.lockoutTime;
        loginBtn.disabled = true;
        
        // Actualizar timer cada segundo
        const lockoutInterval = setInterval(() => {
            const check = checkLoginAttempts(username);
            if (check.allowed) {
                clearInterval(lockoutInterval);
                lockoutMessage.classList.add('hidden');
                loginBtn.disabled = false;
            } else {
                document.getElementById('lockout-timer').textContent = check.lockoutTime;
            }
        }, 1000);
        
        return false;
    }
    
    // Actualizar intentos restantes
    document.getElementById('attempts-left').textContent = attemptCheck.remaining;
    
    // Validación básica
    if (!validateUsername(username)) {
        errorDiv.textContent = 'El usuario debe contener solo letras, números y guiones bajos (3-20 caracteres)';
        errorDiv.classList.add('show');
        recordFailedAttempt(username);
        return false;
    }
    
    const passwordValidation = validatePassword(password);
    if (!passwordValidation.valid) {
        errorDiv.textContent = passwordValidation.message;
        errorDiv.classList.add('show');
        recordFailedAttempt(username);
        return false;
    }
    
    // Verificar credenciales con hash
    const user = USER_DATABASE[username];
    if (!user) {
        errorDiv.textContent = 'Usuario o contraseña incorrectos';
        errorDiv.classList.add('show');
        recordFailedAttempt(username);
        logActivity('security', `Intento de login fallido para usuario: ${username}`, 'warning');
        passwordInput.value = '';
        return false;
    }
    
    const passwordHash = await hashPassword(password);
    if (user.passwordHash !== passwordHash) {
        errorDiv.textContent = 'Usuario o contraseña incorrectos';
        errorDiv.classList.add('show');
        recordFailedAttempt(username);
        logActivity('security', `Intento de login fallido para usuario: ${username}`, 'warning');
        passwordInput.value = '';
        return false;
    }
    
    // Login exitoso
    const sessionToken = generateSessionToken();
    const sessionExpiry = Date.now() + SECURITY_CONFIG.SESSION_TIMEOUT;
    
    sessionStorage.setItem('loggedIn', 'true');
    sessionStorage.setItem('username', username);
    sessionStorage.setItem('role', user.role);
    sessionStorage.setItem('sessionToken', sessionToken);
    sessionStorage.setItem('sessionExpiry', sessionExpiry.toString());
    
    // Actualizar último login
    USER_DATABASE[username].lastLogin = new Date().toISOString();
    localStorage.setItem('userDatabase', JSON.stringify(USER_DATABASE));
    
    clearLoginAttempts(username);
    logActivity('auth', `Login exitoso para usuario: ${username}`, 'success');
    
    showProtectedSection(username, user.role);
    return false;
}

// Función para verificar sesión activa
function checkSession() {
    const loggedIn = sessionStorage.getItem('loggedIn');
    const sessionExpiry = parseInt(sessionStorage.getItem('sessionExpiry') || '0');
    
    if (loggedIn !== 'true' || Date.now() > sessionExpiry) {
        logout();
        return false;
    }
    
    return true;
}

// Función para mostrar el área protegida
function showProtectedSection(username, role) {
    document.getElementById('login-section').classList.add('hidden');
    document.getElementById('protected-section').classList.remove('hidden');
    document.getElementById('user-display').textContent = sanitizeInput(username);
    
    const roleBadge = document.getElementById('user-role');
    roleBadge.textContent = role === 'admin' ? 'ADMIN' : 'USER';
    roleBadge.className = `role-badge ${role}`;
    
    // Mostrar panel de admin si es administrador
    if (role === 'admin') {
        document.getElementById('admin-panel').classList.remove('hidden');
    } else {
        document.getElementById('admin-panel').classList.add('hidden');
    }
    
    // Mostrar último acceso
    const user = USER_DATABASE[username];
    if (user && user.lastLogin) {
        document.getElementById('last-access').textContent = new Date(user.lastLogin).toLocaleString('es-ES');
    } else {
        document.getElementById('last-access').textContent = 'Primera vez';
    }
    
    // Iniciar timer de sesión
    startSessionTimer();
    
    // Cargar comentarios guardados
    loadComments();
}

// Función para iniciar timer de sesión
function startSessionTimer() {
    const updateTimer = () => {
        if (!checkSession()) return;
        
        const sessionExpiry = parseInt(sessionStorage.getItem('sessionExpiry') || '0');
        const remaining = Math.max(0, sessionExpiry - Date.now());
        
        if (remaining <= 0) {
            logout();
            return;
        }
        
        const minutes = Math.floor(remaining / 60000);
        const seconds = Math.floor((remaining % 60000) / 1000);
        document.getElementById('session-timer').textContent = `${minutes}:${seconds.toString().padStart(2, '0')}`;
    };
    
    updateTimer();
    setInterval(updateTimer, 1000);
}

// Función para cerrar sesión
function logout() {
    const username = sessionStorage.getItem('username');
    if (username) {
        logActivity('auth', `Logout para usuario: ${username}`, 'info');
    }
    
    sessionStorage.clear();
    
    document.getElementById('login-section').classList.remove('hidden');
    document.getElementById('protected-section').classList.add('hidden');
    document.getElementById('login-form').reset();
    document.getElementById('login-error').classList.remove('show');
    document.getElementById('lockout-message').classList.add('hidden');
    document.getElementById('login-btn').disabled = false;
    document.getElementById('attempts-left').textContent = SECURITY_CONFIG.MAX_LOGIN_ATTEMPTS;
}

// Función para manejar comentarios
function handleComment(event) {
    event.preventDefault();
    
    if (!checkSession()) return false;
    
    const commentInput = document.getElementById('comment');
    const comment = commentInput.value.trim();
    
    if (comment.length === 0) {
        return false;
    }
    
    // Sanitizar el comentario antes de guardarlo
    const sanitizedComment = sanitizeInput(comment);
    
    // Guardar comentarios en localStorage
    let comments = JSON.parse(localStorage.getItem('comments') || '[]');
    comments.push({
        id: Date.now().toString(),
        text: sanitizedComment,
        date: new Date().toISOString(),
        user: sessionStorage.getItem('username'),
        role: sessionStorage.getItem('role')
    });
    
    localStorage.setItem('comments', JSON.stringify(comments));
    
    logActivity('content', `Comentario creado por ${sessionStorage.getItem('username')}`, 'info');
    
    // Limpiar el formulario
    commentInput.value = '';
    updateCharCount();
    
    // Recargar la lista de comentarios
    loadComments();
    
    return false;
}

// Función para actualizar contador de caracteres
function updateCharCount() {
    const commentInput = document.getElementById('comment');
    const charCount = document.getElementById('char-count');
    if (commentInput && charCount) {
        charCount.textContent = commentInput.value.length;
    }
}

// Función para cargar y mostrar comentarios
function loadComments() {
    const commentsList = document.getElementById('comments-list');
    const comments = JSON.parse(localStorage.getItem('comments') || '[]');
    const currentUser = sessionStorage.getItem('username');
    const currentRole = sessionStorage.getItem('role');
    
    if (comments.length === 0) {
        commentsList.innerHTML = '<p style="color: #666;">No hay comentarios aún.</p>';
        return;
    }
    
    commentsList.innerHTML = comments.map(comment => {
        const canDelete = currentRole === 'admin' || comment.user === currentUser;
        return `
            <div class="comment-item">
                <p><strong>${sanitizeInput(comment.user)}</strong> <span class="role-badge ${comment.role}">${comment.role.toUpperCase()}</span></p>
                <p>${comment.text}</p>
                <p class="comment-date">${new Date(comment.date).toLocaleString('es-ES')}</p>
                ${canDelete ? `<div class="comment-actions"><button class="btn-small btn-delete" onclick="deleteComment('${comment.id}')">Eliminar</button></div>` : ''}
            </div>
        `;
    }).join('');
}

// Función para eliminar comentario
function deleteComment(commentId) {
    if (!checkSession()) return;
    
    const comments = JSON.parse(localStorage.getItem('comments') || '[]');
    const comment = comments.find(c => c.id === commentId);
    
    if (!comment) return;
    
    const currentUser = sessionStorage.getItem('username');
    const currentRole = sessionStorage.getItem('role');
    
    // Verificar permisos
    if (currentRole !== 'admin' && comment.user !== currentUser) {
        alert('No tienes permisos para eliminar este comentario');
        return;
    }
    
    const filteredComments = comments.filter(c => c.id !== commentId);
    localStorage.setItem('comments', JSON.stringify(filteredComments));
    
    logActivity('content', `Comentario eliminado por ${currentUser}`, 'warning');
    loadComments();
}

// Funciones de administración
function viewAllUsers() {
    if (!checkSession() || sessionStorage.getItem('role') !== 'admin') return;
    
    const adminContent = document.getElementById('admin-content');
    adminContent.innerHTML = `
        <h4>Usuarios Registrados</h4>
        <table class="admin-table">
            <thead>
                <tr>
                    <th>Usuario</th>
                    <th>Rol</th>
                    <th>Creado</th>
                    <th>Último Login</th>
                </tr>
            </thead>
            <tbody>
                ${Object.keys(USER_DATABASE).map(username => {
                    const user = USER_DATABASE[username];
                    return `
                        <tr>
                            <td>${sanitizeInput(username)}</td>
                            <td><span class="role-badge ${user.role}">${user.role.toUpperCase()}</span></td>
                            <td>${new Date(user.createdAt).toLocaleDateString('es-ES')}</td>
                            <td>${user.lastLogin ? new Date(user.lastLogin).toLocaleString('es-ES') : 'Nunca'}</td>
                        </tr>
                    `;
                }).join('')}
            </tbody>
        </table>
    `;
    
    logActivity('admin', 'Visualización de usuarios', 'info');
}

function viewActivityLogs() {
    if (!checkSession() || sessionStorage.getItem('role') !== 'admin') return;
    
    const logs = JSON.parse(localStorage.getItem('activityLogs') || '[]');
    const adminContent = document.getElementById('admin-content');
    
    if (logs.length === 0) {
        adminContent.innerHTML = '<p>No hay registros de actividad.</p>';
        return;
    }
    
    adminContent.innerHTML = `
        <h4>Registros de Actividad (últimos ${logs.length})</h4>
        <div style="max-height: 300px; overflow-y: auto;">
            ${logs.slice().reverse().map(log => `
                <div class="log-item ${log.level}">
                    <strong>${new Date(log.timestamp).toLocaleString('es-ES')}</strong> - 
                    [${log.type.toUpperCase()}] ${sanitizeInput(log.message)} - 
                    Usuario: ${sanitizeInput(log.user)}
                </div>
            `).join('')}
        </div>
    `;
    
    logActivity('admin', 'Visualización de registros de actividad', 'info');
}

function viewAllComments() {
    if (!checkSession() || sessionStorage.getItem('role') !== 'admin') return;
    
    const comments = JSON.parse(localStorage.getItem('comments') || '[]');
    const adminContent = document.getElementById('admin-content');
    
    adminContent.innerHTML = `
        <h4>Gestión de Comentarios (${comments.length} total)</h4>
        <div style="max-height: 300px; overflow-y: auto;">
            ${comments.length === 0 ? '<p>No hay comentarios.</p>' : comments.map(comment => `
                <div class="comment-item">
                    <p><strong>${sanitizeInput(comment.user)}</strong> - ${new Date(comment.date).toLocaleString('es-ES')}</p>
                    <p>${comment.text}</p>
                    <button class="btn-small btn-delete" onclick="deleteComment('${comment.id}')">Eliminar</button>
                </div>
            `).join('')}
        </div>
    `;
    
    logActivity('admin', 'Visualización de todos los comentarios', 'info');
}

function clearAllData() {
    if (!checkSession() || sessionStorage.getItem('role') !== 'admin') return;
    
    if (!confirm('¿Estás seguro de que deseas eliminar todos los comentarios? Esta acción no se puede deshacer.')) {
        return;
    }
    
    localStorage.removeItem('comments');
    logActivity('admin', 'Todos los comentarios fueron eliminados', 'error');
    
    const adminContent = document.getElementById('admin-content');
    adminContent.innerHTML = '<p style="color: #28a745;">✓ Todos los comentarios han sido eliminados.</p>';
    
    loadComments();
}

// Verificar si el usuario ya está logueado al cargar la página
window.addEventListener('DOMContentLoaded', async function() {
    // Inicializar hashes de contraseñas
    await initializePasswordHashes();
    
    // Cargar base de datos de usuarios desde localStorage si existe
    const savedDB = localStorage.getItem('userDatabase');
    if (savedDB) {
        Object.assign(USER_DATABASE, JSON.parse(savedDB));
    }
    
    // Verificar sesión activa
    if (checkSession()) {
        const username = sessionStorage.getItem('username');
        const role = sessionStorage.getItem('role');
        showProtectedSection(username, role);
    }
    
    // Agregar listener para contador de caracteres
    const commentInput = document.getElementById('comment');
    if (commentInput) {
        commentInput.addEventListener('input', updateCharCount);
    }
    
    // Protección básica: prevenir que se ejecute código malicioso en los campos
    const inputs = document.querySelectorAll('input, textarea');
    inputs.forEach(input => {
        input.addEventListener('input', function(e) {
            // Validación en tiempo real para campos de texto
            if (e.target.type === 'text' && e.target.id === 'username') {
                const value = e.target.value;
                if (!/^[a-zA-Z0-9_]*$/.test(value)) {
                    e.target.setCustomValidity('Solo se permiten letras, números y guiones bajos');
                } else {
                    e.target.setCustomValidity('');
                }
            }
        });
    });
    
    // Verificar sesión periódicamente
    setInterval(checkSession, 60000); // Cada minuto
});
