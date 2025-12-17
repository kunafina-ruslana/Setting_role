const express = require("express");
const multer = require("multer");
const { Sequelize, DataTypes } = require("sequelize");
const path = require("path");
const fs = require("fs");
const session = require("express-session");
const bcrypt = require("bcrypt");

const app = express();

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

app.use(session({
    secret: 'your-secret-key',
    resave: false,
    saveUninitialized: false,
    cookie: { secure: false }
}));

const sequelize = new Sequelize({
    dialect: "sqlite",
    storage: "database.sqlite",
    logging: false
});

const ROLES = {
    USER: 'USER',
    MODERATOR: 'MODERATOR',
    ADMIN: 'ADMIN',
    SUPER_ADMIN: 'SUPER_ADMIN'
};

const User = sequelize.define("User", {
    name: {
        type: DataTypes.STRING,
        allowNull: false
    },
    email: { 
        type: DataTypes.STRING, 
        unique: true,
        allowNull: false
    },
    password: {
        type: DataTypes.STRING,
        allowNull: false
    },
    profileImage: DataTypes.STRING,
    role: {
        type: DataTypes.ENUM(...Object.values(ROLES)),
        defaultValue: ROLES.USER
    }
}, {
    timestamps: true
});

const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        const dir = path.join(__dirname, 'public', 'img');
        if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
        cb(null, dir);
    },
    filename: (req, file, cb) => {
        cb(null, Date.now() + path.extname(file.originalname));
    }
});

const upload = multer({ 
    storage: storage,
    limits: { fileSize: 5 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        const types = /jpeg|jpg|png|gif/;
        const ext = path.extname(file.originalname).toLowerCase();
        const mimetype = types.test(file.mimetype);
        if (mimetype && types.test(ext)) {
            cb(null, true);
        } else {
            cb(new Error('Только изображения!'));
        }
    }
});

const createDir = (dir) => !fs.existsSync(dir) && fs.mkdirSync(dir, { recursive: true });
createDir(path.join(__dirname, 'views'));
createDir(path.join(__dirname, 'public', 'img'));

const requireAuth = (req, res, next) => {
    if (!req.session.userId) {
        return res.redirect('/login');
    }
    next();
};

const requireRole = (...allowedRoles) => {
    return async (req, res, next) => {
        if (!req.session.userId) {
            return res.redirect('/login');
        }
        
        try {
            const user = await User.findByPk(req.session.userId);
            if (!user || !allowedRoles.includes(user.role)) {
                return res.status(403).send('Доступ запрещен');
            }
            req.currentUser = user;
            next();
        } catch (error) {
            res.status(500).send('Ошибка сервера');
        }
    };
};

app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'views', 'login.html'));
});

app.get('/login', (req, res) => {
    res.sendFile(path.join(__dirname, 'views', 'login.html'));
});

app.post('/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        const user = await User.findOne({ where: { email } });
        
        if (!user) {
            return res.status(401).json({ error: "Неверные учетные данные" });
        }
        
        const validPassword = await bcrypt.compare(password, user.password);
        if (!validPassword) {
            return res.status(401).json({ error: "Неверные учетные данные" });
        }
        
        req.session.userId = user.id;
        res.json({ redirect: `/${user.role.toLowerCase()}` });
    } catch (error) {
        res.status(500).json({ error: "Ошибка входа" });
    }
});

app.post('/logout', (req, res) => {
    req.session.destroy();
    res.json({ redirect: '/login' });
});

app.get('/api/current-user', requireAuth, async (req, res) => {
    try {
        const user = await User.findByPk(req.session.userId, {
            attributes: ['id', 'name', 'email', 'role', 'profileImage']
        });
        res.json(user);
    } catch (error) {
        res.status(500).json({ error: "Ошибка получения данных" });
    }
});

app.get('/user', requireAuth, requireRole(ROLES.USER), (req, res) => {
    res.sendFile(path.join(__dirname, 'views', 'user.html'));
});

app.get('/moderator', requireAuth, requireRole(ROLES.MODERATOR), (req, res) => {
    res.sendFile(path.join(__dirname, 'views', 'moderator.html'));
});

app.get('/admin', requireAuth, requireRole(ROLES.ADMIN, ROLES.SUPER_ADMIN), (req, res) => {
    res.sendFile(path.join(__dirname, 'views', 'admin.html'));
});

app.get('/super_admin', requireAuth, requireRole(ROLES.ADMIN, ROLES.SUPER_ADMIN), (req, res) => {
    res.sendFile(path.join(__dirname, 'views', 'admin.html'));
});

app.get('/api/users', requireAuth, async (req, res) => {
    try {
        const currentUser = await User.findByPk(req.session.userId);
        let users;
        
        if (currentUser.role === ROLES.SUPER_ADMIN) {
            users = await User.findAll({ 
                order: [['createdAt', 'DESC']],
                attributes: ['id', 'name', 'email', 'role', 'profileImage', 'createdAt']
            });
        } else if (currentUser.role === ROLES.ADMIN) {
            users = await User.findAll({ 
                where: { role: [ROLES.USER, ROLES.MODERATOR, ROLES.ADMIN] },
                order: [['createdAt', 'DESC']],
                attributes: ['id', 'name', 'email', 'role', 'profileImage', 'createdAt']
            });
        } else if (currentUser.role === ROLES.MODERATOR) {
            users = await User.findAll({ 
                where: { role: [ROLES.USER] },
                order: [['createdAt', 'DESC']],
                attributes: ['id', 'name', 'email', 'role', 'profileImage', 'createdAt']
            });
        } else { 
            users = await User.findAll({ 
                order: [['createdAt', 'DESC']],
                attributes: ['id', 'name', 'email', 'role', 'profileImage', 'createdAt']
            });
        }
        
        res.json(users);
    } catch (error) {
        res.status(500).json({ error: "Ошибка получения пользователей" });
    }
});


app.get('/api/users/:id', requireAuth, async (req, res) => {
    try {
        const currentUser = await User.findByPk(req.session.userId);
        const user = await User.findByPk(req.params.id);
        
        if (!user) {
            return res.status(404).json({ error: "Пользователь не найден" });
        }
        
        if (currentUser.role === ROLES.USER && currentUser.id !== user.id) {
            return res.status(403).json({ error: "Доступ запрещен" });
        }
        
        if (currentUser.role === ROLES.MODERATOR && user.role !== ROLES.USER) {
            return res.status(403).json({ error: "Доступ запрещен" });
        }
        
        res.json(user);
    } catch (error) {
        res.status(500).json({ error: "Ошибка получения пользователя" });
    }
});

app.post('/api/users', requireAuth, requireRole(ROLES.ADMIN, ROLES.SUPER_ADMIN), upload.single('profileImage'), async (req, res) => {
    try {
        const { name, email, password, role } = req.body;
        
        if (!email || !password) {
            return res.status(400).json({ error: "Email и пароль обязательны" });
        }
        
        const hashedPassword = await bcrypt.hash(password, 10);
        
        const userData = {
            name: name || "Новый пользователь",
            email,
            password: hashedPassword,
            role: role || ROLES.USER
        };
        
        if (req.file) {
            userData.profileImage = '/img/' + req.file.filename;
        }
        
        const user = await User.create(userData);
        
        const userResponse = {
            id: user.id,
            name: user.name,
            email: user.email,
            role: user.role,
            profileImage: user.profileImage,
            createdAt: user.createdAt
        };
        
        res.status(201).json(userResponse);
    } catch (error) {
        res.status(500).json({ error: "Ошибка создания пользователя" });
    }
});

app.put('/api/users/:id', requireAuth, upload.single('profileImage'), async (req, res) => {
    try {
        const currentUser = await User.findByPk(req.session.userId);
        const user = await User.findByPk(req.params.id);
        
        if (!user) {
            return res.status(404).json({ error: "Пользователь не найден" });
        }
        
        if (currentUser.role === ROLES.USER && currentUser.id !== user.id) {
            return res.status(403).json({ error: "Доступ запрещен" });
        }
        
        const updateData = {};
        
        if (req.body.name && (currentUser.role === ROLES.ADMIN || currentUser.role === ROLES.SUPER_ADMIN || currentUser.id === user.id)) {
            updateData.name = req.body.name;
        }
        
        if (req.body.email && (currentUser.role === ROLES.ADMIN || currentUser.role === ROLES.SUPER_ADMIN || currentUser.id === user.id)) {
            updateData.email = req.body.email;
        }
        
        if (req.body.role && currentUser.role === ROLES.SUPER_ADMIN) {
            updateData.role = req.body.role;
        }
        
        if (req.body.password && (currentUser.id === user.id || currentUser.role === ROLES.SUPER_ADMIN)) {
            updateData.password = await bcrypt.hash(req.body.password, 10);
        }
        
        if (req.file) {
            if (user.profileImage) {
                const oldPath = path.join(__dirname, 'public', user.profileImage);
                if (fs.existsSync(oldPath)) fs.unlinkSync(oldPath);
            }
            updateData.profileImage = '/img/' + req.file.filename;
        }
        
        await user.update(updateData);
        
        const userResponse = {
            id: user.id,
            name: user.name,
            email: user.email,
            role: user.role,
            profileImage: user.profileImage
        };
        
        res.json(userResponse);
    } catch (error) {
        res.status(500).json({ error: "Ошибка обновления пользователя" });
    }
});

app.delete('/api/users/:id', requireAuth, async (req, res) => {
    try {
        const currentUser = await User.findByPk(req.session.userId);
        const user = await User.findByPk(req.params.id);
        
        if (!user) {
            return res.status(404).json({ error: "Пользователь не найден" });
        }
        
        if (currentUser.role === ROLES.USER) {
            return res.status(403).json({ error: "Доступ запрещен" });
        }
        
        if (currentUser.role === ROLES.MODERATOR && user.role !== ROLES.USER) {
            return res.status(403).json({ error: "Доступ запрещен" });
        }
        
        if (currentUser.role === ROLES.ADMIN && user.role === ROLES.SUPER_ADMIN) {
            return res.status(403).json({ error: "Доступ запрещен" });
        }
        
        if (currentUser.id === user.id) {
            return res.status(400).json({ error: "Нельзя удалить себя" });
        }
        
        if (user.profileImage) {
            const imgPath = path.join(__dirname, 'public', user.profileImage);
            if (fs.existsSync(imgPath)) fs.unlinkSync(imgPath);
        }
        
        await user.destroy();
        res.json({ message: "Пользователь удален" });
    } catch (error) {
        res.status(500).json({ error: "Ошибка удаления пользователя" });
    }
});

const createTestUsers = async () => {
    try {
        const testUsers = [
            {
                name: "Обычный пользователь",
                email: "user@test.com",
                password: await bcrypt.hash("password123", 10),
                role: ROLES.USER
            },
            {
                name: "Модератор Петр",
                email: "moderator@test.com",
                password: await bcrypt.hash("password123", 10),
                role: ROLES.MODERATOR
            },
            {
                name: "Администратор Иван",
                email: "admin@test.com",
                password: await bcrypt.hash("password123", 10),
                role: ROLES.ADMIN
            },
            {
                name: "Супер Админ Алексей",
                email: "superadmin@test.com",
                password: await bcrypt.hash("password123", 10),
                role: ROLES.SUPER_ADMIN
            }
        ];
        
        for (const userData of testUsers) {
            const existingUser = await User.findOne({ where: { email: userData.email } });
            if (!existingUser) {
                await User.create(userData);
            }
        }
        
        console.log("Тестовые пользователи созданы");
    } catch (error) {
        console.error("Ошибка создания тестовых пользователей:", error);
    }
};

sequelize.sync({ force: false }).then(async () => {
    await createTestUsers();
    app.listen(3000, () => console.log("Server: http://localhost:3000"));
});