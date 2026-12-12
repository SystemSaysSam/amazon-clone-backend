require('dotenv').config();
const mongoose = require('mongoose');
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const { JWT_SECRET, MONGO_URI } = process.env;
const PORT = process.env.PORT || 3000;
const ISSUER = 'zoduko-api';
const AUDIENCE = 'zoduko-store';

if (!JWT_SECRET) {
    throw new Error('Set JWT_SECRET to a random 64-character hex string.');
}
if (!MONGO_URI) throw new Error('MONGO_URI is required.');

const app = express();
app.use(cors(process.env.FRONTEND_ORIGIN
    ? { origin: process.env.FRONTEND_ORIGIN }
    : {}));
app.use(express.json());

const Order = mongoose.model('Order', new mongoose.Schema({
    email: String,
    productid: Number,
    ordernum: Number,
    Orderdate: String,
    status: String
}));

const User = mongoose.model('User', new mongoose.Schema({
    email: { type: String, required: true },
    password: { type: String, required: true, select: false },
    address: { type: String, required: true },
    pincode: { type: String, required: true },
    name: { type: String, required: true }
}));

const userFields = 'email name address pincode';
const validEmail = value =>
    typeof value === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);

const publicUser = user => ({
    _id: user._id,
    email: user.email,
    name: user.name,
    address: user.address,
    pincode: user.pincode
});

async function requireAuth(req, res, next) {
    const match = /^Bearer\s+(\S+)$/i.exec(req.get('authorization') || '');
    if (!match) return res.status(401).json({ message: 'Bearer token required' });

    let payload;
    try {
        payload = jwt.verify(match[1], JWT_SECRET, {
            algorithms: ['HS256'],
            issuer: ISSUER,
            audience: AUDIENCE
        });
    } catch {
        return res.status(401).json({ message: 'Invalid or expired token' });
    }

    if (typeof payload !== 'object' || typeof payload.sub !== 'string' ||
        !/^[a-f0-9]{24}$/i.test(payload.sub)) {
        return res.status(401).json({ message: 'Invalid token' });
    }

    try {
        const user = await User.findById(payload.sub).select(userFields);
        if (!user) return res.status(401).json({ message: 'User no longer exists' });
        req.user = user;
        next();
    } catch {
        return res.status(500).json({ message: 'Could not verify account' });
    }
}

app.post('/signup', async (req, res) => {
    const { email, password, cfpassword, address, pincode, name } = req.body || {};
    if (!validEmail(email) || typeof password !== 'string' || password.length < 8 ||
        Buffer.byteLength(password, 'utf8') > 72 || password !== cfpassword ||
        ![address, pincode, name].every(value =>
            typeof value === 'string' && value.trim()
        )) {
        return res.status(400).json({ message: 'Check signup fields and password confirmation password should be atleast 8 characters' });
    }

    try {
        if (await User.exists({ email })) {
            return res.status(400).json({ message: 'User Already Exists' });
        }
        const user = await User.create({
            email, password: await bcrypt.hash(password, 10), address, pincode, name
        });
        return res.json(publicUser(user));
    } catch {
        return res.status(500).json({ message: 'Signup failed' });
    }
});

app.post('/login', async (req, res) => {
    const { email, password } = req.body || {};
    if (!validEmail(email) || typeof password !== 'string' || !password) {
        return res.status(400).json({ message: 'Valid email and password required' });
    }

    try {
        const user = await User.findOne({ email }).select(userFields + ' +password');
        if (!user || !(await bcrypt.compare(password, user.password))) {
            return res.status(401).json({ message: 'Invalid email or password' });
        }

        const token = jwt.sign({}, JWT_SECRET, {
            algorithm: 'HS256',
            subject: user.id,
            issuer: ISSUER,
            audience: AUDIENCE,
            expiresIn: '7d'
        });
        return res.json({ message: 'Login successful', token, user: publicUser(user) });
    } catch {
        return res.status(500).json({ message: 'Login failed' });
    }
});

app.get('/user/:email', requireAuth, (req, res) => {
    if (req.params.email !== req.user.email) {
        return res.status(403).json({ message: 'You can only access your own profile' });
    }
    return res.json(publicUser(req.user));
});

app.get('/orders', requireAuth, async (req, res) => {
    try {
        return res.json(await Order.find({ email: req.user.email }));
    } catch {
        return res.status(500).json({ message: 'Could not load orders' });
    }
});

const positiveInt = value =>
    (typeof value === 'number' || (typeof value === 'string' && /^\d+$/.test(value))) &&
    Number.isSafeInteger(Number(value)) && Number(value) > 0;

app.post('/orders', requireAuth, async (req, res) => {
    const { productid, ordernum } = req.body || {};
    if (!positiveInt(productid) || !positiveInt(ordernum)) {
        return res.status(400).json({ message: 'Valid productid and ordernum required' });
    }

    try {
        const saved = await Order.create({
            email: req.user.email,
            productid: Number(productid),
            ordernum: Number(ordernum),
            Orderdate: new Date().toISOString(),
            status: 'Pending'
        });
        return res.json(saved);
    } catch {
        return res.status(500).json({ message: 'Could not save order' });
    }
});

app.get('/allisgood', (req, res) => {
    const connected = mongoose.connection.readyState === 1;
    return res.status(connected ? 200 : 503).json({
        status: connected ? 'OK' : 'ERROR',
        database: connected ? 'Connected' : 'Disconnected'
    });
});

async function start() {
    await mongoose.connect(MONGO_URI);
    console.log('MongoDB connected');
    app.listen(PORT, () => console.log('Server running on port', PORT));
}

start().catch(() => {
    throw new Error('Zoduko could not connect to MongoDB at startup.');
});