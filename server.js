// ==========================================
// 1. DNS OVERRIDE (Must run before Mongoose)
// ==========================================
const dns = require('dns');
dns.setServers(['8.8.8.8', '8.8.4.4']);

const express = require('express');
const mongoose = require('mongoose');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

// ==========================================
// 2. DATABASE CONNECTION
// ==========================================
const MONGO_URI = process.env.MONGO_URL || "mongodb+srv://lewisochoro423_db_user:lewis10278@campusmarketcluster.xrxnsct.mongodb.net/biasharahub?appName=CampusmarketCluster";

mongoose.connect(MONGO_URI)
  .then(() => console.log('✅ Connected successfully to MongoDB Atlas!'))
  .catch(err => console.error('❌ MongoDB connection error:', err));

// ==========================================
// 3. MONGOOSE SCHEMAS & MODELS
// ==========================================
const UserSchema = new mongoose.Schema({
    name: { type: String, required: true },
    phone: { type: String, required: true, unique: true },
    password: { type: String, required: true },
    activeSessionId: { type: String, default: '' }
});
const User = mongoose.model('User', UserSchema);

const ListingSchema = new mongoose.Schema({
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    phone: { type: String, required: true },
    listingType: { type: String, required: true },
    title: { type: String, required: true },
    price: { type: Number, required: true },
    category: { type: String, required: true },
    location: { type: String, required: true },
    imagePath: { type: String, required: true },
    createdAt: { type: Date, default: Date.now }
});
const Listing = mongoose.model('Listing', ListingSchema);

// ==========================================
// 4. MIDDLEWARE & FOLDER SETUP
// ==========================================
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

app.use(session({
    secret: process.env.SESSION_SECRET || 'biashara-secure-key-2026',
    resave: false,
    saveUninitialized: false
}));

// ONLY expose the 'public' folder for static assets like CSS/JS
app.use(express.static(path.join(__dirname, 'public')));

// Uploads handled separately
const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir);
app.use('/uploads', express.static(uploadDir));

const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, 'uploads/'),
    filename: (req, file, cb) => {
        const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
        cb(null, file.fieldname + '-' + uniqueSuffix + path.extname(file.originalname));
    }
});
const upload = multer({ storage: storage });

// Security Gatekeeper
const requireAuth = async (req, res, next) => {
    if (!req.session.user) return res.redirect('/login.html');
    try {
        const user = await User.findById(req.session.user.id);
        if (!user || user.activeSessionId !== req.session.user.sessionId) {
            req.session.destroy();
            return res.redirect('/login.html');
        }
        next();
    } catch (err) {
        res.redirect('/login.html');
    }
};

// ==========================================
// 5. FRONTEND PAGE ROUTES
// ==========================================

// Force root to redirect to login
app.get('/', (req, res) => {
    if (req.session && req.session.user) return res.redirect('/market.html');
    res.redirect('/login.html');
});

// Serve Login Page explicitly
app.get('/login', (req, res) => {
    if (req.session && req.session.user) return res.redirect('/market.html');
    res.sendFile(path.join(__dirname, 'login.html'));
});

app.get('/login.html', (req, res) => {
    if (req.session && req.session.user) return res.redirect('/market.html');
    res.sendFile(path.join(__dirname, 'login.html'));
});

// Protected Market Routes
app.get('/market', requireAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'market.html'));
});

app.get('/market.html', requireAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'market.html'));
});

// ==========================================
// 6. AUTHENTICATION API ROUTES 
// ==========================================
app.post('/auth/register', async (req, res) => {
    try {
        const { name, phone, password } = req.body;
        
        const existingUser = await User.findOne({ phone });
        if (existingUser) {
            return res.status(400).send(`
                <div style="text-align:center; padding:50px; font-family:sans-serif;">
                    <h2>Phone number already registered.</h2>
                    <a href="/login.html">Go Back to Login</a>
                </div>
            `);
        }

        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);
        
        const sessionId = crypto.randomBytes(16).toString('hex');

        const newUser = await User.create({ 
            name, 
            phone, 
            password: hashedPassword,
            activeSessionId: sessionId
        });
        
        req.session.user = { 
            id: newUser._id, 
            phone: newUser.phone, 
            name: newUser.name,
            sessionId: sessionId 
        };
        
        return res.redirect('/market.html');
    } catch (err) {
        console.error(err);
        return res.status(500).send("Server error during registration.");
    }
});

app.post('/auth/login', async (req, res) => {
    try {
        const { phone, password } = req.body;
        
        const user = await User.findOne({ phone });
        if (!user) {
            return res.status(401).send(`
                <div style="text-align:center; padding:50px; font-family:sans-serif;">
                    <h2>No account found with this number.</h2>
                    <a href="/login.html">Go Back to Login</a>
                </div>
            `);
        }
        
        const validPass = await bcrypt.compare(password, user.password);
        if (!validPass) {
            return res.status(401).send(`
                <div style="text-align:center; padding:50px; font-family:sans-serif;">
                    <h2>Incorrect password.</h2>
                    <a href="/login.html">Try Again</a>
                </div>
            `);
        }
        
        const sessionId = crypto.randomBytes(16).toString('hex');
        user.activeSessionId = sessionId;
        await user.save();
        
        req.session.user = { 
            id: user._id, 
            phone: user.phone, 
            name: user.name,
            sessionId: sessionId
        };
        
        return res.redirect('/market.html');
    } catch (err) {
        console.error(err);
        return res.status(500).send("Server error during login.");
    }
});

app.get('/auth/logout', async (req, res) => {
    if (req.session && req.session.user) {
        try {
            await User.findByIdAndUpdate(req.session.user.id, { activeSessionId: '' });
        } catch (err) {
            console.error("Error clearing active session on logout:", err);
        }
    }
    req.session.destroy();
    res.redirect('/login.html');
});

// ==========================================
// 7. LISTING (MARKETPLACE) API ROUTES
// ==========================================
app.post('/listings/create', requireAuth, upload.single('photo'), async (req, res) => {
    try {
        const { listingType, title, price, category, location } = req.body;
        
        if (!req.file) {
            return res.status(400).send("An image upload is required.");
        }

        await Listing.create({
            userId: req.session.user.id,
            phone: req.session.user.phone,
            listingType,
            title,
            price: Number(price),
            category,
            location,
            imagePath: `/uploads/${req.file.filename}`
        });

        res.redirect('/market.html');
    } catch (err) {
        console.error("Upload error:", err);
        res.status(500).send("Error creating listing.");
    }
});

app.get('/listings/all', requireAuth, async (req, res) => {
    try {
        const data = await Listing.find().sort({ createdAt: -1 });
        res.json(data);
    } catch (err) {
        res.status(500).json({ error: "Failed to fetch listings" });
    }
});

app.delete('/listings/delete/:id', requireAuth, async (req, res) => {
    try {
        const item = await Listing.findById(req.params.id);
        if (!item) return res.status(404).send("Item not found");
        
        if (item.userId.toString() !== req.session.user.id) {
            return res.status(401).send("Unauthorized: You do not own this listing.");
        }
        
        const fullImagePath = path.join(__dirname, item.imagePath);
        if (fs.existsSync(fullImagePath)) {
            fs.unlinkSync(fullImagePath);
        }

        await Listing.findByIdAndDelete(req.params.id);
        res.status(200).send("Deleted successfully");
    } catch(err) {
        console.error(err);
        res.status(500).send("Server error during deletion");
    }
});

// ==========================================
// 8. SERVER INITIALIZATION
// ==========================================
app.listen(PORT, () => {
    console.log(`🚀 BiasharaHub Server running online at port ${PORT}`);
});