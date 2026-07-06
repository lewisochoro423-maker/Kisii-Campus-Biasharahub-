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
// 1. DATABASE CONNECTION
// ==========================================
const MONGO_URI = process.env.MONGO_URL || "mongodb+srv://lewisochoro423_db_user:lewis10278@campusmarketcluster.xrxnsct.mongodb.net/biasharahub?appName=CampusmarketCluster";

mongoose.connect(MONGO_URI)
  .then(() => console.log('✅ Connected successfully to MongoDB Atlas!'))
  .catch(err => console.error('❌ MongoDB connection error:', err));

// ==========================================
// 2. MONGOOSE SCHEMAS & MODELS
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
// 3. MIDDLEWARE & FOLDER SETUP
// ==========================================
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

app.use(session({
    secret: process.env.SESSION_SECRET || 'biashara-secure-key-2026',
    resave: false,
    saveUninitialized: false
}));

// ONLY expose the 'public' folder. 
// Do NOT expose the root directory directly so HTML files are guarded.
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

// Auth Middleware
const requireAuth = async (req, res, next) => {
    if (!req.session.user) return res.redirect('/login');
    try {
        const user = await User.findById(req.session.user.id);
        if (!user || user.activeSessionId !== req.session.user.sessionId) {
            req.session.destroy();
            return res.redirect('/login');
        }
        next();
    } catch (err) {
        res.redirect('/login');
    }
};

// ==========================================
// 4. FRONTEND PAGE ROUTES
// ==========================================

// Force root to redirect to login
app.get('/', (req, res) => {
    res.redirect('/login');
});

// Serve Login Page explicitly
app.get('/login', (req, res) => {
    if (req.session.user) return res.redirect('/market');
    res.sendFile(path.join(__dirname, 'login.html'));
});

// Protected Market Routes (Handles both clean URL and explicit filename)
app.get('/market', requireAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'market.html'));
});

app.get('/market.html', requireAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'market.html'));
});

// ==========================================
// 5. AUTHENTICATION API ROUTES (Compatible with JS Fetch)
// ==========================================
app.post('/auth/register', async (req, res) => {
    try {
        const { name, phone, password } = req.body;
        
        // Check if phone already exists
        const existingUser = await User.findOne({ phone });
        if (existingUser) {
            return res.status(400).send("Phone number already registered. Please log in.");
        }

        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);
        
        // Generate a unique session ID for single-device locking
        const sessionId = crypto.randomBytes(16).toString('hex');

        const newUser = await User.create({ 
            name, 
            phone, 
            password: hashedPassword,
            activeSessionId: sessionId
        });
        
        // Setup user session
        req.session.user = { 
            id: newUser._id, 
            phone: newUser.phone, 
            name: newUser.name,
            sessionId: sessionId 
        };
        
        return res.status(200).send("Registration successful");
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
            return res.status(401).send("No account found with this phone number.");
        }
        
        const validPass = await bcrypt.compare(password, user.password);
        if (!validPass) {
            return res.status(401).send("Incorrect password.");
        }
        
        // Generate a fresh session ID and overwrite it in MongoDB
        const sessionId = crypto.randomBytes(16).toString('hex');
        user.activeSessionId = sessionId;
        await user.save();
        
        // Setup session
        req.session.user = { 
            id: user._id, 
            phone: user.phone, 
            name: user.name,
            sessionId: sessionId
        };
        
        return res.status(200).send("Login successful");
    } catch (err) {
        console.error(err);
        return res.status(500).send("Server error during login.");
    }
});

app.get('/auth/logout', async (req, res) => {
    if (req.session.user) {
        try {
            await User.findByIdAndUpdate(req.session.user.id, { activeSessionId: '' });
        } catch (err) {
            console.error("Error clearing active session on logout:", err);
        }
    }
    req.session.destroy();
    res.redirect('/login');
});

// ==========================================
// 6. LISTING (MARKETPLACE) API ROUTES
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

        res.redirect('/market');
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
// 7. SERVER INITIALIZATION
// ==========================================
app.listen(PORT, () => {
    console.log(`🚀 BiasharaHub Server running online at port ${PORT}`);
});