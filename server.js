const dns = require('dns');
dns.setServers(['8.8.8.8', '8.8.4.4']);
const express = require('express');
const mongoose = require('mongoose');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = 3000;

// ==========================================

// // ==========================================
// 1. DATABASE CONNECTION
// ==========================================
// Check for environment variable first, otherwise use the direct Atlas Cloud link
const MONGO_URI = process.env.MONGO_URL || "mongodb+srv://lewisochoro423_db_user:lewis10278@campusmarketcluster.xrxnsct.mongodb.net/biasharahub?appName=CampusmarketCluster";

mongoose.connect(MONGO_URI)
  .then(() => console.log('✅ Connected successfully to MongoDB Atlas!'))
  .catch(err => console.error('❌ MongoDB connection error:', err));
// 2. MONGOOSE SCHEMAS & MODELS
// ==========================================
const UserSchema = new mongoose.Schema({
    name: { type: String, required: true },
    phone: { type: String, required: true, unique: true },
    password: { type: String, required: true }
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

// Session configuration to keep users logged in
app.use(session({
    secret: 'biashara-secure-key-2026',
    resave: false,
    saveUninitialized: false
}));

// Ensure 'uploads' directory exists before Multer tries to save to it
const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) {
    fs.mkdirSync(uploadDir);
}

// Serve the uploads folder publicly so HTML images can load
app.use('/uploads', express.static(uploadDir));

// Multer Storage Configuration for secure image handling
const storage = multer.diskStorage({
    destination: function (req, file, cb) {
        cb(null, 'uploads/');
    },
    filename: function (req, file, cb) {
        // Create a unique filename to prevent overwriting images with the same name
        const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
        const ext = path.extname(file.originalname);
        cb(null, file.fieldname + '-' + uniqueSuffix + ext);
    }
});
const upload = multer({ storage: storage });

// Security Middleware: Prevent access to market if not logged in
const requireAuth = (req, res, next) => {
    if (!req.session.user) {
        return res.redirect('/login');
    }
    next();
};

// ==========================================
// 4. FRONTEND PAGE ROUTES
// ==========================================
app.get('/', (req, res) => res.redirect('/market'));

app.get('/login', (req, res) => {
    if (req.session.user) return res.redirect('/market');
    res.sendFile(path.join(__dirname, 'login.html'));
});

app.get('/market', requireAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'market.html'));
});

// ==========================================
// 5. AUTHENTICATION API ROUTES
// ==========================================
app.post('/auth/register', async (req, res) => {
    try {
        const { name, phone, password } = req.body;
        
        // Check if phone already exists
        const existingUser = await User.findOne({ phone });
        if (existingUser) return res.send("Phone number already registered. Please log in.");

        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);
        
        const newUser = await User.create({ name, phone, password: hashedPassword });
        
        // Auto-login after registration
        req.session.user = { id: newUser._id, phone: newUser.phone, name: newUser.name };
        res.redirect('/market');
    } catch (err) {
        console.error(err);
        res.status(500).send("Server error during registration.");
    }
});

app.post('/auth/login', async (req, res) => {
    try {
        const { phone, password } = req.body;
        
        const user = await User.findOne({ phone });
        if (!user) return res.send("No account found with this phone number.");
        
        const validPass = await bcrypt.compare(password, user.password);
        if (!validPass) return res.send("Incorrect password.");
        
        // Setup session
        req.session.user = { id: user._id, phone: user.phone, name: user.name };
        res.redirect('/market');
    } catch (err) {
        console.error(err);
        res.status(500).send("Server error during login.");
    }
});

app.get('/auth/logout', (req, res) => {
    req.session.destroy();
    res.redirect('/login');
});

// ==========================================
// 6. LISTING (MARKETPLACE) API ROUTES
// ==========================================

// Create a new listing (Expects 'photo' field in the form)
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
            imagePath: `/uploads/${req.file.filename}` // Save the path for the frontend
        });

        res.redirect('/market');
    } catch (err) {
        console.error("Upload error:", err);
        res.status(500).send("Error creating listing.");
    }
});

// Get all listings to populate the feed
app.get('/listings/all', requireAuth, async (req, res) => {
    try {
        // Sort by newest first
        const data = await Listing.find().sort({ createdAt: -1 });
        res.json(data);
    } catch (err) {
        res.status(500).json({ error: "Failed to fetch listings" });
    }
});

// Delete a specific listing
app.delete('/listings/delete/:id', requireAuth, async (req, res) => {
    try {
        const item = await Listing.findById(req.params.id);
        if (!item) return res.status(404).send("Item not found");
        
        // Security Check: Only the owner can delete their item
        if (item.userId.toString() !== req.session.user.id) {
            return res.status(401).send("Unauthorized: You do not own this listing.");
        }
        
        // Optional: Delete the image file from the server to save space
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
    console.log(`🚀 BiasharaHub Server running online at http://localhost:${PORT}`);
});

