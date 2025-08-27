// server.js
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const nodemailer = require('nodemailer');
const cron = require('node-cron');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors()); // adjust origin in production if needed
app.use(express.json());

// MongoDB Connection
mongoose.connect(process.env.MONGODB_URI || "mongodb://127.0.0.1:27017/expiry-alert", {
  useNewUrlParser: true,
  useUnifiedTopology: true
}).then(() => {
  console.log('✅ Connected to MongoDB');
}).catch(err => {
  console.error('❌ MongoDB connection error:', err.message);
  process.exit(1);
});

// User Schema
const userSchema = new mongoose.Schema({
  name: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  createdAt: { type: Date, default: Date.now }
});

// Product Schema
const productSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  name: { type: String, required: true },
  type: { type: String, required: true },
  purchaseDate: { type: Date, required: true },
  expiryDate: { type: Date, required: true },
  alertSent: { type: Boolean, default: false },
  createdAt: { type: Date, default: Date.now }
});

// Models
const User = mongoose.model('User', userSchema);
const Product = mongoose.model('Product', productSchema);

// JWT Secret
const JWT_SECRET = process.env.JWT_SECRET || 'fff5277c673753ca188e6585751a752011f34538c3d59b694ff55a8759594d946aefcfeb2d7b0fa7238017862863cab011d51482a8a42803e3e927a52a8e0404';

// Validate email env
if (!process.env.EMAIL_USER || !process.env.EMAIL_PASS) {
  console.warn('⚠️  EMAIL_USER or EMAIL_PASS not set in .env. Email sending will fail until these are provided.');
}

// Create transporter
const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS
  }
});

// Verify transporter at startup (non-blocking)
transporter.verify((error, success) => {
  if (error) {
    console.error('❌ Email transporter verification failed:', error.message);
  } else {
    console.log('✅ Email transporter is ready to send messages');
  }
});

// Expiry prediction model
function predictExpiry(productType, purchaseDate) {
  const purchase = new Date(purchaseDate);
  const expiry = new Date(purchase);

  switch (productType) {
    case 'dairy': expiry.setDate(purchase.getDate() + 7); break;
    case 'meat': expiry.setDate(purchase.getDate() + 5); break;
    case 'produce': expiry.setDate(purchase.getDate() + 10); break;
    case 'bakery': expiry.setDate(purchase.getDate() + 4); break;
    case 'canned': expiry.setDate(purchase.getDate() + 365); break;
    case 'frozen': expiry.setDate(purchase.getDate() + 180); break;
    case 'beverages': expiry.setDate(purchase.getDate() + 90); break;
    case 'snacks': expiry.setDate(purchase.getDate() + 120); break;
    default: expiry.setDate(purchase.getDate() + 30);
  }

  return expiry;
}

// Auth middleware
const authenticateToken = async (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ message: 'Access token required' });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await User.findById(decoded.userId).select('-password');

    if (!user) {
      return res.status(401).json({ message: 'Invalid token' });
    }

    req.user = user;
    next();
  } catch (error) {
    return res.status(403).json({ message: 'Invalid or expired token' });
  }
};

// Routes

// Register
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, password } = req.body;

    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ message: 'User already exists' });
    }

    const saltRounds = 10;
    const hashedPassword = await bcrypt.hash(password, saltRounds);

    const user = new User({ name, email, password: hashedPassword });
    await user.save();

    res.status(201).json({ message: 'User created successfully' });
  } catch (error) {
    res.status(500).json({ message: 'Server error', error: error.message });
  }
});

// Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email });
    if (!user) {
      return res.status(400).json({ message: 'Invalid credentials' });
    }

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(400).json({ message: 'Invalid credentials' });
    }

    const token = jwt.sign({ userId: user._id }, JWT_SECRET, { expiresIn: '7d' });

    res.json({
      token,
      user: {
        id: user._id,
        name: user.name,
        email: user.email
      }
    });
  } catch (error) {
    res.status(500).json({ message: 'Server error', error: error.message });
  }
});

// Verify token
app.get('/api/auth/verify', authenticateToken, (req, res) => {
  res.json(req.user);
});

// Get user products
app.get('/api/products', authenticateToken, async (req, res) => {
  try {
    const products = await Product.find({ userId: req.user._id }).sort({ expiryDate: 1 });
    res.json(products);
  } catch (error) {
    res.status(500).json({ message: 'Server error', error: error.message });
  }
});

// Add product (sends immediate confirmation email)
app.post('/api/products', authenticateToken, async (req, res) => {
  try {
    const { name, type, purchaseDate } = req.body;

    if (!name || !type || !purchaseDate) {
      return res.status(400).json({ message: 'Missing required fields: name, type or purchaseDate' });
    }

    const expiryDate = predictExpiry(type, purchaseDate);

    const product = new Product({
      userId: req.user._id,
      name,
      type,
      purchaseDate,
      expiryDate
    });

    await product.save();

    // Send immediate confirmation email to the user who added the product
    const mailOptions = {
      from: process.env.EMAIL_USER,         // constant from .env
      to: req.user.email,                   // fetched from DB via authenticateToken
      subject: `Product added: ${name}`,
      html: `
        <h2>Product Added</h2>
        <p>Hi ${req.user.name},</p>
        <p>Your product <strong>${name}</strong> (type: ${type}) was added successfully.</p>
        <p><strong>Purchase Date:</strong> ${new Date(purchaseDate).toLocaleString()}</p>
        <p><strong>Predicted Expiry Date:</strong> ${expiryDate.toLocaleString()}</p>
        <br>
        <p>We will notify you 24 hours before the product expires.</p>
        <hr>
        <p>Expiry Alert System</p>
      `
    };

    // Try to send email but do not block product creation on failure
    try {
      // transporter.verify may be expensive; it's already verified on startup; but it's okay to attempt
      await transporter.sendMail(mailOptions);
      console.log(`✅ Confirmation email sent to ${req.user.email} for product ${name}`);
    } catch (emailErr) {
      console.error('❌ Failed to send confirmation email:', emailErr.message);
      // do not fail the request - product saved successfully
    }

    res.status(201).json(product);
  } catch (error) {
    res.status(500).json({ message: 'Server error', error: error.message });
  }
});

// Delete product
app.delete('/api/products/:id', authenticateToken, async (req, res) => {
  try {
    const product = await Product.findOne({
      _id: req.params.id,
      userId: req.user._id
    });

    if (!product) {
      return res.status(404).json({ message: 'Product not found' });
    }

    await Product.deleteOne({ _id: req.params.id });
    res.json({ message: 'Product deleted successfully' });
  } catch (error) {
    res.status(500).json({ message: 'Server error', error: error.message });
  }
});

// Debug route to check all products and their dates (per user)
app.get('/api/debug/products', authenticateToken, async (req, res) => {
  try {
    const products = await Product.find({ userId: req.user._id });
    const now = new Date();
    const twentyFourHoursFromNow = new Date(now.getTime() + 24 * 60 * 60 * 1000);

    const debugInfo = products.map(product => ({
      name: product.name,
      expiryDate: product.expiryDate,
      expiryDateLocal: product.expiryDate.toLocaleString(),
      isExpiringSoon: product.expiryDate >= now && product.expiryDate <= twentyFourHoursFromNow,
      alertSent: product.alertSent,
      timeUntilExpiry: Math.round((product.expiryDate - now) / (1000 * 60 * 60)) + ' hours'
    }));

    res.json({
      currentTime: now.toLocaleString(),
      twentyFourHoursFromNow: twentyFourHoursFromNow.toLocaleString(),
      products: debugInfo
    });
  } catch (error) {
    res.status(500).json({ message: 'Server error', error: error.message });
  }
});

// Test email route
app.get('/api/test-email', authenticateToken, async (req, res) => {
  try {
    if (!process.env.EMAIL_USER || !process.env.EMAIL_PASS) {
      return res.status(500).json({ message: 'EMAIL_USER or EMAIL_PASS not configured in .env' });
    }

    const mailOptions = {
      from: process.env.EMAIL_USER,
      to: req.user.email,
      subject: 'Test Email from Expiry Alert System',
      html: `
        <h2>Test Email</h2>
        <p>Hello ${req.user.name},</p>
        <p>This is a test email from your Expiry Alert System.</p>
        <p>If you received this, email configuration is working correctly!</p>
        <br>
        <p>Best regards,<br>Expiry Alert System</p>
      `
    };

    await transporter.sendMail(mailOptions);
    res.json({ message: 'Test email sent successfully' });
  } catch (error) {
    res.status(500).json({ message: 'Failed to send test email', error: error.message });
  }
});

// Manual alert trigger (run expiry check now)
app.get('/api/trigger-alerts', authenticateToken, async (req, res) => {
  try {
    await checkExpiringProducts();
    res.json({ message: 'Manual alert check completed' });
  } catch (err) {
    res.status(500).json({ message: 'Manual alert check failed', error: err.message });
  }
});

// Check for expiring products and send alerts
async function checkExpiringProducts() {
  try {
    console.log('🔍 Checking for expiring products...');

    const now = new Date();
    const twentyFourHoursFromNow = new Date(now.getTime() + 24 * 60 * 60 * 1000);

    console.log('⏰ Now:', now.toISOString());
    console.log('⏰ 24 hours from now:', twentyFourHoursFromNow.toISOString());

    // Debug: Show ALL products first
    const allProducts = await Product.find().populate('userId');
    console.log('📦 All products in database (count =', allProducts.length, '):');
    allProducts.forEach(product => {
      console.log(`   - ${product.name}: ${product.expiryDate.toLocaleString()} (Alert sent: ${product.alertSent})`);
    });

    // Find expiring products in next 24 hours that haven't received an alert
    const expiringProducts = await Product.find({
      expiryDate: {
        $gte: now,
        $lte: twentyFourHoursFromNow
      },
      alertSent: false
    }).populate('userId');

    console.log(`✅ Found ${expiringProducts.length} products needing alerts`);

    if (expiringProducts.length === 0) {
      console.log('ℹ️ No products need alerts right now');
      return;
    }

    for (const product of expiringProducts) {
      const user = product.userId;
      if (!user || !user.email) {
        console.warn(`⚠️ Skipping product ${product._id} because user or user.email is missing`);
        continue;
      }

      console.log(`📧 Preparing to email ${user.email} about ${product.name}`);

      const mailOptions = {
        from: process.env.EMAIL_USER,
        to: user.email,
        subject: 'Expiry Alert: Product expiring soon',
        html: `
          <h2>Expiry Alert</h2>
          <p>Hi ${user.name},</p>
          <p>Your product <strong>${product.name}</strong> is expiring on ${new Date(product.expiryDate).toLocaleString()}.</p>
          <p>Please use or discard it to avoid waste.</p>
          <hr/>
          <p>Expiry Alert System</p>
        `
      };

      try {
        await transporter.sendMail(mailOptions);
        product.alertSent = true;
        await product.save();
        console.log(`✅ Email sent to ${user.email} and alertSent set to true for product ${product.name}`);
      } catch (emailError) {
        console.error('❌ EMAIL FAILED for', user.email, ':', emailError.message);
      }
    }
  } catch (error) {
    console.error('❌ Error in checkExpiringProducts:', error.message);
  }
}

// Schedule daily check for expiring products (runs at 9 AM every day)
// For production keep '0 9 * * *'. For testing change to '* * * * *' to run every minute.
// Currently using production schedule:
cron.schedule('0 9 * * *', () => {
  console.log('⏰ Running scheduled expiry check...');
  checkExpiringProducts();
});

// Health check endpoint
app.get('/health', (req, res) => {
  res.json({
    status: 'OK',
    timestamp: new Date().toISOString(),
    service: 'Expiry Alert System'
  });
});

// Start server
app.listen(PORT, () => {
  console.log(`🚀 Server running on port ${PORT}`);
  console.log(`🌐 Health check available at http://localhost:${PORT}/health`);
});
