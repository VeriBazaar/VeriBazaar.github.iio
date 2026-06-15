const express = require('express'); // Fixed 'Const' to 'const'
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const cors = require('cors');

const app = express();
app.use(express.json());
app.use(cors());

const JWT_SECRET = "VeriBazaar_Super_Secret_Key_2026";

// ==========================================
// 1. DATABASE MODELS (MongoDB Schemas)
// ==========================================

// User Schema (Handles Admin, Customers, and Restricted Sellers)
const UserSchema = new mongoose.Schema({
  name: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, enum: ['Super-Admin', 'Seller', 'Customer'], default: 'Customer' },
  
  // Strict Gatekeeper System
  isApprovedSeller: { type: Boolean, default: false },
  sellerStatus: { type: String, enum: ['Pending', 'Approved', 'Banned', 'Paused'], default: 'Pending' },
  businessDetails: {
    businessName: String,
    taxIdCNIC: String,
    phone: String,
    address: String
  },
  walletBalance: { type: Number, default: 0 } // Virtual ledger for earnings
}, { timestamps: true });

const User = mongoose.model('User', UserSchema);

// Product Schema
const ProductSchema = new mongoose.Schema({
  title: { type: String, required: true },
  price: { type: Number, required: true },
  description: String,
  vendor: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true }
}, { timestamps: true });

const Product = mongoose.model('Product', ProductSchema);

// Order Schema (With 2% Owner Commission Calculation)
const OrderSchema = new mongoose.Schema({
  customer: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  vendor: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  products: [{
    product: { type: mongoose.Schema.Types.ObjectId, ref: 'Product' },
    quantity: Number,
    price: Number
  }],
  totalAmount: { type: Number, required: true },
  adminCommission: { type: Number, required: true }, // 2%
  vendorEarnings: { type: Number, required: true },   // 98%
  paymentMethod: { type: String, enum: ['COD', 'JazzCash', 'EasyPaisa', 'Card'], required: true },
  paymentStatus: { type: String, enum: ['Pending', 'Paid', 'Failed'], default: 'Pending' },
  orderStatus: { type: String, enum: ['Pending', 'Shipped', 'Delivered', 'Cancelled'], default: 'Pending' }
}, { timestamps: true });

const Order = mongoose.model('Order', OrderSchema);


// ==========================================
// 2. SECURITY MIDDLEWARES (Gatekeeper Layer)
// ==========================================

const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ message: "Token missing" });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ message: "Invalid or Expired Token" });
    req.user = user;
    next();
  });
};

const isAdmin = (req, res, next) => {
  if (req.user.role !== 'Super-Admin') {
    return res.status(403).json({ message: "Access Denied: Super-Admin Only." });
  }
  next();
};

const isApprovedSeller = async (req, res, next) => {
  try {
    const seller = await User.findById(req.user.id);
    if (!seller || seller.role !== 'Seller' || seller.sellerStatus !== 'Approved') {
      return res.status(403).json({ 
        message: "Access Denied: Your seller account is either pending admin approval, paused, or banned." 
      });
    }
    next();
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
};


// ==========================================
// 3. API ROUTES & CONTROLLER LOGIC
// ==========================================

// --- AUTHENTICATION ---
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, password, role, businessDetails } = req.body;
    const hashedPassword = await bcrypt.hash(password, 10);
    
    const newUser = new User({
      name,
      email,
      password: hashedPassword,
      role,
      businessDetails: role === 'Seller' ? businessDetails : undefined,
      sellerStatus: role === 'Seller' ? 'Pending' : 'Approved',
      isApprovedSeller: false
    });

    await newUser.save();
    res.status(201).json({ message: "User registered successfully!", status: newUser.sellerStatus });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(400).json({ message: "Invalid credentials" });
    }

    const token = jwt.sign({ id: user._id, role: user.role }, JWT_SECRET, { expiresIn: '24h' });
    res.json({ token, role: user.role, status: user.sellerStatus });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// --- ADMIN SYSTEM (Gatekeeper Controls) ---
app.get('/api/admin/pending-sellers', authenticateToken, isAdmin, async (req, res) => {
  const requests = await User.find({ role: 'Seller', sellerStatus: 'Pending' });
  res.json(requests);
});

app.post('/api/admin/review-seller', authenticateToken, isAdmin, async (req, res) => {
  const { sellerId, decision } = req.body; 
  const isApproved = decision === 'Approved';
  
  try {
    const updatedSeller = await User.findByIdAndUpdate(
      sellerId, 
      { sellerStatus: decision, isApprovedSeller: isApproved }, 
      { new: true }
    );
    res.json({ message: `Seller account updated to: ${decision}`, updatedSeller });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// --- SELLER SYSTEM ---
app.post('/api/products/add', authenticateToken, isApprovedSeller, async (req, res) => {
  try {
    const { title, price, description } = req.body;
    const newProduct = new Product({
      title,
      price,
      description,
      vendor: req.user.id
    });
    await newProduct.save();
    res.status(201).json({ message: "Product uploaded successfully!", product: newProduct });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// --- CHECKOUT & 2% REVENUE SPLIT SYSTEM ---
app.post('/api/orders/checkout', authenticateToken, async (req, res) => {
  try {
    const { vendorId, products, totalAmount, paymentMethod } = req.body;

    const adminCommission = totalAmount * 0.02; 
    const vendorEarnings = totalAmount - adminCommission; 

    const newOrder = new Order({
      customer: req.user.id,
      vendor: vendorId,
      products,
      totalAmount,
      adminCommission,
      vendorEarnings,
      paymentMethod
    });

    if (paymentMethod === 'COD') {
      newOrder.paymentStatus = 'Pending';
      await newOrder.save();
      return res.status(201).json({ message: "Order placed on Cash on Delivery!", order: newOrder });
    } else {
      let paymentSuccess = true; 

      if (paymentSuccess) {
        newOrder.paymentStatus = 'Paid';
        await newOrder.save();

        await User.updateOne({ role: 'Super-Admin' }, { $inc: { walletBalance: adminCommission } });
        await User.findByIdAndUpdate(vendorId, { $inc: { walletBalance: vendorEarnings } });

        return res.status(201).json({ 
          message: `Payment successful via ${paymentMethod}! 2% commission split processed.`, 
          order: newOrder 
        });
      } else {
        return res.status(400).json({ message: "Digital transaction failed by Bank/Wallet gateway." });
      }
    }
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ==========================================
// 4. SERVER CONFIGURATION
// ==========================================
const PORT = process.env.PORT || 5000;
const MONGO_URI = "mongodb://localhost:27017/veribazaar"; 

mongoose.connect(MONGO_URI)
  .then(() => {
    console.log("Database connected smoothly to VeriBazaar!");
    app.listen(PORT, () => console.log(`VeriBazaar Core Backend running on port ${PORT}`));
  })
  .catch(err => console.log("Database Connection Error: ", err));
