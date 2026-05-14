const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const axios = require('axios');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const app = express();
app.use(express.json());
app.use(cors());

// ===== HEALTH CHECK ROUTE =====
app.get('/health', (req, res) => {
  res.json({ status: 'ok', message: 'Server is running' })
});

// ===== DATABASE CONNECTION =====
mongoose.connect(process.env.MONGO_URI)
  .then(() => console.log('MongoDB connected'))
  .catch(err => console.log('MongoDB error:', err));

// ===== DATABASE MODELS =====
const userSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, enum: ['client', 'freelancer'], required: true },
  walletBalance: { type: Number, default: 0 },
  escrowBalance: { type: Number, default: 0 },
  verified: { type: Boolean, default: false },
  createdAt: { type: Date, default: Date.now }
});

const orderSchema = new mongoose.Schema({
  clientId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  freelancerId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  gigTitle: { type: String, required: true },
  amount: { type: Number, required: true },
  platformFee: { type: Number, required: true },
  status: { 
    type: String, 
    enum: ['pending', 'in_progress', 'completed', 'released', 'cancelled'], 
    default: 'pending' 
  },
  paystackRef: { type: String },
  createdAt: { type: Date, default: Date.now }
});

const User = mongoose.model('User', userSchema);
const Order = mongoose.model('Order', orderSchema);

// ===== AUTH MIDDLEWARE =====
const auth = async (req, res, next) => {
  try {
    const token = req.header('Authorization').replace('Bearer ', '');
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = await User.findById(decoded.id).select('-password');
    next();
  } catch (e) {
    res.status(401).json({ error: 'Not authorized. Invalid token.' });
  }
};

// ===== ROUTES =====

// 1. SIGNUP - Creates user with role
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { email, password, role } = req.body;
    
    if (!email || !password || !role) {
      return res.status(400).json({ error: 'Email, password, and role are required' });
    }
    
    if (!['client', 'freelancer'].includes(role)) {
      return res.status(400).json({ error: 'Role must be client or freelancer' });
    }

    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ error: 'Email already exists' });
    }
    
    const hashedPassword = await bcrypt.hash(password, 10);
    const user = await User.create({ email, password: hashedPassword, role });
    
    const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, { expiresIn: '7d' });
    
    res.status(201).json({ 
      token, 
      user: { 
        id: user._id, 
        email: user.email, 
        role: user.role 
      } 
    });
  } catch (err) {
    res.status(500).json({ error: 'Server error during signup' });
  }
});

// 2. LOGIN
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    
    if (!user) {
      return res.status(400).json({ error: 'Invalid credentials' });
    }
    
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(400).json({ error: 'Invalid credentials' });
    }
    
    const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, { expiresIn: '7d' });
    res.json({ 
      token, 
      user: { 
        id: user._id, 
        email: user.email, 
        role: user.role 
      } 
    });
  } catch (err) {
    res.status(500).json({ error: 'Server error during login' });
  }
});

// 3. GET CURRENT USER - For wallet balance
app.get('/api/user/me', auth, async (req, res) => {
  res.json({
    id: req.user._id,
    email: req.user.email,
    role: req.user.role,
    walletBalance: req.user.walletBalance,
    escrowBalance: req.user.escrowBalance
  });
});

// 4. INITIALIZE PAYMENT - Client pays for order
app.post('/api/payments/initialize', auth, async (req, res) => {
  try {
    const { amount, freelancerId, gigTitle } = req.body;
    
    if (!amount || !freelancerId || !gigTitle) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    const platformFee = Math.round(amount * 0.15); // 15% platform fee
    const escrowAmount = amount - platformFee;
    
    const response = await axios.post(
      'https://api.paystack.co/transaction/initialize',
      {
        email: req.user.email,
        amount: amount * 100, // Paystack uses kobo/cents
        callback_url: process.env.FRONTEND_URL || 'http://localhost:3000'
      },
      { 
        headers: { 
          Authorization: `Bearer ${process.env.PAYSTACK_SECRET}`,
          'Content-Type': 'application/json'
        } 
      }
    );
    
    // Create order in pending state
    const order = await Order.create({
      clientId: req.user._id,
      freelancerId,
      gigTitle,
      amount: escrowAmount,
      platformFee,
      paystackRef: response.data.reference,
      status: 'pending'
    });
    
    res.json({ 
      authorization_url: response.data.authorization_url,
      reference: response.data.reference,
      orderId: order._id 
    });
  } catch (err) {
    console.log(err);
    res.status(500).json({ error: 'Payment initialization failed' });
  }
});

// 5. PAYSTACK WEBHOOK - Confirms payment and moves to escrow
app.post('/api/webhooks/paystack', express.raw({type: 'application/json'}), async (req, res) => {
  try {
    const event = req.body;
    
    if (event.event === 'charge.success') {
      const ref = event.data.reference;
      const order = await Order.findOne({ paystackRef: ref });
      
      if (order && order.status === 'pending') {
        order.status = 'in_progress';
        await order.save();
        console.log(`Order ${order._id} moved to escrow`);
      }
    }
    res.sendStatus(200);
  } catch (err) {
    console.log('Webhook error:', err);
    res.sendStatus(200);
  }
});

// 6. RELEASE ESCROW - Client approves work
app.post('/api/orders/:id/release', auth, async (req, res) => {
  try {
    const order = await Order.findById(req.params.id);
    
    if (!order) {
      return res.status(404).json({ error: 'Order not found' });
    }
    
    if (order.clientId.toString() !== req.user._id.toString()) {
      return res.status(403).json({ error: 'Not authorized' });
    }
    
    if (order.status !== 'in_progress') {
      return res.status(400).json({ error: 'Order not ready for release' });
    }
    
    // Add money to freelancer wallet
    await User.findByIdAndUpdate(order.freelancerId, {
      $inc: { walletBalance: order.amount }
    });
    
    order.status = 'released';
    await order.save();
    
    res.json({ success: true, message: 'Money released to freelancer' });
  } catch (err) {
    res.status(500).json({ error: 'Failed to release escrow' });
  }
});

// 7. GET USER ORDERS
app.get('/api/orders', auth, async (req, res) => {
  try {
    const orders = await Order.find({
      $or: [{ clientId: req.user._id }, { freelancerId: req.user._id }]
    }).sort({ createdAt: -1 });
    
    res.json(orders);
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch orders' });
  }
});

// ===== START SERVER =====
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));