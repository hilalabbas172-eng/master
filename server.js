const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const dotenv = require("dotenv");
const path = require("path");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

dotenv.config();

const app = express();
app.use(express.json());
app.use(cors());
app.use(express.static(path.join(__dirname, "public")));

// اتصال بقاعدة البيانات
mongoose.connect(process.env.MONGO_URI, {
  useNewUrlParser: true,
  useUnifiedTopology: true,
})
.then(() => console.log("✅ MongoDB Connected"))
.catch(err => console.error("❌ MongoDB Error:", err));

// سكيما المستخدم
const UserSchema = new mongoose.Schema({
  email: { type: String, unique: true, required: true },
  password: { type: String, required: true },
  balance: { type: Number, default: 0 },
  level: { type: Number, default: 1 },
  referralCode: { type: String, unique: true },
  referredBy: { type: String, default: null },
  role: { type: String, default: "user" }
});
const User = mongoose.model("User", UserSchema);

// سكيما الإعدادات (رابط الدعم)
const SettingsSchema = new mongoose.Schema({
  supportLink: { type: String, default: "https://t.me/MasterVIPSupport" }
});
const Settings = mongoose.model("Settings", SettingsSchema);

// تسجيل مستخدم
app.post("/api/register", async (req, res) => {
  try {
    const { email, password, referredBy } = req.body;
    const hashed = await bcrypt.hash(password, 10);
    const referralCode = Math.random().toString(36).substring(2, 8);

    const user = await User.create({
      email,
      password: hashed,
      referralCode,
      referredBy: referredBy || null
    });

    res.json({ success: true, user });
  } catch (err) {
    res.status(400).json({ success: false, message: err.message });
  }
});

// تسجيل دخول
app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ message: "User not found" });

    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(400).json({ message: "Wrong password" });

    const token = jwt.sign(
      { id: user._id, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: "7d" }
    );

    res.json({ success: true, token, role: user.role });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// الملف الشخصي
app.get("/api/profile", async (req, res) => {
  try {
    const token = req.headers.authorization?.split(" ")[1];
    if (!token) return res.status(401).json({ message: "Unauthorized" });

    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const user = await User.findById(decoded.id).select("-password");

    res.json({ success: true, user });
  } catch (err) {
    res.status(401).json({ success: false, message: "Invalid token" });
  }
});

// إعدادات الدعم
app.get("/api/support", async (req, res) => {
  const settings = await Settings.findOne();
  res.json({ success: true, link: settings ? settings.supportLink : "" });
});

app.post("/api/support", async (req, res) => {
  try {
    const token = req.headers.authorization?.split(" ")[1];
    if (!token) return res.status(401).json({ message: "Unauthorized" });

    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    if (decoded.role !== "admin") return res.status(403).json({ message: "Forbidden" });

    let settings = await Settings.findOne();
    if (!settings) {
      settings = await Settings.create({ supportLink: req.body.link });
    } else {
      settings.supportLink = req.body.link;
      await settings.save();
    }

    res.json({ success: true, link: settings.supportLink });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// التوجيه للصفحات
app.get("/", (req, res) => res.sendFile(path.join(__dirname, "views/index.html")));
app.get("/auth", (req, res) => res.sendFile(path.join(__dirname, "views/auth.html")));
app.get("/profile", (req, res) => res.sendFile(path.join(__dirname, "views/profile.html")));
app.get("/referrals", (req, res) => res.sendFile(path.join(__dirname, "views/referrals.html")));
app.get("/admin", (req, res) => res.sendFile(path.join(__dirname, "views/admin.html")));

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));
