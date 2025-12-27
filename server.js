const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer'); // برای ارسال ایمیل
const cors = require('cors');
const rateLimit = require('express-rate-limit');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());

const limiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 5,
  message: 'تعداد تلاش زیاد است. 5 دقیقه صبر کنید!',
});
app.use('/api', limiter);

mongoose.connect(process.env.MONGODB_URI)
  .then(() => console.log('اتصال به MongoDB موفق! ✅'))
  .catch(err => console.log('خطا:', err));

const User = mongoose.model('User', new mongoose.Schema({
  email: { type: String, unique: true, lowercase: true },
  password: { type: String },
  otp: String, // کد OTP
  otpExpire: Date, // انقضای OTP
  verified: { type: Boolean, default: false },
}));

const JWT_SECRET = process.env.JWT_SECRET || 'super_strong_secret_mola_2025';

const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  },
});

// شروع ثبت‌نام - تولید OTP و ارسال به ایمیل
app.post('/api/register-start', async (req, res) => {
  try {
    const { email } = req.body;

    if (!email) return res.status(400).json({ message: 'ایمیل لازم است' });

    if (await User.findOne({ email })) return res.status(400).json({ message: 'ایمیل تکراری است' });

    const otp = Math.floor(1000 + Math.random() * 9000).toString(); // OTP 4 رقمی (می‌تونی 6 رقمی کنی)
    const otpExpire = new Date(Date.now() + 5 * 60 * 1000); // 5 دقیقه expire

    // ذخیره موقت کاربر با OTP
    await User.create({ email, otp, otpExpire });

    // ارسال ایمیل با کد
    const mailOptions = {
      from: process.env.EMAIL_USER,
      to: email,
      subject: 'کد تأیید ثبت‌نام',
      text: `کد تأیید شما: ${otp}. این کد 5 دقیقه اعتبار دارد.`,
    };

    transporter.sendMail(mailOptions, (error, info) => {
      if (error) {
        console.log('خطا در ارسال ایمیل:', error);
        return res.status(500).json({ message: 'خطا در ارسال ایمیل' });
      }
      res.json({ message: 'کد تأیید به ایمیل شما ارسال شد' });
    });
  } catch (error) {
    res.status(500).json({ message: 'خطای سرور' });
  }
});

// تأیید OTP و تکمیل ثبت‌نام با رمز
app.post('/api/register-verify', async (req, res) => {
  try {
    const { email, otp, password } = req.body;

    const user = await User.findOne({ email });

    if (!user || user.otp !== otp || user.otpExpire < Date.now()) {
      return res.status(400).json({ message: 'کد اشتباه یا منقضی شده' });
    }

    const hashedPassword = await bcrypt.hash(password, 12);

    user.password = hashedPassword;
    user.otp = null;
    user.otpExpire = null;
    user.verified = true;
    await user.save();

    const token = jwt.sign({ id: user._id }, JWT_SECRET, { expiresIn: '7d' });

    res.json({ token, message: 'ثبت‌نام کامل شد!' });
  } catch (error) {
    res.status(500).json({ message: 'خطای سرور' });
  }
});

// ورود (فقط اگر verified باشه)
app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email });
    if (!user || !user.verified) return res.status(401).json({ message: 'ایمیل تأیید نشده' });

    if (!(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({ message: 'رمز اشتباه است' });
    }

    const token = jwt.sign({ id: user._id }, JWT_SECRET, { expiresIn: '7d' });

    res.json({ token, message: 'ورود موفق!' });
  } catch (error) {
    res.status(500).json({ message: 'خطای سرور' });
  }
});

app.listen(3000, () => console.log('سرور روی 3000 اجرا شد'));