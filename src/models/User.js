const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');

const userSchema = new mongoose.Schema({
  username: {
    type: String,
    required: true,
    unique: true,
    trim: true,
    minlength: 3,
    maxlength: 30,
    match: /^[a-zA-Z0-9_]+$/
  },
  email: {
    type: String,
    required: true,
    unique: true,
    trim: true,
    lowercase: true,
    match: /^[^\s@]+@[^\s@]+\.[^\s@]+$/
  },
  password: {
    type: String,
    required: true,
    minlength: 6
  },
  firstName: {
    type: String,
    trim: true,
    maxlength: 50
  },
  lastName: {
    type: String,
    trim: true,
    maxlength: 50
  },
  avatar: {
    type: String,
    default: null
  },
  bio: {
    type: String,
    maxlength: 500,
    default: ''
  },
  profile: {
    institution: String,
    country: String,
    github: String,
    linkedin: String,
    website: String
  },
  statistics: {
    totalSubmissions: {
      type: Number,
      default: 0
    },
    correctSubmissions: {
      type: Number,
      default: 0
    },
    problemsSolved: [{
      type: mongoose.Schema.Types.ObjectId,
      ref: 'Problem'
    }],
    contestsParticipated: {
      type: Number,
      default: 0
    },
    contestsWon: {
      type: Number,
      default: 0
    },
    currentStreak: {
      type: Number,
      default: 0
    },
    longestStreak: {
      type: Number,
      default: 0
    },
    rank: {
      type: Number,
      default: 0
    },
    rating: {
      type: Number,
      default: 1200
    }
  },
  preferences: {
    theme: {
      type: String,
      enum: ['light', 'dark', 'auto'],
      default: 'dark'
    },
    language: {
      type: String,
      enum: ['python', 'javascript', 'java', 'cpp', 'c', 'csharp'],
      default: 'python'
    },
    notifications: {
      email: {
        type: Boolean,
        default: true
      },
      browser: {
        type: Boolean,
        default: true
      }
    },
    privacy: {
      showProfile: {
        type: Boolean,
        default: true
      },
      showStatistics: {
        type: Boolean,
        default: true
      },
      showSubmissions: {
        type: Boolean,
        default: true
      }
    }
  },
  roles: [{
    type: String,
    enum: ['user', 'admin', 'moderator', 'problem-setter'],
    default: 'user'
  }],
  isActive: {
    type: Boolean,
    default: true
  },
  isEmailVerified: {
    type: Boolean,
    default: false
  },
  emailVerificationToken: String,
  passwordResetToken: String,
  passwordResetExpires: Date,
  lastLogin: Date,
  loginAttempts: {
    type: Number,
    default: 0
  },
  lockUntil: Date
}, {
  timestamps: true
});

// Indexes
userSchema.index({ username: 1 });
userSchema.index({ email: 1 });
userSchema.index({ 'statistics.rating': -1 });
userSchema.index({ 'statistics.problemsSolved.length': -1 });

// Virtual for full name
userSchema.virtual('fullName').get(function() {
  return `${this.firstName} ${this.lastName}`.trim();
});

// Virtual for success rate
userSchema.virtual('successRate').get(function() {
  if (this.statistics.totalSubmissions === 0) return 0;
  return (this.statistics.correctSubmissions / this.statistics.totalSubmissions) * 100;
});

// Pre-save middleware to hash password
userSchema.pre('save', async function(next) {
  if (!this.isModified('password')) return next();
  
  try {
    const salt = await bcrypt.genSalt(12);
    this.password = await bcrypt.hash(this.password, salt);
    next();
  } catch (error) {
    next(error);
  }
});

// Method to compare password
userSchema.methods.comparePassword = async function(candidatePassword) {
  return bcrypt.compare(candidatePassword, this.password);
};

// Method to generate auth token
userSchema.methods.generateAuthToken = function() {
  const jwt = require('jsonwebtoken');
  return jwt.sign(
    { 
      id: this._id, 
      username: this.username, 
      email: this.email,
      roles: this.roles 
    },
    process.env.JWT_SECRET || 'fallback-secret-key',
    { expiresIn: process.env.JWT_EXPIRE || '7d' }
  );
};

// Method to generate email verification token
userSchema.methods.generateEmailVerificationToken = function() {
  const crypto = require('crypto');
  const token = crypto.randomBytes(32).toString('hex');
  this.emailVerificationToken = token;
  return token;
};

// Method to generate password reset token
userSchema.methods.generatePasswordResetToken = function() {
  const crypto = require('crypto');
  const token = crypto.randomBytes(32).toString('hex');
  this.passwordResetToken = token;
  this.passwordResetExpires = Date.now() + 10 * 60 * 1000; // 10 minutes
  return token;
};

// Method to check if account is locked
userSchema.methods.isLocked = function() {
  return !!(this.lockUntil && this.lockUntil > Date.now());
};

// Method to increment login attempts
userSchema.methods.incLoginAttempts = function() {
  // If we have a previous lock that has expired, restart at 1
  if (this.lockUntil && this.lockUntil < Date.now()) {
    return this.updateOne({
      $unset: { lockUntil: 1 },
      $set: { loginAttempts: 1 }
    });
  }
  
  const updates = { $inc: { loginAttempts: 1 } };
  
  // Lock account after 5 failed attempts for 2 hours
  if (this.loginAttempts + 1 >= 5 && !this.isLocked()) {
    updates.$set = { lockUntil: Date.now() + 2 * 60 * 60 * 1000 }; // 2 hours
  }
  
  return this.updateOne(updates);
};

// Method to reset login attempts
userSchema.methods.resetLoginAttempts = function() {
  return this.updateOne({
    $unset: { loginAttempts: 1, lockUntil: 1 },
    $set: { lastLogin: new Date() }
  });
};

// Static method to find by credentials
userSchema.statics.findByCredentials = async function(identifier, password) {
  const user = await this.findOne({
    $or: [
      { email: identifier.toLowerCase() },
      { username: identifier }
    ]
  });
  
  if (!user) {
    throw new Error('Invalid credentials');
  }
  
  if (!user.isActive) {
    throw new Error('Account is deactivated');
  }
  
  if (user.isLocked()) {
    throw new Error('Account is temporarily locked due to multiple failed login attempts');
  }
  
  const isMatch = await user.comparePassword(password);
  
  if (!isMatch) {
    await user.incLoginAttempts();
    throw new Error('Invalid credentials');
  }
  
  await user.resetLoginAttempts();
  return user;
};

// Static method to get top users
userSchema.statics.getTopUsers = function(limit = 10) {
  return this.find({ isActive: true, isEmailVerified: true })
    .sort({ 'statistics.rating': -1 })
    .limit(limit)
    .select('username avatar statistics.rating statistics.problemsSolved');
};

// Method to update statistics
userSchema.methods.updateStatistics = async function(submissionResult) {
  this.statistics.totalSubmissions += 1;
  
  if (submissionResult.passed) {
    this.statistics.correctSubmissions += 1;
    
    if (submissionResult.problemId && !this.statistics.problemsSolved.includes(submissionResult.problemId)) {
      this.statistics.problemsSolved.push(submissionResult.problemId);
    }
    
    // Update rating (simplified rating system)
    const ratingChange = submissionResult.difficulty === 'easy' ? 10 : 
                        submissionResult.difficulty === 'medium' ? 20 : 30;
    this.statistics.rating += ratingChange;
    
    // Update streak
    const today = new Date().toDateString();
    const lastSubmission = this.lastLogin;
    if (lastSubmission && lastSubmission.toDateString() === today) {
      this.statistics.currentStreak += 1;
      this.statistics.longestStreak = Math.max(this.statistics.longestStreak, this.statistics.currentStreak);
    } else if (lastSubmission) {
      const yesterday = new Date();
      yesterday.setDate(yesterday.getDate() - 1);
      if (lastSubmission.toDateString() === yesterday.toDateString()) {
        this.statistics.currentStreak += 1;
      } else {
        this.statistics.currentStreak = 1;
      }
    } else {
      this.statistics.currentStreak = 1;
    }
  }
  
  return this.save();
};

module.exports = mongoose.model('User', userSchema);
