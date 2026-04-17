# Auth Module Repository

Backend service for user authentication, authorization, and user management.

## Features
- User registration and login
- JWT token-based authentication
- Password reset functionality
- User profile management
- Email verification
- Session management

## Tech Stack
- Node.js with Express
- MongoDB with Mongoose
- bcrypt for password hashing
- JWT for token generation
- Express-validator for input validation

## Setup
```bash
# Clone repository
git clone https://github.com/Pooja-S-2006/auth-module.git

# Install dependencies
npm install

# Configure environment
cp .env.example .env

# Start development server
npm run dev
```

## API Endpoints
- `POST /api/auth/register` - User registration
- `POST /api/auth/login` - User login
- `POST /api/auth/logout` - User logout
- `POST /api/auth/refresh` - Refresh JWT token
- `POST /api/auth/forgot-password` - Forgot password
- `POST /api/auth/reset-password` - Reset password
- `GET /api/auth/profile` - Get user profile
- `PUT /api/auth/profile` - Update user profile

## Environment Variables
```env
PORT=3003
MONGODB_URI=mongodb://localhost:27017/auth-module
JWT_SECRET=your_jwt_secret
JWT_EXPIRE=7d
EMAIL_HOST=smtp.gmail.com
EMAIL_PORT=587
EMAIL_USER=your_email@gmail.com
EMAIL_PASS=your_email_password
NODE_ENV=development
```

## User Schema
```javascript
{
  username: String,
  email: String,
  password: String,
  firstName: String,
  lastName: String,
  role: String,
  isEmailVerified: Boolean,
  profile: {
    bio: String,
    avatar: String,
    skills: [String]
  }
}
```
