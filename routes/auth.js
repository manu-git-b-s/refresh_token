import express from "express";
import bcrypt from "bcryptjs";
import User from "../models/User.js";
import authMiddleware from "../middleware/authMiddleware.js";
import { generateAccessToken, generateRefreshToken } from "../utils/token.js";
const router = express.Router();
import jwt from "jsonwebtoken";

// Helper to set refresh token cookie (httpOnly - recommended)
const setRefreshCookie = (res, token) => {
  const cookieOptions = {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production", // true in prod
    sameSite: "Strict", // adjust as needed (Lax/Strict/None)
    maxAge: 1000 * 60 * 60 * 24 * 7, // 7 days in ms - keep in sync with REFRESH_EXPIRES_IN
  };
  res.cookie("refreshToken", token, cookieOptions);
};

/**
 * @route   POST /api/auth/register
 * @desc    Register user
 * @body    { name, email, password }
 */
router.post("/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;
    if (!name || !email || !password)
      return res.status(400).json({ message: "Please provide all fields" });

    let user = await User.findOne({ email });
    if (user) return res.status(409).json({ message: "User already exists" });

    const salt = await bcrypt.genSalt(10);
    const hashed = await bcrypt.hash(password, salt);
    user = new User({ name, email, password: hashed });
    await user.save();

    const accessToken = generateAccessToken({
      id: user._id,
      email: user.email,
    });
    const refreshToken = generateRefreshToken({
      id: user._id,
      email: user.email,
    });

    // store refresh token in DB
    user.refreshTokens = refreshToken;
    await user.save();

    // send refresh token as httpOnly cookie + access token in response
    setRefreshCookie(res, refreshToken);

    res.status(201).json({
      message: "User created",
      user: { id: user._id, name: user.name, email: user.email },
      accessToken,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Server error" });
  }
});

/**
 * @route   POST /api/auth/login
 * @desc    Login user
 * @body    { email, password }
 */
router.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password)
      return res
        .status(400)
        .json({ message: "Please provide email and password" });

    const user = await User.findOne({ email });
    if (!user) return res.status(401).json({ message: "Invalid credentials" });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch)
      return res.status(401).json({ message: "Invalid credentials" });

    const accessToken = generateAccessToken({
      id: user._id,
      email: user.email,
    });
    const refreshToken = generateRefreshToken({
      id: user._id,
      email: user.email,
    });

    // -------------------------
    // STORE ONLY ONE REFRESH TOKEN
    // Overwrite any existing tokens so user has exactly one active refresh token.
    // If you later change the model to `refreshToken: String`, this still works.

    user.refreshTokens = refreshToken;

    await user.save();
    // -------------------------

    setRefreshCookie(res, refreshToken);

    res.json({
      message: "Logged in successfully",
      user: { id: user._id, name: user.name, email: user.email },
      accessToken,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Server error" });
  }
});

/**
 * POST /api/auth/refresh
 * Accepts refresh token (cookie or body), verifies it, and issues a NEW access token.
 * DOES NOT rotate the refresh token (it stays valid until expiry or manual revoke).
 */
router.post("/refresh", async (req, res) => {
  try {
    const incomingToken = req.cookies?.refreshToken || req.body?.refreshToken;
    if (!incomingToken)
      return res.status(401).json({ message: "No refresh token provided" });

    // Verify signature & expiry
    let decoded;
    try {
      decoded = jwt.verify(incomingToken, process.env.REFRESH_TOKEN_SECRET);
    } catch (err) {
      console.error("Refresh token verify error:", err.message);

      // best-effort cleanup: try decode to revoke stored token for that user
      const unsafe = jwt.decode(incomingToken);
      if (unsafe?.id) {
        try {
          const victim = await User.findById(unsafe.id);
          if (victim) {
            victim.refreshTokens = null;
            await victim.save();
          }
        } catch (e) {
          console.warn("Failed cleanup after invalid token:", e.message);
        }
      }

      res.clearCookie("refreshToken", {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "Strict",
      });
      return res
        .status(401)
        .json({ message: "Invalid or expired refresh token — logged out" });
    }

    // Find user
    const user = await User.findById(decoded.id);
    if (!user) {
      res.clearCookie("refreshToken", {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "Strict",
      });
      return res.status(401).json({ message: "User not found" });
    }

    // Compare stored single-token string
    if (!user.refreshTokens || user.refreshTokens !== incomingToken) {
      // revoke stored token and force logout
      user.refreshTokens = null;
      await user.save();

      res.clearCookie("refreshToken", {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "Strict",
      });

      return res.status(401).json({
        message:
          "Refresh token not recognized (revoked). Please login again. You have been logged out.",
      });
    }

    // Issue new short-lived access token only
    const newAccessToken = generateAccessToken({
      id: user._id,
      email: user.email,
    });

    // Optionally re-set cookie to refresh expiry on client
    const cookieOptions = {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "Strict",
      maxAge: 1000 * 60 * 60 * 24 * 7, // match REFRESH_EXPIRES_IN
    };
    res.cookie("refreshToken", incomingToken, cookieOptions);

    return res.json({ accessToken: newAccessToken });
  } catch (err) {
    console.error("Refresh route error:", err);
    res.status(500).json({ message: "Server error" });
  }
});

/**
 * @route   GET /api/auth/me
 * @desc    Get currently logged in user's details
 * @access  Private (requires JWT)
 */
router.get("/me", authMiddleware, async (req, res) => {
  try {
    res.json({ user: req.user });
  } catch (err) {
    console.error("Error in /me route:", err.message);
    res.status(500).json({ message: "Server error" });
  }
});

/**
 * POST /api/auth/logout
 * Remove provided refresh token (cookie or body) from DB and clear cookie.
 */
router.post("/logout", async (req, res) => {
  try {
    const incomingToken = req.cookies?.refreshToken || req.body?.refreshToken;
    if (incomingToken) {
      try {
        const decoded = jwt.verify(
          incomingToken,
          process.env.REFRESH_TOKEN_SECRET
        );
        const user = await User.findById(decoded.id);
        if (user) {
          // if stored token matches, clear it
          if (user.refreshTokens === incomingToken) {
            user.refreshTokens = null;
            await user.save();
          } else {
            // if mismatch but we have a user id, clear anyway to be safe
            user.refreshTokens = null;
            await user.save();
          }
        }
      } catch (err) {
        // invalid token: still clear cookie client-side
        console.warn("Logout: invalid refresh token");
      }
    }

    res.clearCookie("refreshToken", {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "Strict",
    });
    return res.json({ message: "Logged out" });
  } catch (err) {
    console.error("Logout error:", err);
    res.status(500).json({ message: "Server error" });
  }
});

export default router;
