import mongoose from "mongoose";

const userSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true, maxlength: 100 },
  email: {
    type: String,
    required: true,
    unique: true,
    lowercase: true,
    trim: true,
  },
  password: { type: String, required: true },
  refreshTokens: { type: String, default: null }, // store tokens (or token ids)
  createdAt: { type: Date, default: Date.now },
});

export default mongoose.model("User", userSchema);
