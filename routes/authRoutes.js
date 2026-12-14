const express = require("express");
const router = express.Router();

const {
    register,
    login,
    getMe,
    logout,
    googleLogin,

} = require("../controllers/authController");

const protect = require("../middleware/authMiddleware");

router.post("/register", register);
router.post("/login", login);
router.get("/me", protect, getMe);
router.post("/logout", logout);
router.post("/google", googleLogin);

module.exports = router;