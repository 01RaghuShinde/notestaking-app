import express from "express"
import { isAuthenticated } from "../middleware/isAuthenticated.js"
import {registerUser, verifymail, loginUser, logoutUser, forgotPassword,verifyOTP,changePassword} from "../controllers/userControllers.js"
const router = express.Router()

router.post("/register",registerUser)
router.post("/verify",verifymail)
router.post("/login",loginUser)
router.post("/logout",isAuthenticated,logoutUser)
router.post("/forgotPassword",forgotPassword)
router.post("/verifyOTP/:email",verifyOTP)
router.post("/changePassword/:email",changePassword)


export default router