import express from "express"
import {registerUser, verifymail} from "../controllers/userControllers.js"
const router = express.Router()

router.post("/register",registerUser)
router.post("/verify",verifymail)

export default router