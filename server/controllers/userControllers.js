import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { User } from "../model/userSchema.js";
import { verifyMail } from "../emailVerify/VerifyMail.js";

export const registerUser = async (req, res) => {
  try {
    const { username, email, password } = req.body;

    // Validation
    if (!username || !email || !password) {
      return res.status(400).json({
        success: false,
        message: "All fields are required",
      });
    }

    // Check existing user
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({
        success: false,
        message: "User already exists",
      });
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    // Create user
    const user = await User.create({
      username,
      email,
      password: hashedPassword,
    });

    // Generate token
    const token = jwt.sign({ id: user._id }, process.env.SECRET_KEY, { expiresIn: "10m" });

    // Assign token to user and save
    user.token = token;
    await user.save();

    // Send verification email
    await verifyMail(token, email);

    // Success response
    return res.status(201).json({
      success: true,
      message: "User registered successfully. Verification email sent!",
      userId: user._id,
      data:user
    });

  } catch (err) {
    console.error(err);
    return res.status(500).json({
      success: false,
      message: "Server error",
    });
  }
};
//verify mail will work after mail is sent to user to verify
export const verifymail = async (req,res)=>{
    try {
        const authHeader = req.headers.authorization; //gets token from request handler
        //checks if tokenexists missing or wrong format
        if(!authHeader|| !authHeader.startsWith("Bearer ")){
            res.status(401).json({
                success:false,
                message:"Token dosenot existsor in wrong format"
            })}
        const ActualToken = authHeader.split(" ")[1]//extract the actual token
        let decoded;

        try {
            decoded = jwt.verify(ActualToken, process.env.SECRET_KEY)//verifies the token and extracts the ID of the user
        } catch (error) {
            if(err.name ==="TokenExpiredError"){
                return res.status(401).json({
                    success:false,
                    message:"Your token has been expired"
                })
            }
            return res.status(400).json({
                success: false,
                message: "Token verification failed"
            })
        }

        const user = await User.findById(decoded.id)//find user from database
        if(!user){
                return res.status(404).json({
                success: false,
                message: "User not found"
            })
        }
        //mark user as verified
          //What this does:Deletes token (can’t be reused)Marks email as verified Saves changes to MongoDB
        user.token = null
        user.isVerified = true
        await user.save()

        return res.status(200).json({
            success: true,
            message: "Email verified successfully"
        })


        
    } catch (error) {
        return res.status(400).json({
            success:false,
            message:error.message
        })
        
    }

}
//login User