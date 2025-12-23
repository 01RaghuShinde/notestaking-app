import express from "express";
import dotenv from "dotenv";
import connectDB from "./config/db.js";
import userRoute from "./routes/userRoutes.js";


dotenv.config();

const app = express();
const PORT = 8000;
const HOST = "127.0.0.1";

// Connect Database
connectDB();

// Middleware
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Routes
app.use("/user", userRoute);

app.get("/", (req, res) => {
  res.send("API is running...");
});

app.listen(PORT, HOST, () => {
  console.log(`server running on http://${HOST}:${PORT}`);
});
