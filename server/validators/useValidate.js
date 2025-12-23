import yup from "yup"

export const userSchema = yup.object({
 username: yup
    .string()
    .trim()
    .matches(
      /^[a-zA-Z0-9_]{3,20}$/,
      "Username must be 3–20 characters and contain only letters, numbers, and underscore"
    )
    .required(),

  email: yup
    .string()
    .matches(
      /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
      "Invalid email format"
    )
    .required(),

  password: yup
    .string()
    .matches(
      /^(?=.*[A-Za-z])(?=.*\d)[A-Za-z\d]{6,}$/,
      "Password must be at least 6 characters and contain letters and numbers"
    )
    .required(),
});

export const validateUser = (schema) => async (req, res, next) =>{
    try {
        await schema.validate(req.body)
        next()
    } catch (err) {
        return res.status(400).json({errors:err.errors})
    }
}