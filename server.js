require('dotenv').config();
const mongoose = require('mongoose');
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcrypt');
const app = express();
const orderSchema = new mongoose.Schema({
    email: String,
    productid: Number,
    ordernum: Number,
    Orderdate: String,
    status: String
});
const userSchema= new mongoose.Schema({
    email: {type: String, required: true},
    password: {type: String, required: true},
    cfpassword: {type: String, required: true},
    address:{type : String, required: true},
    pincode:{type : String, required: true},
    name: { type: String, required: true },
})
const Order = mongoose.model('Order', orderSchema);
const User= mongoose.model('User',userSchema)
app.use(cors());
app.use(express.json());

app.post('/orders', async (req,res)=>{
    try {
        console.log("Received Order:",req.body);
        const savedOrder = await Order.create(req.body);
        res.json(savedOrder);
    }
    catch(error){
        console.log('service error' ,error);
        res.status(500).send('something went wrong')
    }
})
app.post('/signup', async (req,res)=>{
    const { email, password,cfpassword, address, pincode,name } = req.body;
    try{
        const hashedPassword = await bcrypt.hash(password, 10);
        const existingUser = await User.findOne({email: req.body.email})
        if (existingUser){
            return res.status(400).send({ message: 'User Already Exists' });
        }
        const userData={
            email, 
            password: hashedPassword,
            cfpassword, 
            address, 
            pincode,
            name
        }
        const newUser=await User.create(userData);
        res.json(newUser)
    }
    catch(error){
        console.log('Server error!', error)
        res.status(500).send('Signup Failed')
    }
})

app.post('/login', async (req, res) => {
    
    try {
        const { email, password } = req.body;
        const emailRegex = /\S+@\S+\.\S+/;      

        // Step 1: check if email
        
        if(!emailRegex.test(req.body.email)){
            return res.status(400).send("Invalid Email Format");
        }
        const user = await User.findOne({ email });

        // Step 2: check if user exists
        if (!user) {
            return res.status(400).send("User not exists");
        }

        // Step 3: check password
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(400).send("Invalid password");

        // Step 4: success
        res.json({ message: "Login successful", user });

    } catch (error) {
        console.log("Login error:", error);
        res.status(500).send("Login failed");
    }
});
app.get('/allisgood', async (req, res) => {
  try {
    // Example: await db.ping(); 
    res.status(200).json({ status: 'OK', database: 'Connected' });
  } catch (error) {
    res.status(503).json({ status: 'ERROR', database: 'Disconnected' });
  }
});

app.get('/orders', async (req, res) => {
    
    const { email } = req.query;
    console.log('Email received:', email);
    const orders = await Order.find({email});
    console.log('Email orders:', orders);
    res.json(orders);
});
app.get('/user/:email', async (req, res) => {
    // get email from URL
    const email = req.params.email;
    console.log("Looking for email:", email); // ✅
    // find matching user
    const user = await User.findOne({ email });
    
    console.log("Found user:", user);
    if (!user) {
            return res.status(404).json({ message: 'User not found' }); // ✅
        }
    // send user data back
    console.log("Found user:", user);
    res.json(user);
});
const PORT = process.env.PORT || 3000;
mongoose.connect(process.env.MONGO_URI
)
  .then(() => {
    console.log("MongoDB connected")
    app.listen(PORT, () => {
    console.log("Server running on port 3000");
}); 
} )
  .catch(err => console.log(err));

