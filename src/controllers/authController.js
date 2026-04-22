import db from '../config/db.js';
import bcrypt from 'bcrypt';

export const register = async (req, res) => {
    // 1. Get 'username' from the JSON body (Image 2)
    const { username, password } = req.body; 

    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        await db.execute(
            'INSERT INTO users (user_name, password) VALUES (?, ?)',
            [username, hashedPassword] 
        );
        
        res.status(201).json({ message: "User registered successfully!" });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
};

export const login = async (req, res) => {
    const { user_name, password } = req.body;
    try {
        const [rows] = await db.execute('SELECT * FROM users WHERE user_name = ?', [user_name]);
        if (rows.length === 0) return res.status(401).json({ message: "Invalid credentials" });

        const user = rows[0];
        const isMatch = await bcrypt.compare(password, user.password);
        
        if (!isMatch) return res.status(401).json({ message: "Invalid credentials" });

        res.status(200).json({ message: "Login successful!", userId: user.id });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
};