
require("dotenv").config();

const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();
const PORT = process.env.PORT || 5000;

// Middleware
app.use(express.json());

app.use(cors({
    origin: [
        "http://localhost:3000",
        "http://localhost:3001"
    ],
    credentials: true
}));

// =====================================
// ADMIN SCHEMA
// =====================================

const adminSchema = new mongoose.Schema({
    name: {
        type: String,
        required: true,
        trim: true
    },
    email: {
        type: String,
        required: true,
        unique: true,
        lowercase: true,
        trim: true
    },
    password: {
        type: String,
        required: true
    },
    role: {
        type: String,
        default: "admin",
        enum: ["admin"]
    }
}, {
    timestamps: true
});

const Admin = mongoose.model("Admin", adminSchema);


// =====================================
// RESOURCE SCHEMA
// =====================================

const resourceSchema = new mongoose.Schema({
    title: {
        type: String,
        required: true,
        trim: true
    },
    category: {
        type: String,
        required: true,
        enum: [
            "Women's Rights",
            "Government Schemes",
            "Helplines",
            "Support Organizations"
        ]
    },
    description: {
        type: String,
        required: true,
        minlength: 20
    },
    contactNumber: {
        type: String,
        default: ""
    },
    websiteLink: {
        type: String,
        default: "",
        validate: {
            validator: function(value) {
                if (!value) return true;

                try {
                    const url = new URL(value);
                    return (
                        url.protocol === "http:" ||
                        url.protocol === "https:"
                    );
                } catch {
                    return false;
                }
            },
            message: "Please enter a valid website URL"
        }
    },
    dateAdded: {
        type: Date,
        default: Date.now
    }
}, {
    timestamps: true
});

const Resource = mongoose.model("Resource", resourceSchema);


// =====================================
// HOME ROUTE
// =====================================

app.get("/", (req, res) => {
    res.status(200).send(
        "Women Support Portal Backend is running successfully!"
    );
});


// =====================================
// CREATE FIRST ADMIN
// =====================================

app.post("/auth/setup-admin", async (req, res) => {
    try {
        const { name, email, password, setupKey } = req.body;

        if (!process.env.ADMIN_SETUP_KEY ||
            setupKey !== process.env.ADMIN_SETUP_KEY) {
            return res.status(403).json({
                error: "Invalid admin setup key"
            });
        }

        const adminCount = await Admin.countDocuments();

        if (adminCount > 0) {
            return res.status(403).json({
                error: "Admin account already exists"
            });
        }

        if (!name || !email || !password) {
            return res.status(400).json({
                error: "Please fill all fields"
            });
        }

        if (password.length < 6) {
            return res.status(400).json({
                error: "Password must contain at least 6 characters"
            });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        const admin = new Admin({
            name,
            email,
            password: hashedPassword,
            role: "admin"
        });

        const result = await admin.save();

        res.status(201).json({
            message: "Admin created successfully",
            admin: {
                id: result._id,
                name: result.name,
                email: result.email,
                role: result.role
            }
        });

    } catch (error) {
        res.status(500).json({
            error: error.message
        });
    }
});


// =====================================
// ADMIN LOGIN
// =====================================

app.post("/auth/login", async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({
                error: "Please enter email and password"
            });
        }

        const admin = await Admin.findOne({
            email: email.toLowerCase()
        });

        if (!admin) {
            return res.status(401).json({
                error: "Invalid email or password"
            });
        }

        const isMatch = await bcrypt.compare(
            password,
            admin.password
        );

        if (!isMatch) {
            return res.status(401).json({
                error: "Invalid email or password"
            });
        }

        const token = jwt.sign(
            {
                adminId: admin._id,
                role: admin.role
            },
            process.env.JWT_SECRET,
            {
                expiresIn: "1d"
            }
        );

        res.status(200).json({
            message: "Login successful",
            token,
            admin: {
                id: admin._id,
                name: admin.name,
                email: admin.email,
                role: admin.role
            }
        });

    } catch (error) {
        res.status(500).json({
            error: error.message
        });
    }
});


// =====================================
// VERIFY ADMIN TOKEN
// =====================================

const verifyToken = (req, res, next) => {

    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith("Bearer ")) {
        return res.status(401).json({
            error: "Access token required"
        });
    }

    const token = authHeader.split(" ")[1];

    try {
        const decoded = jwt.verify(
            token,
            process.env.JWT_SECRET
        );

        if (decoded.role !== "admin") {
            return res.status(403).json({
                error: "Admin access only"
            });
        }

        req.adminId = decoded.adminId;
        next();

    } catch (error) {
        return res.status(403).json({
            error: "Invalid or expired token"
        });
    }
};


// =====================================
// GET ALL RESOURCES
// =====================================

app.get("/resources", async (req, res) => {
    try {
        const resources = await Resource.find().sort({
            dateAdded: -1
        });

        res.status(200).json(resources);

    } catch (error) {
        res.status(500).json({
            error: error.message
        });
    }
});


// =====================================
// GET SINGLE RESOURCE
// =====================================

app.get("/resources/:id", async (req, res) => {
    try {
        if (!mongoose.isValidObjectId(req.params.id)) {
            return res.status(400).json({
                message: "Invalid resource ID"
            });
        }

        const resource = await Resource.findById(
            req.params.id
        );

        if (!resource) {
            return res.status(404).json({
                message: "Resource not found"
            });
        }

        res.status(200).json(resource);

    } catch (error) {
        res.status(500).json({
            error: error.message
        });
    }
});


// =====================================
// ADD RESOURCE
// =====================================

app.post("/resources", verifyToken, async (req, res) => {
    try {
        const {
            title,
            category,
            description,
            contactNumber,
            websiteLink
        } = req.body;

        if (!title || !category || !description) {
            return res.status(400).json({
                error: "Please fill all required fields"
            });
        }

        if (description.trim().length < 20) {
            return res.status(400).json({
                error: "Description must contain at least 20 characters"
            });
        }

        const resource = new Resource({
            title,
            category,
            description,
            contactNumber,
            websiteLink
        });

        const result = await resource.save();

        res.status(201).json({
            message: "Resource added successfully",
            resource: result
        });

    } catch (error) {
        res.status(400).json({
            error: error.message
        });
    }
});


// =====================================
// UPDATE RESOURCE
// =====================================

app.put("/resources/:id", verifyToken, async (req, res) => {
    try {
        if (!mongoose.isValidObjectId(req.params.id)) {
            return res.status(400).json({
                error: "Invalid resource ID"
            });
        }

        const {
            title,
            category,
            description,
            contactNumber,
            websiteLink
        } = req.body;

        if (!title || !category || !description) {
            return res.status(400).json({
                error: "Please fill all required fields"
            });
        }

        if (description.trim().length < 20) {
            return res.status(400).json({
                error: "Description must contain at least 20 characters"
            });
        }

        const updatedResource = await Resource.findByIdAndUpdate(
            req.params.id,
            {
                title,
                category,
                description,
                contactNumber,
                websiteLink
            },
            {
                new: true,
                runValidators: true
            }
        );

        if (!updatedResource) {
            return res.status(404).json({
                error: "Resource not found"
            });
        }

        res.status(200).json({
            message: "Resource updated successfully",
            resource: updatedResource
        });

    } catch (error) {
        res.status(400).json({
            error: error.message
        });
    }
});


// =====================================
// DELETE RESOURCE
// =====================================

app.delete("/resources/:id", verifyToken, async (req, res) => {
    try {
        if (!mongoose.isValidObjectId(req.params.id)) {
            return res.status(400).json({
                error: "Invalid resource ID"
            });
        }

        const deletedResource = await Resource.findByIdAndDelete(
            req.params.id
        );

        if (!deletedResource) {
            return res.status(404).json({
                error: "Resource not found"
            });
        }

        res.status(200).json({
            message: "Resource deleted successfully"
        });

    } catch (error) {
        res.status(400).json({
            error: error.message
        });
    }
});


// =====================================
// MONGODB CONNECTION AND SERVER START
// =====================================

if (!process.env.MONGO_URI || !process.env.JWT_SECRET) {
    console.error("MONGO_URI and JWT_SECRET are required in .env");
    process.exit(1);
}

mongoose.connect(process.env.MONGO_URI)
    .then(() => {
        console.log("MongoDB Atlas connected successfully!");

        app.listen(PORT, () => {
            console.log(`Server running on port ${PORT}`);
        });
    })
    .catch((error) => {
        console.log(
            "MongoDB connection failed:",
            error.message
        );
    });
