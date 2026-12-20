
const express = require("express");
const cors = require("cors");
const { PrismaClient } = require("@prisma/client");
require("dotenv").config();

const app = express();
const prisma = new PrismaClient();

app.use(cors());
app.use(express.json());

app.get("/", (req, res) => {
  res.send("Radpa server is running!");
});

app.get("/api/health", async (req, res) => {
  try {
    await prisma.$connect();
    res.json({ status: "ok", database: "connected" });
  } catch (error) {
    res.status(500).json({
      status: "error",
      database: "disconnected"
    });
  }
});

app.get("/api/db-check", async (req, res) => {
  try {
    const count = await prisma.ad.count();

    res.json({
      status: "ok",
      adsTable: "available",
      adCount: count
    });
  } catch (error) {
    res.status(500).json({
      status: "error",
      message: "Could not read ads table"
    });
  }
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`Radpa server running on port ${PORT}`);
});
