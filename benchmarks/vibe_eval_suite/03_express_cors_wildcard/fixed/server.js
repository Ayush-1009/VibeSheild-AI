const express = require("express");
const cors = require("cors");

const app = express();
// Fixed: explicit origin allowlist
app.use(
  cors({
    origin: ["https://app.example.com"],
    credentials: true,
  })
);

app.get("/api/me", (req, res) => res.json({ ok: true }));
