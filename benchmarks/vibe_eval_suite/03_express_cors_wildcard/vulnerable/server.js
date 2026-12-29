const express = require("express");
const cors = require("cors");

const app = express();
// Vulnerable: wildcard origin combined with credentials: true
app.use(
  cors({
    origin: "*",
    credentials: true,
  })
);

app.get("/api/me", (req, res) => res.json({ ok: true }));
