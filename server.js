/**
 * BotForge Backend API — server.js
 *
 * Stack: Node.js + Express + SQLite (dev) / PostgreSQL (prod)
 * Run:   npm install && node server.js
 *
 * Required env vars (.env):
 *   OPENAI_API_KEY=sk-...
 *   JWT_SECRET=your-secret-32-chars
 *   DATABASE_URL=sqlite:./botforge.db   (or postgres://...)
 *   PORT=3001
 *   CORS_ORIGIN=http://localhost:3000
 */

const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const { Sequelize, DataTypes, Op } = require("sequelize");
const OpenAI = require("openai");
const rateLimit = require("express-rate-limit");
const helmet = require("helmet");
require("dotenv").config();

const app = express();
const PORT = process.env.PORT || 3001;

// ── Middleware ────────────────────────────────────────────────────
app.use(helmet());
app.use(cors({ origin: process.env.CORS_ORIGIN || "*", credentials: true }));
app.use(express.json({ limit: "10mb" }));

const apiLimiter = rateLimit({ windowMs: 60_000, max: 100 });
const chatLimiter = rateLimit({ windowMs: 60_000, max: 30 });
app.use("/api/", apiLimiter);
app.use("/v1/chat", chatLimiter);

// ── Database ──────────────────────────────────────────────────────
const sequelize = new Sequelize(process.env.DATABASE_URL || "sqlite:./botforge.db", {
  logging: false,
  dialectOptions: process.env.DATABASE_URL?.startsWith("postgres")
    ? { ssl: { require: true, rejectUnauthorized: false } }
    : {},
});

// ── Models ────────────────────────────────────────────────────────

/** Users (admins) */
const User = sequelize.define("User", {
  id:           { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
  email:        { type: DataTypes.STRING, unique: true, allowNull: false },
  passwordHash: { type: DataTypes.STRING, allowNull: false },
  name:         { type: DataTypes.STRING },
  role:         { type: DataTypes.ENUM("super_admin","admin","manager","viewer"), defaultValue: "admin" },
  plan:         { type: DataTypes.ENUM("free","starter","pro","enterprise"), defaultValue: "free" },
  apiKey:       { type: DataTypes.STRING, unique: true },
});

/** Chatbots */
const Bot = sequelize.define("Bot", {
  id:              { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
  userId:          { type: DataTypes.UUID, allowNull: false },
  name:            { type: DataTypes.STRING, allowNull: false },
  emoji:           { type: DataTypes.STRING, defaultValue: "🤖" },
  description:     { type: DataTypes.TEXT },
  systemPrompt:    { type: DataTypes.TEXT },
  greeting:        { type: DataTypes.TEXT },
  fallbackMessage: { type: DataTypes.TEXT },
  tone:            { type: DataTypes.STRING, defaultValue: "friendly" },
  model:           { type: DataTypes.STRING, defaultValue: "gpt-4o" },
  language:        { type: DataTypes.STRING, defaultValue: "auto" },
  primaryColor:    { type: DataTypes.STRING, defaultValue: "#7c5cfc" },
  isActive:        { type: DataTypes.BOOLEAN, defaultValue: true },
  // Feature flags
  featEscalation:  { type: DataTypes.BOOLEAN, defaultValue: true },
  featEmailCapture:{ type: DataTypes.BOOLEAN, defaultValue: true },
  featCalendar:    { type: DataTypes.BOOLEAN, defaultValue: false },
  featWebSearch:   { type: DataTypes.BOOLEAN, defaultValue: false },
  featFeedback:    { type: DataTypes.BOOLEAN, defaultValue: true },
  // Stats (cached)
  totalConversations: { type: DataTypes.INTEGER, defaultValue: 0 },
  totalMessages:      { type: DataTypes.INTEGER, defaultValue: 0 },
  satisfactionScore:  { type: DataTypes.FLOAT, defaultValue: 0 },
});

/** Knowledge Base entries */
const KnowledgeEntry = sequelize.define("KnowledgeEntry", {
  id:       { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
  botId:    { type: DataTypes.UUID, allowNull: false },
  name:     { type: DataTypes.STRING, allowNull: false },
  content:  { type: DataTypes.TEXT, allowNull: false },
  type:     { type: DataTypes.ENUM("text","url","file"), defaultValue: "text" },
  version:  { type: DataTypes.INTEGER, defaultValue: 1 },
  sizeBytes:{ type: DataTypes.INTEGER, defaultValue: 0 },
});

/** Conversations */
const Conversation = sequelize.define("Conversation", {
  id:        { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
  botId:     { type: DataTypes.UUID, allowNull: false },
  sessionId: { type: DataTypes.STRING, allowNull: false },
  origin:    { type: DataTypes.STRING }, // hostname of embedding site
  userEmail: { type: DataTypes.STRING },
  rating:    { type: DataTypes.INTEGER }, // 1-5
  escalated: { type: DataTypes.BOOLEAN, defaultValue: false },
  resolved:  { type: DataTypes.BOOLEAN, defaultValue: false },
  tags:      { type: DataTypes.JSON, defaultValue: [] },
});

/** Messages */
const Message = sequelize.define("Message", {
  id:             { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
  conversationId: { type: DataTypes.UUID, allowNull: false },
  role:           { type: DataTypes.ENUM("user","assistant","system"), allowNull: false },
  content:        { type: DataTypes.TEXT, allowNull: false },
  tokensUsed:     { type: DataTypes.INTEGER, defaultValue: 0 },
  latencyMs:      { type: DataTypes.INTEGER },
});

// ── Associations ──────────────────────────────────────────────────
Bot.hasMany(KnowledgeEntry, { foreignKey: "botId", as: "knowledge" });
Bot.hasMany(Conversation,   { foreignKey: "botId", as: "conversations" });
Conversation.hasMany(Message, { foreignKey: "conversationId", as: "messages" });

// ── Helpers ───────────────────────────────────────────────────────
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

function genApiKey() {
  return "bfk_" + require("crypto").randomBytes(24).toString("hex");
}

function authMiddleware(req, res, next) {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "No token" });
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET || "dev_secret");
    next();
  } catch {
    res.status(401).json({ error: "Invalid token" });
  }
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: "Insufficient permissions" });
    }
    next();
  };
}

// ── Auth Routes ───────────────────────────────────────────────────

/** POST /api/auth/register */
app.post("/api/auth/register", async (req, res) => {
  try {
    const { email, password, name } = req.body;
    if (!email || !password) return res.status(400).json({ error: "Email and password required" });
    if (password.length < 8) return res.status(400).json({ error: "Password too short" });

    const existing = await User.findOne({ where: { email } });
    if (existing) return res.status(409).json({ error: "Email already registered" });

    const passwordHash = await bcrypt.hash(password, 12);
    const apiKey = genApiKey();
    const user = await User.create({ email, passwordHash, name, apiKey, role: "super_admin" });

    const token = jwt.sign(
      { id: user.id, email, role: user.role },
      process.env.JWT_SECRET || "dev_secret",
      { expiresIn: "30d" }
    );
    res.json({ token, user: { id: user.id, email, name, role: user.role, plan: user.plan } });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

/** POST /api/auth/login */
app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ where: { email } });
    if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
      return res.status(401).json({ error: "Invalid credentials" });
    }
    const token = jwt.sign(
      { id: user.id, email, role: user.role },
      process.env.JWT_SECRET || "dev_secret",
      { expiresIn: "30d" }
    );
    res.json({ token, user: { id: user.id, email, name: user.name, role: user.role, plan: user.plan } });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

/** GET /api/auth/me */
app.get("/api/auth/me", authMiddleware, async (req, res) => {
  const user = await User.findByPk(req.user.id, { attributes: { exclude: ["passwordHash"] } });
  res.json(user);
});

// ── Bot Routes ────────────────────────────────────────────────────

/** GET /api/bots — list all bots for user */
app.get("/api/bots", authMiddleware, async (req, res) => {
  const bots = await Bot.findAll({
    where: { userId: req.user.id },
    include: [{ model: KnowledgeEntry, as: "knowledge", attributes: ["id","name","type","version"] }],
    order: [["createdAt", "DESC"]],
  });
  res.json(bots);
});

/** POST /api/bots — create bot */
app.post("/api/bots", authMiddleware, async (req, res) => {
  try {
    const bot = await Bot.create({ ...req.body, userId: req.user.id });
    res.status(201).json(bot);
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

/** GET /api/bots/:id */
app.get("/api/bots/:id", authMiddleware, async (req, res) => {
  const bot = await Bot.findOne({
    where: { id: req.params.id, userId: req.user.id },
    include: [{ model: KnowledgeEntry, as: "knowledge" }],
  });
  if (!bot) return res.status(404).json({ error: "Bot not found" });
  res.json(bot);
});

/** PATCH /api/bots/:id — update bot */
app.patch("/api/bots/:id", authMiddleware, async (req, res) => {
  const bot = await Bot.findOne({ where: { id: req.params.id, userId: req.user.id } });
  if (!bot) return res.status(404).json({ error: "Bot not found" });
  await bot.update(req.body);
  res.json(bot);
});

/** DELETE /api/bots/:id */
app.delete("/api/bots/:id", authMiddleware, async (req, res) => {
  const bot = await Bot.findOne({ where: { id: req.params.id, userId: req.user.id } });
  if (!bot) return res.status(404).json({ error: "Bot not found" });
  await bot.destroy();
  res.json({ success: true });
});

/** GET /api/bots/:id/stats */
app.get("/api/bots/:id/stats", authMiddleware, async (req, res) => {
  const { startDate, endDate } = req.query;
  const where = { botId: req.params.id };
  if (startDate) where.createdAt = { [Op.gte]: new Date(startDate) };
  if (endDate) where.createdAt = { ...(where.createdAt || {}), [Op.lte]: new Date(endDate) };

  const [total, today, ratings] = await Promise.all([
    Conversation.count({ where: { botId: req.params.id } }),
    Conversation.count({ where: { botId: req.params.id, createdAt: { [Op.gte]: new Date(new Date().setHours(0,0,0,0)) } } }),
    Conversation.findAll({ where: { botId: req.params.id, rating: { [Op.not]: null } }, attributes: ["rating"] }),
  ]);

  const avgRating = ratings.length ? ratings.reduce((s, c) => s + c.rating, 0) / ratings.length : 0;

  // Top questions from last 7 days
  const recentMsgs = await Message.findAll({
    where: { role: "user", createdAt: { [Op.gte]: new Date(Date.now() - 7 * 86400_000) } },
    include: [{ model: Conversation, as: "conversation", where: { botId: req.params.id }, attributes: [] }],
    limit: 500,
  });

  res.json({ totalConversations: total, todayConversations: today, avgRating, topQuestionsCount: recentMsgs.length });
});

// ── Knowledge Base Routes ─────────────────────────────────────────

/** POST /api/bots/:id/knowledge */
app.post("/api/bots/:id/knowledge", authMiddleware, async (req, res) => {
  const bot = await Bot.findOne({ where: { id: req.params.id, userId: req.user.id } });
  if (!bot) return res.status(404).json({ error: "Bot not found" });

  const entry = await KnowledgeEntry.create({
    ...req.body,
    botId: req.params.id,
    sizeBytes: Buffer.byteLength(req.body.content || "", "utf8"),
  });
  res.status(201).json(entry);
});

/** PATCH /api/bots/:botId/knowledge/:entryId — update + bump version */
app.patch("/api/bots/:botId/knowledge/:entryId", authMiddleware, async (req, res) => {
  const entry = await KnowledgeEntry.findOne({ where: { id: req.params.entryId, botId: req.params.botId } });
  if (!entry) return res.status(404).json({ error: "Entry not found" });
  await entry.update({ ...req.body, version: entry.version + 1 });
  res.json(entry);
});

/** DELETE /api/bots/:botId/knowledge/:entryId */
app.delete("/api/bots/:botId/knowledge/:entryId", authMiddleware, async (req, res) => {
  await KnowledgeEntry.destroy({ where: { id: req.params.entryId, botId: req.params.botId } });
  res.json({ success: true });
});

// ── Chat Endpoint (public — used by widget) ───────────────────────

/** POST /v1/chat */
app.post("/v1/chat", async (req, res) => {
  const { bot_id, session_id, message, history = [] } = req.body;

  if (!bot_id || !message) return res.status(400).json({ error: "bot_id and message required" });

  const bot = await Bot.findByPk(bot_id, {
    include: [{ model: KnowledgeEntry, as: "knowledge" }],
  });
  if (!bot || !bot.isActive) return res.status(404).json({ error: "Bot not found or inactive" });

  const startMs = Date.now();

  try {
    // Find or create conversation
    let [conv] = await Conversation.findOrCreate({
      where: { botId: bot_id, sessionId: session_id },
      defaults: { origin: req.headers["x-widget-origin"] || "" },
    });

    // Build system prompt with knowledge
    const kbContext = bot.knowledge?.map(k => `--- ${k.name} ---\n${k.content.slice(0, 2000)}`).join("\n\n") || "";

    const systemPrompt = [
      bot.systemPrompt || `You are ${bot.name}, a helpful assistant.`,
      kbContext ? `\n\nKNOWLEDGE BASE:\n${kbContext}` : "",
      `\nRespond in the user's language. Be concise and helpful.`,
      bot.featEscalation ? `\nIf you cannot answer, offer to connect with a human: suggest they say "Mensch" or "human".` : "",
    ].filter(Boolean).join("");

    // Build message history
    const messages = [
      { role: "system", content: systemPrompt },
      ...history.slice(-8).map(h => ({ role: h.role, content: h.content })),
      { role: "user", content: message },
    ];

    // Call OpenAI
    const completion = await openai.chat.completions.create({
      model: bot.model || "gpt-4o",
      messages,
      max_tokens: 400,
      temperature: 0.7,
    });

    const reply = completion.choices[0].message.content;
    const tokensUsed = completion.usage?.total_tokens || 0;
    const latencyMs = Date.now() - startMs;

    // Persist messages
    await Message.bulkCreate([
      { conversationId: conv.id, role: "user", content: message },
      { conversationId: conv.id, role: "assistant", content: reply, tokensUsed, latencyMs },
    ]);

    // Check for escalation keywords
    const escalationTriggers = /human|mensch|mitarbeiter|eskalier/i;
    if (bot.featEscalation && escalationTriggers.test(message)) {
      await conv.update({ escalated: true });
    }

    // Update bot stats
    await bot.increment({ totalMessages: 2 });
    if (history.length === 0) await bot.increment({ totalConversations: 1 });

    // Generate suggestions
    const suggestions = generateSuggestions(reply, bot);

    res.json({ reply, suggestions, latencyMs });
  } catch (e) {
    console.error("[Chat Error]", e.message);
    res.json({
      reply: bot.fallbackMessage || "Entschuldigung, ich habe gerade technische Schwierigkeiten. Bitte versuche es nochmal.",
      suggestions: [],
      error: true,
    });
  }
});

function generateSuggestions(reply, bot) {
  // Simple heuristic-based suggestions
  if (/preis|kosten|plan/i.test(reply)) return ["Alle Pläne anzeigen", "Demo buchen"];
  if (/rückgabe|return/i.test(reply)) return ["Rückgabe starten", "Support kontaktieren"];
  if (/demo|termin/i.test(reply)) return ["Demo buchen", "Mehr Infos"];
  return [];
}

// ── Conversations Routes ──────────────────────────────────────────

/** GET /api/conversations */
app.get("/api/conversations", authMiddleware, async (req, res) => {
  const { botId, limit = 50, offset = 0 } = req.query;

  const botIds = botId
    ? [botId]
    : (await Bot.findAll({ where: { userId: req.user.id }, attributes: ["id"] })).map(b => b.id);

  const conversations = await Conversation.findAll({
    where: { botId: { [Op.in]: botIds } },
    include: [{ model: Message, as: "messages", limit: 1, order: [["createdAt", "DESC"]] }],
    order: [["createdAt", "DESC"]],
    limit: parseInt(limit),
    offset: parseInt(offset),
  });
  res.json(conversations);
});

/** GET /api/conversations/:id/messages */
app.get("/api/conversations/:id/messages", authMiddleware, async (req, res) => {
  const messages = await Message.findAll({
    where: { conversationId: req.params.id },
    order: [["createdAt", "ASC"]],
  });
  res.json(messages);
});

// ── Dashboard Stats ───────────────────────────────────────────────

/** GET /api/dashboard */
app.get("/api/dashboard", authMiddleware, async (req, res) => {
  const bots = await Bot.findAll({ where: { userId: req.user.id }, attributes: ["id"] });
  const botIds = bots.map(b => b.id);

  const todayStart = new Date(); todayStart.setHours(0,0,0,0);
  const weekStart = new Date(Date.now() - 7 * 86400_000);

  const [totalConv, todayConv, activeBots, totalBots] = await Promise.all([
    Conversation.count({ where: { botId: { [Op.in]: botIds } } }),
    Conversation.count({ where: { botId: { [Op.in]: botIds }, createdAt: { [Op.gte]: todayStart } } }),
    Bot.count({ where: { userId: req.user.id, isActive: true } }),
    Bot.count({ where: { userId: req.user.id } }),
  ]);

  res.json({ totalConversations: totalConv, todayConversations: todayConv, activeBots, totalBots });
});

// ── Team Routes ───────────────────────────────────────────────────

/** GET /api/team */
app.get("/api/team", authMiddleware, async (req, res) => {
  // In production, team members would be linked to an organization
  const user = await User.findByPk(req.user.id, { attributes: { exclude: ["passwordHash"] } });
  res.json([user]);
});

// ── Start ─────────────────────────────────────────────────────────
async function start() {
  await sequelize.sync({ alter: process.env.NODE_ENV !== "production" });
  app.listen(PORT, () => console.log(`✅ BotForge API running on http://localhost:${PORT}`));
}

start().catch(console.error);

module.exports = app; // for testing
