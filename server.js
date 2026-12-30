
const express = require("express");
const cors = require("cors");
const { PrismaClient } = require("@prisma/client");
const cloudinary = require("cloudinary").v2;
const multer = require("multer");
const crypto = require("crypto");
const path = require("path");
require("dotenv").config();

const app = express();
const prisma = new PrismaClient();

app.set("trust proxy", 1);

// Only the production frontend and the API's own origin may read API responses
// from a browser. Requests without an Origin header (for example server-side
// health checks) remain supported.
const allowedBrowserOrigins = new Set([
  "https://armanrostami99-pixel.github.io",
  "https://radpa-server.onrender.com"
]);
app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedBrowserOrigins.has(origin)) return callback(null, true);
    return callback(null, false);
  },
  methods: ["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Accept", "X-Ad-Owner-Token"],
  maxAge: 600
}));
app.use(express.json({ limit: "2mb" }));

// محدودسازی درخواست‌های پرهزینه برای جلوگیری از سوءاستفاده
const rateLimitBuckets = new Map();

function createRateLimiter(windowMs, maxRequests, scope) {
  return (req, res, next) => {
    const now = Date.now();
    const clientIp = req.ip || req.socket.remoteAddress || "unknown";
    const key = `${scope}:${clientIp}`;
    let bucket = rateLimitBuckets.get(key);

    if (!bucket || now - bucket.startedAt >= windowMs) {
      bucket = { startedAt: now, count: 0 };
      rateLimitBuckets.set(key, bucket);
    }

    if (bucket.count >= maxRequests) {
      const retryAfter = Math.max(1, Math.ceil((windowMs - (now - bucket.startedAt)) / 1000));
      res.set("Retry-After", String(retryAfter));
      return res.status(429).json({
        status: "error",
        message: "تعداد درخواست‌ها بیش از حد مجاز است؛ کمی بعد دوباره تلاش کنید."
      });
    }

    bucket.count += 1;

    // پاک‌سازی دوره‌ای داده‌های منقضی برای جلوگیری از رشد نامحدود حافظه
    if (rateLimitBuckets.size > 5000) {
      for (const [bucketKey, value] of rateLimitBuckets) {
        if (now - value.startedAt >= windowMs) rateLimitBuckets.delete(bucketKey);
      }
    }

    next();
  };
}

const uploadRateLimit = createRateLimiter(60 * 60 * 1000, 15, "image-upload");
const createAdRateLimit = createRateLimiter(60 * 60 * 1000, 5, "ad-create");
const adminSetupRateLimit = createRateLimiter(60 * 60 * 1000, 3, "admin-setup");
const adminLoginRateLimit = createRateLimiter(60 * 60 * 1000, 5, "admin-login");
const adminRecoveryRateLimit = createRateLimiter(60 * 60 * 1000, 3, "admin-recovery");

cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET
});

const imageUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024, files: 1 },
  fileFilter: (req, file, callback) => {
    const allowedTypes = ["image/jpeg", "image/png", "image/webp"];
    if (!allowedTypes.includes(file.mimetype)) {
      return callback(new Error("Only JPG, PNG, and WebP images are allowed"));
    }
    callback(null, true);
  }
});


const ADMIN_COOKIE_NAME = "radpa_admin_session";
const ADMIN_SESSION_TTL_MS = 8 * 60 * 60 * 1000;

function safeTextEqual(left, right) {
  if (typeof left !== "string" || typeof right !== "string") return false;
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function hashAdminPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64);
  return "scrypt$" + salt.toString("base64url") + "$" + hash.toString("base64url");
}

function verifyAdminPassword(password, storedHash) {
  try {
    const parts = storedHash.split("$");
    if (parts.length !== 3 || parts[0] !== "scrypt") return false;
    const salt = Buffer.from(parts[1], "base64url");
    const expected = Buffer.from(parts[2], "base64url");
    if (salt.length !== 16 || expected.length !== 64) return false;
    const actual = crypto.scryptSync(password, salt, expected.length);
    return crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function getRequestCookie(req, name) {
  const header = req.headers.cookie || "";
  for (const item of header.split(";")) {
    const separator = item.indexOf("=");
    if (separator < 0) continue;
    const key = item.slice(0, separator).trim();
    if (key === name) return decodeURIComponent(item.slice(separator + 1).trim());
  }
  return null;
}

function createAdminSession(username, sessionVersion) {
  const now = Date.now();
  const payload = Buffer.from(JSON.stringify({
    username,
    sessionVersion,
    iat: now,
    exp: now + ADMIN_SESSION_TTL_MS
  })).toString("base64url");
  const signature = crypto.createHmac("sha256", process.env.ADMIN_SESSION_SECRET)
    .update(payload)
    .digest("base64url");
  return payload + "." + signature;
}

function setAdminCookie(res, token) {
  res.setHeader("Set-Cookie",
    ADMIN_COOKIE_NAME + "=" + encodeURIComponent(token) +
    "; HttpOnly; Secure; SameSite=Strict; Path=/api/admin; Max-Age=28800");
}

function clearAdminCookie(res) {
  res.setHeader("Set-Cookie",
    ADMIN_COOKIE_NAME + "=; HttpOnly; Secure; SameSite=Strict; Path=/api/admin; Max-Age=0");
}

function adminNoStore(req, res, next) {
  res.set("Cache-Control", "no-store");
  res.set("Pragma", "no-cache");
  next();
}

function requireAdminSameOrigin(req, res, next) {
  const origin = req.get("origin");
  const host = req.get("host");
  const isStateChanging = !["GET", "HEAD", "OPTIONS"].includes(req.method);
  if ((isStateChanging && !origin) || (origin && origin !== "https://" + host)) {
    return res.status(403).json({ status: "error", message: "درخواست خارج از پنل مدیریت پذیرفته نمی‌شود." });
  }
  next();
}

async function requireAdmin(req, res, next) {
  try {
    const secret = process.env.ADMIN_SESSION_SECRET;
    if (typeof secret !== "string" || secret.length < 32) {
      return res.status(503).json({ status: "error", message: "ورود مدیر هنوز در سرور پیکربندی نشده است." });
    }
    const token = getRequestCookie(req, ADMIN_COOKIE_NAME);
    if (!token) return res.status(401).json({ status: "error", message: "برای ادامه وارد پنل مدیریت شوید." });

    const parts = token.split(".");
    if (parts.length !== 2) return res.status(401).json({ status: "error", message: "نشست مدیریت معتبر نیست." });

    const expected = crypto.createHmac("sha256", secret).update(parts[0]).digest();
    const received = Buffer.from(parts[1], "base64url");
    if (received.length !== expected.length || !crypto.timingSafeEqual(received, expected)) {
      return res.status(401).json({ status: "error", message: "نشست مدیریت معتبر نیست." });
    }

    const session = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    if (!session.username || !Number.isFinite(session.iat) ||
        !Number.isFinite(session.exp) || session.exp <= Date.now()) {
      return res.status(401).json({ status: "error", message: "نشست مدیریت منقضی شده است." });
    }

    const admin = await prisma.adminCredential.findUnique({
      where: { username: session.username }
    });
    if (!admin || session.sessionVersion !== admin.sessionVersion) {
      return res.status(401).json({ status: "error", message: "نشست قبلی باطل شده است." });
    }

    req.admin = admin;
    next();
  } catch (error) {
    console.error("Admin authentication error:", error);
    res.status(401).json({ status: "error", message: "نشست مدیریت معتبر نیست." });
  }
}

function validAdminReason(value) {
  return typeof value === "string" && value.trim().length >= 10 && value.trim().length <= 500
    ? value.trim()
    : null;
}

const KNOWN_BIRD_TERMS = ["یاکریم", "قمری", "کبوتر", "قناری", "مرغ عشق", "عروس هلندی", "فنچ", "طوط", "بلبل", "گنجشک", "کلاغ", "کاسکو", "پرستو", "مرغابی", "اردک", "غاز", "کبک"];

function normalizeAnimalCategory(selectedCategory, animalType) {
  const type = String(animalType || "").trim().toLowerCase();
  return KNOWN_BIRD_TERMS.some(term => type.includes(term)) ? "BIRD" : selectedCategory;
}

function isRadpaCloudinaryImageUrl(value) {
  if (typeof value !== "string" || !value) return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === "https:" && parsed.hostname === "res.cloudinary.com" &&
      parsed.pathname.includes("/image/upload/") && parsed.pathname.includes("/radepa/ads/");
  } catch { return false; }
}

function parseAdImageUrls(imageUrls, imageUrl) {
  const raw = Array.isArray(imageUrls) ? imageUrls :
    (typeof imageUrl === "string" && imageUrl.trim() ? [imageUrl] : []);
  if (raw.length < 1 || raw.length > 3 || raw.some(value => typeof value !== "string" || !isRadpaCloudinaryImageUrl(value.trim()))) return null;
  const cleaned = raw.map(value => value.trim());
  return Array.from(new Set(cleaned));
}

async function deleteCloudinaryAdImage(imageUrl) {
  if (typeof imageUrl !== "string" || !imageUrl) return;
  try {
    // An image URL may be referenced by another ad; never delete shared media.
    const remainingReferences = await prisma.ad.count({
      where: { OR: [{ imageUrl }, { imageUrls: { has: imageUrl } }] }
    });
    if (remainingReferences > 0) return;
    const parsed = new URL(imageUrl);
    if (parsed.protocol !== "https:" || parsed.hostname !== "res.cloudinary.com") return;
    const parts = parsed.pathname.split("/").filter(Boolean);
    const uploadIndex = parts.indexOf("upload");
    if (uploadIndex < 0) return;
    const publicParts = parts.slice(uploadIndex + 1);
    if (publicParts[0] && /^v[0-9]+$/.test(publicParts[0])) publicParts.shift();
    if (!publicParts.length) return;
    const last = publicParts.length - 1;
    const extensionIndex = publicParts[last].lastIndexOf(".");
    if (extensionIndex > 0) publicParts[last] = publicParts[last].slice(0, extensionIndex);
    const publicId = publicParts.join("/");
    if (!publicId.startsWith("radepa/ads/")) return;
    await cloudinary.uploader.destroy(publicId, { resource_type: "image" });
  } catch (error) {
    console.warn("Admin image cleanup warning:", error.message);
  }
}

// صفحه اصلی سرور
app.get("/", (req, res) => {
  res.send("Radpa server is running!");
});

app.get("/admin", (req, res) => {
  res.set("Cache-Control", "no-store");
  res.set("X-Robots-Tag", "noindex, nofollow");
  res.set("X-Content-Type-Options", "nosniff");
  res.set("X-Frame-Options", "DENY");
  res.set("Referrer-Policy", "no-referrer");
  res.sendFile(path.join(__dirname, "admin.html"));
});

// بررسی اتصال دیتابیس
app.get("/api/health", async (req, res) => {
  try {
    await prisma.$connect();

    res.json({
      status: "ok",
      database: "connected"
    });
  } catch (error) {
    console.error("Health check error:", error);

    res.status(500).json({
      status: "error",
      database: "disconnected"
    });
  }
});

// بررسی جدول آگهی‌ها
app.get("/api/db-check", async (req, res) => {
  try {
    const count = await prisma.ad.count();

    res.json({
      status: "ok",
      adsTable: "available",
      adCount: count
    });
  } catch (error) {
    console.error("Database check error:", error);

    res.status(500).json({
      status: "error",
      message: "Could not read ads table"
    });
  }
});

// آپلود عکس آگهی در Cloudinary
app.post("/api/uploads/image", uploadRateLimit, (req, res) => {
  imageUpload.single("photo")(req, res, async (uploadError) => {
    if (uploadError) {
      const message = uploadError.code === "LIMIT_FILE_SIZE"
        ? "Image must be 5 MB or smaller"
        : uploadError.message;
      return res.status(400).json({ status: "error", message });
    }

    if (!req.file) {
      return res.status(400).json({
        status: "error",
        message: "An image file is required"
      });
    }

    if (
      !process.env.CLOUDINARY_CLOUD_NAME ||
      !process.env.CLOUDINARY_API_KEY ||
      !process.env.CLOUDINARY_API_SECRET
    ) {
      return res.status(503).json({
        status: "error",
        message: "Image storage is not configured"
      });
    }

    try {
      const result = await new Promise((resolve, reject) => {
        const stream = cloudinary.uploader.upload_stream(
          {
            folder: "radepa/ads",
            resource_type: "image",
            allowed_formats: ["jpg", "jpeg", "png", "webp"]
          },
          (error, uploaded) => {
            if (error) return reject(error);
            resolve(uploaded);
          }
        );
        stream.end(req.file.buffer);
      });

      return res.status(201).json({
        status: "success",
        imageUrl: result.secure_url,
        publicId: result.public_id
      });
    } catch (error) {
      console.error("Cloudinary upload error:", error);
      return res.status(502).json({
        status: "error",
        message: "Could not upload image"
      });
    }
  });
});

// ثبت آگهی جدید
app.post("/api/ads", createAdRateLimit, async (req, res) => {
  try {
    const {
      adType,
      animalCategory,
      animalType,
      animalName,
      description,
      imageUrl,
      imageUrls,
      location,
      latitude,
      longitude,
      seenAt,
      posterName,
      contactMethod,
      phone,
      telegram,
      ownerToken
    } = req.body;

    if (typeof ownerToken !== "string" || !/^[a-f0-9]{64}$/i.test(ownerToken)) {
      return res.status(400).json({ status: "error", message: "Invalid ownership token" });
    }

    const requiredFields = {
      adType,
      animalCategory,
      animalType,
      location,
      contactMethod
    };

    for (const [field, value] of Object.entries(requiredFields)) {
      if (typeof value !== "string" || !value.trim()) {
        return res.status(400).json({
          status: "error",
          message: `Invalid or missing field: ${field}`
        });
      }
    }
    const cleanImageUrls = parseAdImageUrls(imageUrls, imageUrl);

    if (!cleanImageUrls) {
      return res.status(400).json({
        status: "error",
        message: "A photo is required"
      });
    }


    if (!["LOST", "FOUND", "SIGHTED"].includes(adType)) {
      return res.status(400).json({
        status: "error",
        message: "Invalid ad type"
      });
    }

    if (!["DOG", "CAT", "BIRD", "OTHER"].includes(animalCategory)) {
      return res.status(400).json({
        status: "error",
        message: "Invalid animal category"
      });
    }

    if (!["PHONE", "TELEGRAM", "BOTH"].includes(contactMethod)) {
      return res.status(400).json({
        status: "error",
        message: "Invalid contact method"
      });
    }

    const cleanDescription =
      typeof description === "string" ? description.trim() : "";
    const cleanAnimalName =
      typeof animalName === "string" ? animalName.trim() : "";

    if (
      animalType.trim().length > 100 ||
      cleanDescription.length > 3000 ||
      cleanAnimalName.length > 100 ||
      location.trim().length > 300 ||
      (typeof posterName === 'string' && posterName.trim().length > 100)
    ) {
      return res.status(400).json({
        status: "error",
        message: "One or more fields are too long"
      });
    }

    const cleanPhone =
      typeof phone === "string" ? phone.trim() : "";

    const cleanTelegram =
      typeof telegram === "string" ? telegram.trim() : "";

    if (cleanPhone.length > 40 || cleanTelegram.length > 64) {
      return res.status(400).json({
        status: "error",
        message: "Contact details are too long"
      });
    }

    if (
      (contactMethod === "PHONE" && !cleanPhone) ||
      (contactMethod === "TELEGRAM" && !cleanTelegram) ||
      (contactMethod === "BOTH" && (!cleanPhone || !cleanTelegram))
    ) {
      return res.status(400).json({
        status: "error",
        message: "Contact details do not match contact method"
      });
    }

    if (
      (latitude != null &&
        (typeof latitude !== "number" ||
          !Number.isFinite(latitude) ||
          latitude < -90 ||
          latitude > 90)) ||
      (longitude != null &&
        (typeof longitude !== "number" ||
          !Number.isFinite(longitude) ||
          longitude < -180 ||
          longitude > 180))
    ) {
      return res.status(400).json({
        status: "error",
        message: "Invalid coordinates"
      });
    }

    let parsedSeenAt = null;

    if (seenAt != null && seenAt !== "") {
      parsedSeenAt = new Date(seenAt);

      if (Number.isNaN(parsedSeenAt.getTime())) {
        return res.status(400).json({
          status: "error",
          message: "Invalid date"
        });
      }
      if (parsedSeenAt > new Date()) {
        return res.status(400).json({
          status: "error",
          message: "Seen date cannot be in the future"
        });
      }
    }

    const newAd = await prisma.ad.create({
      data: {
        adType,
        animalCategory: normalizeAnimalCategory(animalCategory, animalType),
        animalType: animalType.trim(),
        animalName: cleanAnimalName || null,
        description: cleanDescription || "توضیحی ثبت نشده است",
        imageUrl: cleanImageUrls[0],
        imageUrls: cleanImageUrls,
        location: location.trim(),
        latitude: latitude ?? null,
        longitude: longitude ?? null,
        seenAt: parsedSeenAt,
        posterName: typeof posterName === 'string' && posterName.trim() ? posterName.trim() : 'ثبت‌کننده ناشناس',
        contactMethod,
        phone: cleanPhone || null,
        telegram: cleanTelegram || null,
        ownerTokenHash: crypto.createHash("sha256").update(ownerToken).digest("hex"),
        expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000)
      },
      select: {
        id: true,
        adType: true,
        status: true,
        animalCategory: true,
        animalType: true,
        animalName: true,
        description: true,
        imageUrl: true,
        imageUrls: true,
        location: true,
        seenAt: true,
        createdAt: true,
        expiresAt: true
      }
    });

    res.status(201).json({
      status: "success",
      message: "Ad created successfully",
      ad: newAd
    });

  } catch (error) {
    console.error("Create ad error:", error);

    res.status(500).json({
      status: "error",
      message: "Could not create ad"
    });
  }
});

// نمایش، جست‌وجو و فیلتر آگهی‌ها
app.get("/api/ads", async (req, res) => {
  // Public ad listings must always reflect the latest database state.
  res.set("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate");
  res.set("Pragma", "no-cache");
  res.set("Expires", "0");
  try {
    const {
      adType,
      animalCategory,
      search,
      city,
      area
    } = req.query;

    const page = Number(req.query.page || 1);
    const limit = Number(req.query.limit || 20);

    if (
      !Number.isSafeInteger(page) ||
      page < 1 ||
      !Number.isSafeInteger(limit) ||
      limit < 1 ||
      limit > 50
    ) {
      return res.status(400).json({
        status: "error",
        message: "Invalid page or limit"
      });
    }

    if (
      adType !== undefined &&
      (typeof adType !== "string" ||
        !["LOST", "FOUND", "SIGHTED"].includes(adType))
    ) {
      return res.status(400).json({
        status: "error",
        message: "Invalid ad type filter"
      });
    }

    if (
      animalCategory !== undefined &&
      (typeof animalCategory !== "string" ||
        !["DOG", "CAT", "BIRD", "OTHER"].includes(animalCategory))
    ) {
      return res.status(400).json({
        status: "error",
        message: "Invalid animal category filter"
      });
    }

    if (
      search !== undefined &&
      (typeof search !== "string" || search.length > 100)
    ) {
      return res.status(400).json({
        status: "error",
        message: "Invalid search text"
      });
    }

    if (
      (city !== undefined && (typeof city !== "string" || city.length > 100)) ||
      (area !== undefined && (typeof area !== "string" || area.length > 100))
    ) {
      return res.status(400).json({
        status: "error",
        message: "Invalid location filter"
      });
    }

    const where = {
      status: "ACTIVE",
      OR: [
        { expiresAt: null },
        { expiresAt: { gt: new Date() } }
      ]
    };

    if (adType) {
      where.adType = adType;
    }

    const birdTerms = KNOWN_BIRD_TERMS;
    if (animalCategory === "BIRD") {
      where.AND = [
        ...(where.AND || []),
        { OR: [
          { animalCategory: "BIRD" },
          ...birdTerms.map(term => ({ animalType: { contains: term, mode: "insensitive" } }))
        ] }
      ];
    } else if (animalCategory === "OTHER") {
      where.AND = [
        ...(where.AND || []),
        { animalCategory: "OTHER" },
        { NOT: { OR: birdTerms.map(term => ({ animalType: { contains: term, mode: "insensitive" } })) } }
      ];
    } else if (animalCategory) {
      where.animalCategory = animalCategory;
    }

    const searchText =
      typeof search === "string" ? search.trim() : "";

    const filters = [];

    if (searchText) {
      filters.push({
        OR: [
          { animalType: { contains: searchText, mode: "insensitive" } },
          { animalName: { contains: searchText, mode: "insensitive" } },
          { description: { contains: searchText, mode: "insensitive" } },
          { location: { contains: searchText, mode: "insensitive" } }
        ]
      });
    }

    const cityText = typeof city === "string" ? city.trim() : "";
    const areaText = typeof area === "string" ? area.trim() : "";

    if (cityText) {
      filters.push({
        location: { contains: cityText, mode: "insensitive" }
      });
    }

    if (areaText) {
      filters.push({
        location: { contains: areaText, mode: "insensitive" }
      });
    }

    if (filters.length) {
      where.AND = [...(where.AND || []), ...filters];
    }

    const skip = (page - 1) * limit;

    if (!Number.isSafeInteger(skip)) {
      return res.status(400).json({
        status: "error",
        message: "شماره صفحه بیش از حد بزرگ است."
      });
    }

    const [ads, total] = await Promise.all([
      prisma.ad.findMany({
        where,
        orderBy: {
          createdAt: "desc"
        },
        skip,
        take: limit,
        select: {
          id: true,
          adType: true,
          status: true,
          animalCategory: true,
          animalType: true,
          animalName: true,
          description: true,
          imageUrl: true,
          imageUrls: true,
          location: true,
          seenAt: true,
          createdAt: true,
          expiresAt: true
        }
      }),

      prisma.ad.count({ where })
    ]);

    res.json({
      status: "success",
      page,
      limit,
      total,
      totalPages: Math.ceil(total / limit),
      ads
    });

  } catch (error) {
    console.error("Get ads error:", error);

    res.status(500).json({
      status: "error",
      message: "Could not retrieve ads"
    });
  }
});

// بررسی مالکیت آگهی با توکن محرمانه‌ای که فقط هنگام ثبت به ثبت‌کننده داده می‌شود
async function findOwnedAd(req, res) {
  const token = req.get("x-ad-owner-token");
  if (typeof token !== "string" || !/^[a-f0-9]{64}$/i.test(token)) {
    res.status(401).json({ status: "error", message: "Ownership verification required" });
    return null;
  }
  const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
  const ad = await prisma.ad.findFirst({
    where: { id: req.params.id, ownerTokenHash: tokenHash }
  });
  if (!ad) {
    res.status(404).json({ status: "error", message: "آگهی پیدا نشد. or ownership token is invalid" });
    return null;
  }
  return ad;
}

// ویرایش آگهی آنلاین
app.patch("/api/ads/:id", async (req, res) => {
  try {
    const ad = await findOwnedAd(req, res);
    if (!ad) return;
    if (ad.status === "BLOCKED") {
      return res.status(403).json({ status: "error", message: "This ad is blocked by moderation" });
    }
    const {
      adType, animalCategory, animalType, animalName, description,
      imageUrl, imageUrls, location, seenAt, contactMethod, phone, telegram
    } = req.body || {};
    if (!["LOST", "FOUND", "SIGHTED"].includes(adType) ||
        !["DOG", "CAT", "BIRD", "OTHER"].includes(animalCategory) ||
        !["PHONE", "TELEGRAM", "BOTH"].includes(contactMethod) ||
        typeof animalType !== "string" || !animalType.trim() || animalType.length > 100 ||
        typeof location !== "string" || !location.trim() || location.length > 300) {
      return res.status(400).json({ status: "error", message: "Invalid ad details" });
    }
    const cleanImageUrls = parseAdImageUrls(imageUrls, imageUrl);
    if (!cleanImageUrls) {
      return res.status(400).json({ status: "error", message: "آگهی باید بین ۱ تا ۳ عکس معتبر بارگذاری‌شده در ردپا داشته باشد." });
    }
    const cleanPhone = typeof phone === "string" ? phone.trim() : "";
    const cleanTelegram = typeof telegram === "string" ? telegram.trim() : "";
    if ((contactMethod === "PHONE" && !cleanPhone) ||
        (contactMethod === "TELEGRAM" && !cleanTelegram) ||
        (contactMethod === "BOTH" && (!cleanPhone || !cleanTelegram))) {
      return res.status(400).json({ status: "error", message: "Contact details do not match contact method" });
    }
    if (cleanPhone.length > 40 || cleanTelegram.length > 64 ||
        (typeof animalName === "string" && animalName.trim().length > 100)) {
      return res.status(400).json({ status: "error", message: "One or more fields are too long" });
    }
    const parsedSeenAt = seenAt ? new Date(seenAt) : null;
    if (parsedSeenAt && Number.isNaN(parsedSeenAt.getTime())) {
      return res.status(400).json({ status: "error", message: "Invalid date" });
    }
    if (parsedSeenAt && parsedSeenAt > new Date()) {
      return res.status(400).json({ status: "error", message: "Seen date cannot be in the future" });
    }
    const updated = await prisma.ad.update({
      where: { id: ad.id },
      data: {
        adType, animalCategory: normalizeAnimalCategory(animalCategory, animalType), animalType: animalType.trim(),
        animalName: typeof animalName === "string" && animalName.trim() ? animalName.trim() : null,
        description: typeof description === "string" ? description.trim().slice(0, 3000) : "",
        imageUrl: cleanImageUrls[0], imageUrls: cleanImageUrls,
        location: location.trim(), seenAt: parsedSeenAt,
        contactMethod, phone: cleanPhone || null, telegram: cleanTelegram || null
      },
      select: {
        id: true, adType: true, status: true, animalCategory: true,
        animalType: true, animalName: true, description: true, imageUrl: true, imageUrls: true,
        location: true, seenAt: true, createdAt: true, expiresAt: true
      }
    });
    const retainedImages = new Set(cleanImageUrls);
    for (const oldImage of new Set([ad.imageUrl, ...(ad.imageUrls || [])].filter(Boolean))) {
      if (!retainedImages.has(oldImage)) await deleteCloudinaryAdImage(oldImage);
    }
    res.json({ status: "success", ad: updated });
  } catch (error) {
    console.error("Update ad error:", error);
    res.status(500).json({ status: "error", message: "Could not update ad" });
  }
});

// حذف آگهی آنلاین
app.delete("/api/ads/:id", async (req, res) => {
  try {
    const ad = await findOwnedAd(req, res);
    if (!ad) return;
    await prisma.ad.delete({ where: { id: ad.id } });
    for (const image of new Set([ad.imageUrl, ...(ad.imageUrls || [])].filter(Boolean))) {
      await deleteCloudinaryAdImage(image);
    }
    res.json({ status: "success", message: "Ad deleted" });
  } catch (error) {
    console.error("Delete ad error:", error);
    res.status(500).json({ status: "error", message: "Could not delete ad" });
  }
});

// علامت‌گذاری حیوان به‌عنوان پیدا‌شده / پرونده بسته‌شده
app.post("/api/ads/:id/resolve", async (req, res) => {
  try {
    const ad = await findOwnedAd(req, res);
    if (!ad) return;
    if (ad.status === "BLOCKED") {
      return res.status(403).json({ status: "error", message: "This ad is blocked by moderation" });
    }
    const updated = await prisma.ad.update({
      where: { id: ad.id },
      data: { status: "RESOLVED" },
      select: { id: true, status: true, expiresAt: true }
    });
    res.json({ status: "success", ad: updated });
  } catch (error) {
    console.error("Resolve ad error:", error);
    res.status(500).json({ status: "error", message: "Could not resolve ad" });
  }
});

// تمدید آگهی برای ۳۰ روز
app.post("/api/ads/:id/renew", async (req, res) => {
  try {
    const ad = await findOwnedAd(req, res);
    if (!ad) return;
    if (ad.status === "BLOCKED") {
      return res.status(403).json({ status: "error", message: "This ad is blocked by moderation" });
    }
    const updated = await prisma.ad.update({
      where: { id: ad.id },
      data: { status: "ACTIVE", expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000) },
      select: { id: true, status: true, expiresAt: true }
    });
    res.json({ status: "success", ad: updated });
  } catch (error) {
    console.error("Renew ad error:", error);
    res.status(500).json({ status: "error", message: "Could not renew ad" });
  }
});

// دریافت جزئیات مدیریتی فقط برای مالک آگهی
app.get("/api/ads/:id/manage", async (req, res) => {
  try {
    const ad = await findOwnedAd(req, res);
    if (!ad) return;
    const { ownerTokenHash, ...safeAd } = ad;
    res.json({ status: "success", ad: safeAd });
  } catch (error) {
    console.error("Get owned ad error:", error);
    res.status(500).json({ status: "error", message: "Could not retrieve owned ad" });
  }
});

// دریافت جزئیات یک آگهی
app.get("/api/ads/:id", async (req, res) => {
  try {
    const { id } = req.params;

    if (!id || id.length > 100) {
      return res.status(400).json({
        status: "error",
        message: "Invalid ad ID"
      });
    }

    const ad = await prisma.ad.findFirst({
      where: {
        id,
        status: "ACTIVE",
        OR: [
          { expiresAt: null },
          { expiresAt: { gt: new Date() } }
        ]
      },
      select: {
        id: true,
        adType: true,
        status: true,
        animalCategory: true,
        animalType: true,
        animalName: true,
        description: true,
        imageUrl: true,
        imageUrls: true,
        location: true,
        seenAt: true,
        posterName: true,
        contactMethod: true,
        phone: true,
        telegram: true,
        createdAt: true
      }
    });

    if (!ad) {
      return res.status(404).json({
        status: "error",
        message: "آگهی پیدا نشد."
      });
    }

    // نمایش اطلاعات تماس مطابق روش انتخاب‌شده
    const contact = {
      method: ad.contactMethod,
      phone:
        ad.contactMethod === "PHONE" ||
        ad.contactMethod === "BOTH"
          ? ad.phone
          : null,
      telegram:
        ad.contactMethod === "TELEGRAM" ||
        ad.contactMethod === "BOTH"
          ? ad.telegram
          : null
    };

    const { phone, telegram, contactMethod, ...publicAd } = ad;

    res.json({
      status: "success",
      ad: {
        ...publicAd,
        contact
      }
    });

  } catch (error) {
    console.error("Get ad details error:", error);

    res.status(500).json({
      status: "error",
      message: "Could not retrieve ad details"
    });
  }
});


app.use("/api/admin", adminNoStore, requireAdminSameOrigin);

// وضعیت راه‌اندازی اولیه پنل؛ هیچ اطلاعات حساسی برگردانده نمی‌شود.
app.get("/api/admin/setup-status", async (req, res) => {
  try {
    const count = await prisma.adminCredential.count();
    const sessionReady = typeof process.env.ADMIN_SESSION_SECRET === "string" &&
      process.env.ADMIN_SESSION_SECRET.length >= 32;
    res.json({
      status: "success",
      setupRequired: count === 0,
      setupAvailable: count === 0 && sessionReady &&
        typeof process.env.ADMIN_BOOTSTRAP_TOKEN === "string" &&
        process.env.ADMIN_BOOTSTRAP_TOKEN.length >= 32,
      recoveryAvailable: count > 0 && typeof process.env.ADMIN_BOOTSTRAP_TOKEN === "string" &&
        process.env.ADMIN_BOOTSTRAP_TOKEN.length >= 32
    });
  } catch (error) {
    console.error("Admin setup status error:", error);
    res.status(500).json({ status: "error", message: "Could not check admin setup" });
  }
});

// ساخت اولین مدیر فقط با کلید یک‌بارمصرفی که در متغیر محیطی سرور نگهداری می‌شود.
app.post("/api/admin/setup", adminSetupRateLimit, async (req, res) => {
  try {
    const bootstrapToken = process.env.ADMIN_BOOTSTRAP_TOKEN;
    const sessionSecret = process.env.ADMIN_SESSION_SECRET;
    if (typeof bootstrapToken !== "string" || bootstrapToken.length < 32 ||
        typeof sessionSecret !== "string" || sessionSecret.length < 32) {
      return res.status(503).json({ status: "error", message: "Admin setup is not configured" });
    }
    const { username, password, token } = req.body || {};
    if (!safeTextEqual(token, bootstrapToken)) {
      return res.status(401).json({ status: "error", message: "کلید راه‌اندازی نادرست است." });
    }
    if (typeof username !== "string" || !/^[A-Za-z0-9._-]{3,40}$/.test(username.trim()) ||
        typeof password !== "string" || password.length < 14 || password.length > 128) {
      return res.status(400).json({
        status: "error",
        message: "نام کاربری معتبر و گذرواژه‌ای با حداقل ۱۴ نویسه انتخاب کن."
      });
    }
    const count = await prisma.adminCredential.count();
    if (count > 0) {
      return res.status(409).json({ status: "error", message: "راه‌اندازی مدیر اصلی قبلاً انجام شده است." });
    }
    const created = await prisma.$transaction(async (tx) => {
      const admin = await tx.adminCredential.create({
        data: {
          username: username.trim(),
          passwordHash: hashAdminPassword(password),
          updatedAt: new Date()
        }
      });
      await tx.adminAction.create({
        data: {
          adminUsername: admin.username,
          action: "ADMIN_SETUP",
          reason: "Initial administrator account created"
        }
      });
      return admin;
    });
    res.status(201).json({ status: "success", username: created.username });
  } catch (error) {
    if (error.code === "P2002") {
      return res.status(409).json({ status: "error", message: "حساب مدیر از قبل وجود دارد." });
    }
    console.error("Admin setup error:", error);
    res.status(500).json({ status: "error", message: "Could not create admin account" });
  }
});

// ورود مدیر با نشست امضاشده و کوکی HttpOnly.

// بازیابی گذرواژه مدیر اصلی با کلید راه‌اندازی نگهداری‌شده در تنظیمات سرور.
app.post("/api/admin/recover", adminRecoveryRateLimit, async (req, res) => {
  try {
    const bootstrapToken = process.env.ADMIN_BOOTSTRAP_TOKEN;
    if (typeof bootstrapToken !== "string" || bootstrapToken.length < 32) {
      return res.status(503).json({ status: "error", message: "بازیابی امن در سرور فعال نیست." });
    }
    const { token, username, password } = req.body || {};
    if (!safeTextEqual(token, bootstrapToken)) {
      return res.status(401).json({ status: "error", message: "کلید بازیابی نادرست است." });
    }
    if (typeof username !== "string" || !/^[A-Za-z0-9._-]{3,40}$/.test(username.trim())) {
      return res.status(400).json({ status: "error", message: "نام کاربری باید ۳ تا ۴۰ نویسه و فقط شامل حروف انگلیسی، عدد، نقطه، زیرخط یا خط تیره باشد." });
    }
    if (typeof password !== "string" || password.length < 14 || password.length > 128) {
      return res.status(400).json({ status: "error", message: "گذرواژه باید بین ۱۴ تا ۱۲۸ نویسه باشد." });
    }

    const admin = await prisma.adminCredential.findFirst({ where: { isPrimary: true } });
    if (!admin) {
      return res.status(404).json({ status: "error", message: "حساب مدیر اصلی پیدا نشد؛ از راه‌اندازی اولیه استفاده کن." });
    }

    await prisma.$transaction(async (tx) => {
      await tx.adminCredential.update({
        where: { id: admin.id },
        data: {
          username: username.trim(),
          passwordHash: hashAdminPassword(password),
          sessionVersion: { increment: 1 },
          updatedAt: new Date()
        }
      });
      await tx.adminAction.create({
        data: {
          adminUsername: username.trim(),
          action: "ADMIN_RECOVERY",
          reason: "Primary administrator credentials recovered using bootstrap token"
        }
      });
    });

    res.json({ status: "success", username: username.trim(), message: "گذرواژه مدیر بازیابی شد. کلید راه‌اندازی را از تنظیمات سرور غیرفعال کن." });
  } catch (error) {
    if (error.code === "P2002") {
      return res.status(409).json({ status: "error", message: "این نام کاربری قبلاً استفاده شده است." });
    }
    console.error("Admin recovery error:", error);
    res.status(500).json({ status: "error", message: "بازیابی حساب مدیر انجام نشد." });
  }
});

app.post("/api/admin/login", adminLoginRateLimit, async (req, res) => {
  try {
    const secret = process.env.ADMIN_SESSION_SECRET;
    if (typeof secret !== "string" || secret.length < 32) {
      return res.status(503).json({ status: "error", message: "ورود مدیر هنوز در سرور پیکربندی نشده است." });
    }
    const { username, password } = req.body || {};
    if (typeof username !== "string" || typeof password !== "string" ||
        username.length > 40 || password.length > 128) {
      return res.status(400).json({ status: "error", message: "Invalid login details" });
    }
    const admin = await prisma.adminCredential.findUnique({
      where: { username: username.trim() }
    });
    if (!admin || !verifyAdminPassword(password, admin.passwordHash)) {
      return res.status(401).json({ status: "error", message: "نام کاربری یا گذرواژه نادرست است." });
    }
    setAdminCookie(res, createAdminSession(admin.username, admin.sessionVersion));
    res.json({ status: "success", username: admin.username });
  } catch (error) {
    console.error("Admin login error:", error);
    res.status(500).json({ status: "error", message: "Could not log in" });
  }
});

app.post("/api/admin/logout", (req, res) => {
  clearAdminCookie(res);
  res.json({ status: "success" });
});

app.get("/api/admin/session", requireAdmin, (req, res) => {
  res.json({ status: "success", username: req.admin.username });
});

// تغییر گذرواژه؛ با تغییر آن نشست‌های قبلی همان حساب باطل می‌شوند.
app.post("/api/admin/password", requireAdmin, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body || {};
    if (typeof currentPassword !== "string" || typeof newPassword !== "string" ||
        newPassword.length < 14 || newPassword.length > 128) {
      return res.status(400).json({ status: "error", message: "گذرواژه جدید باید حداقل ۱۴ نویسه داشته باشد." });
    }
    if (!verifyAdminPassword(currentPassword, req.admin.passwordHash)) {
      return res.status(401).json({ status: "error", message: "گذرواژه فعلی نادرست است." });
    }
    await prisma.$transaction(async (tx) => {
      await tx.adminCredential.update({
        where: { id: req.admin.id },
        data: {
          passwordHash: hashAdminPassword(newPassword),
          sessionVersion: { increment: 1 }
        }
      });
      await tx.adminAction.create({
        data: {
          adminUsername: req.admin.username,
          action: "PASSWORD_CHANGE",
          reason: "Administrator password changed"
        }
      });
    });
    clearAdminCookie(res);
    res.json({ status: "success", message: "گذرواژه تغییر کرد؛ دوباره وارد شو." });
  } catch (error) {
    console.error("Admin password change error:", error);
    res.status(500).json({ status: "error", message: "Could not change password" });
  }
});

// فهرست همه آگهی‌ها برای مدیر؛ اطلاعات مالکیت محرمانه هرگز ارسال نمی‌شود.
app.get("/api/admin/ads", requireAdmin, async (req, res) => {
  try {
    const status = typeof req.query.status === "string" ? req.query.status : "ALL";
    const search = typeof req.query.search === "string" ? req.query.search.trim() : "";
    const page = Number(req.query.page || 1);
    const limit = Number(req.query.limit || 25);
    if (!["ALL", "ACTIVE", "RESOLVED", "EXPIRED", "BLOCKED"].includes(status) ||
        (req.query.search !== undefined && (typeof req.query.search !== "string" || req.query.search.length > 100)) ||
        !Number.isSafeInteger(page) || page < 1 ||
        !Number.isSafeInteger(limit) || limit < 1 || limit > 50) {
      return res.status(400).json({ status: "error", message: "فیلترهای آگهی نامعتبرند." });
    }
    const skip = (page - 1) * limit;
    if (!Number.isSafeInteger(skip)) {
      return res.status(400).json({ status: "error", message: "شماره صفحه بیش از حد بزرگ است." });
    }
    const now = new Date();
    const where = status === "ALL" ? {} :
      status === "EXPIRED" ? {
        OR: [
          { status: "EXPIRED" },
          { status: "ACTIVE", expiresAt: { lte: now } }
        ]
      } :
      status === "ACTIVE" ? {
        status: "ACTIVE",
        OR: [{ expiresAt: null }, { expiresAt: { gt: now } }]
      } : { status };
    if (search) {
      where.AND = [
        ...(where.AND || []),
        {
          OR: [
            { id: { contains: search, mode: "insensitive" } },
            { animalType: { contains: search, mode: "insensitive" } },
            { animalName: { contains: search, mode: "insensitive" } },
            { description: { contains: search, mode: "insensitive" } },
            { location: { contains: search, mode: "insensitive" } },
            { posterName: { contains: search, mode: "insensitive" } }
          ]
        }
      ];
    }
    const [ads, total] = await Promise.all([
      prisma.ad.findMany({
        where,
        orderBy: { createdAt: "desc" },
        skip,
        take: limit,
        select: {
          id: true, adType: true, status: true, animalCategory: true,
          animalType: true, animalName: true, description: true, imageUrl: true, imageUrls: true,
          location: true, seenAt: true, createdAt: true, expiresAt: true
        }
      }),
      prisma.ad.count({ where })
    ]);
    const normalizedAds = ads.map((ad) => ({
      ...ad,
      status: ad.status === "ACTIVE" && ad.expiresAt && ad.expiresAt <= now
        ? "EXPIRED" : ad.status
    }));
    res.json({ status: "success", page, limit, total, totalPages: Math.ceil(total / limit), ads: normalizedAds });
  } catch (error) {
    console.error("Admin list ads error:", error);
    res.status(500).json({ status: "error", message: "Could not retrieve ads" });
  }
});

app.get("/api/admin/actions", requireAdmin, async (req, res) => {
  try {
    const actions = await prisma.adminAction.findMany({
      orderBy: { createdAt: "desc" },
      take: 100,
      select: {
        id: true, adminUsername: true, adId: true, action: true, reason: true, createdAt: true
      }
    });
    res.json({ status: "success", actions });
  } catch (error) {
    console.error("Admin action log error:", error);
    res.status(500).json({ status: "error", message: "Could not retrieve audit log" });
  }
});

app.post("/api/admin/ads/:id/block", requireAdmin, async (req, res) => {
  try {
    const reason = validAdminReason(req.body && req.body.reason);
    if (!reason) return res.status(400).json({ status: "error", message: "دلیل باید بین ۱۰ تا ۵۰۰ نویسه باشد." });
    const ad = await prisma.ad.findUnique({ where: { id: req.params.id } });
    if (!ad) return res.status(404).json({ status: "error", message: "آگهی پیدا نشد." });
    if (ad.status === "BLOCKED") return res.status(409).json({ status: "error", message: "این آگهی قبلاً مسدود شده است." });
    if (ad.status !== "ACTIVE" || (ad.expiresAt && ad.expiresAt <= new Date())) {
      return res.status(409).json({ status: "error", message: "فقط آگهی فعال و دارای اعتبار را می‌توان مسدود کرد؛ آگهی‌های بسته‌شده یا منقضی را در صورت نیاز حذف کن." });
    }
    await prisma.$transaction(async (tx) => {
      await tx.ad.update({ where: { id: ad.id }, data: { status: "BLOCKED" } });
      await tx.adminAction.create({
        data: { adminUsername: req.admin.username, adId: ad.id, action: "BLOCK", reason }
      });
    });
    res.json({ status: "success", message: "Ad blocked" });
  } catch (error) {
    console.error("Admin block ad error:", error);
    res.status(500).json({ status: "error", message: "Could not block ad" });
  }
});

app.post("/api/admin/ads/:id/restore", requireAdmin, async (req, res) => {
  try {
    const reason = validAdminReason(req.body && req.body.reason);
    if (!reason) return res.status(400).json({ status: "error", message: "دلیل باید بین ۱۰ تا ۵۰۰ نویسه باشد." });
    const ad = await prisma.ad.findUnique({ where: { id: req.params.id } });
    if (!ad) return res.status(404).json({ status: "error", message: "آگهی پیدا نشد." });
    if (ad.status !== "BLOCKED") return res.status(409).json({ status: "error", message: "این آگهی مسدود نیست." });
    await prisma.$transaction(async (tx) => {
      const restoredStatus = ad.expiresAt && ad.expiresAt <= new Date() ? "EXPIRED" : "ACTIVE";
      await tx.ad.update({ where: { id: ad.id }, data: { status: restoredStatus } });
      await tx.adminAction.create({
        data: { adminUsername: req.admin.username, adId: ad.id, action: "RESTORE", reason }
      });
    });
    res.json({ status: "success", message: "Ad restored" });
  } catch (error) {
    console.error("Admin restore ad error:", error);
    res.status(500).json({ status: "error", message: "Could not restore ad" });
  }
});

app.delete("/api/admin/ads/:id", requireAdmin, async (req, res) => {
  try {
    const reason = validAdminReason(req.body && req.body.reason);
    if (!reason) return res.status(400).json({ status: "error", message: "دلیل باید بین ۱۰ تا ۵۰۰ نویسه باشد." });
    const ad = await prisma.ad.findUnique({ where: { id: req.params.id } });
    if (!ad) return res.status(404).json({ status: "error", message: "آگهی پیدا نشد." });
    await prisma.$transaction(async (tx) => {
      await tx.adminAction.create({
        data: { adminUsername: req.admin.username, adId: ad.id, action: "DELETE", reason }
      });
      await tx.ad.delete({ where: { id: ad.id } });
    });
    for (const image of new Set([ad.imageUrl, ...(ad.imageUrls || [])].filter(Boolean))) {
      await deleteCloudinaryAdImage(image);
    }
    res.json({ status: "success", message: "Ad deleted" });
  } catch (error) {
    console.error("Admin delete ad error:", error);
    res.status(500).json({ status: "error", message: "Could not delete ad" });
  }
});

// همگام‌سازی enum دیتابیس پیش از شروع سرویس؛ مقدار جدید بدون حذف داده‌های قبلی اضافه می‌شود.
async function startServer() {
  try {
    await prisma.$executeRawUnsafe('ALTER TYPE "AdType" ADD VALUE IF NOT EXISTS \'SIGHTED\'');
    await prisma.$executeRawUnsafe('ALTER TABLE "Ad" ADD COLUMN IF NOT EXISTS "ownerTokenHash" TEXT');
    await prisma.$executeRawUnsafe('ALTER TABLE "Ad" ADD COLUMN IF NOT EXISTS "imageUrls" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[]');
    await prisma.$executeRawUnsafe('UPDATE "Ad" SET "imageUrls" = ARRAY["imageUrl"]::TEXT[] WHERE "imageUrl" IS NOT NULL AND cardinality("imageUrls") = 0');
    await prisma.$executeRawUnsafe('UPDATE "Ad" SET "expiresAt" = "createdAt" + INTERVAL \'30 days\' WHERE "expiresAt" IS NULL');
    await prisma.$executeRawUnsafe('ALTER TYPE "AdStatus" ADD VALUE IF NOT EXISTS \'BLOCKED\'');
    await prisma.$executeRawUnsafe('CREATE TABLE IF NOT EXISTS "AdminCredential" ("id" TEXT NOT NULL, "username" TEXT NOT NULL, "passwordHash" TEXT NOT NULL, "isPrimary" BOOLEAN NOT NULL DEFAULT TRUE, "sessionVersion" INTEGER NOT NULL DEFAULT 0, "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, "updatedAt" TIMESTAMP(3) NOT NULL, CONSTRAINT "AdminCredential_pkey" PRIMARY KEY ("id"))');
    await prisma.$executeRawUnsafe('ALTER TABLE "AdminCredential" ADD COLUMN IF NOT EXISTS "isPrimary" BOOLEAN NOT NULL DEFAULT TRUE');
    await prisma.$executeRawUnsafe('ALTER TABLE "AdminCredential" ADD COLUMN IF NOT EXISTS "sessionVersion" INTEGER NOT NULL DEFAULT 0');
    await prisma.$executeRawUnsafe('CREATE UNIQUE INDEX IF NOT EXISTS "AdminCredential_username_key" ON "AdminCredential"("username")');
    await prisma.$executeRawUnsafe('CREATE UNIQUE INDEX IF NOT EXISTS "AdminCredential_isPrimary_key" ON "AdminCredential"("isPrimary")');
    await prisma.$executeRawUnsafe('CREATE TABLE IF NOT EXISTS "AdminAction" ("id" TEXT NOT NULL, "adminUsername" TEXT NOT NULL, "adId" TEXT, "action" TEXT NOT NULL, "reason" TEXT NOT NULL, "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, CONSTRAINT "AdminAction_pkey" PRIMARY KEY ("id"))');
    await prisma.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "AdminAction_adId_createdAt_idx" ON "AdminAction"("adId", "createdAt")');
    await prisma.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "AdminAction_createdAt_idx" ON "AdminAction"("createdAt")');
    const PORT = process.env.PORT || 3000;
    app.listen(PORT, () => {
      console.log(`Radpa server running on port ${PORT}`);
    });
  } catch (error) {
    console.error("Database schema preparation failed:", error);
    process.exit(1);
  }
}

module.exports = { app, prisma, startServer };

if (require.main === module) {
  startServer();
}
