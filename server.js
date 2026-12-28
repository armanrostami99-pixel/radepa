
const express = require("express");
const cors = require("cors");
const { PrismaClient } = require("@prisma/client");
const cloudinary = require("cloudinary").v2;
const multer = require("multer");
const crypto = require("crypto");
require("dotenv").config();

const app = express();
const prisma = new PrismaClient();

app.set("trust proxy", 1);
app.use(cors());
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

// صفحه اصلی سرور
app.get("/", (req, res) => {
  res.send("Radpa server is running!");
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
      posterName,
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
    const cleanImageUrl =
      typeof imageUrl === "string" ? imageUrl.trim() : "";

    if (!cleanImageUrl) {
      return res.status(400).json({
        status: "error",
        message: "A photo is required"
      });
    }

    let parsedImageUrl;
    try {
      parsedImageUrl = new URL(cleanImageUrl);
    } catch {
      return res.status(400).json({
        status: "error",
        message: "Invalid image URL"
      });
    }

    if (
      parsedImageUrl.protocol !== "https:" ||
      parsedImageUrl.hostname !== "res.cloudinary.com" ||
      !parsedImageUrl.pathname.includes("/image/upload/") ||
      !parsedImageUrl.pathname.includes("/radepa/ads/")
    ) {
      return res.status(400).json({
        status: "error",
        message: "Image must be uploaded to Radpa Cloudinary storage"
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
      posterName.trim().length > 100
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
    }

    const newAd = await prisma.ad.create({
      data: {
        adType,
        animalCategory,
        animalType: animalType.trim(),
        animalName: cleanAnimalName || null,
        description: cleanDescription || "توضیحی ثبت نشده است",
        imageUrl: cleanImageUrl,
        location: location.trim(),
        latitude: latitude ?? null,
        longitude: longitude ?? null,
        seenAt: parsedSeenAt,
        posterName: posterName.trim(),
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

    if (animalCategory) {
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
      where.AND = filters;
    }

    const skip = (page - 1) * limit;

    if (!Number.isSafeInteger(skip)) {
      return res.status(400).json({
        status: "error",
        message: "Page number is too large"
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
    res.status(404).json({ status: "error", message: "Ad not found or ownership token is invalid" });
    return null;
  }
  return ad;
}

// ویرایش آگهی آنلاین
app.patch("/api/ads/:id", async (req, res) => {
  try {
    const ad = await findOwnedAd(req, res);
    if (!ad) return;
    const {
      adType, animalCategory, animalType, animalName, description,
      imageUrl, location, seenAt, contactMethod, phone, telegram
    } = req.body || {};
    if (!["LOST", "FOUND", "SIGHTED"].includes(adType) ||
        !["DOG", "CAT", "BIRD", "OTHER"].includes(animalCategory) ||
        !["PHONE", "TELEGRAM", "BOTH"].includes(contactMethod) ||
        typeof animalType !== "string" || !animalType.trim() || animalType.length > 100 ||
        typeof location !== "string" || !location.trim() || location.length > 300 ||
        typeof imageUrl !== "string") {
      return res.status(400).json({ status: "error", message: "Invalid ad details" });
    }
    let parsedImageUrl;
    try { parsedImageUrl = new URL(imageUrl); } catch {
      return res.status(400).json({ status: "error", message: "Invalid image URL" });
    }
    if (parsedImageUrl.protocol !== "https:" ||
        parsedImageUrl.hostname !== "res.cloudinary.com" ||
        !parsedImageUrl.pathname.includes("/image/upload/") ||
        !parsedImageUrl.pathname.includes("/radepa/ads/")) {
      return res.status(400).json({ status: "error", message: "Image must be uploaded to Radpa Cloudinary storage" });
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
    const updated = await prisma.ad.update({
      where: { id: ad.id },
      data: {
        adType, animalCategory, animalType: animalType.trim(),
        animalName: typeof animalName === "string" && animalName.trim() ? animalName.trim() : null,
        description: typeof description === "string" ? description.trim().slice(0, 3000) : "",
        imageUrl, location: location.trim(), seenAt: parsedSeenAt,
        contactMethod, phone: cleanPhone || null, telegram: cleanTelegram || null
      },
      select: {
        id: true, adType: true, status: true, animalCategory: true,
        animalType: true, animalName: true, description: true, imageUrl: true,
        location: true, seenAt: true, createdAt: true, expiresAt: true
      }
    });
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
        location: true,
        latitude: true,
        longitude: true,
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
        message: "Ad not found"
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

// همگام‌سازی enum دیتابیس پیش از شروع سرویس؛ مقدار جدید بدون حذف داده‌های قبلی اضافه می‌شود.
async function startServer() {
  try {
    await prisma.$executeRawUnsafe('ALTER TYPE "AdType" ADD VALUE IF NOT EXISTS \'SIGHTED\'');
    await prisma.$executeRawUnsafe('ALTER TABLE "Ad" ADD COLUMN IF NOT EXISTS "ownerTokenHash" TEXT');
    await prisma.$executeRawUnsafe('UPDATE "Ad" SET "expiresAt" = "createdAt" + INTERVAL \'30 days\' WHERE "expiresAt" IS NULL');
    const PORT = process.env.PORT || 3000;
    app.listen(PORT, () => {
      console.log(`Radpa server running on port ${PORT}`);
    });
  } catch (error) {
    console.error("Database schema preparation failed:", error);
    process.exit(1);
  }
}

startServer();
