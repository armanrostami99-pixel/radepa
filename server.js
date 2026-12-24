
const express = require("express");
const cors = require("cors");
const { PrismaClient } = require("@prisma/client");
require("dotenv").config();

const app = express();
const prisma = new PrismaClient();

app.use(cors());
app.use(express.json({ limit: "2mb" }));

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

// ثبت آگهی جدید
app.post("/api/ads", async (req, res) => {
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
      telegram
    } = req.body;

    const requiredFields = {
      adType,
      animalCategory,
      animalType,
      description,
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

    if (!["LOST", "FOUND"].includes(adType)) {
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

    if (
      animalType.trim().length > 100 ||
      description.trim().length > 3000 ||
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
        animalName:
          typeof animalName === "string" && animalName.trim()
            ? animalName.trim()
            : null,
        description: description.trim(),
        imageUrl:
          typeof imageUrl === "string" && imageUrl.trim()
            ? imageUrl.trim()
            : null,
        location: location.trim(),
        latitude: latitude ?? null,
        longitude: longitude ?? null,
        seenAt: parsedSeenAt,
        posterName: posterName.trim(),
        contactMethod,
        phone: cleanPhone || null,
        telegram: cleanTelegram || null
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
        createdAt: true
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
      search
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
        !["LOST", "FOUND"].includes(adType))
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

    if (searchText) {
      where.AND = [
        {
          OR: [
            {
              animalType: {
                contains: searchText,
                mode: "insensitive"
              }
            },
            {
              animalName: {
                contains: searchText,
                mode: "insensitive"
              }
            },
            {
              description: {
                contains: searchText,
                mode: "insensitive"
              }
            },
            {
              location: {
                contains: searchText,
                mode: "insensitive"
              }
            }
          ]
        }
      ];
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
          createdAt: true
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

// راه‌اندازی سرور
const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`Radpa server running on port ${PORT}`);
});
