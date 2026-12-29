const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { once } = require("node:events");

const databaseUrl = new URL(process.env.DATABASE_URL || "http://missing");
if (!["localhost", "127.0.0.1", "::1"].includes(databaseUrl.hostname) ||
    databaseUrl.pathname !== "/radpa_test") {
  throw new Error("Integration tests are allowed only against the isolated local radpa_test database.");
}
if (typeof process.env.ADMIN_SESSION_SECRET !== "string" ||
    process.env.ADMIN_SESSION_SECRET.length < 32) {
  throw new Error("A test-only ADMIN_SESSION_SECRET of at least 32 characters is required.");
}

const { app, prisma } = require("../server");

let server;
let baseUrl;
let adminOrigin;

function ownerToken() {
  return crypto.randomBytes(32).toString("hex");
}

function passwordHash(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64);
  return "scrypt$" + salt.toString("base64url") + "$" + hash.toString("base64url");
}

async function request(path, options = {}) {
  const response = await fetch(baseUrl + path, {
    ...options,
    headers: {
      ...(options.body ? { "content-type": "application/json" } : {}),
      ...(options.headers || {})
    }
  });
  const body = await response.json().catch(() => ({}));
  return { response, body };
}

function adPayload(adType, animalType, token) {
  return {
    adType,
    animalCategory: "BIRD",
    animalType,
    description: "آگهی آزمایشی خودکار",
    imageUrl: "https://res.cloudinary.com/c9qneaqr/image/upload/v123/radepa/ads/test-fixture.jpg",
    location: "محدوده آزمایشی",
    latitude: 35.7,
    longitude: 51.4,
    posterName: "آزمایش خودکار ردپا",
    contactMethod: "PHONE",
    phone: "09120000000",
    ownerToken: token
  };
}

before(async () => {
  await prisma.$connect();
  server = app.listen(0, "127.0.0.1");
  await once(server, "listening");
  baseUrl = `http://127.0.0.1:${server.address().port}`;
  adminOrigin = `https://127.0.0.1:${server.address().port}`;
});

after(async () => {
  if (server) await new Promise((resolve, reject) =>
    server.close(error => error ? reject(error) : resolve()));
  await prisma.adminAction.deleteMany({});
  await prisma.ad.deleteMany({});
  await prisma.adminCredential.deleteMany({});
  await prisma.$disconnect();
});

test("ad creation, ownership isolation, public privacy, moderation and audit log", async () => {
  const tokenA = ownerToken();
  const tokenB = ownerToken();

  const miscategorizedBirdPayload = adPayload("LOST", "یاکریم آزمایشی الف", tokenA);
  miscategorizedBirdPayload.animalCategory = "OTHER";
  const createdA = await request("/api/ads", {
    method: "POST",
    body: JSON.stringify(miscategorizedBirdPayload)
  });
  assert.equal(createdA.response.status, 201);
  assert.equal(createdA.body.status, "success");
  assert.equal(createdA.body.ad.animalCategory, "BIRD",
    "known bird species must be stored in the BIRD category even when OTHER was selected");
  const adA = createdA.body.ad;

  const multiPhotoPayload = adPayload("SIGHTED", "طوطی آزمایشی ب", tokenB);
  multiPhotoPayload.imageUrls = [
    multiPhotoPayload.imageUrl,
    "https://res.cloudinary.com/c9qneaqr/image/upload/v123/radepa/ads/test-fixture-2.jpg",
    "https://res.cloudinary.com/c9qneaqr/image/upload/v123/radepa/ads/test-fixture-3.jpg"
  ];
  const createdB = await request("/api/ads", {
    method: "POST",
    body: JSON.stringify(multiPhotoPayload)
  });
  assert.equal(createdB.response.status, 201);
  assert.equal(createdB.body.status, "success");
  const adB = createdB.body.ad;
  assert.notEqual(adA.id, adB.id);
  assert.equal(adB.imageUrls.length, 3, "new ads must retain up to three photos");
  assert.equal(adB.imageUrl, adB.imageUrls[0], "the main image must remain the first photo");
  const tooManyPhotos = adPayload("LOST", "پرنده آزمایشی ج", ownerToken());
  tooManyPhotos.imageUrls = [1, 2, 3, 4].map(n =>
    "https://res.cloudinary.com/c9qneaqr/image/upload/v123/radepa/ads/too-many-" + n + ".jpg");
  const rejectedFourPhotos = await request("/api/ads", {
    method: "POST",
    body: JSON.stringify(tooManyPhotos)
  });
  assert.equal(rejectedFourPhotos.response.status, 400, "ads with more than three photos must be rejected");

  const publicDetails = await request("/api/ads/" + adA.id);
  assert.equal(publicDetails.response.status, 200);
  assert.equal(publicDetails.body.ad.contact.phone, "09120000000");
  assert.deepEqual(publicDetails.body.ad.imageUrls, [publicDetails.body.ad.imageUrl],
    "legacy single-image ads must be exposed as a one-photo gallery");
  assert.equal("latitude" in publicDetails.body.ad, false);
  assert.equal("longitude" in publicDetails.body.ad, false);
  assert.equal("ownerTokenHash" in publicDetails.body.ad, false);
  const storedCoordinates = await prisma.ad.findUnique({ where: { id: adA.id } });
  assert.equal(storedCoordinates.latitude, 35.7);
  assert.equal(storedCoordinates.longitude, 51.4);

  const ownerDetails = await request("/api/ads/" + adA.id + "/manage", {
    headers: { "x-ad-owner-token": tokenA }
  });
  assert.equal(ownerDetails.response.status, 200);
  assert.equal("ownerTokenHash" in ownerDetails.body.ad, false);

  const wrongOwner = await request("/api/ads/" + adA.id + "/resolve", {
    method: "POST",
    headers: { "x-ad-owner-token": tokenB },
    body: "{}"
  });
  assert.equal(wrongOwner.response.status, 404);

  const dogImage = "https://res.cloudinary.com/c9qneaqr/image/upload/v123/radepa/ads/test-dog.jpg";
  const dogAd = await prisma.ad.create({
    data: {
      adType: "LOST", status: "ACTIVE", animalCategory: "DOG",
      animalType: "سگ آزمایشی", description: "آگهی آزمایشی برای فیلتر ترکیبی",
      imageUrl: dogImage, imageUrls: [dogImage], location: "تهران - محدوده آزمایشی",
      posterName: "آزمایش خودکار ردپا", contactMethod: "PHONE",
      phone: "09120000000", expiresAt: new Date(Date.now() + 86400000)
    }
  });
  const yakerimImage = "https://res.cloudinary.com/c9qneaqr/image/upload/v123/radepa/ads/test-yakerim.jpg";
  const yakerimAd = await prisma.ad.create({
    data: {
      adType: "LOST", status: "ACTIVE", animalCategory: "OTHER",
      animalType: "یاکریم", description: "آگهی آزمایشی برای یاکریم",
      imageUrl: yakerimImage, imageUrls: [yakerimImage], location: "تهران - محدوده آزمایشی",
      posterName: "آزمایش خودکار ردپا", contactMethod: "PHONE",
      phone: "09120000000", expiresAt: new Date(Date.now() + 86400000)
    }
  });
  const yakerimBirdFilter = await request("/api/ads?animalCategory=BIRD&search=یاکریم&page=1&limit=50");
  assert.ok(yakerimBirdFilter.body.ads.some(ad => ad.id === yakerimAd.id),
    "known bird species saved under OTHER must still appear in the BIRD filter");
  const yakerimOtherFilter = await request("/api/ads?animalCategory=OTHER&search=یاکریم&page=1&limit=50");
  assert.ok(!yakerimOtherFilter.body.ads.some(ad => ad.id === yakerimAd.id),
    "known bird species must not also appear under OTHER");

  const combinedBirdSearch = await request("/api/ads?animalCategory=BIRD&search=آزمایشی&page=1&limit=50");
  assert.equal(combinedBirdSearch.response.status, 200);
  assert.ok(combinedBirdSearch.body.ads.some(ad => ad.id === adB.id),
    "bird results must remain when a search filter is also applied");
  assert.ok(!combinedBirdSearch.body.ads.some(ad => ad.id === dogAd.id),
    "combined bird and search filters must not leak non-bird ads");
  const combinedBirdCity = await request("/api/ads?animalCategory=BIRD&city=تهران&page=1&limit=50");
  assert.equal(combinedBirdCity.response.status, 200);
  assert.ok(!combinedBirdCity.body.ads.some(ad => ad.id === dogAd.id),
    "combined bird and city filters must exclude non-bird ads");

  const sightedList = await request("/api/ads?adType=SIGHTED&animalCategory=BIRD&page=1&limit=10");
  assert.equal(sightedList.response.status, 200);
  assert.ok(sightedList.body.ads.some(ad => ad.id === adB.id),
    "SIGHTED ads must be included in public filtered listings");

  const wrongOwnerEdit = await request("/api/ads/" + adA.id, {
    method: "PATCH",
    headers: { "x-ad-owner-token": tokenB },
    body: JSON.stringify({
      adType: "LOST", animalCategory: "BIRD", animalType: "قناری",
      imageUrl: "https://res.cloudinary.com/c9qneaqr/image/upload/v123/radepa/ads/test-fixture.jpg",
      location: "محدوده آزمایشی", contactMethod: "PHONE", phone: "09120000000"
    })
  });
  assert.equal(wrongOwnerEdit.response.status, 404);

  const futureDateEdit = await request("/api/ads/" + adA.id, {
    method: "PATCH",
    headers: { "x-ad-owner-token": tokenA },
    body: JSON.stringify({
      adType: "LOST", animalCategory: "BIRD", animalType: "قناری",
      imageUrl: "https://res.cloudinary.com/c9qneaqr/image/upload/v123/radepa/ads/test-fixture.jpg",
      location: "محدوده آزمایشی", contactMethod: "PHONE", phone: "09120000000",
      seenAt: "2999-01-01T00:00:00.000Z"
    })
  });
  assert.equal(futureDateEdit.response.status, 400,
    "future seenAt values must be rejected during edits");

  const editedA = await request("/api/ads/" + adA.id, {
    method: "PATCH",
    headers: { "x-ad-owner-token": tokenA },
    body: JSON.stringify({
      adType: "LOST", animalCategory: "OTHER", animalType: "قناری ویرایش‌شده",
      animalName: "پرنده آزمایشی", description: "ویرایش کنترل‌شده",
      imageUrl: "https://res.cloudinary.com/c9qneaqr/image/upload/v123/radepa/ads/test-fixture.jpg",
      imageUrls: [
        "https://res.cloudinary.com/c9qneaqr/image/upload/v123/radepa/ads/test-fixture.jpg",
        "https://res.cloudinary.com/c9qneaqr/image/upload/v123/radepa/ads/test-fixture-2.jpg"
      ],
      location: "محدوده آزمایشی جدید", contactMethod: "BOTH",
      phone: "09121111111", telegram: "radpa_test_user",
      seenAt: "2026-12-20T00:00:00.000Z"
    })
  });
  assert.equal(editedA.response.status, 200);
  assert.equal(editedA.body.ad.animalType, "قناری ویرایش‌شده");
  assert.equal(editedA.body.ad.animalCategory, "BIRD",
    "editing an ad with a known bird species must normalize OTHER to BIRD");
  assert.equal(editedA.body.ad.imageUrls.length, 2, "editing an ad must update its gallery photos");
  const editedPublicDetails = await request("/api/ads/" + adA.id);
  assert.equal(editedPublicDetails.body.ad.contact.phone, "09121111111");
  assert.equal(editedPublicDetails.body.ad.contact.telegram, "radpa_test_user");

  const resolvedA = await request("/api/ads/" + adA.id + "/resolve", {
    method: "POST",
    headers: { "x-ad-owner-token": tokenA },
    body: "{}"
  });
  assert.equal(resolvedA.response.status, 200);
  assert.equal(resolvedA.body.ad.status, "RESOLVED");

  let storedA = await prisma.ad.findUnique({ where: { id: adA.id } });
  let storedB = await prisma.ad.findUnique({ where: { id: adB.id } });
  assert.equal(storedA.status, "RESOLVED");
  assert.equal(storedB.status, "ACTIVE", "resolving one ad must not change another ad");
  const resolvedPublicA = await request("/api/ads/" + adA.id);
  assert.equal(resolvedPublicA.response.status, 404,
    "resolved ads must not remain publicly accessible");

  const telegramOnly = await request("/api/ads/" + adB.id, {
    method: "PATCH",
    headers: { "x-ad-owner-token": tokenB },
    body: JSON.stringify({
      adType: "SIGHTED", animalCategory: "BIRD", animalType: "طوطی آزمایشی ب",
      imageUrl: "https://res.cloudinary.com/c9qneaqr/image/upload/v123/radepa/ads/test-fixture.jpg",
      location: "محدوده آزمایشی", contactMethod: "TELEGRAM",
      phone: "09120000000", telegram: "radpa_sighted_test"
    })
  });
  assert.equal(telegramOnly.response.status, 200);
  const telegramPublic = await request("/api/ads/" + adB.id);
  assert.equal(telegramPublic.body.ad.contact.phone, null,
    "phone must stay hidden when TELEGRAM is the selected contact method");
  assert.equal(telegramPublic.body.ad.contact.telegram, "radpa_sighted_test");

  const renewedB = await request("/api/ads/" + adB.id + "/renew", {
    method: "POST",
    headers: { "x-ad-owner-token": tokenB },
    body: "{}"
  });
  assert.equal(renewedB.response.status, 200);
  assert.equal(renewedB.body.ad.status, "ACTIVE");

  await prisma.adminCredential.create({
    data: {
      username: "ci-radpa-admin",
      passwordHash: passwordHash("Test-Only-Password-For-CI"),
      isPrimary: true
    }
  });

  const login = await request("/api/admin/login", {
    method: "POST",
    headers: { origin: adminOrigin },
    body: JSON.stringify({
      username: "ci-radpa-admin",
      password: "Test-Only-Password-For-CI"
    })
  });
  assert.equal(login.response.status, 200);
  const setCookie = login.response.headers.get("set-cookie");
  assert.ok(setCookie, "admin login must issue a session cookie");
  const cookie = setCookie.split(";")[0];

  const unauthenticated = await request("/api/admin/ads");
  assert.equal(unauthenticated.response.status, 401);
  assert.equal(unauthenticated.response.headers.get("cache-control"), "no-store",
    "admin API responses must not be cached");

  const missingOriginAdminRequest = await request("/api/admin/ads/" + adB.id + "/block", {
    method: "POST",
    headers: { cookie },
    body: JSON.stringify({ reason: "درخواست آزمایشی بدون مبدأ معتبر" })
  });
  assert.equal(missingOriginAdminRequest.response.status, 403,
    "state-changing admin requests without an Origin header must be rejected");

  const block = await request("/api/admin/ads/" + adB.id + "/block", {
    method: "POST",
    headers: { origin: adminOrigin, cookie },
    body: JSON.stringify({ reason: "آگهی آزمایشی برای بررسی مدیریت" })
  });
  assert.equal(block.response.status, 200);
  storedB = await prisma.ad.findUnique({ where: { id: adB.id } });
  assert.equal(storedB.status, "BLOCKED");
  const blockedPublicB = await request("/api/ads/" + adB.id);
  assert.equal(blockedPublicB.response.status, 404,
    "blocked ads must not be publicly accessible");

  const blockedOwnerRenew = await request("/api/ads/" + adB.id + "/renew", {
    method: "POST",
    headers: { "x-ad-owner-token": tokenB },
    body: "{}"
  });
  assert.equal(blockedOwnerRenew.response.status, 403);

  const restore = await request("/api/admin/ads/" + adB.id + "/restore", {
    method: "POST",
    headers: { origin: adminOrigin, cookie },
    body: JSON.stringify({ reason: "رفع مسدودی آگهی آزمایشی" })
  });
  assert.equal(restore.response.status, 200);
  storedB = await prisma.ad.findUnique({ where: { id: adB.id } });
  assert.equal(storedB.status, "ACTIVE");
  const restoredPublicB = await request("/api/ads/" + adB.id);
  assert.equal(restoredPublicB.response.status, 200,
    "restored, unexpired ads must become publicly accessible again");

  const actions = await request("/api/admin/actions", { headers: { cookie } });
  assert.equal(actions.response.status, 200);
  assert.deepEqual(
    actions.body.actions.filter(action => action.adId === adB.id).map(action => action.action).sort(),
    ["BLOCK", "RESTORE"]
  );

  // A blocked ad that expires while under moderation must return as EXPIRED,
  // not become publicly active again when restored.
  const tokenC = ownerToken();
  const createdC = await request("/api/ads", {
    method: "POST",
    body: JSON.stringify(adPayload("FOUND", "کبوتر آزمایشی پ", tokenC))
  });
  assert.equal(createdC.response.status, 201);
  const adC = createdC.body.ad;
  const foundList = await request("/api/ads?adType=FOUND&animalCategory=BIRD&page=1&limit=10");
  assert.equal(foundList.response.status, 200);
  assert.ok(foundList.body.ads.some(ad => ad.id === adC.id),
    "FOUND ads must be included in public filtered listings");

  const blockC = await request("/api/admin/ads/" + adC.id + "/block", {
    method: "POST",
    headers: { origin: adminOrigin, cookie },
    body: JSON.stringify({ reason: "آگهی سوم برای آزمون انقضا در مسدودی" })
  });
  assert.equal(blockC.response.status, 200);

  const blockedOwnerResolve = await request("/api/ads/" + adC.id + "/resolve", {
    method: "POST",
    headers: { "x-ad-owner-token": tokenC },
    body: "{}"
  });
  assert.equal(blockedOwnerResolve.response.status, 403);

  const blockedOwnerEdit = await request("/api/ads/" + adC.id, {
    method: "PATCH",
    headers: { "x-ad-owner-token": tokenC },
    body: JSON.stringify({
      adType: "LOST", animalCategory: "BIRD", animalType: "کبوتر آزمایشی",
      imageUrl: "https://res.cloudinary.com/c9qneaqr/image/upload/v123/radepa/ads/test-fixture.jpg",
      location: "محدوده آزمایشی", contactMethod: "PHONE", phone: "09120000000"
    })
  });
  assert.equal(blockedOwnerEdit.response.status, 403);

  await prisma.ad.update({
    where: { id: adC.id },
    data: { expiresAt: new Date(Date.now() - 60_000) }
  });
  const restoreC = await request("/api/admin/ads/" + adC.id + "/restore", {
    method: "POST",
    headers: { origin: adminOrigin, cookie },
    body: JSON.stringify({ reason: "آزمون بازگردانی آگهی منقضی‌شده" })
  });
  assert.equal(restoreC.response.status, 200);
  let storedC = await prisma.ad.findUnique({ where: { id: adC.id } });
  assert.equal(storedC.status, "EXPIRED");
  const expiredPublicC = await request("/api/ads/" + adC.id);
  assert.equal(expiredPublicC.response.status, 404,
    "expired ads must stay hidden after moderation restore");

  const renewedC = await request("/api/ads/" + adC.id + "/renew", {
    method: "POST",
    headers: { "x-ad-owner-token": tokenC },
    body: "{}"
  });
  assert.equal(renewedC.response.status, 200);
  assert.equal(renewedC.body.ad.status, "ACTIVE");
  const renewedPublicC = await request("/api/ads/" + adC.id);
  assert.equal(renewedPublicC.response.status, 200,
    "renewed ads must become publicly accessible again");

  const closeFound = await request("/api/ads/" + adC.id + "/resolve", {
    method: "POST",
    headers: { "x-ad-owner-token": tokenC },
    body: "{}"
  });
  assert.equal(closeFound.response.status, 200);
  assert.equal(closeFound.body.ad.status, "RESOLVED");
  const closedFoundPublic = await request("/api/ads/" + adC.id);
  assert.equal(closedFoundPublic.response.status, 404,
    "closed FOUND ads must leave public results");

  // SIGHTED reports have their own close action and must also leave public results.
  const tokenD = ownerToken();
  const createdD = await request("/api/ads", {
    method: "POST",
    body: JSON.stringify(adPayload("SIGHTED", "گربه مشاهده‌شده آزمایشی", tokenD))
  });
  assert.equal(createdD.response.status, 201);
  const adD = createdD.body.ad;
  const closeSighted = await request("/api/ads/" + adD.id + "/resolve", {
    method: "POST",
    headers: { "x-ad-owner-token": tokenD },
    body: "{}"
  });
  assert.equal(closeSighted.response.status, 200);
  assert.equal(closeSighted.body.ad.status, "RESOLVED");
  const closedSightedPublic = await request("/api/ads/" + adD.id);
  assert.equal(closedSightedPublic.response.status, 404,
    "closed SIGHTED reports must leave public results");

  // Null the test image first so deletion never calls the live Cloudinary API.
  await prisma.ad.update({ where: { id: adC.id }, data: { imageUrl: null } });
  const ownerDeleteC = await request("/api/ads/" + adC.id, {
    method: "DELETE",
    headers: { "x-ad-owner-token": tokenC }
  });
  assert.equal(ownerDeleteC.response.status, 200);
  assert.equal(await prisma.ad.findUnique({ where: { id: adC.id } }), null);

  // Null the test image first so deletion never calls the live Cloudinary API.
  await prisma.ad.update({ where: { id: adB.id }, data: { imageUrl: null } });
  const remove = await request("/api/admin/ads/" + adB.id, {
    method: "DELETE",
    headers: { origin: adminOrigin, cookie },
    body: JSON.stringify({ reason: "حذف آگهی آزمایشی پایان تست" })
  });
  assert.equal(remove.response.status, 200);
  assert.equal(await prisma.ad.findUnique({ where: { id: adB.id } }), null);

  storedA = await prisma.ad.findUnique({ where: { id: adA.id } });
  assert.ok(storedA, "moderating or deleting ad B must not alter ad A");
  assert.equal(storedA.status, "RESOLVED");
});
