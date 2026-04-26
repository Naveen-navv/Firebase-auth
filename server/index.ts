import crypto from "node:crypto";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import cors from "cors";
import dotenv from "dotenv";
import express from "express";
import { getFirebaseAdmin } from "./firebaseAdmin";
import { prisma } from "./prisma";

dotenv.config();

const app = express();
const port = Number(process.env.PORT || 5050);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const distDir = path.resolve(__dirname, "../dist");

app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: "1mb" }));

function hashToken(token: string) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function toDateFromSeconds(seconds?: number) {
  return typeof seconds === "number" ? new Date(seconds * 1000) : null;
}

async function findUserByBearerToken(authHeader?: string) {
  const token = authHeader?.startsWith("Bearer ") ? authHeader.slice("Bearer ".length) : null;

  if (!token) {
    throw new Error("Bearer token is required");
  }

  const decoded = await getFirebaseAdmin().auth().verifyIdToken(token);
  const user = await prisma.firebaseOtpUser.findUnique({
    where: { firebaseUid: decoded.uid }
  });

  if (!user) {
    throw new Error("User not found");
  }

  return { token, decoded, user };
}

function toClientUser(user: {
  id: string;
  firebaseUid: string;
  phoneNumber: string | null;
  fullName: string | null;
  email: string | null;
  city: string | null;
  purpose: string | null;
  tokenExpiresAt: Date | null;
}) {
  return {
    id: user.id,
    firebaseUid: user.firebaseUid,
    phoneNumber: user.phoneNumber,
    fullName: user.fullName,
    email: user.email,
    city: user.city,
    purpose: user.purpose,
    tokenExpiresAt: user.tokenExpiresAt?.toISOString() ?? null,
    profileComplete: Boolean(user.fullName && user.purpose)
  };
}

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, service: "firebase-otp-auth" });
});

app.post("/api/auth/firebase-phone", async (req, res) => {
  try {
    const idToken = req.body?.idToken;
    if (!idToken || typeof idToken !== "string") {
      return res.status(400).json({ success: false, message: "idToken is required" });
    }

    const decoded = await getFirebaseAdmin().auth().verifyIdToken(idToken);
    const provider = decoded.firebase?.sign_in_provider;

    if (provider !== "phone") {
      return res.status(403).json({
        success: false,
        message: "Only Firebase phone sign-in tokens are accepted"
      });
    }

    const tokenIssuedAt = toDateFromSeconds(decoded.iat);
    const tokenExpiresAt = toDateFromSeconds(decoded.exp);

    const user = await prisma.firebaseOtpUser.upsert({
      where: { firebaseUid: decoded.uid },
      create: {
        firebaseUid: decoded.uid,
        phoneNumber: decoded.phone_number,
        provider,
        lastTokenHash: hashToken(idToken),
        tokenIssuedAt,
        tokenExpiresAt,
        lastLoginAt: new Date()
      },
      update: {
        phoneNumber: decoded.phone_number,
        provider,
        lastTokenHash: hashToken(idToken),
        tokenIssuedAt,
        tokenExpiresAt,
        lastLoginAt: new Date()
      }
    });

    return res.json({
      success: true,
      user: toClientUser(user)
    });
  } catch (error) {
    console.error("[firebase-phone]", error);
    return res.status(401).json({
      success: false,
      message: "Firebase token verification failed"
    });
  }
});

app.get("/api/me", async (req, res) => {
  try {
    const { user } = await findUserByBearerToken(req.headers.authorization);
    return res.json({
      success: true,
      user: toClientUser(user)
    });
  } catch (error) {
    console.error("[me]", error);
    return res.status(401).json({ success: false, message: "Invalid Firebase token" });
  }
});

app.put("/api/profile", async (req, res) => {
  try {
    const { user } = await findUserByBearerToken(req.headers.authorization);
    const fullName =
      typeof req.body?.fullName === "string" ? req.body.fullName.trim() : "";
    const email =
      typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";
    const city = typeof req.body?.city === "string" ? req.body.city.trim() : "";
    const purpose = typeof req.body?.purpose === "string" ? req.body.purpose.trim() : "";

    if (!fullName) {
      return res.status(400).json({ success: false, message: "fullName is required" });
    }

    if (!purpose) {
      return res.status(400).json({ success: false, message: "purpose is required" });
    }

    if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ success: false, message: "email is invalid" });
    }

    const updatedUser = await prisma.firebaseOtpUser.update({
      where: { id: user.id },
      data: {
        fullName,
        email: email || null,
        city: city || null,
        purpose
      }
    });

    return res.json({
      success: true,
      user: toClientUser(updatedUser)
    });
  } catch (error) {
    console.error("[profile]", error);
    return res.status(401).json({ success: false, message: "Unable to save profile" });
  }
});

app.post("/api/logout", (_req, res) => {
  res.json({ success: true });
});

if (existsSync(distDir)) {
  app.use(express.static(distDir));
  app.get(/^(?!\/api\/).*/, (_req, res) => {
    return res.sendFile(path.join(distDir, "index.html"));
  });
}

app.listen(port, () => {
  console.log(`Firebase OTP API running on http://localhost:${port}`);
});
