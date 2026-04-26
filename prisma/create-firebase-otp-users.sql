CREATE TABLE IF NOT EXISTS "firebase_otp_users" (
  "id" TEXT PRIMARY KEY DEFAULT (gen_random_uuid()::TEXT),
  "firebase_uid" TEXT NOT NULL UNIQUE,
  "phone_number" TEXT,
  "provider" TEXT,
  "last_token_hash" TEXT,
  "token_issued_at" TIMESTAMP(3),
  "token_expires_at" TIMESTAMP(3),
  "last_login_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS "firebase_otp_users_phone_number_idx"
  ON "firebase_otp_users" ("phone_number");
