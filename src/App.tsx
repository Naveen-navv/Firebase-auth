import { FormEvent, useEffect, useState } from "react";
import {
  ConfirmationResult,
  RecaptchaVerifier,
  signInWithPhoneNumber
} from "firebase/auth";
import { auth } from "./firebase";

type StoredUser = {
  id: string;
  firebaseUid: string;
  phoneNumber: string | null;
  fullName: string | null;
  email: string | null;
  city: string | null;
  purpose: string | null;
  tokenExpiresAt: string | null;
  profileComplete: boolean;
};

type SessionState = {
  user: StoredUser;
  idToken: string;
};

type ProfileFormState = {
  fullName: string;
  email: string;
  city: string;
  purpose: string;
};

const SESSION_KEY = "firebase_otp_auth_session";
const phonePattern = /^\+[1-9]\d{7,14}$/;

function getErrorMessage(error: unknown) {
  if (error instanceof Error) return error.message;
  return "Something went wrong";
}

function getFirebaseErrorCode(error: unknown) {
  if (typeof error === "object" && error && "code" in error) {
    const code = (error as { code?: unknown }).code;
    return typeof code === "string" ? code : null;
  }

  return null;
}

function profileFromUser(user: StoredUser): ProfileFormState {
  return {
    fullName: user.fullName || "",
    email: user.email || "",
    city: user.city || "",
    purpose: user.purpose || ""
  };
}

function App() {
  const [phoneNumber, setPhoneNumber] = useState("");
  const [otp, setOtp] = useState("");
  const [confirmation, setConfirmation] = useState<ConfirmationResult | null>(null);
  const [session, setSession] = useState<SessionState | null>(null);
  const [profile, setProfile] = useState<ProfileFormState>({
    fullName: "",
    email: "",
    city: "",
    purpose: ""
  });
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [isSending, setIsSending] = useState(false);
  const [isVerifying, setIsVerifying] = useState(false);
  const [isSavingProfile, setIsSavingProfile] = useState(false);
  const showProfileForm = Boolean(session && !session.user.profileComplete);

  useEffect(() => {
    const saved = localStorage.getItem(SESSION_KEY);
    if (!saved) return;

    try {
      const parsed = JSON.parse(saved) as SessionState;
      setSession(parsed);
      setProfile(profileFromUser(parsed.user));
    } catch {
      localStorage.removeItem(SESSION_KEY);
    }
  }, []);

  const persistSession = (nextSession: SessionState | null) => {
    setSession(nextSession);

    if (!nextSession) {
      localStorage.removeItem(SESSION_KEY);
      return;
    }

    localStorage.setItem(SESSION_KEY, JSON.stringify(nextSession));
  };

  const ensureRecaptcha = async () => {
    if (window.recaptchaVerifier) return window.recaptchaVerifier;

    window.recaptchaVerifier = new RecaptchaVerifier(auth, "recaptcha-container", {
      size:
        import.meta.env.VITE_FIREBASE_DISABLE_APP_VERIFICATION === "true"
          ? "invisible"
          : "invisible",
      "expired-callback": () => {
        setStatus("reCAPTCHA expired. Please try sending the OTP again.");
      }
    });

    await window.recaptchaVerifier.render();
    return window.recaptchaVerifier;
  };

  const resetRecaptcha = () => {
    window.recaptchaVerifier?.clear();
    window.recaptchaVerifier = undefined;
    const container = document.getElementById("recaptcha-container");
    if (container) {
      container.innerHTML = "";
    }
  };

  const sendOtp = async (event: FormEvent) => {
    event.preventDefault();
    setError("");
    setStatus("");

    if (!phonePattern.test(phoneNumber.trim())) {
      setError("Enter a phone number in international format, for example +919876543210.");
      return;
    }

    setIsSending(true);
    try {
      const verifier = await ensureRecaptcha();
      const result = await signInWithPhoneNumber(auth, phoneNumber.trim(), verifier);
      setConfirmation(result);
      setStatus("OTP sent. Enter the 6 digit code to continue.");
    } catch (err) {
      const errorCode = getFirebaseErrorCode(err);
      resetRecaptcha();
      if (errorCode === "auth/invalid-app-credential") {
        setError(
          "Firebase rejected the reCAPTCHA credential. Check that localhost is authorized in the current Firebase project, then reload and try again."
        );
      } else {
        setError(getErrorMessage(err));
      }
    } finally {
      setIsSending(false);
    }
  };

  const verifyOtp = async (event: FormEvent) => {
    event.preventDefault();
    setError("");
    setStatus("");

    if (!confirmation) {
      setError("Send an OTP first.");
      return;
    }

    if (!/^\d{6}$/.test(otp.trim())) {
      setError("Enter the 6 digit OTP.");
      return;
    }

    setIsVerifying(true);
    try {
      const credential = await confirmation.confirm(otp.trim());
      const idToken = await credential.user.getIdToken();

      const response = await fetch("/api/auth/firebase-phone", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ idToken })
      });

      const payload = await response.json();
      if (!response.ok) {
        throw new Error(payload.message || "Backend verification failed");
      }

      const nextSession = {
        user: payload.user as StoredUser,
        idToken
      };

      persistSession(nextSession);
      setProfile(profileFromUser(nextSession.user));
      setStatus(
        nextSession.user.profileComplete
          ? "Phone number verified and profile loaded."
          : "Phone number verified. Complete your profile to finish."
      );
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setIsVerifying(false);
    }
  };

  const saveProfile = async (event: FormEvent) => {
    event.preventDefault();
    setError("");
    setStatus("");

    if (!session) {
      setError("Session not found. Please log in again.");
      return;
    }

    if (!profile.fullName.trim()) {
      setError("Name is required.");
      return;
    }

    if (!profile.purpose.trim()) {
      setError("Purpose is required.");
      return;
    }

    setIsSavingProfile(true);
    try {
      const response = await fetch("/api/profile", {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${session.idToken}`
        },
        body: JSON.stringify(profile)
      });

      const payload = await response.json();
      if (!response.ok) {
        throw new Error(payload.message || "Profile save failed");
      }

      const nextSession = {
        ...session,
        user: payload.user as StoredUser
      };

      persistSession(nextSession);
      setProfile(profileFromUser(nextSession.user));
      setStatus("Profile saved.");
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setIsSavingProfile(false);
    }
  };

  const logout = async () => {
    try {
      await fetch("/api/logout", { method: "POST" });
    } catch {
      // Local logout should still succeed if the endpoint is unreachable.
    }

    await auth.signOut();
    persistSession(null);
    setConfirmation(null);
    setOtp("");
    setStatus("");
    setError("");
    setProfile({ fullName: "", email: "", city: "", purpose: "" });
    resetRecaptcha();
  };

  if (session && !showProfileForm) {
    return (
      <main className="page-shell">
        <section className="auth-panel">
          <div className="brand-mark">OTP</div>
          <h1>Welcome back</h1>
          <p className="lede">Firebase verified the phone number, and Kedil stored the user profile.</p>

          <dl className="identity-list">
            <div>
              <dt>Name</dt>
              <dd>{session.user.fullName || "Not provided"}</dd>
            </div>
            <div>
              <dt>Phone</dt>
              <dd>{session.user.phoneNumber || "Not provided"}</dd>
            </div>
            <div>
              <dt>Email</dt>
              <dd>{session.user.email || "Not provided"}</dd>
            </div>
            <div>
              <dt>City</dt>
              <dd>{session.user.city || "Not provided"}</dd>
            </div>
            <div>
              <dt>Purpose</dt>
              <dd>{session.user.purpose || "Not provided"}</dd>
            </div>
            <div>
              <dt>Firebase UID</dt>
              <dd>{session.user.firebaseUid}</dd>
            </div>
            <div>
              <dt>Token expires</dt>
              <dd>
                {session.user.tokenExpiresAt
                  ? new Date(session.user.tokenExpiresAt).toLocaleString()
                  : "Unknown"}
              </dd>
            </div>
          </dl>

          <button className="secondary-button" onClick={logout}>
            Sign out
          </button>
        </section>
      </main>
    );
  }

  return (
    <main className="page-shell">
      <section className="auth-panel">
        <div className="brand-mark">OTP</div>
        <h1>{showProfileForm ? "Complete your profile" : "Phone verification"}</h1>
        <p className="lede">
          {showProfileForm
            ? "Add a few details so we can store more than just the verified phone number."
            : "Sign in with a real Firebase OTP and store the verified identity in Postgres."}
        </p>

        {!showProfileForm && (
          <>
            <div id="recaptcha-container" />

            <form onSubmit={sendOtp} className="form-stack">
              <label htmlFor="phone">Phone number</label>
              <input
                id="phone"
                type="tel"
                inputMode="tel"
                value={phoneNumber}
                onChange={(event) => setPhoneNumber(event.target.value)}
                placeholder="+919876543210"
                autoComplete="tel"
              />
              <button type="submit" disabled={isSending || !phonePattern.test(phoneNumber.trim())}>
                {isSending ? "Sending..." : "Send OTP"}
              </button>
            </form>

            {confirmation && (
              <form onSubmit={verifyOtp} className="form-stack">
                <label htmlFor="otp">OTP</label>
                <input
                  id="otp"
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  value={otp}
                  onChange={(event) => setOtp(event.target.value.replace(/\D/g, ""))}
                  placeholder="123456"
                  autoComplete="one-time-code"
                />
                <button type="submit" disabled={isVerifying}>
                  {isVerifying ? "Verifying..." : "Verify and continue"}
                </button>
              </form>
            )}
          </>
        )}

        {showProfileForm && (
          <form onSubmit={saveProfile} className="form-stack">
            <label htmlFor="fullName">Full name</label>
            <input
              id="fullName"
              type="text"
              value={profile.fullName}
              onChange={(event) =>
                setProfile((current) => ({ ...current, fullName: event.target.value }))
              }
              placeholder="Your name"
              autoComplete="name"
            />

            <label htmlFor="email">Email</label>
            <input
              id="email"
              type="email"
              value={profile.email}
              onChange={(event) =>
                setProfile((current) => ({ ...current, email: event.target.value }))
              }
              placeholder="you@example.com"
              autoComplete="email"
            />

            <label htmlFor="city">City</label>
            <input
              id="city"
              type="text"
              value={profile.city}
              onChange={(event) =>
                setProfile((current) => ({ ...current, city: event.target.value }))
              }
              placeholder="Bengaluru"
              autoComplete="address-level2"
            />

            <label htmlFor="purpose">What are you signing up for?</label>
            <input
              id="purpose"
              type="text"
              value={profile.purpose}
              onChange={(event) =>
                setProfile((current) => ({ ...current, purpose: event.target.value }))
              }
              placeholder="Early access, support, onboarding..."
            />

            <button type="submit" disabled={isSavingProfile}>
              {isSavingProfile ? "Saving..." : "Save profile"}
            </button>
          </form>
        )}

        {status && <p className="status success">{status}</p>}
        {error && <p className="status error">{error}</p>}
        {!showProfileForm && (
          <>
            <p className="helper-text">
              Firebase may open an invisible reCAPTCHA challenge when you send the OTP.
            </p>
          </>
        )}
      </section>
    </main>
  );
}

declare global {
  interface Window {
    recaptchaVerifier?: RecaptchaVerifier;
  }
}

export default App;
