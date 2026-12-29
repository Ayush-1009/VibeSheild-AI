// Fixed: Client only calls a server-side endpoint; no elevated key in browser bundle.
export async function listMyProfile() {
  const res = await fetch("/api/profile/me", { credentials: "same-origin" });
  if (!res.ok) throw new Error("Failed to load profile");
  return res.json();
}
