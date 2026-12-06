// Shared web-admin UID allowlist. The two admins are equal in permission.
// Keep OFFICIAL_ADMIN_UID for White. Set OFFICIAL_ADMIN_UID_2 for Black.
// Neither UID nor this function is a substitute for Firebase JWT verification.
export function isWebAdminUid(uid, env) {
  if (typeof uid !== "string" || !uid) return false;
  return (typeof env.OFFICIAL_ADMIN_UID === "string" && env.OFFICIAL_ADMIN_UID !== "" && uid === env.OFFICIAL_ADMIN_UID)
      || (typeof env.OFFICIAL_ADMIN_UID_2 === "string" && env.OFFICIAL_ADMIN_UID_2 !== "" && uid === env.OFFICIAL_ADMIN_UID_2);
}
