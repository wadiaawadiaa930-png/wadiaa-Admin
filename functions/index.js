const { onCall, HttpsError } = require("firebase-functions/v2/https");
const { initializeApp } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { getFirestore } = require("firebase-admin/firestore");

initializeApp();

exports.deleteUserPermanently = onCall(async (request) => {
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "يجب تسجيل الدخول أولاً.");
  }

  const callerUid = request.auth.uid;
  const db = getFirestore();

  // تحقق من أن المنادي أدمن
  const callerDoc = await db.collection("users").doc(callerUid).get();
  const isAdmin =
    request.auth.token.admin === true ||
    (callerDoc.exists && callerDoc.data().role === "admin");

  if (!isAdmin) {
    throw new HttpsError("permission-denied", "ليس لديك صلاحية تنفيذ الحذف.");
  }

  const targetUid = request.data?.uid;
  if (!targetUid || typeof targetUid !== "string") {
    throw new HttpsError("invalid-argument", "معرّف المستخدم (uid) مطلوب.");
  }

  if (targetUid === callerUid) {
    throw new HttpsError("failed-precondition", "لا يمكنك حذف حسابك الخاص.");
  }

  await getAuth().deleteUser(targetUid);
  await db.collection("users").doc(targetUid).delete().catch(() => {});

  return { ok: true, deletedUid: targetUid };
});
