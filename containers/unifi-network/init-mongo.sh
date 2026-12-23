#!/bin/sh
set -eu

if command -v mongosh >/dev/null 2>&1; then
  mongo_bin='mongosh'
elif command -v mongo >/dev/null 2>&1; then
  mongo_bin='mongo'
else
  printf '%s\n' "ERROR: Neither mongosh nor mongo found in container." >&2
  exit 1
fi

"${mongo_bin}" --quiet <<'EOF'
const authSource = process.env.MONGO_AUTHSOURCE || "admin";
const rootUser = process.env.MONGO_INITDB_ROOT_USERNAME;
const rootPass = process.env.MONGO_INITDB_ROOT_PASSWORD;
const appUser = process.env.MONGO_USER;
const appPass = process.env.MONGO_PASS;
const dbName = process.env.MONGO_DBNAME || "unifi";

if (!rootUser || !rootPass || !appUser || !appPass) {
  throw new Error("Missing required MongoDB initialization environment variables.");
}
if (/^CHANGE_ME/i.test(rootPass) || /^CHANGE_ME/i.test(appPass)) {
  throw new Error("Refusing placeholder CHANGE_ME MongoDB password. Set unique passwords in .env.");
}

const adminDb = db.getSiblingDB(authSource);
adminDb.auth(rootUser, rootPass);
adminDb.createUser({
  user: appUser,
  pwd: appPass,
  roles: [
    // Review clusterMonitor necessity in your target UniFi Network version (Unverified / Confirm in Tenant).
    "clusterMonitor",
    { db: dbName, role: "dbOwner" },
    { db: dbName + "_stat", role: "dbOwner" },
    { db: dbName + "_audit", role: "dbOwner" },
    { db: dbName + "_restore", role: "dbOwner" },
  ],
});
EOF
