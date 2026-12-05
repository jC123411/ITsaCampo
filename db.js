const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const Database = require("better-sqlite3");

const fallbackDataDirectory = process.env.XDG_DATA_HOME
  ? path.join(process.env.XDG_DATA_HOME, "pupc-family-guide")
  : path.join(os.homedir(), ".local", "share", "pupc-family-guide");
const dataDirectory = process.env.PUPC_DATA_DIR
  || (process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, "PUPC Family Guide") : fallbackDataDirectory);
fs.mkdirSync(dataDirectory, { recursive: true });

const db = new Database(path.join(dataDirectory, "pupc.sqlite"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'family')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS records (
    id INTEGER PRIMARY KEY,
    person_name TEXT NOT NULL,
    arresting_party TEXT NOT NULL,
    custody_location TEXT NOT NULL,
    reference_number TEXT NOT NULL DEFAULT '',
    verification_source TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

`);
db.transaction(() => {
  db.prepare("DELETE FROM users WHERE role = 'family'").run();
  db.exec("DROP TABLE IF EXISTS record_assignments; DROP TABLE IF EXISTS invitations;");
})();

const recordColumns = db.prepare("PRAGMA table_info(records)").all();
if (!recordColumns.some((column) => column.name === "capture_date")) {
  db.exec("ALTER TABLE records ADD COLUMN capture_date TEXT NOT NULL DEFAULT ''");
}
if (!recordColumns.some((column) => column.name === "family_email")) {
  db.exec("ALTER TABLE records ADD COLUMN family_email TEXT NOT NULL DEFAULT ''");
}
if (!recordColumns.some((column) => column.name === "subpoena_info")) {
  db.exec("ALTER TABLE records ADD COLUMN subpoena_info TEXT NOT NULL DEFAULT ''");
}

module.exports = { db, dataDirectory };
