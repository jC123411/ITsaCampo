const bcrypt = require("bcryptjs");
const { db } = require("./db");

function readInput(prompt) {
  const readline = require("readline");

  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
  });

  return new Promise((resolve) => {
    rl.question(prompt, (answer) => {
      rl.close();
      resolve(answer);
    });
  });
}
function readHidden(prompt) {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== "function") {
      reject(new Error("Run this command in an interactive terminal so the password can be entered privately."));
      return;
    }

    process.stdout.write(prompt);
    process.stdin.setRawMode(true);
    process.stdin.resume();
    let value = "";

    function onData(buffer) {
      for (const byte of buffer) {
        if (byte === 3) {
          process.stdin.setRawMode(false);
          process.stdin.pause();
          process.stdin.removeListener("data", onData);
          reject(new Error("Cancelled."));
          return;
        }
        if (byte === 13 || byte === 10) {
          process.stdin.setRawMode(false);
          process.stdin.pause();
          process.stdin.removeListener("data", onData);
          process.stdout.write("\n");
          resolve(value);
          return;
        }
        if (byte === 8 || byte === 127) {
          value = value.slice(0, -1);
          continue;
        }
        if (byte >= 32 && byte <= 126) value += String.fromCharCode(byte);
      }
    }

    process.stdin.on("data", onData);
  });
}


async function main() {
  const email = (await readInput("Admin email: ")).trim().toLowerCase();

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new Error("Enter a valid email address.");
  }

  const existingUser = db.prepare("SELECT id, role FROM users WHERE email = ?").get(email);
  if (existingUser) {
    throw new Error(existingUser.role === "admin"
      ? "An admin account already exists for this email."
      : "This email belongs to a family account. Enter a separate admin email.");
  }

  const password = await readHidden("Admin password (12+ characters): ");

  if (password.length < 12 || password.length > 200) {
    throw new Error("Use a password with at least 12 characters.");
  }

  const confirmation = await readHidden("Confirm password: ");
  if (password !== confirmation) {
    throw new Error("Passwords do not match.");
  }

  const passwordHash = await bcrypt.hash(password, 12);

  db.prepare(
    "INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'admin')"
  ).run(email, passwordHash);

  console.log("Admin account created. Start the website with: npm start");
}

main()
  .catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  })
  .finally(() => db.close());
