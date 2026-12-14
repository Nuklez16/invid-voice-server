// Synthetic credentials only. No production data enters the test.
import { hashPassword, PANEL_PASSWORD_COST, checkPassword } from "../../../src/auth.ts";
const password = "Voix 🎧 ł";
const server = hashPassword(password);
const panel = hashPassword(password, PANEL_PASSWORD_COST);
const legacy = ["scrypt", ...server.split("$").slice(-2)].join("$");
const cases = [server, legacy, panel].flatMap(stored =>
  [password, password + " "].map(input => [input, stored, checkPassword(input, stored)]));
process.stdout.write(JSON.stringify(cases));
