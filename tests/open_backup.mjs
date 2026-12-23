// Opens a password-protected Bitwarden export with nothing but Node's own crypto,
// following the steps of Bitwarden's importer. Prints what is inside.
import { createDecipheriv, createHmac, pbkdf2Sync, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
const [file, password] = process.argv.slice(2);
const doc = JSON.parse(readFileSync(file, "utf8"));
if (!doc.encrypted || !doc.passwordProtected || doc.kdfType !== 0 || doc.kdfIterations < 5000) throw new Error("not that kind of export");
const root = pbkdf2Sync(password, doc.salt, doc.kdfIterations, 32, "sha256");
const expand = (info) => createHmac("sha256", root).update(info).update(Buffer.from([1])).digest();
const [enc, mac] = [expand("enc"), expand("mac")];
const open = (s) => {
  const [iv, ct, tag] = s.replace(/^2\./, "").split("|").map((p) => Buffer.from(p, "base64"));
  if (!timingSafeEqual(createHmac("sha256", mac).update(iv).update(ct).digest(), tag)) throw new Error("wrong password");
  const d = createDecipheriv("aes-256-cbc", enc, iv);
  return Buffer.concat([d.update(ct), d.final()]).toString("utf8");
};
open(doc.encKeyValidation_DO_NOT_EDIT);
process.stdout.write(open(doc.data));
