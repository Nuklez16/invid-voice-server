import { hashPassword } from "../../../src/auth.ts";
import { makeIssuer } from "../../../test/helpers.ts";
import { readFileSync, rmSync } from "node:fs";
import { dirname } from "node:path";

const issuer = makeIssuer();
try {
  const sign = (change) => issuer.pass("srv_test", { id:7, name:"Ana", avatar:"http://example.invalid" },
    {iat:1000,exp:1060,...change});
  const valid = sign({});
  const [head,body,sig] = valid.split(".");
  const forged = sign({sub:"8"}).split(".")[1];
  const none = Buffer.from(JSON.stringify({alg:"none",kid:"x"})).toString("base64url");
  console.log(JSON.stringify({
    password: hashPassword("sample"), logins: Array.from({length: 5}, () => sign({})),
    keys: readFileSync(issuer.keysFile,"utf8"), valid, another:sign({}), last:sign({sub:String(2**52-1)}), later:sign({iat:1091,exp:1151}),
    invalid:[sign({aud:"other"}),sign({iss:"other"}),sign({sub:"0"}),sign({sub:String(2**52)}),sign({sub:String(2**53-1)}),sign({name:"😀".repeat(33)}),
      sign({iat:1031}),sign({jti:""}),sign({exp:1,iat:0}), [head,forged,sig].join("."), [none,body,""].join(".")]
  }));
} finally {
  rmSync(dirname(issuer.keysFile),{recursive:true,force:true});
}
