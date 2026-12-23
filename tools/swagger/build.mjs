// Run npm ci --ignore-scripts and then node build.mjs from tools/swagger.
import { build } from "esbuild";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, copyFileSync, mkdirSync } from "node:fs";
import { resolve } from "node:path";

const target = resolve(process.argv[2] ?? "../../internal/httpserver/static/swagger");
const lock = JSON.parse(readFileSync("package-lock.json"));
const sanitizer = lock.packages["node_modules/dompurify"].version;
const result = await build({
  stdin: {
    contents: 'import SwaggerUI from "swagger-ui"; window.SwaggerUIBundle = SwaggerUI',
    resolveDir: process.cwd(), sourcefile: "entry.js",
  },
  outfile: "swagger-ui-bundle.js", bundle: true, write: false,
  minify: true, metafile: true, platform: "browser", legalComments: "external",
  define: { "process.env.NODE_ENV": '"production"' }
});
const code = result.outputFiles.find(file => file.path.endsWith(".js")).text;
const inputs = Object.keys(result.metafile.inputs);
if (!inputs.some(s => s.includes("node_modules/dompurify/dist/")) ||
    !code.includes('version="'+sanitizer+'"') || code.includes('version="3.1.4"')) {
  throw Error("unexpected DOMPurify resolution");
}
mkdirSync(target, {recursive:true});
const files = [];
for (const file of result.outputFiles) {
  const name = file.path.split("/").pop();
  writeFileSync(resolve(target, name), file.contents);
  files.push(name);
}
for (const [from, to] of Object.entries({
  "dist/swagger-ui.css": "swagger-ui.css", "LICENSE": "LICENSE-swagger-ui.txt", "NOTICE": "NOTICE-swagger-ui.txt",
})) {
  copyFileSync("node_modules/swagger-ui/"+from, resolve(target, to));
  files.push(to);
}
const hashes = files.sort().map(file =>
   createHash("sha256").update(readFileSync(resolve(target,file))).digest("hex")+"  "+file);
writeFileSync("SHA256SUMS", hashes.join("\n")+"\n");
console.log("Built Swagger UI with DOMPurify",sanitizer);

