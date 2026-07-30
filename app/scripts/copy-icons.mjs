// Copies the Material Icon SVGs from the package into public/ so Vite serves
// them in dev and bundles them into dist for the offline app. Runs on
// predev/prebuild, so the icons are always present before dev/build.
import { cpSync, mkdirSync } from "node:fs";

const src = "node_modules/vscode-material-icons/generated/icons";
const dest = "public/material-icons";

mkdirSync("public", { recursive: true });
cpSync(src, dest, { recursive: true });
console.log("copied material icons ->", dest);
