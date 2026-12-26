#!/usr/bin/env node
// Upload a file to a cfbox signed R2 URL (single PUT for <= 32 MiB, multipart PUT above).
import { openSync, readSync, closeSync, fstatSync } from "node:fs";
import { pathToFileURL } from "node:url";

const PART = 32 * 1024 * 1024;
export function readChunk(fd, offset, len) {
  const buf = Buffer.allocUnsafe(len);
  let pos = 0;
  while (pos < len) {
    const n = readSync(fd, buf, pos, len - pos, offset + pos);
    if (n === 0) throw new Error("Unexpected EOF during upload");
    pos += n;
  }
  return buf;
}

async function req(method, target, body, headers = {}) {
  for (let i = 1; ; i++) {
    try {
      const r = await fetch(target, { method, body, headers });
      if (r.ok) return r;
      const txt = await r.text();
      if (i >= 4) throw new Error(`${method} ${r.status}: ${txt}`);
    } catch (e) {
      if (i >= 4) throw e;
    }
    await new Promise((ok) => setTimeout(ok, 1000 * i));
  }
}

export async function upload(file, url, request = req, partSize = PART) {
  const fd = openSync(file, "r");
  try {
    const size = fstatSync(fd).size;
    if (size <= partSize) {
      const response = await request("PUT", url, readChunk(fd, 0, size));
      return response.text();
    }
    const prefix = url + (url.includes("?") ? "&" : "?") + "mpu=";
    const { uploadId } = await (await request("POST", prefix + "create")).json();
    if (!uploadId) throw new Error("Missing multipart upload id");
    const target = prefix + encodeURIComponent(uploadId);
    const total = Math.ceil(size / partSize);
    const done = new Array(total);
    let next = 0;
    let failure;
    async function worker() {
      try {
        while (!failure && next < total) {
          const idx = next++;
          const offset = idx * partSize;
          const body = readChunk(fd, offset, Math.min(partSize, size - offset));
          const r = await request("PUT", target + "&part=" + (idx + 1), body);
          const part = await r.json();
          if (part.partNumber !== idx + 1 || !part.etag) throw new Error("Invalid part receipt");
          done[idx] = part;
        }
      } catch (error) {
        failure ??= error || new Error("Multipart upload failed");
      }
    }
    // Workers consume their errors and stop scheduling work on the first failure.
    // Only create, part and complete are defined for the signed URL here.
    await Promise.all(Array.from({ length: Math.min(4, total) }, worker));
    if (failure) throw failure;
    const final = await request("POST", target + "&complete", JSON.stringify(done),
      { "content-type": "application/json" });
    return final.text();
  } finally {
    closeSync(fd);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [file, url] = process.argv.slice(2);
  if (!file || !url) {
    console.error("Usage: node r2_put.mjs <file> <signed-url>");
    process.exit(2);
  }
  console.log("Uploaded:", await upload(file, url));
}
