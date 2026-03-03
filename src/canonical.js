import { createHash } from "node:crypto";

function sortValue(value) {
  if (Array.isArray(value)) {
    return value.map(sortValue);
  }
  if (!value || typeof value !== "object") {
    return value;
  }
  const out = {};
  const keys = Object.keys(value).sort();
  for (const key of keys) {
    out[key] = sortValue(value[key]);
  }
  return out;
}

export function canonicalJSONString(value) {
  return JSON.stringify(sortValue(value));
}

export function sha256Hex(value) {
  const input = typeof value === "string" ? value : canonicalJSONString(value);
  return createHash("sha256").update(input).digest("hex");
}
