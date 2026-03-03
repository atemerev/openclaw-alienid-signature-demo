#!/usr/bin/env node
import path from "node:path";
import { verifyState } from "../src/verify.js";

const baseDir = process.argv[2]
  ? path.resolve(process.argv[2])
  : path.join(process.env.HOME || "~", ".openclaw", "alienid-signatures", "alienid-signature-demo");

const result = await verifyState(baseDir);
if (result.ok) {
  console.log(`verify OK: ${result.operations} operations`);
  console.log(`owner_session_sub: ${result.ownerSessionSub}`);
  console.log(`agents: ${result.agents.join(",") || "none"}`);
  process.exit(0);
}

console.error(`verify FAILED (${result.errorCount} errors)`);
for (const err of result.errors) {
  console.error(`- ${err}`);
}
process.exit(1);
