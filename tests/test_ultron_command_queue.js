"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const html = fs.readFileSync("src/frontend/dashboard.html", "utf8");
const startMarker = "/* FIFO command transport for the Qt bridge.";
const endMarker = "/* ULTRON live-data store.";
const start = html.indexOf(startMarker);
const end = html.indexOf(endMarker, start);
assert.notEqual(start, -1, "command queue bootstrap must exist in dashboard.html");
assert.ok(end > start, "command queue bootstrap must end before the SOC store");

const bootstrap = html.slice(start, end);
const sandbox = {
  console: { warn() {}, error() {} },
  toast() {}
};
sandbox.window = sandbox;
vm.runInNewContext(bootstrap, sandbox, { timeout: 1000 });

sandbox._altron_pending_command = JSON.stringify({ action: "first" });
assert.equal(sandbox.__ultronEnqueueCommand({ action: "second" }), true);
assert.equal(sandbox.__ultronCommandQueueSize(), 2);
assert.equal(JSON.parse(sandbox.__ultronTakePendingCommand()).action, "first");
assert.equal(JSON.parse(sandbox.__ultronTakePendingCommand()).action, "second");
assert.equal(sandbox.__ultronTakePendingCommand(), null);
assert.equal(sandbox.__ultronCommandQueueSize(), 0);

assert.equal(sandbox.__ultronEnqueueCommand("{malformed"), false);
assert.equal(sandbox.__ultronEnqueueCommand([]), false);
assert.equal(sandbox.__ultronEnqueueCommand({}), false);

for (let index = 0; index < 128; index += 1) {
  assert.equal(sandbox.__ultronEnqueueCommand({ action: "queued-" + index }), true);
}
assert.equal(sandbox.__ultronEnqueueCommand({ action: "overflow" }), false);
assert.equal(sandbox.__ultronCommandQueueSize(), 128);

console.log("ULTRON command queue tests passed.");
