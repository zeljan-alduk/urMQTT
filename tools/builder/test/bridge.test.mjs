// The export bridge and the form (NEXT-8, ADR-432): the page does not offer
// the `[bridge]` section (it needs a client certificate, a key and a password
// file, and it sends messages out of the deployment; it is set with
// `urmqtt-config pack`). The module knows the keys all the same: a TOML that
// has them is validated like the command line does, and importing it into
// the form names the keys the form does not have instead of dropping them
// silently. Against the real module, like logtls.test.mjs.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import { buildModel, buildToml, emptyState, HIDDEN_SECTIONS, importToml } from '../web/src/core.js';
import { loadBuilder } from '../web/src/wasm.js';
import { FORMAT, WASM, haveWasm } from './helpers.mjs';

if (!haveWasm()) {
  console.log(`skipped: needs ${WASM} (make builder)`);
  process.exit(0);
}

const b = await loadBuilder(readFileSync(WASM));
const schema = b.schema();
const model = buildModel(schema);
const NOW = 1_900_000_000;
const version = blob => blob[8] | (blob[9] << 8);

test('the schema has the sixteen keys of format 24 and the form offers none of them', () => {
  assert.equal(model.formatVersion, FORMAT);
  const keys = schema.fields.filter(f => f.section === 'bridge').map(f => f.key);
  assert.equal(keys.length, 16);
  assert.deepEqual(schema.fields.filter(f => f.since === 24).map(f => f.key), keys);
  assert.ok(HIDDEN_SECTIONS.has('bridge'));
  assert.equal(model.sections.find(s => s.id === 'bridge'), undefined);
  for (const k of keys) assert.ok(!model.byId.has(k), k);
  assert.deepEqual(model.fields.filter(f => f.since === 24), []);
});

test('untouched the form writes no bridge key and the blob keeps its format', () => {
  const { toml } = buildToml(model, emptyState());
  assert.ok(!toml.includes('bridge'), toml);
  const r = b.pack({ toml, now: NOW });
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.ok(version(r.blob) < 24);
});

test('a TOML with a bridge is validated by the module and its keys are named on import', () => {
  const text = '[bridge]\nupstream = "192.0.2.60:8883"\nclient_id = "site-7"\ntopics = ["sensors/#"]\n';
  const r = b.pack({ toml: text, now: NOW });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some(e => e.path === 'bridge.ca'), JSON.stringify(r));
  const back = importToml(model, b.tomlToJson(text));
  // (In the order of the module's JSON, which sorts by key.)
  assert.deepEqual(back.unknown, ['bridge.client_id', 'bridge.topics', 'bridge.upstream']);
});
