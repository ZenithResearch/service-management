/** Actual strict Ajv2020 consumer regression. Pass the consumer node_modules path. */
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const path = require('node:path');
const {createRequire} = require('node:module');
const load = createRequire(path.resolve(process.argv[2] || 'node_modules', 'portable-consumer.cjs'));
const Ajv2020 = load('ajv/dist/2020.js');
const addFormats = load('ajv-formats');
const addInternationalFormats = load('ajv-formats-draft2019');
const ajv = addFormats(new Ajv2020({strict:true, strictTypes:false}));
addInternationalFormats(ajv);
const root = path.resolve(__dirname, '../contracts');
const json = name => JSON.parse(readFileSync(path.join(root, name), 'utf8'));
const validators = {};
for (const name of ['service.command.v2', 'service.result.v2', 'service.query.v2', 'service.query-result.v2', 'service.transport.v2']) {
  validators[name] = ajv.compile(json(name+'.schema.json'));
}
const valid = (name, value) => assert.ok(validators[name](value), JSON.stringify(validators[name].errors));
const release = json('examples/guarded-initial-release.v2.json');
valid('service.command.v2', release.command); valid('service.result.v2', release.result);
for (const record of release.reads) {
  valid('service.query.v2', record.query); valid('service.query-result.v2', record.result);
}
const map = json('examples/execution-map.v1.json');
valid('service.command.v2', map.command); valid('service.result.v2', map.result);
valid('service.query.v2', map.query); valid('service.query-result.v2', map.observation);
const wrongCommand = structuredClone(map.command);
wrongCommand.payload.content.nodes[0].aggregation = 'implicitly-accepted';
assert.equal(validators['service.command.v2'](wrongCommand), false);
const wrong = structuredClone(map.observation);
wrong.data.document.unreviewed = true;
assert.equal(validators['service.query-result.v2'](wrong), false);
console.log('Strict Ajv2020: five v2 exports compiled; retained producer fixtures and negative map documents passed.');
