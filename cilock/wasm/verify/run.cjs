// Runs the verify wasm once under node, for the differential test:
//   node run.cjs DIR POLICY PUBKEY COMMIT ATTESTATION...
// DIR holds verify.wasm and Go's wasm_exec.js. Exit 0 only on a pass.
const fs = require('node:fs');
const [dir, policy, pub, commit, ...atts] = process.argv.slice(2);
require(dir + '/wasm_exec.js');
(async () => {
	const go = new Go();
	const t0 = performance.now();
	const { instance } = await WebAssembly.instantiate(fs.readFileSync(dir + '/verify.wasm'), go.importObject);
	const t1 = performance.now();
	go.run(instance);
	const res = await globalThis.cilockVerify(fs.readFileSync(policy, 'utf8'), fs.readFileSync(pub, 'utf8'), atts.map((a) => fs.readFileSync(a, 'utf8')), commit);
	console.log(JSON.stringify({ ms_instantiate: Math.round(t1 - t0), ms_verify: Math.round(performance.now() - t1), res }));
	process.exit(res.passed ? 0 : 1);
})();
